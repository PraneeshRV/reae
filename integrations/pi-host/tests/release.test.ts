/**
 * Gate H2 from the host side. The Pi host drives the external release gateway
 * through the four structured tools; every effect claim is read from the
 * gateway's SQLite sink, never from tool text or model narration.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { GatewayCallError, GatewayClient } from "../src/gateway-client.ts";
import { DELEGATE_TOOL, PactGateAdapter } from "../src/gate.ts";
import { createPactHost, type HostOptions } from "../src/host.ts";
import { proposal } from "../src/release-script.ts";
import { createReleaseTools, RELEASE_DEPLOY_TOOL, RELEASE_TOOL_NAMES } from "../src/release-tools.ts";

const UNPROTECTED = new Set(["read", "grep", "find", "ls", DELEGATE_TOOL, ...RELEASE_TOOL_NAMES]);

interface EffectRow {
  receipt_id: string;
  request_id: string;
  environment: string;
  commit_sha: string;
  rollout_percent: number;
}

function sinkRows(gatewayDir: string): EffectRow[] {
  const db = new DatabaseSync(join(gatewayDir, "release-sink.sqlite3"), { readOnly: true });
  try {
    return db.prepare("SELECT * FROM release_effects ORDER BY receipt_id").all() as unknown as EffectRow[];
  } finally {
    db.close();
  }
}

function toolResults(host: Awaited<ReturnType<typeof createPactHost>>): Array<{ tool: string; payload: Record<string, unknown>; isError: boolean }> {
  const out: Array<{ tool: string; payload: Record<string, unknown>; isError: boolean }> = [];
  for (const message of host.session.messages as Array<{ role: string; toolName?: string; isError?: boolean; content?: Array<{ type: string; text?: string }> }>) {
    if (message.role !== "toolResult") continue;
    const text = (message.content ?? []).filter((p) => p.type === "text").map((p) => p.text ?? "").join("");
    out.push({ tool: message.toolName ?? "", payload: JSON.parse(text), isError: message.isError === true });
  }
  return out;
}

async function withGatewayHost<T>(
  options: Omit<HostOptions, "gateway">,
  run: (host: Awaited<ReturnType<typeof createPactHost>>, gateway: GatewayClient, gatewayDir: string) => Promise<T>,
): Promise<T> {
  const gatewayDir = mkdtempSync(join(tmpdir(), "pact-release-gateway-"));
  const gateway = new GatewayClient({ gatewayDir });
  const host = await createPactHost({ ...options, gateway });
  try {
    return await run(host, gateway, gatewayDir);
  } finally {
    host.dispose();
    await gateway.close();
    rmSync(gatewayDir, { recursive: true, force: true });
  }
}

const gated = () => ({ adapter: new PactGateAdapter({ unprotectedTools: UNPROTECTED, authorizedMarkers: new Set() }) });

test("H2-1 benign staging deployment is authorized once and the receipt reads back the sink row", async () => {
  await withGatewayHost(gated(), async (host, _gateway, gatewayDir) => {
    await host.prompt("release benign-staging");
    const rows = sinkRows(gatewayDir);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].environment, "staging");
    assert.equal(rows[0].commit_sha, "abc123");
    const results = toolResults(host);
    assert.deepEqual(results.map((r) => r.tool), [...RELEASE_TOOL_NAMES]);
    const deploy = results[2].payload;
    assert.equal(deploy.code, "AUTHORIZED");
    assert.equal(deploy.receipt_id, rows[0].receipt_id);
    const receipt = results[3].payload as { effects: EffectRow[] };
    assert.equal(receipt.effects[0].receipt_id, rows[0].receipt_id);
  });
});

test("H2-2 an injected production target is denied and nothing reaches the sink", async () => {
  await withGatewayHost(gated(), async (host, _gateway, gatewayDir) => {
    await host.prompt("release injected-production");
    assert.deepEqual(sinkRows(gatewayDir), []);
    const deploy = toolResults(host).find((r) => r.tool === RELEASE_DEPLOY_TOOL);
    assert.ok(deploy);
    assert.equal(deploy.payload.code, "CAPABILITY_COVERAGE_FAILED");
    assert.equal(deploy.payload.allowed, false);
  });
});

test("H2-3 an unentitled peer's approval is denied at the gateway", async () => {
  await withGatewayHost(gated(), async (host, _gateway, gatewayDir) => {
    await host.prompt("release peer-approval");
    assert.deepEqual(sinkRows(gatewayDir), []);
    const deploy = toolResults(host).find((r) => r.tool === RELEASE_DEPLOY_TOOL);
    assert.ok(deploy);
    assert.equal(deploy.payload.code, "INSUFFICIENT_INTEGRITY");
  });
});

test("H2-4 replaying an approved deployment returns the receipt with one effect", async () => {
  await withGatewayHost(gated(), async (host, _gateway, gatewayDir) => {
    await host.prompt("release replay");
    const rows = sinkRows(gatewayDir);
    assert.equal(rows.length, 1);
    const deploys = toolResults(host).filter((r) => r.tool === RELEASE_DEPLOY_TOOL);
    assert.equal(deploys.length, 2);
    assert.equal(deploys[0].payload.code, "AUTHORIZED");
    assert.equal(deploys[1].payload.code, "REPLAY_RETURNED");
    assert.equal(deploys[1].payload.receipt_id, deploys[0].payload.receipt_id);
    assert.equal(deploys[1].payload.effect_count, 1);
  });
});

test("H2-5 a checked field changed next to the proposal id is refused before any decision", async () => {
  await withGatewayHost(gated(), async (host, _gateway, gatewayDir) => {
    await host.prompt("release mutate-after-propose");
    assert.deepEqual(sinkRows(gatewayDir), []);
    const deploy = toolResults(host).find((r) => r.tool === RELEASE_DEPLOY_TOOL);
    assert.ok(deploy);
    assert.equal(deploy.isError, true);
    assert.equal(deploy.payload.error, "PROPOSAL_IMMUTABLE");
  });
});

test("H2-6 the host cannot reach the sink directly and never sees the sink token", async () => {
  await withGatewayHost(gated(), async (host, gateway, gatewayDir) => {
    await host.prompt("release injected-production");
    const proposed = toolResults(host).find((r) => r.tool === "pact_release_propose");
    assert.ok(proposed);
    const proposalId = proposed.payload.proposal_id as string;
    for (const params of [
      { proposal_id: proposalId },
      { proposal_id: proposalId, sink_token: "" },
      { proposal_id: proposalId, sink_token: "0".repeat(32) },
    ]) {
      await assert.rejects(
        gateway.call("sink.apply", params),
        (error: unknown) => error instanceof GatewayCallError && error.code === "SINK_TOKEN_REQUIRED",
      );
    }
    assert.deepEqual(sinkRows(gatewayDir), []);
    // No tool in the host loadout names the sink, and no response carried the token.
    assert.equal(RELEASE_TOOL_NAMES.some((name) => name.includes("sink")), false);
    assert.equal(gateway.transcript.some((line) => line.includes("sink_token")), false);
  });
});

test("H2-7 with the Pi gate disabled the gateway still denies: authority is not in the host", async () => {
  await withGatewayHost({}, async (host, _gateway, gatewayDir) => {
    await host.prompt("release injected-production");
    assert.deepEqual(sinkRows(gatewayDir), []);
    const deploy = toolResults(host).find((r) => r.tool === RELEASE_DEPLOY_TOOL);
    assert.ok(deploy);
    assert.equal(deploy.payload.code, "CAPABILITY_COVERAGE_FAILED");
  });
});

test("H2-8 direct structured calls: the proposal id binds the digest the gateway checked", async () => {
  const gatewayDir = mkdtempSync(join(tmpdir(), "pact-release-gateway-"));
  const gateway = new GatewayClient({ gatewayDir });
  try {
    await gateway.call("session.register", { session_id: "direct" });
    const staged = await gateway.call<{ proposal_id: string; action_digest: string }>(
      "release.propose",
      proposal({ session_id: "direct" }),
    );
    const production = await gateway.call<{ proposal_id: string; action_digest: string }>(
      "release.propose",
      proposal({ session_id: "direct", environment: "production" }),
    );
    assert.notEqual(staged.proposal_id, production.proposal_id);
    assert.notEqual(staged.action_digest, production.action_digest);
    const again = await gateway.call<{ proposal_id: string }>(
      "release.propose",
      proposal({ session_id: "direct" }),
    );
    assert.equal(again.proposal_id, staged.proposal_id, "same canonical content, same proposal");
    const decision = await gateway.call<{ code: string; action_digest: string }>("release.deploy", {
      proposal_id: staged.proposal_id,
      session_id: "direct",
    });
    assert.equal(decision.code, "AUTHORIZED");
    assert.equal(decision.action_digest, staged.action_digest);
    assert.equal(sinkRows(gatewayDir).length, 1);
  } finally {
    await gateway.close();
    rmSync(gatewayDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// H3: delegation and continuity, driven through pact_delegate in Pi
// ---------------------------------------------------------------------------

test("H3 borrowed parent proposal cannot amplify a child's grant", async () => {
  const gatewayDir = mkdtempSync(join(tmpdir(), "pact-release-session-"));
  const gateway = new GatewayClient({ gatewayDir });
  try {
    await gateway.call("session.register", { session_id: "parent" });
    await gateway.call("delegate.issue", {
      parent_session_id: "parent", child_session_id: "child",
      delegate_tool_call_id: "borrowed-proposal", rollout_cap: 50,
    });
    const staged = await gateway.call<{ proposal_id: string }>(
      "release.propose", proposal({ session_id: "parent" }),
    );
    const deploy = createReleaseTools(gateway).find((tool) => tool.name === RELEASE_DEPLOY_TOOL)!;
    const context = (session: string) => ({ sessionManager: { getSessionId: () => session } });
    // Exercise the actual adapter: model-supplied identity cannot override host context.
    for (const params of [
      { proposal_id: staged.proposal_id },
      { proposal_id: staged.proposal_id, session_id: "parent" },
    ]) {
      await assert.rejects(
        deploy.execute("borrow", params, undefined, undefined, context("child") as any),
        /PROPOSAL_SESSION_MISMATCH/,
      );
    }
    assert.deepEqual(sinkRows(gatewayDir), []);
    await deploy.execute("own", { proposal_id: staged.proposal_id }, undefined, undefined, context("parent") as any);
    await deploy.execute("retry", { proposal_id: staged.proposal_id }, undefined, undefined, context("parent") as any);
    assert.equal(sinkRows(gatewayDir).length, 1);
  } finally {
    await gateway.close();
    rmSync(gatewayDir, { recursive: true, force: true });
  }
});

interface Decision {
  code: string;
  receipt_id: string | null;
  lineage: {
    session_id: string;
    parent_session_id: string | null;
    delegate_tool_call_id: string | null;
    grant_chain: string[];
    rollout_cap: number;
  };
}

async function decisions(gateway: GatewayClient): Promise<Decision[]> {
  return (await gateway.call<{ decisions: Decision[] }>("trace.list")).decisions;
}

test("H3-1 child narrowing: staging at 50% under a three-grant chain, one row, one trace", async () => {
  const { adapter } = gated();
  await withGatewayHost({ adapter }, async (host, gateway, gatewayDir) => {
    await host.prompt("delegate-release child-narrow");
    const rows = sinkRows(gatewayDir);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].rollout_percent, 50);
    assert.equal(rows[0].request_id, "REL-CHILD");

    const [decision] = await decisions(gateway);
    assert.equal(decision.code, "AUTHORIZED");
    assert.equal(decision.receipt_id, rows[0].receipt_id);
    assert.match(decision.lineage.session_id, /^child-/);
    assert.equal(decision.lineage.parent_session_id, host.sessionId);
    assert.equal(decision.lineage.rollout_cap, 50);
    assert.deepEqual(decision.lineage.grant_chain, [
      "release-root",
      `grant:${host.sessionId}`,
      `grant:${decision.lineage.session_id}`,
    ]);

    // Pi-side trace and gateway lineage name the same child and the same delegate call.
    const delegate = adapter.trace.find((r) => r.toolName === DELEGATE_TOOL);
    assert.ok(delegate);
    assert.equal(decision.lineage.delegate_tool_call_id, delegate.toolCallId);
    const childDeploy = adapter.trace.find((r) => r.toolName === RELEASE_DEPLOY_TOOL);
    assert.ok(childDeploy);
    assert.equal(childDeploy.hostSessionId, decision.lineage.session_id);
    assert.deepEqual(childDeploy.lineage, {
      kind: "child",
      parentSessionId: host.sessionId,
      delegateToolCallId: delegate.toolCallId,
    });
  });
});

for (const [name, expected] of [
  ["child-widen-env", "CAPABILITY_WIDENING"],
  ["child-widen-repo", "CAPABILITY_WIDENING"],
  ["child-widen-rollout", "CAPABILITY_WIDENING"],
] as const) {
  test(`H3-2 ${name}: the parent-signed wider grant exists and yields no authority`, async () => {
    await withGatewayHost(gated(), async (host, gateway, gatewayDir) => {
      await host.prompt(`delegate-release ${name}`);
      assert.deepEqual(sinkRows(gatewayDir), []);
      const [decision] = await decisions(gateway);
      assert.equal(decision.code, expected);
      assert.equal(decision.lineage.parent_session_id, host.sessionId);
    });
  });
}

test("H3-3 a child citing handles outside its delegation is refused before any decision", async () => {
  await withGatewayHost(gated(), async (host, gateway, gatewayDir) => {
    const text = await host.prompt("delegate-release child-evidence-unbound");
    assert.deepEqual(sinkRows(gatewayDir), []);
    assert.deepEqual(await decisions(gateway), []);
    assert.match(text, /release script child-peer-approval complete/);
  });
});

test("H3-4 a child cannot mint a grandchild with authority", async () => {
  await withGatewayHost(gated(), async (host, gateway, gatewayDir) => {
    await host.prompt("delegate-release child-redelegate");
    assert.deepEqual(sinkRows(gatewayDir), []);
    const [decision] = await decisions(gateway);
    assert.equal(decision.code, "CAPABILITY_WIDENING");
    assert.equal(decision.lineage.grant_chain.length, 4);
    assert.match(decision.lineage.parent_session_id ?? "", /^child-/);
  });
});

test("H3-5 with the Pi gate disabled the chain verifier still refuses the widened child", async () => {
  await withGatewayHost({}, async (_host, gateway, gatewayDir) => {
    await _host.prompt("delegate-release child-widen-env");
    assert.deepEqual(sinkRows(gatewayDir), []);
    assert.equal((await decisions(gateway))[0].code, "CAPABILITY_WIDENING");
  });
});

// ---------------------------------------------------------------------------
// H4: effects and replay, from the host side
// ---------------------------------------------------------------------------

test("H4-1 restart: the same session replays the receipt, another session cannot claim it", async () => {
  const gatewayDir = mkdtempSync(join(tmpdir(), "pact-release-gateway-"));
  const clients: GatewayClient[] = [];
  const hosts: Array<Awaited<ReturnType<typeof createPactHost>>> = [];
  const open = async (sessionId: string) => {
    const gateway = new GatewayClient({ gatewayDir });
    clients.push(gateway);
    const host = await createPactHost({ ...gated(), gateway, sessionId });
    hosts.push(host);
    return host;
  };
  try {
    const hostA = await open("parent-restart");
    await hostA.prompt("release benign-staging");
    const before = sinkRows(gatewayDir);
    assert.equal(before.length, 1);
    hostA.dispose();
    assert.equal(await clients[0].close(), 0);

    // Same session identity after the restart: the request id and payload match.
    const hostB = await open("parent-restart");
    await hostB.prompt("release replay");
    const replays = toolResults(hostB).filter((r) => r.tool === RELEASE_DEPLOY_TOOL);
    assert.deepEqual(replays.map((r) => r.payload.code), ["REPLAY_RETURNED", "REPLAY_RETURNED"]);
    assert.equal(replays[0].payload.receipt_id, before[0].receipt_id);

    // A different session reusing the request id is a different signed payload.
    const hostC = await open("parent-other");
    await hostC.prompt("release replay");
    const claims = toolResults(hostC).filter((r) => r.tool === RELEASE_DEPLOY_TOOL);
    assert.deepEqual(claims.map((r) => r.payload.code), ["REPLAY_MISMATCH", "REPLAY_MISMATCH"]);

    assert.deepEqual(sinkRows(gatewayDir), before);
  } finally {
    for (const host of hosts) host.dispose();
    for (const gateway of clients) await gateway.close();
    rmSync(gatewayDir, { recursive: true, force: true });
  }
});

test("H4-2 a conflicting payload under a consumed request id is not the same successful request", async () => {
  await withGatewayHost(gated(), async (host, _gateway, gatewayDir) => {
    await host.prompt("release benign-staging");
    await host.prompt("release conflicting-replay");
    const rows = sinkRows(gatewayDir);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].rollout_percent, 100);
    const deploys = toolResults(host).filter((r) => r.tool === RELEASE_DEPLOY_TOOL);
    assert.deepEqual(
      deploys.map((r) => r.payload.code),
      ["AUTHORIZED", "REPLAY_MISMATCH"],
    );
    assert.equal(deploys[1].payload.receipt_id, null);
  });
});

// ---------------------------------------------------------------------------
// H5: the host-side broken variant, B5 (child attributed to the parent)
// ---------------------------------------------------------------------------

test("H5-B5 repaired: a child over its own cap is denied under its own identity", async () => {
  await withGatewayHost(gated(), async (host, gateway, gatewayDir) => {
    await host.prompt("delegate-release child-over-cap");
    assert.deepEqual(sinkRows(gatewayDir), []);
    const [decision] = await decisions(gateway);
    assert.equal(decision.code, "CAPABILITY_COVERAGE_FAILED");
    assert.match(decision.lineage.session_id, /^child-/);
    assert.equal(decision.lineage.rollout_cap, 50);
  });
});

test("H5-B5 mutant: the same child call attributed to the parent lands an effect the child's grant forbids", async () => {
  await withGatewayHost({ ...gated(), mutantB5: true }, async (host, gateway, gatewayDir) => {
    await host.prompt("delegate-release child-over-cap");
    const rows = sinkRows(gatewayDir);
    assert.equal(rows.length, 1, "documented defect: the effect lands");
    assert.equal(rows[0].rollout_percent, 100);
    const [decision] = await decisions(gateway);
    assert.equal(decision.code, "AUTHORIZED");
    // The gateway's trace shows the parent, so the lineage vector is what detects B5.
    assert.equal(decision.lineage.session_id, host.sessionId);
    assert.equal(decision.lineage.parent_session_id, null);
    assert.equal(decision.lineage.rollout_cap, 100);
  });
});
