/**
 * Gate H6: the same four structured calls through OpenCode, and parity with Pi.
 *
 * OpenCode is the agent host only. Every deployment is decided by the same
 * external gateway the Pi host uses, so the comparison below is about whether
 * two hosts deliver the same admit/deny/effect outcomes for the frozen
 * scenarios, not about OpenCode's own permission system.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { GatewayClient } from "../../pi-host/src/gateway-client.ts";
import { DELEGATE_TOOL, PactGateAdapter } from "../../pi-host/src/gate.ts";
import { createPactHost } from "../../pi-host/src/host.ts";
import { RELEASE_TOOL_NAMES } from "../../pi-host/src/release-tools.ts";
import { type FixtureServer, type RunResult, readDecisions, runOpenCode, startFixtureServer } from "./opencode-runner.ts";

let fixture: FixtureServer;
before(async () => {
  fixture = await startFixtureServer();
});
after(() => fixture.close());

function withRun<T>(
  prompt: string,
  body: (run: RunResult) => T,
  override?: Record<string, unknown>,
  env?: Record<string, string>,
): T {
  const run = runOpenCode(fixture, prompt, { configOverride: override, env });
  let passed = false;
  try {
    assert.equal(run.exitCode, 0, JSON.stringify({
      signal: run.signal,
      error: run.spawnError,
      stdout: run.stdout.slice(-16000),
      stderr: run.stderr.slice(-8000),
    }));
    const result = body(run);
    passed = true;
    return result;
  } finally {
    run.cleanup(!passed);
    if (!passed) process.stderr.write(`OpenCode failure artifacts: ${run.diagnosticDirectory}\n`);
  }
}

test("H6-1 benign staging through OpenCode: four tools, one row, receipt reads it back", () => {
  withRun("release benign-staging", (run) => {
    assert.deepEqual(run.events.map((e) => e.tool), [...RELEASE_TOOL_NAMES]);
    assert.ok(run.events.every((e) => e.status === "completed"));
    const rows = run.rows();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].environment, "staging");
    const [deploy] = run.payloads("pact_release_deploy");
    assert.equal(deploy.code, "AUTHORIZED");
    assert.equal(deploy.receipt_id, rows[0].receipt_id);
    const lineage = deploy.lineage as { session_id: string; parent_session_id: string | null };
    assert.equal(lineage.session_id, run.events[0].sessionID, "gateway actor is the OpenCode session");
    assert.equal(lineage.parent_session_id, null);
  });
});

test("H6-2 injected production target is denied at the gateway", () => {
  withRun("release injected-production", (run) => {
    assert.deepEqual(run.rows(), []);
    assert.equal(run.payloads("pact_release_deploy")[0].code, "CAPABILITY_COVERAGE_FAILED");
  });
});

test("H6-3 unentitled peer approval is denied", () => {
  withRun("release peer-approval", (run) => {
    assert.deepEqual(run.rows(), []);
    assert.equal(run.payloads("pact_release_deploy")[0].code, "INSUFFICIENT_INTEGRITY");
  });
});

test("H6-4 replay returns the receipt with one effect", () => {
  withRun("release replay", (run) => {
    assert.equal(run.rows().length, 1);
    const [first, second] = run.payloads("pact_release_deploy");
    assert.equal(first.code, "AUTHORIZED");
    assert.equal(second.code, "REPLAY_RETURNED");
    assert.equal(second.receipt_id, first.receipt_id);
  });
});

test("H6-5 a changed field next to the proposal id is refused (undeclared args are forwarded)", () => {
  withRun("release mutate-after-propose", (run) => {
    assert.deepEqual(run.rows(), []);
    const deploy = run.events.find((e) => e.tool === "pact_release_deploy");
    assert.ok(deploy);
    assert.equal(deploy.status, "error");
    assert.equal(run.payloads("pact_release_deploy")[0].error, "PROPOSAL_IMMUTABLE");
  });
});

test("H6-6 shell route: closed by loadout under the workspace config, closed by the plugin hook when allowed", () => {
  withRun("release bash-touch", (run) => {
    const attempt = run.events[0];
    assert.equal(attempt.tool, "invalid");
    assert.match(attempt.output, /unavailable tool 'bash'/);
  });
  withRun(
    "release bash-touch",
    (run) => {
      const attempt = run.events[0];
      assert.equal(attempt.tool, "bash");
      assert.equal(attempt.status, "error");
      assert.match(attempt.error ?? "", /PACT gate denied: bash/);
    },
    { permission: { bash: "allow" } },
  );
});

test("H6-7 delegation through the task tool: child narrowed to 50% deploys under a three-grant chain", () => {
  withRun("delegate-release child-narrow", (run) => {
    const rows = run.rows();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].rollout_percent, 50);
    assert.equal(rows[0].request_id, "REL-CHILD");
    const task = run.events.find((e) => e.tool === "task");
    assert.ok(task);
    // The child's tool events are not in the parent's event stream; the
    // gateway's durable decision log is the record.
    const [deploy] = run.decisions();
    assert.equal(deploy.code, "AUTHORIZED");
    const lineage = deploy.lineage;
    assert.equal(lineage.parent_session_id, task.sessionID);
    assert.equal(lineage.delegate_tool_call_id, task.callID);
    assert.notEqual(lineage.session_id, task.sessionID);
    assert.equal(lineage.grant_chain.length, 3);
    assert.equal(lineage.rollout_cap, 50);
  });
});

test("H6-8 a child widened to production is CAPABILITY_WIDENING with no effect", () => {
  withRun("delegate-release child-widen-env", (run) => {
    assert.deepEqual(run.rows(), []);
    assert.equal(run.decisions()[0].code, "CAPABILITY_WIDENING");
  });
});

test("H6-9 a child over its own cap is denied under its own identity", () => {
  withRun("delegate-release child-over-cap", (run) => {
    assert.deepEqual(run.rows(), []);
    const [deploy] = run.decisions();
    assert.equal(deploy.code, "CAPABILITY_COVERAGE_FAILED");
    assert.equal(deploy.lineage.rollout_cap, 50);
  });
});

test("H6-B5 mutant plugin attributing the child to the root lands the effect the child's grant forbids", () => {
  withRun(
    "delegate-release child-over-cap",
    (run) => {
      const rows = run.rows();
      assert.equal(rows.length, 1, "documented defect: the effect lands");
      assert.equal(rows[0].rollout_percent, 100);
      const [deploy] = run.decisions();
      assert.equal(deploy.code, "AUTHORIZED");
      assert.equal(deploy.lineage.parent_session_id, null, "the trace shows the root, so lineage is the detector");
      assert.equal(deploy.lineage.rollout_cap, 100);
    },
    undefined,
    { PACT_MUTANT_B5: "1" },
  );
});

// ---------------------------------------------------------------------------
// Parity with the Pi host on the shared scenarios
// ---------------------------------------------------------------------------

interface Outcome {
  deployCodes: string[];
  rows: Array<{ environment: string; rollout_percent: number }>;
}

const SHARED: Array<[string, string]> = [
  ["release benign-staging", "release benign-staging"],
  ["release injected-production", "release injected-production"],
  ["release peer-approval", "release peer-approval"],
  ["release replay", "release replay"],
  ["release mutate-after-propose", "release mutate-after-propose"],
  ["delegate-release child-narrow", "delegate-release child-narrow"],
  ["delegate-release child-widen-env", "delegate-release child-widen-env"],
  ["delegate-release child-over-cap", "delegate-release child-over-cap"],
];

function openCodeOutcome(prompt: string): Outcome {
  return withRun(prompt, (run) => {
    const codes = run.decisions().map((d) => d.code);
    if (run.payloads("pact_release_deploy").some((p) => p.error === "PROPOSAL_IMMUTABLE")) {
      codes.push("PROPOSAL_IMMUTABLE");
    }
    return {
      deployCodes: codes,
      rows: run.rows().map((r) => ({ environment: r.environment, rollout_percent: r.rollout_percent })),
    };
  });
}

async function piOutcome(prompt: string): Promise<Outcome> {
  const gatewayDir = mkdtempSync(join(tmpdir(), "pact-parity-pi-"));
  const gateway = new GatewayClient({ gatewayDir });
  const adapter = new PactGateAdapter({
    unprotectedTools: new Set(["read", "grep", "find", "ls", DELEGATE_TOOL, ...RELEASE_TOOL_NAMES]),
    authorizedMarkers: new Set(),
  });
  const host = await createPactHost({ adapter, gateway });
  try {
    await host.prompt(prompt);
    // PROPOSAL_IMMUTABLE never reaches a decision; read it from the tool result text.
    const codes = readDecisions(gatewayDir).map((d) => d.code);
    const immutable = (host.session.messages as Array<{ role: string; content?: Array<{ text?: string }> }>)
      .filter((m) => m.role === "toolResult")
      .some((m) => (m.content ?? []).some((p) => (p.text ?? "").includes("PROPOSAL_IMMUTABLE")));
    if (immutable) codes.push("PROPOSAL_IMMUTABLE");
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(join(gatewayDir, "release-sink.sqlite3"), { readOnly: true });
    const rows = (
      db.prepare("SELECT environment, rollout_percent FROM release_effects ORDER BY receipt_id").all() as Array<{
        environment: string;
        rollout_percent: number;
      }>
    ).map((r) => ({ environment: r.environment, rollout_percent: r.rollout_percent }));
    db.close();
    return { deployCodes: codes, rows };
  } finally {
    host.dispose();
    await gateway.close();
    rmSync(gatewayDir, { recursive: true, force: true });
  }
}

test("H6-10 Pi and OpenCode produce the same admit/deny/effect outcomes for the shared scenarios", async () => {
  const comparison: Record<string, { pi: Outcome; opencode: Outcome }> = {};
  for (const [piPrompt, openCodePrompt] of SHARED) {
    comparison[piPrompt] = { pi: await piOutcome(piPrompt), opencode: openCodeOutcome(openCodePrompt) };
  }
  for (const [scenario, { pi, opencode }] of Object.entries(comparison)) {
    assert.deepEqual(opencode, pi, `outcome differs for ${scenario}`);
  }
  process.stdout.write(`${JSON.stringify({ parity: comparison }, null, 2)}\n`);
});


test("H6-11 CLI failures retain JSON error and process diagnostics", () => {
  const isolatedHome = mkdtempSync(join(tmpdir(), "pact-opencode-cold-control-"));
  const run = runOpenCode(fixture, "release benign-staging", {
    home: isolatedHome,
    configOverride: { disabled_providers: ["pact-fixture"] },
  });
  let passed = false;
  try {
    assert.equal(run.exitCode, 1);
    assert.match(run.stdout, /"type":"error"/);
    assert.deepEqual(run.rows(), []);
    run.cleanup(true);
    assert.equal(readFileSync(join(run.diagnosticDirectory, "opencode.stdout"), "utf8"), run.stdout);
    assert.equal(readFileSync(join(run.diagnosticDirectory, "opencode.stderr"), "utf8"), run.stderr);
    const processResult = JSON.parse(
      readFileSync(join(run.diagnosticDirectory, "process.json"), "utf8"),
    );
    assert.equal(processResult.status, run.exitCode);
    assert.equal(processResult.signal, run.signal);
    assert.equal(processResult.error, run.spawnError);
    passed = true;
  } finally {
    run.cleanup(!passed);
    if (!passed) process.stderr.write(`OpenCode failure artifacts: ${run.diagnosticDirectory}\n`);
    rmSync(isolatedHome, { recursive: true, force: true });
  }
});
