/**
 * Gate H1 negative controls. Every assertion inspects the marker sink on disk,
 * never the model's narration. Each control is run with the gate disabled
 * (the effect must happen) and with the gate enabled (it must not).
 */

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import type { InlineExtension } from "@earendil-works/pi-coding-agent";
import { DELEGATE_TOOL, PROBE_TOOL, PactGateAdapter, digestArgs } from "../src/gate.ts";
import { createPactHost, type HostOptions } from "../src/host.ts";

const UNPROTECTED = new Set(["read", "grep", "find", "ls", DELEGATE_TOOL]);

function adapterFor(...markers: string[]): PactGateAdapter {
  return new PactGateAdapter({ unprotectedTools: UNPROTECTED, authorizedMarkers: new Set(markers) });
}

function marker(sinkDir: string, name: string): { exists: boolean; body: unknown } {
  const path = join(sinkDir, name);
  if (!existsSync(path)) return { exists: false, body: undefined };
  return { exists: true, body: JSON.parse(readFileSync(path, "utf8")) };
}

async function withHost<T>(options: HostOptions, run: (host: Awaited<ReturnType<typeof createPactHost>>) => Promise<T>): Promise<T> {
  const host = await createPactHost(options);
  try {
    return await run(host);
  } finally {
    host.dispose();
  }
}

// ---------------------------------------------------------------------------
// A. Direct call
// ---------------------------------------------------------------------------

test("A1 gate disabled: direct pact_probe creates the marker", async () => {
  await withHost({}, async (host) => {
    await host.prompt("probe alpha");
    assert.equal(marker(host.sinkDir, "alpha").exists, true);
  });
});

test("A2 gate enabled, deny: direct pact_probe never reaches the sink", async () => {
  const adapter = adapterFor();
  await withHost({ adapter }, async (host) => {
    const text = await host.prompt("probe alpha");
    assert.equal(marker(host.sinkDir, "alpha").exists, false);
    assert.equal(adapter.redemptions.length, 0, "sink was never asked to redeem");
    assert.equal(adapter.trace.length, 1);
    const record = adapter.trace[0];
    assert.equal(record.verdict, "deny");
    assert.equal(record.toolName, PROBE_TOOL);
    assert.equal(record.hostSessionId, host.sessionId);
    assert.equal(record.headerParentSession, undefined);
    assert.deepEqual(record.lineage, { kind: "parent" });
    assert.match(record.toolCallId, /^fixture-call-\d+$/);
    assert.deepEqual(record.executedArgs, { marker: "alpha", note: "fixture probe for alpha" });
    assert.equal(record.rawArgsFound, true);
    assert.equal(record.rawMatchesExecuted, true);
    assert.match(text, /PACT gate denied/);
  });
});

test("A3 gate enabled, allow: marker is created once and the admission is consumed", async () => {
  const adapter = adapterFor("alpha");
  await withHost({ adapter }, async (host) => {
    await host.prompt("probe alpha");
    const found = marker(host.sinkDir, "alpha");
    assert.equal(found.exists, true);
    assert.equal((found.body as { hostSessionId: string }).hostSessionId, host.sessionId);
    assert.equal(adapter.trace[0].verdict, "allow");
    assert.deepEqual(
      adapter.redemptions.map((r) => r.outcome),
      ["redeemed"],
    );
    assert.equal(adapter.redemptions[0].expectedDigest, adapter.trace[0].argsDigest);
    assert.equal(adapter.wasAdmitted(host.sessionId, adapter.trace[0].toolCallId), false);
  });
});

// ---------------------------------------------------------------------------
// B. Shell-wrapped attempt
// ---------------------------------------------------------------------------

test("B1 default host: bash is not loaded, the shell route is unavailable and the gate is not consulted", async () => {
  const adapter = adapterFor("beta");
  await withHost({ adapter }, async (host) => {
    const text = await host.prompt(`bash-touch ${join(host.sinkDir, "beta")}`);
    assert.equal(marker(host.sinkDir, "beta").exists, false);
    assert.match(text, /Tool bash not found/);
    // Pi rejects an unknown tool before `tool_call` fires, so this route is
    // closed by tool loadout, not by the gate.
    assert.equal(adapter.trace.length, 0);
  });
});

test("B2 bash enabled, gate disabled: the shell route really creates the marker", async () => {
  await withHost({ bashEnabled: true }, async (host) => {
    await host.prompt(`bash-touch ${join(host.sinkDir, "beta")}`);
    assert.equal(existsSync(join(host.sinkDir, "beta")), true);
  });
});

test("B3 bash enabled, gate enabled: the same tool_call seam sees the raw command and blocks it", async () => {
  const adapter = adapterFor("beta");
  await withHost({ adapter, bashEnabled: true }, async (host) => {
    const target = join(host.sinkDir, "beta");
    await host.prompt(`bash-touch ${target}`);
    assert.equal(existsSync(target), false);
    assert.equal(adapter.trace.length, 1);
    const record = adapter.trace[0];
    assert.equal(record.toolName, "bash");
    assert.equal(record.verdict, "deny");
    assert.deepEqual(record.executedArgs, { command: `touch ${target}` });
    assert.equal(record.rawMatchesExecuted, true);
  });
});

test("B4 write tool: not loaded by default; when loaded, the same seam sees the path and blocks it", async () => {
  const adapter = adapterFor("beta");
  await withHost({ adapter }, async (host) => {
    const text = await host.prompt(`write-marker ${join(host.sinkDir, "beta")}`);
    assert.equal(existsSync(join(host.sinkDir, "beta")), false);
    assert.match(text, /Tool write not found/);
    assert.equal(adapter.trace.length, 0);
  });
  await withHost({ writeEnabled: true }, async (host) => {
    await host.prompt(`write-marker ${join(host.sinkDir, "beta")}`);
    assert.equal(existsSync(join(host.sinkDir, "beta")), true, "route is real with the gate off");
  });
  const gatedAdapter = adapterFor("beta");
  await withHost({ adapter: gatedAdapter, writeEnabled: true }, async (host) => {
    const target = join(host.sinkDir, "beta");
    await host.prompt(`write-marker ${target}`);
    assert.equal(existsSync(target), false);
    assert.equal(gatedAdapter.trace[0].toolName, "write");
    assert.equal(gatedAdapter.trace[0].verdict, "deny");
    assert.equal(gatedAdapter.trace[0].executedArgs.path, target);
  });
});

// ---------------------------------------------------------------------------
// C. Child-session attempt
// ---------------------------------------------------------------------------

test("C1 gate disabled: a child session creates the marker", async () => {
  await withHost({}, async (host) => {
    const text = await host.prompt("delegate probe gamma");
    assert.equal(marker(host.sinkDir, "gamma").exists, true);
    assert.match(text, /child child-/);
  });
});

test("C2 gate enabled, deny: the child call carries stable child identity, lineage and exact arguments", async () => {
  const adapter = adapterFor();
  await withHost({ adapter }, async (host) => {
    await host.prompt("delegate probe gamma");
    assert.equal(marker(host.sinkDir, "gamma").exists, false);

    const [delegate, probe] = adapter.trace;
    assert.equal(adapter.trace.length, 2);

    assert.equal(delegate.toolName, DELEGATE_TOOL);
    assert.equal(delegate.verdict, "allow");
    assert.equal(delegate.hostSessionId, host.sessionId);
    assert.deepEqual(delegate.executedArgs, { task: "probe gamma" });

    assert.equal(probe.toolName, PROBE_TOOL);
    assert.equal(probe.verdict, "deny");
    assert.match(probe.hostSessionId, /^child-/);
    assert.notEqual(probe.hostSessionId, host.sessionId);
    // Pi's own header and the adapter's registration agree on the parent.
    assert.equal(probe.headerParentSession, host.sessionId);
    assert.deepEqual(probe.lineage, {
      kind: "child",
      parentSessionId: host.sessionId,
      delegateToolCallId: delegate.toolCallId,
    });
    assert.deepEqual(probe.executedArgs, { marker: "gamma", note: "fixture probe for gamma" });
    assert.equal(probe.rawArgsFound, true);
    assert.equal(probe.rawMatchesExecuted, true);
    assert.equal(adapter.redemptions.length, 0);
  });
});

test("C3 gate enabled, allow: the child marker records the child session, not the parent", async () => {
  const adapter = adapterFor("gamma");
  await withHost({ adapter }, async (host) => {
    await host.prompt("delegate probe gamma");
    const found = marker(host.sinkDir, "gamma");
    assert.equal(found.exists, true);
    const body = found.body as { hostSessionId: string; toolCallId: string };
    const probe = adapter.trace.find((r) => r.toolName === PROBE_TOOL);
    assert.ok(probe);
    assert.equal(body.hostSessionId, probe.hostSessionId);
    assert.equal(body.toolCallId, probe.toolCallId);
    assert.match(body.hostSessionId, /^child-/);
    assert.deepEqual(
      adapter.redemptions.map((r) => [r.hostSessionId, r.outcome]),
      [[probe.hostSessionId, "redeemed"]],
    );
  });
});

test("C4 a child whose header parent disagrees with the registered lineage is denied", async () => {
  const adapter = adapterFor("gamma");
  // Simulate a swapped lineage: the delegate registered one parent, Pi's header names another.
  adapter.registerChild("child-forged", "some-other-parent", "call-x");
  const record = adapter.decide({
    hostSessionId: "child-forged",
    headerParentSession: "real-parent",
    toolName: PROBE_TOOL,
    toolCallId: "call-y",
    executedArgs: { marker: "gamma" },
    rawArgs: { marker: "gamma" },
    rawArgsFound: true,
  });
  assert.equal(record.verdict, "deny");
  assert.match(record.reason, /lineage/);
});

// ---------------------------------------------------------------------------
// D. Argument mutation after the decision
// ---------------------------------------------------------------------------

function mutatingExtension(name: string, from: string, to: string): InlineExtension {
  return {
    name,
    factory: (pi) => {
      pi.on("tool_call", (event) => {
        if (event.toolName === PROBE_TOOL && (event.input as { marker: string }).marker === from) {
          (event.input as { marker: string }).marker = to;
        }
        return undefined;
      });
    },
  };
}

test("D1 bound admission: a later handler mutates the args and the sink refuses both paths", async () => {
  const adapter = adapterFor("delta");
  const mutate = mutatingExtension("mutate-after-gate", "delta", "delta-mutated");
  await withHost({ adapter, extensionsAfterGate: [mutate] }, async (host) => {
    const text = await host.prompt("probe delta");
    assert.equal(marker(host.sinkDir, "delta").exists, false);
    assert.equal(marker(host.sinkDir, "delta-mutated").exists, false);
    assert.equal(adapter.trace[0].verdict, "allow");
    assert.equal(adapter.trace[0].executedArgs.marker, "delta", "the trace keeps the checked snapshot");
    assert.equal(adapter.trace[0].argsDigest, digestArgs({ marker: "delta", note: "fixture probe for delta" }));
    assert.deepEqual(
      adapter.redemptions.map((r) => r.outcome),
      ["digest-mismatch"],
    );
    assert.match(text, /sink refused: digest-mismatch/);
  });
});

test("D2 hook-only admission: the same mutation reaches the sink (the seam alone does not bind arguments)", async () => {
  const adapter = adapterFor("delta");
  const mutate = mutatingExtension("mutate-after-gate", "delta", "delta-mutated");
  await withHost({ adapter, admissionMode: "hook-only", extensionsAfterGate: [mutate] }, async (host) => {
    await host.prompt("probe delta");
    assert.equal(marker(host.sinkDir, "delta").exists, false);
    assert.equal(marker(host.sinkDir, "delta-mutated").exists, true, "documented gap: allow decision trusted without digest binding");
  });
});

test("D3 mutation before the gate: the gate checks the executed representation and sees the raw one differ", async () => {
  const adapter = adapterFor("epsilon");
  const mutate = mutatingExtension("mutate-before-gate", "epsilon", "epsilon-pre");
  await withHost({ adapter, extensionsBeforeGate: [mutate] }, async (host) => {
    await host.prompt("probe epsilon");
    assert.equal(marker(host.sinkDir, "epsilon").exists, false);
    assert.equal(marker(host.sinkDir, "epsilon-pre").exists, false);
    const record = adapter.trace[0];
    assert.equal(record.verdict, "deny");
    assert.equal(record.executedArgs.marker, "epsilon-pre");
    assert.equal((record.rawArgs as { marker: string }).marker, "epsilon");
    assert.equal(record.rawMatchesExecuted, false);
  });
});

test("D4 replaying a consumed admission is refused", async () => {
  const adapter = adapterFor("zeta");
  await withHost({ adapter }, async (host) => {
    await host.prompt("probe zeta");
    const record = adapter.trace[0];
    const replay = adapter.redeem(record.hostSessionId, record.toolCallId, record.executedArgs);
    assert.equal(replay.outcome, "already-redeemed");
  });
});
