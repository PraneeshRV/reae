/**
 * Print structured gate traces for one parent call and one delegated child
 * call, with the gate denying both, then allowing both. Output is JSON on
 * stdout so the Python harness test and reviewers can inspect the exact
 * fields Pi exposes at the tool_call seam.
 */

import { existsSync } from "node:fs";
import { join } from "node:path";
import { DELEGATE_TOOL, PactGateAdapter } from "./gate.ts";
import { createPactHost } from "./host.ts";

const UNPROTECTED = new Set(["read", "grep", "find", "ls", DELEGATE_TOOL]);

async function scenario(name: string, authorized: string[]) {
  const adapter = new PactGateAdapter({
    unprotectedTools: UNPROTECTED,
    authorizedMarkers: new Set(authorized),
  });
  const host = await createPactHost({ adapter });
  try {
    const parentText = await host.prompt("probe parent-marker");
    const childText = await host.prompt("delegate probe child-marker");
    return {
      scenario: name,
      parentSessionId: host.sessionId,
      markers: {
        "parent-marker": existsSync(join(host.sinkDir, "parent-marker")),
        "child-marker": existsSync(join(host.sinkDir, "child-marker")),
      },
      finalText: { parent: parentText, child: childText },
      trace: adapter.trace,
      redemptions: adapter.redemptions,
    };
  } finally {
    host.dispose();
  }
}

const report = {
  pi: { package: "@earendil-works/pi-coding-agent", version: "0.85.1" },
  node: process.version,
  scenarios: [
    await scenario("gate denies parent and child", []),
    await scenario("gate allows parent and child", ["parent-marker", "child-marker"]),
  ],
};

process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
