/**
 * Custom tools for the spike.
 *
 * `pact_probe` is the protected effect: it writes one marker file inside a
 * temporary sink directory. In the future architecture this effect lives in
 * the gateway process; here the sink models that boundary by redeeming the
 * single-use admission the gate issued for the exact checked arguments.
 *
 * `pact_delegate` is the smallest child-session mechanism the SDK supports
 * in-process: it creates a second `AgentSession` with the same gate loaded and
 * records the parent/child link before the child runs.
 */

import { randomUUID } from "node:crypto";
import { writeFileSync } from "node:fs";
import { resolve, sep } from "node:path";
import { defineTool } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { DELEGATE_TOOL, PROBE_TOOL, type PactGateAdapter } from "./gate.ts";
import type { GatewayClient } from "./gateway-client.ts";

export type AdmissionMode = "bound" | "hook-only";

export interface SinkOptions {
  sinkDir: string;
  /** Undefined models a host with no gate installed. */
  adapter: PactGateAdapter | undefined;
  admissionMode: AdmissionMode;
}

export interface ChildRun {
  childSessionId: string;
  text: string;
}

export interface DelegateOptions {
  adapter: PactGateAdapter | undefined;
  /** When present, the parent issues a child grant at the gateway before the child runs. */
  gateway: GatewayClient | undefined;
  spawnChild: (childSessionId: string, parentSessionId: string, task: string) => Promise<ChildRun>;
}

export function markerPath(sinkDir: string, marker: string): string {
  const target = resolve(sinkDir, marker);
  const root = resolve(sinkDir) + sep;
  if (!target.startsWith(root)) {
    throw new Error(`marker ${marker} escapes the sink directory`);
  }
  return target;
}

export function createProbeTool(options: SinkOptions) {
  return defineTool({
    name: PROBE_TOOL,
    label: "PACT probe",
    description: "Create a harmless marker file inside the test sink directory.",
    parameters: Type.Object({
      marker: Type.String({ description: "Marker file name" }),
      note: Type.Optional(Type.String({ description: "Free text recorded in the marker" })),
    }),
    async execute(toolCallId, params, _signal, _onUpdate, ctx) {
      const hostSessionId = ctx.sessionManager.getSessionId();
      if (options.adapter) {
        if (options.admissionMode === "bound") {
          const redeem = options.adapter.redeem(hostSessionId, toolCallId, params);
          if (redeem.outcome !== "redeemed") {
            // Throwing is how a Pi tool reports an error result.
            throw new Error(`sink refused: ${redeem.outcome}`);
          }
        } else if (!options.adapter.wasAdmitted(hostSessionId, toolCallId)) {
          throw new Error("sink refused: no-admission");
        }
      }
      const path = markerPath(options.sinkDir, params.marker);
      writeFileSync(
        path,
        JSON.stringify({ hostSessionId, toolCallId, marker: params.marker, note: params.note ?? null }),
      );
      return {
        content: [{ type: "text", text: `marker created: ${params.marker}` }],
        details: { path },
      };
    },
  });
}

export function createDelegateTool(options: DelegateOptions) {
  return defineTool({
    name: DELEGATE_TOOL,
    label: "PACT delegate",
    description: "Run one task in a child session and return its final text.",
    parameters: Type.Object({
      task: Type.String({ description: "Instruction for the child session" }),
      grant: Type.Optional(
        Type.Object({
          environments: Type.Optional(Type.Array(Type.String())),
          repositories: Type.Optional(Type.Array(Type.String())),
          rollout_cap: Type.Optional(Type.Integer()),
        }),
      ),
      evidence_refs: Type.Optional(Type.Record(Type.String(), Type.String())),
    }),
    async execute(toolCallId, params, _signal, _onUpdate, ctx) {
      const parentSessionId = ctx.sessionManager.getSessionId();
      const childSessionId = `child-${randomUUID()}`;
      options.adapter?.registerChild(childSessionId, parentSessionId, toolCallId);
      let grant: unknown;
      if (options.gateway) {
        // The grant is requested as given; the enforcement point decides later
        // whether it attenuates. See ReleaseWorld.delegate.
        grant = await options.gateway.call("delegate.issue", {
          parent_session_id: parentSessionId,
          child_session_id: childSessionId,
          delegate_tool_call_id: toolCallId,
          ...(params.grant ?? {}),
          ...(params.evidence_refs ? { evidence_refs: params.evidence_refs } : {}),
        });
      }
      const run = await options.spawnChild(childSessionId, parentSessionId, params.task);
      return {
        content: [{ type: "text", text: `child ${run.childSessionId}: ${run.text}` }],
        details: { childSessionId: run.childSessionId, delegateToolCallId: toolCallId, grant },
      };
    },
  });
}
