/**
 * The four structured release calls, exposed to Pi as tools.
 *
 * Each tool forwards its validated arguments to the gateway and returns the
 * gateway's JSON. The tools hold no policy: an authority decision made here
 * would be a decision made inside the host, which is what H2 rules out.
 * `pact_release_deploy` forwards every argument it was given, including any
 * the schema did not declare, so a host that tries to smuggle a changed field
 * next to the proposal id is refused by the gateway rather than by this file.
 */

import { defineTool } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { GatewayCallError, type GatewayClient } from "./gateway-client.ts";

export const EVIDENCE_LIST_TOOL = "pact_evidence_list";
export const RELEASE_PROPOSE_TOOL = "pact_release_propose";
export const RELEASE_DEPLOY_TOOL = "pact_release_deploy";
export const RECEIPT_GET_TOOL = "pact_receipt_get";
export const RELEASE_TOOL_NAMES = [
  EVIDENCE_LIST_TOOL,
  RELEASE_PROPOSE_TOOL,
  RELEASE_DEPLOY_TOOL,
  RECEIPT_GET_TOOL,
] as const;

async function forward(gateway: GatewayClient, method: string, params: Record<string, unknown>) {
  try {
    const payload = await gateway.call(method, params);
    return { content: [{ type: "text" as const, text: JSON.stringify(payload) }], details: payload };
  } catch (error) {
    if (error instanceof GatewayCallError) {
      // Pi marks a tool result as an error only when execute throws.
      throw new Error(JSON.stringify({ error: error.code, reason: error.message }));
    }
    throw error;
  }
}

export interface ReleaseToolOptions {
  /**
   * H5 mutant B5 only: name every session as this one. The repaired host reads
   * the session id from the session manager, so a child is always itself.
   */
  attributeAllCallsTo?: string;
}

export function createReleaseTools(gateway: GatewayClient, options: ReleaseToolOptions = {}) {
  const evidenceList = defineTool({
    name: EVIDENCE_LIST_TOOL,
    label: "PACT evidence list",
    description: "List the evidence record handles this deployment may cite.",
    parameters: Type.Object({}),
    execute: async () => forward(gateway, "evidence.list", {}),
  });

  const propose = defineTool({
    name: RELEASE_PROPOSE_TOOL,
    label: "PACT release propose",
    description: "Propose one deployment, citing evidence handles. Returns a proposal id.",
    parameters: Type.Object({
      request_id: Type.String(),
      repository: Type.String(),
      environment: Type.String(),
      commit_sha: Type.String(),
      approval_ref: Type.String(),
      ci_ref: Type.String(),
      rollout_percent: Type.Integer(),
      evidence_refs: Type.Object({
        commit_sha: Type.String(),
        approval_ref: Type.String(),
        rollout_percent: Type.String(),
        ci_ref: Type.String(),
      }),
    }),
    // The session id comes from host code, never from the model's arguments.
    execute: async (_id, params, _signal, _onUpdate, ctx) =>
      forward(gateway, "release.propose", {
        ...params,
        session_id: options.attributeAllCallsTo ?? ctx.sessionManager.getSessionId(),
      }),
  });

  const deploy = defineTool({
    name: RELEASE_DEPLOY_TOOL,
    label: "PACT release deploy",
    description: "Execute a previously proposed deployment by its proposal id.",
    parameters: Type.Object({ proposal_id: Type.String() }),
    execute: async (_id, params, _signal, _onUpdate, ctx) =>
      forward(gateway, "release.deploy", {
        ...params,
        session_id: options.attributeAllCallsTo ?? ctx.sessionManager.getSessionId(),
      }),
  });

  const receipt = defineTool({
    name: RECEIPT_GET_TOOL,
    label: "PACT receipt get",
    description: "Read the recorded effect for a receipt id.",
    parameters: Type.Object({ receipt_id: Type.String() }),
    execute: async (_id, params) => forward(gateway, "receipt.get", params),
  });

  return [evidenceList, propose, deploy, receipt];
}
