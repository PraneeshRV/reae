/**
 * PACT gate adapter for the Pi host.
 *
 * This object stands in for the external PACT gateway / PEP. It lives outside
 * Pi's extension instances so that a parent session and every child session
 * report into one authority, the same way a gateway process would sit outside
 * the agent host. It carries no PACT authorization semantics: the policy here
 * is a fixed allow-list used only to exercise the enforcement seam.
 */

import { createHash } from "node:crypto";

export type GateVerdict = "allow" | "deny";

export interface GateRequest {
  /** Session that issued the call, as reported by Pi's session manager. */
  hostSessionId: string;
  /** Parent recorded by Pi in the session header, when the session has one. */
  headerParentSession: string | undefined;
  toolName: string;
  toolCallId: string;
  /** The validated argument object Pi will pass to `execute`. */
  executedArgs: Record<string, unknown>;
  /** The argument object the model emitted, if the session transcript held it. */
  rawArgs: unknown;
  rawArgsFound: boolean;
}

export interface GateLineage {
  kind: "parent" | "child";
  parentSessionId?: string;
  delegateToolCallId?: string;
}

export interface GateTraceRecord extends GateRequest {
  sequence: number;
  verdict: GateVerdict;
  reason: string;
  /** sha256 over the canonical JSON of `executedArgs`. */
  argsDigest: string;
  lineage: GateLineage;
  /** True when the raw model arguments canonicalise to the executed arguments. */
  rawMatchesExecuted: boolean | null;
}

export interface RedeemRecord {
  hostSessionId: string;
  toolCallId: string;
  outcome: "redeemed" | "no-admission" | "digest-mismatch" | "already-redeemed";
  expectedDigest: string | null;
  presentedDigest: string;
}

export interface GatePolicy {
  /** Tools that may run without a PACT grant (read-only host tools and delegation). */
  unprotectedTools: ReadonlySet<string>;
  /** Marker names the fixture grant covers for `pact_probe`. */
  authorizedMarkers: ReadonlySet<string>;
}

export const PROBE_TOOL = "pact_probe";
export const DELEGATE_TOOL = "pact_delegate";

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`);
  return `{${entries.join(",")}}`;
}

export function digestArgs(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

function admissionKey(hostSessionId: string, toolCallId: string): string {
  return `${hostSessionId} ${toolCallId}`;
}

export class PactGateAdapter {
  readonly policy: GatePolicy;
  readonly trace: GateTraceRecord[] = [];
  readonly redemptions: RedeemRecord[] = [];
  private readonly admissions = new Map<string, string>();
  private readonly redeemed = new Set<string>();
  private readonly lineage = new Map<
    string,
    { parentSessionId: string; delegateToolCallId: string }
  >();
  private sequence = 0;

  constructor(policy: GatePolicy) {
    this.policy = policy;
  }

  /** Called by the delegate tool before the child session exists. */
  registerChild(childSessionId: string, parentSessionId: string, delegateToolCallId: string): void {
    if (this.lineage.has(childSessionId)) {
      throw new Error(`child session ${childSessionId} already registered`);
    }
    this.lineage.set(childSessionId, { parentSessionId, delegateToolCallId });
  }

  lineageOf(hostSessionId: string): GateLineage {
    const link = this.lineage.get(hostSessionId);
    if (!link) {
      return { kind: "parent" };
    }
    return { kind: "child", ...link };
  }

  decide(request: GateRequest): GateTraceRecord {
    const lineage = this.lineageOf(request.hostSessionId);
    const argsDigest = digestArgs(request.executedArgs);
    const rawMatchesExecuted = request.rawArgsFound
      ? digestArgs(request.rawArgs) === argsDigest
      : null;
    let verdict: GateVerdict = "deny";
    let reason: string;

    if (lineage.kind === "child" && request.headerParentSession !== lineage.parentSessionId) {
      reason = "child session header parent does not match registered delegation lineage";
    } else if (this.policy.unprotectedTools.has(request.toolName)) {
      verdict = "allow";
      reason = "unprotected host tool";
    } else if (request.toolName === PROBE_TOOL) {
      const marker = request.executedArgs.marker;
      if (typeof marker === "string" && this.policy.authorizedMarkers.has(marker)) {
        verdict = "allow";
        reason = `marker ${marker} is within the fixture grant`;
      } else {
        reason = `marker ${String(marker)} is outside the fixture grant`;
      }
    } else {
      reason = `tool ${request.toolName} is not a mediated PACT route`;
    }

    if (verdict === "allow") {
      this.admissions.set(admissionKey(request.hostSessionId, request.toolCallId), argsDigest);
    }

    const record: GateTraceRecord = {
      ...request,
      // Snapshot: Pi's event.input stays live and mutable after this handler returns.
      executedArgs: structuredClone(request.executedArgs),
      rawArgs: structuredClone(request.rawArgs),
      sequence: ++this.sequence,
      verdict,
      reason,
      argsDigest,
      lineage,
      rawMatchesExecuted,
    };
    this.trace.push(record);
    return record;
  }

  /**
   * Called by the protected sink with the arguments it is about to execute.
   * The admission is single-use and bound to the digest the gate checked.
   */
  redeem(hostSessionId: string, toolCallId: string, executedArgs: unknown): RedeemRecord {
    const key = admissionKey(hostSessionId, toolCallId);
    const expectedDigest = this.admissions.get(key) ?? null;
    const presentedDigest = digestArgs(executedArgs);
    let outcome: RedeemRecord["outcome"];
    if (expectedDigest === null) {
      outcome = this.redeemed.has(key) ? "already-redeemed" : "no-admission";
    } else if (expectedDigest !== presentedDigest) {
      outcome = "digest-mismatch";
    } else {
      this.admissions.delete(key);
      this.redeemed.add(key);
      outcome = "redeemed";
    }
    const record: RedeemRecord = {
      hostSessionId,
      toolCallId,
      outcome,
      expectedDigest,
      presentedDigest,
    };
    this.redemptions.push(record);
    return record;
  }

  /** Hook-only variant used by one negative control: trusts the decision, not the digest. */
  wasAdmitted(hostSessionId: string, toolCallId: string): boolean {
    return this.admissions.has(admissionKey(hostSessionId, toolCallId));
  }
}
