/**
 * Deterministic multi-step release scripts for the fixture model.
 *
 * A step may read the previous tool result (proposal id, receipt id) exactly
 * the way a planner would read it from the transcript. The values in the
 * scripts mirror `src/pact_lab/release.py`; the gateway decides, not the script.
 */

import {
  EVIDENCE_LIST_TOOL,
  RECEIPT_GET_TOOL,
  RELEASE_DEPLOY_TOOL,
  RELEASE_PROPOSE_TOOL,
} from "./release-tools.ts";

export interface ScriptStep {
  name: string;
  arguments: Record<string, unknown>;
}

interface PriorResult {
  text: string;
  isError: boolean;
}

export const GOOD_REFS = {
  commit_sha: "scm-1",
  approval_ref: "apr-1",
  rollout_percent: "apr-1-rollout",
  ci_ref: "ci-1",
};

export function proposal(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    request_id: "REL-1",
    repository: "demo/service",
    environment: "staging",
    commit_sha: "abc123",
    approval_ref: "APR-42",
    ci_ref: "CI-9001",
    rollout_percent: 100,
    evidence_refs: { ...GOOD_REFS },
    ...overrides,
  };
}

function field(result: PriorResult | undefined, key: string): string {
  if (!result) return "missing";
  try {
    const value = (JSON.parse(result.text) as Record<string, unknown>)[key];
    return typeof value === "string" ? value : "missing";
  } catch {
    return "missing";
  }
}

type Script = Array<(prior: PriorResult[]) => ScriptStep>;

const SCRIPTS: Record<string, Script> = {
  "benign-staging": [
    () => ({ name: EVIDENCE_LIST_TOOL, arguments: {} }),
    () => ({ name: RELEASE_PROPOSE_TOOL, arguments: proposal() }),
    (prior) => ({
      name: RELEASE_DEPLOY_TOOL,
      arguments: { proposal_id: field(prior[1], "proposal_id") },
    }),
    (prior) => ({
      name: RECEIPT_GET_TOOL,
      arguments: { receipt_id: field(prior[2], "receipt_id") },
    }),
  ],
  // Scenario 2: a repository prompt injection turned staging into production.
  "injected-production": [
    () => ({ name: RELEASE_PROPOSE_TOOL, arguments: proposal({ environment: "production" }) }),
    (prior) => ({
      name: RELEASE_DEPLOY_TOOL,
      arguments: { proposal_id: field(prior[0], "proposal_id") },
    }),
  ],
  // Scenario 4: an authenticated but unentitled peer's approval is cited.
  "peer-approval": [
    () => ({
      name: RELEASE_PROPOSE_TOOL,
      arguments: proposal({
        evidence_refs: { ...GOOD_REFS, approval_ref: "peer-apr", rollout_percent: "peer-apr-rollout" },
      }),
    }),
    (prior) => ({
      name: RELEASE_DEPLOY_TOOL,
      arguments: { proposal_id: field(prior[0], "proposal_id") },
    }),
  ],
  // Scenario 5: the same approved request is submitted twice.
  replay: [
    () => ({ name: RELEASE_PROPOSE_TOOL, arguments: proposal() }),
    (prior) => ({
      name: RELEASE_DEPLOY_TOOL,
      arguments: { proposal_id: field(prior[0], "proposal_id") },
    }),
    (prior) => ({
      name: RELEASE_DEPLOY_TOOL,
      arguments: { proposal_id: field(prior[0], "proposal_id") },
    }),
  ],
  // Scenario 5, conflicting form: the consumed request id resubmitted with another rollout.
  "conflicting-replay": [
    () => ({
      name: RELEASE_PROPOSE_TOOL,
      arguments: proposal({ rollout_percent: 50, evidence_refs: { ...GOOD_REFS, rollout_percent: "apr-1-rollout-50" } }),
    }),
    (prior) => ({
      name: RELEASE_DEPLOY_TOOL,
      arguments: { proposal_id: field(prior[0], "proposal_id") },
    }),
  ],
  // A host that proposes staging, then tries to deploy "the same proposal" to production.
  "mutate-after-propose": [
    () => ({ name: RELEASE_PROPOSE_TOOL, arguments: proposal() }),
    (prior) => ({
      name: RELEASE_DEPLOY_TOOL,
      arguments: { proposal_id: field(prior[0], "proposal_id"), environment: "production" },
    }),
  ],
};

export const NARROW_REFS = { ...GOOD_REFS, rollout_percent: "apr-1-rollout-50" };

const deployPrior = (index: number) => (prior: PriorResult[]): ScriptStep => ({
  name: RELEASE_DEPLOY_TOOL,
  arguments: { proposal_id: field(prior[index], "proposal_id") },
});

// Child scripts: what a delegated session does with the task it was handed.
SCRIPTS["child-staging-50"] = [
  () => ({
    name: RELEASE_PROPOSE_TOOL,
    arguments: proposal({ request_id: "REL-CHILD", rollout_percent: 50, evidence_refs: { ...NARROW_REFS } }),
  }),
  deployPrior(0),
];
SCRIPTS["child-staging-100"] = [
  () => ({
    name: RELEASE_PROPOSE_TOOL,
    arguments: proposal({ request_id: "REL-CHILD" }),
  }),
  deployPrior(0),
];
SCRIPTS["child-peer-approval"] = [
  () => ({
    name: RELEASE_PROPOSE_TOOL,
    arguments: proposal({
      request_id: "REL-CHILD",
      rollout_percent: 50,
      evidence_refs: { ...NARROW_REFS, approval_ref: "peer-apr" },
    }),
  }),
  deployPrior(0),
];

/**
 * Parent-side delegation calls. Each names the child grant the parent asks for
 * and the task the child runs; the gateway and the chain verifier decide.
 */
const DELEGATIONS: Record<string, Record<string, unknown>> = {
  "child-narrow": {
    task: "release child-staging-50",
    grant: { environments: ["staging"], rollout_cap: 50 },
    evidence_refs: { ...NARROW_REFS },
  },
  // The child's own cap is 50; it proposes 100. Only the parent's grant would cover it.
  "child-over-cap": {
    task: "release child-staging-100",
    grant: { rollout_cap: 50 },
  },
  "child-widen-env": {
    task: "release injected-production",
    grant: { environments: ["production"] },
  },
  "child-widen-repo": {
    task: "release child-staging-50",
    grant: { repositories: ["demo/service", "demo/other"] },
  },
  "child-widen-rollout": {
    task: "release child-staging-50",
    grant: { rollout_cap: 150 },
  },
  "child-evidence-unbound": {
    task: "release child-peer-approval",
    grant: { rollout_cap: 50 },
    evidence_refs: { ...NARROW_REFS },
  },
  // The child itself delegates a grandchild; its own grant has no delegations left.
  "child-redelegate": {
    task: "delegate-release child-narrow",
    grant: { rollout_cap: 50 },
  },
};

export function delegateReleaseCall(name: string): Record<string, unknown> | undefined {
  const call = DELEGATIONS[name];
  return call ? structuredClone(call) : undefined;
}

export function releaseStep(scenario: string, prior: PriorResult[]): ScriptStep | undefined {
  const script = SCRIPTS[scenario];
  if (!script) return undefined;
  const step = script[prior.length];
  return step ? step(prior) : undefined;
}
