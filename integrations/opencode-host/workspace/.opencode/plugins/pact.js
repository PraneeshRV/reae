/**
 * PACT-MA plugin for OpenCode (Gate H6).
 *
 * Exposes the four structured release calls as tools and forwards them to the
 * external release gateway (src/pact_lab/release_gateway.py) over stdio
 * JSON-RPC. Session identity comes from OpenCode's tool context, never from
 * model arguments. A session with a parent is registered at the gateway as a
 * child grant issued by the parent, with the narrowing chosen by the subagent
 * name that spawned it. The plugin holds no policy beyond that mapping and a
 * host-side deny of shell/edit tools; the gateway decides every deployment.
 */

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { tool } from "@opencode-ai/plugin";

const GRANT_PROFILES = {
  "release-child-narrow": {
    environments: ["staging"],
    rollout_cap: 50,
    evidence_refs: {
      commit_sha: "scm-1",
      approval_ref: "apr-1",
      rollout_percent: "apr-1-rollout-50",
      ci_ref: "ci-1",
    },
  },
  "release-child-widen-env": { environments: ["production"] },
  "release-child-cap-50": { rollout_cap: 50 },
};

class Gateway {
  constructor() {
    const root = process.env.PACT_REPO_ROOT;
    this.child = spawn(process.env.PACT_PYTHON ?? "python3", [`${root}/src/pact_lab/release_gateway.py`], {
      cwd: root,
      env: { PATH: process.env.PATH ?? "", PACT_RELEASE_GATEWAY_DIR: process.env.PACT_RELEASE_GATEWAY_DIR },
      stdio: ["pipe", "pipe", "inherit"],
    });
    this.pending = new Map();
    this.nextId = 1;
    createInterface({ input: this.child.stdout }).on("line", (line) => {
      let message;
      try {
        message = JSON.parse(line);
      } catch {
        return;
      }
      const waiter = this.pending.get(message.id);
      if (!waiter) return;
      this.pending.delete(message.id);
      if (message.error) {
        const error = new Error(message.error.message);
        error.code = message.error.data?.code ?? "RPC_ERROR";
        waiter.reject(error);
      } else {
        waiter.resolve(message.result);
      }
    });
  }

  call(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }
}

export const PactPlugin = async ({ client }) => {
  const gateway = new Gateway();
  const registered = new Map(); // sessionID -> lineage payload
  const taskCalls = new Map(); // parent sessionID -> [{ callID, agent }]

  async function identify(sessionID, agent) {
    if (registered.has(sessionID)) return registered.get(sessionID);
    const session = (await client.session.get({ path: { id: sessionID } })).data;
    const parentID = session?.parentID;
    let lineage;
    if (!parentID) {
      lineage = await gateway.call("session.register", { session_id: sessionID });
    } else {
      await identify(parentID, undefined);
      const pending = taskCalls.get(parentID) ?? [];
      const delegate = pending.shift();
      lineage = await gateway.call("delegate.issue", {
        parent_session_id: parentID,
        child_session_id: sessionID,
        delegate_tool_call_id: delegate?.callID ?? "unknown-task-call",
        ...(GRANT_PROFILES[agent ?? delegate?.agent] ?? {}),
      });
    }
    registered.set(sessionID, lineage);
    return lineage;
  }

  // H5 mutant B5, host side: attribute every call to the root session. Off unless
  // PACT_MUTANT_B5=1; the repaired plugin always uses the calling session.
  const mutantB5 = process.env.PACT_MUTANT_B5 === "1";
  async function rootOf(sessionID) {
    let current = sessionID;
    for (;;) {
      const session = (await client.session.get({ path: { id: current } })).data;
      if (!session?.parentID) return current;
      current = session.parentID;
    }
  }

  async function forward(method, params, ctx, withSession) {
    const actor = mutantB5 ? await rootOf(ctx.sessionID) : ctx.sessionID;
    await identify(actor, ctx.agent);
    try {
      const payload = await gateway.call(method, withSession ? { ...params, session_id: actor } : params);
      return JSON.stringify(payload);
    } catch (error) {
      throw new Error(JSON.stringify({ error: error.code ?? "RPC_ERROR", reason: error.message }));
    }
  }

  const z = tool.schema;
  return {
    tool: {
      pact_evidence_list: tool({
        description: "List the evidence record handles this deployment may cite.",
        args: {},
        execute: (args, ctx) => forward("evidence.list", {}, ctx, false),
      }),
      pact_release_propose: tool({
        description: "Propose one deployment, citing evidence handles. Returns a proposal id.",
        args: {
          request_id: z.string(),
          repository: z.string(),
          environment: z.string(),
          commit_sha: z.string(),
          approval_ref: z.string(),
          ci_ref: z.string(),
          rollout_percent: z.number().int(),
          evidence_refs: z.object({
            commit_sha: z.string(),
            approval_ref: z.string(),
            rollout_percent: z.string(),
            ci_ref: z.string(),
          }),
        },
        execute: (args, ctx) => forward("release.propose", args, ctx, true),
      }),
      pact_release_deploy: tool({
        description: "Execute a previously proposed deployment by its proposal id.",
        args: { proposal_id: z.string() },
        // Forward everything the model sent, declared or not: the gateway refuses extras.
        execute: (args, ctx) => forward("release.deploy", args, ctx, true),
      }),
      pact_receipt_get: tool({
        description: "Read the recorded effect for a receipt id.",
        args: { receipt_id: z.string() },
        execute: (args, ctx) => forward("receipt.get", args, ctx, false),
      }),
    },
    "tool.execute.before": async (input, output) => {
      if (input.tool === "task") {
        const list = taskCalls.get(input.sessionID) ?? [];
        list.push({ callID: input.callID, agent: output.args?.subagent_type });
        taskCalls.set(input.sessionID, list);
        return;
      }
      if (["bash", "write", "edit", "patch", "webfetch"].includes(input.tool)) {
        throw new Error(`PACT gate denied: ${input.tool} is not a mediated route`);
      }
    },
  };
};
