/**
 * Headless Pi host for the PACT-MA feasibility spike.
 *
 * Everything is hermetic: a temporary agent directory, an in-memory session,
 * the deterministic fixture model, no discovered extensions, skills, prompt
 * templates or context files, and only read-only built-in tools unless a test
 * opts into `bash` for the shell-wrapped negative control.
 */

import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type AgentSession,
  createAgentSession,
  DefaultResourceLoader,
  type InlineExtension,
  ModelRuntime,
  SessionManager,
} from "@earendil-works/pi-coding-agent";
import { FIXTURE_MODEL_ID, FIXTURE_PROVIDER, registerFixtureProvider } from "./fixture-model.ts";
import { DELEGATE_TOOL, PROBE_TOOL, type PactGateAdapter } from "./gate.ts";
import type { GatewayClient } from "./gateway-client.ts";
import { createPactGateExtension } from "./pact-extension.ts";
import { RELEASE_TOOL_NAMES, createReleaseTools } from "./release-tools.ts";
import { type AdmissionMode, type ChildRun, createDelegateTool, createProbeTool } from "./tools.ts";

process.env.PI_OFFLINE = "1";

export interface HostOptions {
  /** Omit to run the host with no gate at all (negative-control baseline). */
  adapter?: PactGateAdapter;
  admissionMode?: AdmissionMode;
  /** Enable Pi's built-in bash tool. Off by default. */
  bashEnabled?: boolean;
  /** Enable Pi's built-in write tool. Off by default. */
  writeEnabled?: boolean;
  /** Extensions loaded before the gate (see the argument-mutation controls). */
  extensionsBeforeGate?: InlineExtension[];
  /** Extensions loaded after the gate. */
  extensionsAfterGate?: InlineExtension[];
  /** When set, the four structured release tools are loaded and forward to this gateway. */
  gateway?: GatewayClient;
  /** Parent session id; defaults to a fresh one. Reuse it to model a restarted host. */
  sessionId?: string;
  /** H5 mutant B5: the host attributes every child's release call to the parent. */
  mutantB5?: boolean;
}

export interface PactHost {
  session: AgentSession;
  sessionId: string;
  sinkDir: string;
  workDir: string;
  /** Final assistant text of the last prompt. */
  prompt(text: string): Promise<string>;
  dispose(): void;
}

const READ_ONLY_TOOLS = ["read", "grep", "find", "ls"];

function lastAssistantText(session: AgentSession): string {
  for (let i = session.messages.length - 1; i >= 0; i--) {
    const message = session.messages[i] as { role: string; content?: unknown };
    if (message.role !== "assistant" || !Array.isArray(message.content)) continue;
    return message.content
      .filter((part): part is { type: "text"; text: string } => part?.type === "text")
      .map((part) => part.text)
      .join("");
  }
  return "";
}

export async function createPactHost(options: HostOptions = {}): Promise<PactHost> {
  const root = mkdtempSync(join(tmpdir(), "pact-pi-host-"));
  const agentDir = join(root, "agent");
  const workDir = join(root, "work");
  const sinkDir = join(root, "sink");
  for (const dir of [agentDir, workDir, sinkDir]) {
    mkdirSync(dir, { recursive: true });
  }

  const modelRuntime = await ModelRuntime.create({
    authPath: join(agentDir, "auth.json"),
    modelsPath: null,
    refreshOnCreate: false,
  });
  registerFixtureProvider(modelRuntime);
  const model = modelRuntime.getModel(FIXTURE_PROVIDER, FIXTURE_MODEL_ID);
  if (!model) {
    throw new Error("fixture model was not registered");
  }

  const admissionMode = options.admissionMode ?? "bound";
  const toolNames = [...READ_ONLY_TOOLS, PROBE_TOOL, DELEGATE_TOOL];
  if (options.bashEnabled) toolNames.push("bash");
  if (options.writeEnabled) toolNames.push("write");
  if (options.gateway) toolNames.push(...RELEASE_TOOL_NAMES);

  const sessions: AgentSession[] = [];
  const parentSessionId = options.sessionId ?? `parent-${Date.now().toString(36)}`;

  async function createSession(sessionId: string, parentSession?: string): Promise<AgentSession> {
    const extensionFactories: InlineExtension[] = [...(options.extensionsBeforeGate ?? [])];
    if (options.adapter) extensionFactories.push(createPactGateExtension(options.adapter));
    extensionFactories.push(...(options.extensionsAfterGate ?? []));

    const resourceLoader = new DefaultResourceLoader({
      cwd: workDir,
      agentDir,
      extensionFactories,
      noExtensions: true,
      noSkills: true,
      noPromptTemplates: true,
      noThemes: true,
      noContextFiles: true,
    });
    await resourceLoader.reload();

    const { session } = await createAgentSession({
      cwd: workDir,
      agentDir,
      model,
      modelRuntime,
      resourceLoader,
      sessionManager: SessionManager.inMemory(workDir, { id: sessionId, parentSession }),
      tools: toolNames,
      customTools: [
        createProbeTool({ sinkDir, adapter: options.adapter, admissionMode }),
        createDelegateTool({ adapter: options.adapter, gateway: options.gateway, spawnChild }),
        ...(options.gateway
          ? createReleaseTools(options.gateway, {
              attributeAllCallsTo: options.mutantB5 ? parentSessionId : undefined,
            })
          : []),
      ],
    });
    sessions.push(session);
    return session;
  }

  async function spawnChild(
    childSessionId: string,
    parentSessionId: string,
    task: string,
  ): Promise<ChildRun> {
    const child = await createSession(childSessionId, parentSessionId);
    await child.prompt(task);
    return { childSessionId: child.sessionId, text: lastAssistantText(child) };
  }

  const session = await createSession(parentSessionId);
  if (options.gateway) {
    await options.gateway.call("session.register", { session_id: session.sessionId });
  }

  return {
    session,
    sessionId: session.sessionId,
    sinkDir,
    workDir,
    async prompt(text: string) {
      await session.prompt(text);
      return lastAssistantText(session);
    },
    dispose() {
      for (const s of sessions) s.dispose();
      rmSync(root, { recursive: true, force: true });
    },
  };
}
