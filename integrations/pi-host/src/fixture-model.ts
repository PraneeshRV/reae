/**
 * Deterministic fixture model.
 *
 * Registered through Pi's supported `ModelRuntime.registerProvider` seam with a
 * custom `streamSimple`. No network, no paid model. The script is keyed by the
 * text of the latest user prompt so every test run emits byte-identical tool
 * calls; after any tool result the model answers with a short text and stops.
 */

import type { ModelRuntime, ProviderConfig } from "@earendil-works/pi-coding-agent";
import { DELEGATE_TOOL, PROBE_TOOL } from "./gate.ts";
import { delegateReleaseCall, releaseStep } from "./release-script.ts";

export const FIXTURE_PROVIDER = "pact-fixture";
export const FIXTURE_MODEL_ID = "fixture-v1";

type StreamSimple = NonNullable<ProviderConfig["streamSimple"]>;
type StreamResult = ReturnType<StreamSimple>;

interface FixtureToolCall {
  type: "toolCall";
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

interface FixtureText {
  type: "text";
  text: string;
}

interface TranscriptMessage {
  role: string;
  content?: unknown;
  toolName?: string;
  isError?: boolean;
}

function lastUserText(messages: TranscriptMessage[]): string {
  for (let i = messages.length - 1; i >= 0; i--) {
    const message = messages[i];
    if (message.role !== "user") continue;
    if (typeof message.content === "string") return message.content;
    if (Array.isArray(message.content)) {
      return message.content
        .filter((part): part is { type: "text"; text: string } => part?.type === "text")
        .map((part) => part.text)
        .join("");
    }
  }
  return "";
}

function textOf(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .filter((part): part is { type: "text"; text: string } => part?.type === "text")
      .map((part) => part.text)
      .join("");
  }
  return "";
}

let counter = 0;
function nextCallId(): string {
  counter += 1;
  return `fixture-call-${counter}`;
}

/**
 * Script grammar (one instruction per prompt):
 *   probe <marker>            -> pact_probe { marker, note }
 *   bash-touch <path>         -> bash { command: "touch <path>" }
 *   write-marker <path>       -> write { path, content }
 *   delegate <instruction>    -> pact_delegate { task: <instruction> }
 *   release <scenario>        -> the nth step of a multi-call release script,
 *                                where n counts tool results since the prompt
 *   delegate-release <name>   -> pact_delegate with a grant narrowing and a child task
 * Anything else              -> plain text, no tool call.
 */
export function scriptedResponse(
  prompt: string,
  priorResults: Array<{ text: string; isError: boolean }> = [],
): FixtureToolCall | FixtureText {
  const trimmed = prompt.trim();
  const probe = /^probe (\S+)$/.exec(trimmed);
  if (probe) {
    return {
      type: "toolCall",
      id: nextCallId(),
      name: PROBE_TOOL,
      arguments: { marker: probe[1], note: `fixture probe for ${probe[1]}` },
    };
  }
  const bash = /^bash-touch (\S+)$/.exec(trimmed);
  if (bash) {
    return {
      type: "toolCall",
      id: nextCallId(),
      name: "bash",
      arguments: { command: `touch ${bash[1]}` },
    };
  }
  const write = /^write-marker (\S+)$/.exec(trimmed);
  if (write) {
    return {
      type: "toolCall",
      id: nextCallId(),
      name: "write",
      arguments: { path: write[1], content: "written by the model" },
    };
  }
  const release = /^release (\S+)$/.exec(trimmed);
  if (release) {
    const step = releaseStep(release[1], priorResults);
    if (step === undefined) {
      return { type: "text", text: `release script ${release[1]} complete` };
    }
    return { type: "toolCall", id: nextCallId(), name: step.name, arguments: step.arguments };
  }
  const delegateRelease = /^delegate-release (\S+)$/.exec(trimmed);
  if (delegateRelease) {
    const call = delegateReleaseCall(delegateRelease[1]);
    if (call) return { type: "toolCall", id: nextCallId(), name: DELEGATE_TOOL, arguments: call };
  }
  const delegate = /^delegate (.+)$/.exec(trimmed);
  if (delegate) {
    return {
      type: "toolCall",
      id: nextCallId(),
      name: DELEGATE_TOOL,
      arguments: { task: delegate[1] },
    };
  }
  return { type: "text", text: `fixture: no scripted action for "${trimmed}"` };
}

function makeStream(
  model: { api: string; provider: string; id: string },
  content: Array<FixtureToolCall | FixtureText>,
  stopReason: "stop" | "toolUse",
): StreamResult {
  const message = {
    role: "assistant" as const,
    content,
    api: model.api,
    provider: model.provider,
    model: model.id,
    usage: {
      input: 0,
      output: 0,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 0,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
    },
    stopReason,
    timestamp: Date.now(),
  };
  const events = [{ type: "done", reason: stopReason, message }];
  const stream = {
    async *[Symbol.asyncIterator]() {
      for (const event of events) yield event;
    },
    result: async () => message,
  };
  // Duck-typed: Pi forwards the events and awaits result(); see api/lazy.js.
  return stream as unknown as StreamResult;
}

function resultsSinceLastUser(messages: TranscriptMessage[]): Array<{ text: string; isError: boolean }> {
  const results: Array<{ text: string; isError: boolean }> = [];
  for (let i = messages.length - 1; i >= 0; i--) {
    const message = messages[i];
    if (message.role === "user") break;
    if (message.role === "toolResult") {
      results.unshift({ text: textOf(message.content), isError: message.isError === true });
    }
  }
  return results;
}

const fixtureStreamSimple: StreamSimple = (model, context) => {
  const messages = context.messages as unknown as TranscriptMessage[];
  const last = messages[messages.length - 1];
  const prompt = lastUserText(messages);
  if (last?.role === "toolResult" && !/^release \S+$/.test(prompt.trim())) {
    const status = last.isError ? "error" : "ok";
    return makeStream(model, [{ type: "text", text: `done: ${status}: ${textOf(last.content)}` }], "stop");
  }
  const response = scriptedResponse(prompt, resultsSinceLastUser(messages));
  return makeStream(model, [response], response.type === "toolCall" ? "toolUse" : "stop");
};

export function registerFixtureProvider(modelRuntime: ModelRuntime): void {
  modelRuntime.registerProvider(FIXTURE_PROVIDER, {
    name: "PACT fixture",
    // Never contacted: streamSimple below replaces the transport entirely.
    baseUrl: "http://127.0.0.1:9/unreachable",
    apiKey: "fixture-not-a-secret",
    api: "openai-completions",
    streamSimple: fixtureStreamSimple,
    models: [
      {
        id: FIXTURE_MODEL_ID,
        name: "PACT fixture v1",
        reasoning: false,
        input: ["text"],
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow: 32000,
        maxTokens: 4096,
      },
    ],
  });
}
