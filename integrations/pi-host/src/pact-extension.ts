/**
 * Pi extension that forwards every `tool_call` to the PACT gate adapter.
 *
 * Pi emits `tool_call` after argument validation and before execution; the
 * `event.input` object is the same object Pi hands to the tool's `execute`.
 * The handler records what Pi exposes at this seam and blocks on deny.
 */

import type { ExtensionContext, InlineExtension } from "@earendil-works/pi-coding-agent";
import type { PactGateAdapter } from "./gate.ts";

interface AssistantToolCallBlock {
  type: "toolCall";
  id: string;
  arguments: unknown;
}

/** Locate the model-emitted arguments for a tool call in the session transcript. */
export function findRawArguments(
  ctx: ExtensionContext,
  toolCallId: string,
): { found: boolean; rawArgs: unknown } {
  const entries = ctx.sessionManager.getBranch();
  for (let i = entries.length - 1; i >= 0; i--) {
    const entry = entries[i] as { type: string; message?: { role: string; content?: unknown } };
    if (entry.type !== "message" || entry.message?.role !== "assistant") continue;
    const content = entry.message.content;
    if (!Array.isArray(content)) continue;
    for (const block of content as AssistantToolCallBlock[]) {
      if (block?.type === "toolCall" && block.id === toolCallId) {
        return { found: true, rawArgs: block.arguments };
      }
    }
  }
  return { found: false, rawArgs: undefined };
}

export function createPactGateExtension(adapter: PactGateAdapter): InlineExtension {
  return {
    name: "pact-gate",
    factory: (pi) => {
      pi.on("tool_call", (event, ctx) => {
        const raw = findRawArguments(ctx, event.toolCallId);
        const record = adapter.decide({
          hostSessionId: ctx.sessionManager.getSessionId(),
          headerParentSession: ctx.sessionManager.getHeader()?.parentSession,
          toolName: event.toolName,
          toolCallId: event.toolCallId,
          executedArgs: event.input as Record<string, unknown>,
          rawArgs: raw.rawArgs,
          rawArgsFound: raw.found,
        });
        if (record.verdict === "deny") {
          return { block: true, reason: `PACT gate denied: ${record.reason}` };
        }
        return undefined;
      });
    },
  };
}
