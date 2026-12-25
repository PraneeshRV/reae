/**
 * Client for the external release gateway (src/pact_lab/release_gateway.py).
 *
 * The gateway is a separate Python process speaking newline-delimited JSON-RPC
 * over stdio. This client is the only route from the Pi host to it; nothing
 * here knows the sink path, the keys or the sink token.
 */

import { type ChildProcessWithoutNullStreams, spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(HERE, "..", "..", "..");
export const GATEWAY_SCRIPT = resolve(REPO_ROOT, "src", "pact_lab", "release_gateway.py");

export class GatewayCallError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
}

export interface GatewayClientOptions {
  /** Directory the gateway keeps its sink in; tests read the sink from here. */
  gatewayDir: string;
  python?: string;
}

export class GatewayClient {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly pending = new Map<number, Pending>();
  private nextId = 1;
  /** Every raw response line, kept so tests can assert the token never crosses. */
  readonly transcript: string[] = [];
  readonly exited: Promise<number | null>;

  constructor(options: GatewayClientOptions) {
    this.child = spawn(options.python ?? process.env.PACT_PYTHON ?? "python3", [GATEWAY_SCRIPT], {
      cwd: REPO_ROOT,
      env: { PATH: process.env.PATH ?? "", PACT_RELEASE_GATEWAY_DIR: options.gatewayDir },
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.exited = new Promise((resolveExit) => this.child.on("exit", (code) => resolveExit(code)));
    const lines = createInterface({ input: this.child.stdout });
    lines.on("line", (line) => {
      this.transcript.push(line);
      let message: { id?: number; result?: unknown; error?: { message: string; data?: { code?: string } } };
      try {
        message = JSON.parse(line);
      } catch {
        return;
      }
      const waiter = message.id === undefined ? undefined : this.pending.get(message.id);
      if (!waiter || message.id === undefined) return;
      this.pending.delete(message.id);
      if (message.error) {
        waiter.reject(new GatewayCallError(message.error.data?.code ?? "RPC_ERROR", message.error.message));
      } else {
        waiter.resolve(message.result);
      }
    });
    this.child.on("exit", (code) => {
      for (const [id, waiter] of this.pending) {
        this.pending.delete(id);
        waiter.reject(new GatewayCallError("GATEWAY_EXITED", `gateway exited with ${code}`));
      }
    });
  }

  call<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    const line = `${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`;
    return new Promise<T>((resolveCall, reject) => {
      this.pending.set(id, { resolve: (value) => resolveCall(value as T), reject });
      this.child.stdin.write(line);
    });
  }

  async close(): Promise<number | null> {
    this.child.stdin.end();
    return this.exited;
  }
}
