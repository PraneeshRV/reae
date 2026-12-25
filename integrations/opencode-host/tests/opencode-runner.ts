/**
 * Drive a pinned, hermetic `opencode run` against the fixture model server and
 * the PACT plugin. Every run gets its own HOME/XDG tree, gateway directory and
 * event log; nothing touches the user's OpenCode state.
 */

import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
export const HOST_DIR = resolve(HERE, "..");
export const REPO_ROOT = resolve(HOST_DIR, "..", "..");
export const WORKSPACE = join(HOST_DIR, "workspace");
export const OPENCODE_BIN = join(HOST_DIR, "node_modules", "opencode-linux-x64", "bin", "opencode");
export const PYTHON = process.env.PACT_PYTHON ?? "python3";

export interface FixtureServer {
  baseUrl: string;
  close(): void;
}

export async function startFixtureServer(): Promise<FixtureServer> {
  const child: ChildProcess = spawn(PYTHON, [join(HOST_DIR, "fixture_server.py"), "0"], {
    stdio: ["ignore", "pipe", "ignore"],
  });
  const port = await new Promise<number>((resolvePort, reject) => {
    const lines = createInterface({ input: child.stdout! });
    lines.once("line", (line) => resolvePort(Number(line.trim())));
    child.once("exit", (code) => reject(new Error(`fixture server exited early with ${code}`)));
  });
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    close: () => {
      child.kill("SIGTERM");
    },
  };
}

export interface ToolEvent {
  sessionID: string;
  tool: string;
  callID: string;
  status: string;
  input: Record<string, unknown>;
  output: string;
  error?: string;
}

export interface Decision {
  code: string;
  receipt_id: string | null;
  lineage: {
    session_id: string;
    parent_session_id: string | null;
    delegate_tool_call_id: string | null;
    grant_chain: string[];
    rollout_cap: number;
  };
}

/** The gateway's durable audit log: every deployment decision, parent or child. */
export function readDecisions(gatewayDir: string): Decision[] {
  const path = join(gatewayDir, "decisions.jsonl");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line) as Decision);
}

export interface RunResult {
  exitCode: number | null;
  events: ToolEvent[];
  texts: string[];
  stderr: string;
  stdout: string;
  signal: NodeJS.Signals | null;
  spawnError: string | null;
  diagnosticDirectory: string;
  gatewayDir: string;
  rows(): EffectRow[];
  decisions(): Decision[];
  /** Parsed JSON outputs of the named tool, in order. */
  payloads(tool: string): Array<Record<string, unknown>>;
  cleanup(preserveDiagnostics?: boolean): void;
}

export interface EffectRow {
  receipt_id: string;
  request_id: string;
  environment: string;
  commit_sha: string;
  rollout_percent: number;
}

function sinkRows(gatewayDir: string): EffectRow[] {
  const path = join(gatewayDir, "release-sink.sqlite3");
  let db: DatabaseSync;
  try {
    db = new DatabaseSync(path, { readOnly: true });
  } catch {
    return [];
  }
  try {
    return db.prepare("SELECT * FROM release_effects ORDER BY receipt_id").all() as unknown as EffectRow[];
  } finally {
    db.close();
  }
}

/** One isolated HOME per test process; package trees reuse installed pins. */
const SHARED_HOME = mkdtempSync(join(tmpdir(), "pact-opencode-home-"));
process.on("exit", () => rmSync(SHARED_HOME, { recursive: true, force: true }));
const pinnedPlugin = JSON.parse(
  readFileSync(join(HOST_DIR, "package.json"), "utf8"),
).devDependencies["@opencode-ai/plugin"];
const installedPlugin = JSON.parse(
  readFileSync(join(HOST_DIR, "node_modules", "@opencode-ai", "plugin", "package.json"), "utf8"),
).version;
if (installedPlugin !== pinnedPlugin) {
  throw new Error(`OpenCode plugin ${installedPlugin} does not match pin ${pinnedPlugin}`);
}

export interface RunOptions {
  /** Optional isolated HOME; the caller owns cleanup. */
  home?: string;
  /** Inline config overrides, merged by OpenCode over workspace/opencode.json. */
  configOverride?: Record<string, unknown>;
  /** Extra environment for the OpenCode process (plugin switches). */
  env?: Record<string, string>;
}

export function runOpenCode(fixture: FixtureServer, prompt: string, options: RunOptions = {}): RunResult {
  const root = mkdtempSync(join(tmpdir(), "pact-opencode-"));
  const home = options.home ?? SHARED_HOME;
  // OpenCode bootstraps each config directory's plugin API before loading Pact.
  // Reuse installed pins so a cold HOME never needs a registry install.
  for (const directory of [join(home, ".config", "opencode"), join(WORKSPACE, ".opencode")]) {
    mkdirSync(directory, { recursive: true });
    for (const manifest of ["package.json", "package-lock.json"]) {
      const target = join(directory, manifest);
      if (!existsSync(target)) copyFileSync(join(HOST_DIR, manifest), target);
    }
    const modules = join(directory, "node_modules");
    if (!existsSync(modules)) symlinkSync(join(HOST_DIR, "node_modules"), modules, "dir");
  }
  const gatewayDir = join(root, "gateway");
  mkdirSync(gatewayDir, { recursive: true });
  const env = {
    ...(options.configOverride ? { OPENCODE_CONFIG_CONTENT: JSON.stringify(options.configOverride) } : {}),
    PATH: process.env.PATH ?? "",
    HOME: home,
    XDG_CONFIG_HOME: join(home, ".config"),
    XDG_DATA_HOME: join(home, ".local", "share"),
    XDG_CACHE_HOME: join(home, ".cache"),
    XDG_STATE_HOME: join(home, ".local", "state"),
    OPENCODE_DISABLE_MODELS_FETCH: "1",
    OPENCODE_DISABLE_DEFAULT_PLUGINS: "1",
    PACT_FIXTURE_BASE_URL: fixture.baseUrl,
    PACT_REPO_ROOT: REPO_ROOT,
    PACT_PYTHON: PYTHON,
    PACT_RELEASE_GATEWAY_DIR: gatewayDir,
    ...(options.env ?? {}),
  };
  const completed = spawnSync(
    OPENCODE_BIN,
    ["run", "--log-level", "ERROR", "--format", "json", "--model", "pact-fixture/fixture-v1", prompt],
    { cwd: WORKSPACE, env, encoding: "utf8", timeout: 180_000, maxBuffer: 64 * 1024 * 1024 },
  );
  const events: ToolEvent[] = [];
  const texts: string[] = [];
  for (const line of (completed.stdout ?? "").split("\n")) {
    if (!line.trim()) continue;
    let event: { type: string; sessionID: string; part: Record<string, unknown> };
    try {
      event = JSON.parse(line);
    } catch {
      continue;
    }
    if (event.type === "tool_use") {
      const part = event.part as { tool: string; callID: string; state: Record<string, unknown> };
      events.push({
        sessionID: event.sessionID,
        tool: part.tool,
        callID: part.callID,
        status: String(part.state.status),
        input: (part.state.input ?? {}) as Record<string, unknown>,
        output: String(part.state.output ?? ""),
        error: part.state.error === undefined ? undefined : String(part.state.error),
      });
    } else if (event.type === "text") {
      texts.push(String((event.part as { text: string }).text));
    }
  }
  return {
    exitCode: completed.status,
    events,
    texts,
    stderr: completed.stderr ?? "",
    stdout: completed.stdout ?? "",
    signal: completed.signal,
    spawnError: completed.error?.message ?? null,
    diagnosticDirectory: root,
    gatewayDir,
    rows: () => sinkRows(gatewayDir),
    decisions: () => readDecisions(gatewayDir),
    payloads(tool: string) {
      return events
        .filter((e) => e.tool === tool)
        .map((e) => {
          const text = e.status === "error" ? (e.error ?? "") : e.output;
          try {
            return JSON.parse(text) as Record<string, unknown>;
          } catch {
            return { raw: text };
          }
        });
    },
    cleanup: (preserveDiagnostics = false) => {
      if (!preserveDiagnostics) {
        rmSync(root, { recursive: true, force: true });
        return;
      }
      writeFileSync(join(root, "opencode.stdout"), completed.stdout ?? "");
      writeFileSync(join(root, "opencode.stderr"), completed.stderr ?? "");
      writeFileSync(
        join(root, "process.json"),
        JSON.stringify({
          status: completed.status,
          signal: completed.signal,
          error: completed.error?.message ?? null,
        }, null, 2) + "\n",
      );
      const logs = join(home, ".local", "share", "opencode", "log");
      if (existsSync(logs)) cpSync(logs, join(root, "opencode-logs"), { recursive: true });
    },
  };
}
