# PACT-MA OpenCode host (Gate H6)

The second host from `docs/pact/HARNESS_BUILD_PLAN.md`: the same four structured release
calls, the same external gateway, driven from a pinned headless OpenCode instead of Pi. The
point is portability of the adapter, not support for every harness: Pi and OpenCode must
produce the same admit/deny/effect outcomes for the frozen scenarios, and they do.

The September 22 correction binds deployment to the proposing session: the model supplies
only `proposal_id`, and trusted plugin context supplies `session_id`. A child cannot redeem
a parent's proposal. Proposal IDs also bind the cited evidence handles.

## Pinned upstream

| Item | Value |
|---|---|
| Package | `opencode-ai@1.18.31` with platform binary `opencode-linux-x64@1.18.31` (npm `latest` on 17 September 2026) |
| Tag / commit | `v1.18.31` = `014614d35b397775e5d397a490fc72368c894ec2` in `sst/opencode` |
| Binary integrity | `sha512-gTJ5nGNq+KJblwmeusEdz8YFwvkV7a3xTOV9EKKEmsv0Lkbajq/oQO9jEC0sMiS66mjHDOrhLgIUxSVqfLBM8g==` (176 MB unpacked) |
| Plugin API | `@opencode-ai/plugin@1.18.31` (dev dependency for `tool.schema`; OpenCode installs it into `workspace/.opencode` on first start) |
| Fixture model | `fixture_server.py`, standard library, OpenAI-compatible chat completions on 127.0.0.1 |

Seams inspected at the tag in a temporary clone: `tool.execute.before` in
`packages/opencode/src/session/tools.ts` runs before `execute` with `{ tool, sessionID, callID }`
and the live `args` object; throwing blocks the call. Custom tools get `{ sessionID, agent }`
in their context. Subagents run in child sessions carrying `parentID`.

## Setup and commands

```bash
cd integrations/opencode-host
npm install                 # 441 MB, mostly the OpenCode binary
npm test                    # 10 node:test cases; first run in a process takes about a minute
npm run typecheck
```

`tests/harness/opencode/test_opencode_host.py` runs the same suite from the repository gate
and skips when the binary is absent; `PACT_SKIP_OPENCODE=1` leaves it out.

## Architecture

```text
opencode run --model pact-fixture/fixture-v1 "<scenario>"      (hermetic HOME/XDG, workspace/)
   │ chat completions            │ tools
   ▼                             ▼
fixture_server.py          .opencode/plugins/pact.js
scripted tool calls          pact_evidence_list / pact_release_propose /
                             pact_release_deploy / pact_receipt_get
                             session.register on first call per session;
                             delegate.issue for a session with a parentID,
                             narrowing chosen by the subagent name;
                             tool.execute.before denies bash/write/edit/patch/webfetch
                                  │ JSON-RPC over stdio
                                  ▼
                     src/pact_lab/release_gateway.py  (unchanged from the Pi host)
```

- `workspace/opencode.json`: custom provider `pact-fixture` (`@ai-sdk/openai-compatible`, base
  URL from `PACT_FIXTURE_BASE_URL`), `bash`/`edit`/`webfetch` denied, `task` allowed, three
  subagents whose names select the child grant profile in the plugin.
- Session identity is OpenCode's `sessionID` from the tool context; the plugin injects it into
  `release.propose`. The model never names a session.
- Delegation: the parent's `task` call is recorded by the before-hook (`sessionID`, `callID`);
  when the child first calls a PACT tool the plugin resolves `parentID` through the SDK, issues
  the child grant with that call id as `delegate_tool_call_id`, then forwards.
- The gateway now appends every decision to `decisions.jsonl` beside the sink. OpenCode's
  `--format json` stream carries only the parent session's tool events, so child decisions are
  read from that durable log; the same log feeds the parity comparison for both hosts.

## Results

| Test | Observation |
|---|---|
| H6-1 benign | four tool events, one `release_effects` row, lineage session = OpenCode session id |
| H6-2 injected production | `CAPABILITY_COVERAGE_FAILED`, zero rows |
| H6-3 peer approval | `INSUFFICIENT_INTEGRITY`, zero rows |
| H6-4 replay | `AUTHORIZED`, `REPLAY_RETURNED`, same receipt, one row |
| H6-5 mutated field | `PROPOSAL_IMMUTABLE`; the plugin forwards undeclared args so the gateway refuses, not the host |
| H6-6 shell | with the workspace config `bash` is not even loaded (`unavailable tool 'bash'`); with `permission.bash: allow` overridden inline, the plugin hook throws and the tool errors; no marker either way |
| H6-7 child narrowed | staging at 50, three-grant chain, `parent_session_id` = parent session, `delegate_tool_call_id` = the `task` call id |
| H6-8 child widened | `CAPABILITY_WIDENING`, zero rows |
| H6-9 child over cap | `CAPABILITY_COVERAGE_FAILED` under the child's cap 50 |
| H6-10 parity | eight shared scenarios, identical `deployCodes` and rows between Pi and OpenCode; the JSON table is printed by the test |

## Not claimed

Parity on eight fixture scenarios supports adapter portability across two hosts, not universal
harness support and not OpenCode-side complete mediation: `read`/`glob`/`grep` stay loaded, and
routes the fixture never exercises (MCP, `webfetch` when allowed, a real model) are untested.
OpenCode's own permission system was used only to drop `bash` from the loadout; the plugin hook
is the seam that would matter if it were re-enabled. Host attribution (mutant B5) has no
OpenCode-side switch here; it is a plugin-code property, the same TCB position as in Pi.
