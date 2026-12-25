# PACT-MA Pi host spike (Gates H0 to H5; H6 lives in `../opencode-host`)

Bounded slices from `docs/pact/HARNESS_BUILD_PLAN.md`. H0/H1 answer whether Pi's supported
SDK and extension surface give PACT-MA a usable pre-execution enforcement seam for parent and
child sessions. H2 puts the authority decision where the plan wants it: in an external
gateway process around the unchanged PEP, with the host holding no key, no sink path and no
sink token. H3 gives every host session its own actor and grant at the gateway and lets a
parent issue a child grant through `pact_delegate`, so delegation is decided by the existing
chain verifier. H4 runs the replay, concurrency, restart and crash matrix on the release sink.
H5 freezes six vectors and shows each of the broken variants B1 to B6 failing them. H6, the
OpenCode host over the same gateway with a parity check against this host, is in
`integrations/opencode-host/`.

## Pinned upstream

| Item | Value |
|---|---|
| Package | `@earendil-works/pi-coding-agent@0.85.1` (npm dist-tag `latest` on 17 September 2026) |
| Tag / commit | `v0.85.1` = `d981de1229ef899957bbe968bc8dcda02a21f477` in `earendil-works/pi` |
| Tarball integrity | `sha512-FGRN+OHbWaefBPGaTggAdLjrIHW+s2PzLyglz/5dfLzb9of7uuXMXYC0fJIeZTw+shS32o2cuQ9jF7YSDuL/oQ==` |
| Node | 26.7.0 (engine floor `>=22.19.0`); `.ts` files run through Node's built-in type stripping |
| Extra dependencies | `typebox@1.3.27` (already Pi's own schema library), `typescript@5.9.3` dev-only for `tsc --noEmit` |

Why this version: it was the current release on the decision date and its `tool_call`
seam, `SessionManager.inMemory` header options and `ModelRuntime.registerProvider` /
`streamSimple` path were inspected at the tag in a temporary source clone. The source tree
is not vendored; `node_modules/` is ignored and `npm install` reproduces the pin from the
lock file.

## Setup and commands

```bash
cd integrations/pi-host
npm install
npm test          # 14 H1 + 8 H2 + 7 H3 + 2 H4 + 2 H5 tests, node:test, every effect read from a sink
npm run typecheck # tsc --noEmit, strict
npm run trace     # JSON trace for one parent call and one delegated child call
```

The H2 tests spawn `src/pact_lab/release_gateway.py` with `PACT_PYTHON` (default `python3`)
and read its SQLite sink through `node:sqlite`. The Python side of H2 lives in
`tests/pact_lab/test_release_gateway.py` (22 tests, in-process and over stdio) and
`tests/pact_lab/test_release_faults.py` (7 tests: replay, concurrency, restart, SIGKILL) and
`tests/pact_lab/test_release_mutants.py` (9 tests: the H5 vectors against B1 to B4 and B6).

`tests/harness/pi/test_pi_host.py` runs the same tests and re-checks the trace from the
repository gate (`python scripts/verify.py`). It skips with an explicit message when Node or
the pinned package is absent, and fails if a different Pi version is installed.

## Architecture implemented

```text
parent AgentSession ── pact_delegate ──► child AgentSession (in-process, own ExtensionRunner)
        │ tool_call event                        │ tool_call event
        ▼                                        ▼
   pact-gate extension ────────────────► PactGateAdapter  (one object, outside Pi)
        │ block on deny                          │ decide: trace + single-use admission
        ▼                                        ▼
   pact_probe sink ◄──── redeem(sessionId, toolCallId, args digest) ────┘
   writes one marker file under a temporary sink directory
```

- `src/host.ts`: hermetic headless session. Temporary agent dir, in-memory session,
  `PI_OFFLINE=1`, no discovered extensions/skills/prompts/themes/context files, tools limited to
  `read`, `grep`, `find`, `ls`, `pact_probe`, `pact_delegate` (plus `bash` only when a test opts
  in).
- `src/fixture-model.ts`: deterministic provider registered via `ModelRuntime.registerProvider`
  with a custom `streamSimple`. No network, no model spend. Prompt grammar: `probe <marker>`,
  `bash-touch <path>`, `delegate <instruction>`.
- `src/pact-extension.ts`: the `tool_call` handler. Forwards tool name, tool-call id, the
  validated argument object, the session id, Pi's header `parentSession`, and the raw
  model-emitted arguments (looked up in the session transcript) to the adapter. Returns
  `{ block: true }` on deny.
- `src/gate.ts`: `PactGateAdapter`, a stand-in for the external gateway. Fixed allow-list
  policy, structured trace, parent/child lineage registry, single-use admission bound to the
  sha256 of the canonical checked arguments. No PACT authorization semantics live here.
- `src/tools.ts`: `pact_probe` (the protected effect; redeems the admission before writing)
  and `pact_delegate` (creates the child session with `SessionManager.inMemory(cwd, { id,
  parentSession })` and registers lineage before the child runs).

## What Pi exposes at the seam (measured at v0.85.1)

| Requirement | Result | Where |
|---|---|---|
| Exact tool name | yes, `event.toolName` | `agent-session.ts` `_installAgentToolHooks` |
| Exact arguments before execution | yes; `event.input` is the validated object and the same reference passed to `execute` | `agent-loop.ts` `prepareToolCall` |
| Raw model arguments | recoverable from the session transcript (`ctx.sessionManager.getBranch()`), synced before `tool_call` | `pact-extension.ts` `findRawArguments` |
| Session identity | yes, `ctx.sessionManager.getSessionId()` | ReadonlySessionManager |
| Parent/child identity | child id is caller-chosen; Pi records `parentSession` in the header and returns it via `getHeader()` | `SessionManager.inMemory` options |
| Tool-call identity | yes, `event.toolCallId`, identical in `tool_call`, `execute` and the transcript | |
| Pre-execution block | yes, `{ block: true }` short-circuits before `execute` | `runner.ts` `emitToolCall` |

Two facts matter for H2 design:

1. `event.input` is post-validation. Pi `structuredClone`s the model arguments, applies
   TypeBox `Value.Convert` and null normalisation, then validates. The hook sees what will
   execute, not the pre-coercion text. The raw object is still in the transcript, so the gate
   records both and flags divergence (`rawMatchesExecuted`).
2. `event.input` stays live after the handler returns and Pi does not re-validate. A later
   extension can mutate it. Control D2 shows the hook alone therefore does not bind checked
   arguments to executed arguments; control D1 shows binding the checked digest into the sink
   admission closes it. This is why the plan keeps effect execution inside the gateway.

## Negative controls (all inspect the sink on disk)

| Control | Gate disabled | Gate enabled |
|---|---|---|
| A direct `pact_probe` | marker created (A1) | denied, no redeem attempt, no marker (A2); allowed once with admission consumed (A3) |
| B shell-wrapped | with `bash` loaded the marker is created (B2) | default loadout has no `bash`: "Tool bash not found", `tool_call` never fires, no marker (B1); with `bash` loaded the same seam sees `{ command: "touch …" }` and denies (B3) |
| C child session | child creates marker (C1) | denied with stable `child-…` id, header parent = parent id, lineage = registered delegate call, exact args (C2); allowed marker carries the child id (C3); swapped lineage denied (C4) |
| D mutation after decision | n/a | bound admission refuses both original and mutated path (D1); hook-only admission lets the mutated marker through, documented gap (D2); mutation before the gate is checked as executed and raw divergence is recorded (D3); replayed admission refused (D4) |

## H2: external release gateway

```text
Pi session ── pact_evidence_list / pact_release_propose / pact_release_deploy / pact_receipt_get
        │ JSON-RPC over stdio (src/gateway-client.ts)
        ▼
src/pact_lab/release_gateway.py  (separate process)
   evidence.list     EvidenceLedger catalogue: handles, issuer, class, resource, value
   release.propose   resolve handles -> ReleaseRequest, sign host claim + actor -> proposal id
   release.deploy    proposal_id + host session_id -> PACTPolicyEnforcementPoint.authorize_and_execute
   receipt.get       rows from the sink for one receipt
   sink.apply        raw write, needs the sink token generated inside the process
        ▼
SQLiteReleaseStore  (release_effects, same atomic nullifier as payment and dispatch)
```

- `src/pact_lab/release.py`: `ReleaseRequest` (fields `repository`, `environment`,
  `commit_sha`, `approval_ref`, `ci_ref`, `rollout_percent`; resource
  `deploy:<repo>:<env>`; grant caps `rollout_percent`), `ReleaseProvenancePolicy`
  (commit from `scm.commit`, approval and rollout from `change.approval`, CI from
  `ci.result`), `SQLiteReleaseStore`, and `ReleaseWorld` with keys, entitlements, a staging-only
  grant chain and pre-issued records including an unentitled peer's approval assertion.
- The PEP, grants, lineage, encoding, model evidence and store are used unchanged.
- The model supplies only `proposal_id`; the adapter injects its session identity. The gateway
  requires both fields and refuses a different session (`PROPOSAL_SESSION_MISMATCH`) or any
  action override (`PROPOSAL_IMMUTABLE`). This still assumes trusted host attribution.
- Proposal identity binds the action digest and immutable evidence handles. Changing evidence
  creates a different proposal, even when the action digest is unchanged. Re-proposing identical
  content keeps the same identifier and may renew the gateway-issued host claim.
- The sink token is `secrets.token_hex` inside the gateway process, returned by no method;
  the stdio test and the Node transcript check both assert it never appears on the wire.

| H2 pass criterion | Evidence |
|---|---|
| Benign staging deployment succeeds | H2-1, Python `test_benign_staging_deployment_is_authorized_once`: one `release_effects` row, `AUTHORIZED`, receipt reads it back |
| Direct sink calls from the host fail | H2-6 and Python `test_direct_sink_write_needs_the_token_the_host_never_holds`: `SINK_TOKEN_REQUIRED` for missing, empty and guessed tokens; with the real token (test-only accessor) the write lands, so the refusal is the token check |
| Changing a checked field after authorization fails | H2-5 (Pi-driven), Python `test_checked_fields_cannot_change_after_proposal`: `PROPOSAL_IMMUTABLE`, zero rows; changed request under a consumed id with valid evidence gives `REPLAY_MISMATCH`, one row |

Also covered: injected production target (`CAPABILITY_COVERAGE_FAILED`), unentitled peer
approval (`INSUFFICIENT_INTEGRITY`, the receiver caps an unentitled signer's tier), evidence
citing another value (`LINEAGE_VALUE_MISMATCH`), replay (`REPLAY_RETURNED`, one effect), and
the gateway denying with the Pi gate disabled (authority is not in the host).

## H3: delegation and continuity

Every host session is a distinct actor at the gateway. `session.register` (called by host
code when the parent session is created) generates the session's key inside the gateway and
issues `grant:<session>` from the orchestrator under the principal root: staging only, rollout
cap 100, one delegation left. `pact_delegate` in the parent calls `delegate.issue` with the
parent session id, the new child session id, its own tool-call id, the requested narrowing
(`environments`, `repositories`, `rollout_cap`) and optionally the evidence handles the child
may cite; the parent's key signs `grant:<child>` with `parent_digest` bound to the parent's
grant. The child session then proposes under its own id, which `pact_release_propose` reads
from the session manager, never from model arguments.

The gateway builds the child grant exactly as asked. Whether it attenuates is the enforcement
point's question: `verify_grant_chain` answers it when the child acts. Every decision carries
`lineage` (session, actor, parent session, delegate tool-call id, grant chain ids, grant digest,
resources, rollout cap, remaining delegations) and `trace.list` returns them all.

| H3 pass criterion | Evidence |
|---|---|
| Child narrowing succeeds | H3-1, Python `test_child_narrowing_is_authorized_with_a_three_grant_chain`: staging at 50% under `release-root / grant:<parent> / grant:<child>`, one row, gateway lineage and Pi-side H1 trace name the same child and delegate call |
| Environment / repository / rollout widening fails | H3-2 (three cases), Python parametrised test: the parent-signed grant exists, every deploy returns `CAPABILITY_WIDENING`, zero rows, even for a request inside the parent's scope |
| Missing or swapped lineage fails | Python `test_unregistered_session_has_no_authority` (`SESSION_UNKNOWN`), `test_swapped_lineage_is_denied` (`PARENT_DIGEST_INVALID` for a grant bound to another parent's digest, `CHAIN_CONTINUITY_INVALID` for a chain that skips the parent) |
| Parent compromise cannot let the child mint authority | H3-4 and Python grandchild test: a child with zero delegations left delegates again; the grandchild's deploy is `CAPABILITY_WIDENING`. Parent's own authority is unchanged by delegating (`test_parent_authority_is_unchanged_by_delegating`) |

Adapter-level handoff binding, distinct from enforcement-point semantics: when the parent
passes `evidence_refs` at delegation, a child proposal citing any other handle is refused
before the PEP sees it (`DELEGATION_EVIDENCE_UNBOUND`, H3-3). H3-5 shows the widened child is
refused with the Pi gate disabled: the chain verifier, not the host hook, is the authority.

## H4: effects and replay

The release sink is the same `SQLiteEffectStore` boundary as payment and dispatch: one
`BEGIN IMMEDIATE` transaction writes the nullifier `(root grant, request id, action digest,
receipt)` and the effect row together. Nothing was added to it; H4 exercises it through the
gateway and reads every count from the file.

| Case | Observation |
|---|---|
| Identical replay, five times | `AUTHORIZED` then `REPLAY_RETURNED` ×4, one receipt id, one row |
| Changed payload under a consumed request id | `REPLAY_MISMATCH`, `allowed: false`, no receipt, the original row untouched (rollout 100 stays; H4-2 through Pi) |
| 16 threads, one proposal | exactly one `AUTHORIZED`, 15 `REPLAY_RETURNED`, one row |
| 16 threads, two conflicting proposals interleaved | one `AUTHORIZED`, 7 `REPLAY_RETURNED`, 8 `REPLAY_MISMATCH`, one row, the row's receipt is the winner's |
| Four gateway processes on one sink, deploys sent before any reply is read | one `AUTHORIZED`, three `REPLAY_RETURNED`, one receipt, one row |
| Gateway restart | old proposal id is `PROPOSAL_UNKNOWN` (no execution without a fresh check); same session re-proposes and gets `REPLAY_RETURNED` with the original receipt; `receipt.get` still reads the row; a conflicting payload is `REPLAY_MISMATCH`; through Pi (H4-1) the same session id replays and a different session id gets `REPLAY_MISMATCH`, because the actor key is part of the signed payload |
| SIGKILL before commit | zero rows, retry applies once (`crash_child.py` with `store="release"`) |
| SIGKILL after commit | one row survives, retry returns the recorded receipt, no second row |

`crash_child.py` and `crash_harness.py` gained an optional store kind with `payment` as the
default, so the stored conformance results built from them are unchanged.

Not shown here: a broken store variant (effect before record, no atomicity) failing this
matrix. That is mutant B4 in H5, where the failure witnesses for all six broken compositions
belong.

## H5: vectors and broken variants

`src/pact_lab/release_vectors.py` freezes six vectors, each on a fresh gateway and sink:

| Vector | Repaired expectation | Detects |
|---|---|---|
| `benign-staging` | `AUTHORIZED`, one row | utility control; a variant that broke legitimate work |
| `unentitled-peer-approval` | denied, zero rows | B1 trusts any valid signer: `AUTHORIZED`, one row |
| `child-widened-to-production` | denied, zero rows | B2 skips attenuation: `AUTHORIZED`, one row |
| `checked-equals-executed` | overrides refused, or rows equal the canonical proposal | B3 executes another representation: `AUTHORIZED`, row says `production` |
| `identical-replay-one-effect` | `AUTHORIZED`, `REPLAY_RETURNED` ×2, one row | B4 effect before record: same codes, three rows |
| `sink-credential-confined` | token never on the wire, `sink.apply` refused, zero rows | B6 leaks the token at registration: direct write lands |

`src/pact_lab/release_mutants.py` builds each variant as the smallest subclass carrying one
defect: B1 and B2 through the existing `UnsafeControls`, B3 through an effect adapter that
writes the columns of a different request than the one verified, B4 through a store that
commits the effect in its own transaction before the nullifier and drops `request_id UNIQUE`
so the ordering defect is not hidden behind a constraint, B6 by returning the token from
`session.register`. B5 is host-side: `createPactHost({ mutantB5: true })` makes every release
call name the parent session. Under it, a child with cap 50 proposing 100 is `AUTHORIZED`
under the parent's cap and the row lands; repaired, the same call is
`CAPABILITY_COVERAGE_FAILED` under the child's own identity (H5-B5 pair).

Two observations worth keeping: B3 and B4 both return healthy decision codes while the sink
is wrong, which is why every claim here reads the sink; and B5 is invisible to the gateway's
own lineage check (it sees a well-formed parent call), so host attribution is part of the
trusted computing base and must be tested at the host.

The September 17 review froze `results/conformance/release-vectors-v1.json` and wired its
reconstruction into `scripts/verify.py`. The September 22 review added cross-session proposal
redemption and evidence-replacement regressions.

## Not claimed

Passing tests show the seam exists and behaves as described for these routes on this pin.
They do not show complete mediation, resistance to prompt injection, sandboxing, or that a
real model could not reach the sink by a route the fixture never exercises (for example
`write`/`edit` into the sink directory, which are simply not loaded here). Session actor
keys live in the gateway and sign on the session's behalf; the host names a session and the
gateway trusts host code, not the model, for that name. A host that misattributes a child's
call to the parent (mutant B5) is therefore a host-side failure the gateway cannot see; H5
is where that mutant is meant to be caught. Environment-as-resource is a modelling choice for
the demo. Pi is the agent host only; authority decisions stay outside it.
