# G1 — independent proof and refinement review

**Update, 2 November 2026.** The source-pinned result is now
`results/paper/g1-review-v5.json`: all 24 seeded defects are detected, including
Unicode identifier hashing, guide deadline contraction and dynamic release
component strings. Behavioral TLC also detects the broken atomic model. v1-v4
remain unchanged historical records. The verifier additionally rejects inconsistent
historical pass/count flags and missing, skipped or failed current TLC evidence;
its corruption regressions run outside the mutation suite to avoid a circular
source-hash failure witness. These automated checks do not close actual human G1,
general C(v)/C(vi), full source refinement or scientific contribution gates.


**Composition/result correction, 23 October 2026.** [The local argument](LOCAL_COMPOSITION.md)
adds C(v)-L/C(vi)-L under exact concrete types, stable request/policy state,
trusted matching adapters, intact schema, exclusive mediation and SQLite's
transaction/recovery contract. These are hand source arguments with bounded
behavioral controls, not checked PEP refinement or independent human G1.
The 23 October evidence record retained target-substitution acceptance at the old
base and native before/after journal-error witnesses. A post-commit error can
accompany one durable effect.
The current contract limits `STORE_UNAVAILABLE` to failed BEGIN and uses
`STORE_OUTCOME_UNKNOWN`/`effect_applied=None` for other store operational errors.
Retry retains the same root, request id and unchanged action and must pass
admission again. General C(v)/C(vi), remote effects and human gates remain open.

The current source-pinned mutation artifact is `results/paper/g1-review-v4.json`:
the prior 17 seeded mutations plus M18 target-check removal, M19
unknown-to-unavailable substitution, M20 release-namespace aliasing and M21
baseline target-check removal. Its exact outcomes and source hashes belong
to that new result. v1/v2/v3 remain historical and are not overwritten.
The dated verdict and sections below retain their original words. Their model
map is an abstraction sketch; the blanket local no-effect rationale in R3 is
superseded by this correction, not validated by the old busy-lock test.

**Addendum, 23 October 2026.** Fresh TLC reproduces all three available
configurations, and a separate broken-model check now supplies the missing
`AtomicEffectLineage` witness from finding M3. The current mutation procedure
detects 17/17 plus behavioral TLC M03. The initial fresh core gate records 319 passes and three missing-host skips.
After locked fixture installation, the full gate passes 322 tests with no skips,
native Biscuit and fresh TLC. The 111 focused formal tests overlap these
322; they are not additional tests. One optional native-composition
process refuses a benign case at its execution limit; later unchanged processes
match the stored profile. Both outcomes and the initial capture limitation were
recorded at the time of the run.
Independent human G1 and C(v)/C(vi) remain open. The dated findings below are
historical and have not been relabeled as human approval.

**Addendum, 19 October 2026.** This document preserves dated findings below.
The typed-value repair and explicit target-scope corollary premise were recorded in
the 19 October typed-value evidence record.
The current source-pinned mutation result is `results/paper/g1-review-v3.json`: 17/17,
including three coercive-equality controls. v1/v2 remain historical. The current full
gate passes 322 tests and native Biscuit checks; fresh TLC was skipped. These automated
checks do not close independent human G1 or the declared refinement obligations.

**Review date:** 2026-08-28
**Reviewed commit:** `ce4558d51bf4e701ddd574068429b940682b5ba6`
**Question (gate G1):** do Theorem R, the replay abstraction, and the implementation
establish the exact bounded claims attributed to them?

**Verdict:** the claims stand as written, with two corrections to `docs/pact/THEOREM_R.md` and one
correction to how the E1 effect claim is attributed. Nothing found here invalidates the offline
result, the comparative v2 parity result, or the conformance profile. The kill rule in G1 —
"if the local atomic claim cannot be refined to the implementation, demote E1" — is **not** triggered:
the atomic claim does refine, but until this review no test in the repository could tell the
difference between the atomic implementation and a dual-write one.

**Reviewer independence.** This review was carried out by the same party that produced the
artifacts, not by an outside party. It is therefore *not* the G1 success witness
as written ("an independent reviewer reruns the artifacts"). What it does supply is the reviewable
package that witness needs, plus the executed failure witness G1 also requires. A human or
external-party pass over §7 still has to happen before G1 is recorded closed.

---

## 1. Review cover — what Theorem R assumes, concludes, and leaves open

| | |
|---|---|
| **Conclusion** | If `Acc_R(T) ≥ τ`, then every leaf of `T` sits at receiver-authorized coordinates (`E(k,c,r,a) ≥ τ`) and is either adversary-held or genuinely signed; every derivation node carries the true `f_op` image of its children. |
| **Bound** | `n · Adv^euf_Σ(B)` for `B` running in `t + O(\|T\|)`. See finding **T1** — the bound is incomplete. |
| **Unconditional part** | Lemma R1 (registry domination) and Lemma R3 (derivation soundness). No cryptographic assumption. Verified: the only inputs are the two structural facts (V1), (V2) and the recomputation in `lineage.py:401`. |
| **Conditional part** | Lemma R2 only. Reduction to EUF-CMA with the standard `1/n` multi-key guessing loss. Verified: `B`'s simulation is perfect and the win condition does force an unqueried message. |
| **Operator scope** | `Ops = {record, identity}` only. Axiom O isolates the generalization; `verify_evidence` rejects anything else (`LINEAGE_OPERATION_INVALID`). Verified against the implementation. |
| **TCB** | Policy-authority key; correctness of the signed `E`; receiver activation state (`ReceiverRegistryState`); the receiver's own audience identifier `a`; durable snapshot distribution; key-compromise recovery; cross-receiver agreement; the Ed25519 implementation; the prototype encoding. |
| **Explicit non-claims** | Truth of an accepted value; liveness/availability; cross-language canonicalization; priority or novelty. |
| **Residuals carried forward** | Entitled-compromised-source (P2 tier-one residual); the general data-class algebra (Axiom O); any operator that raises integrity. |

---

## 2. Refinement map — TLA+ ↔ executable model ↔ SQLite

`models/ReplayEffect.tla` and `src/pact/replay_model.py` are two independent encodings of the same
boundary; `SQLitePaymentStore.apply_once` is the thing they abstract.

| TLA+ action | Executable model label | Implementation | Notes |
|---|---|---|---|
| `Start(w)` | `worker-N: verify` | everything in `authorize_and_execute` before `store.apply_once` | All authorization checks collapse to one step. Sound: they are pure and effect-free. |
| `AtomicApply(w)`, `completion = FALSE` | `atomic-commit-effect-and-result` | `BEGIN IMMEDIATE` + both `INSERT`s + `COMMIT` | The refinement claim. See **R1**. |
| `AtomicApply(w)`, `completion = TRUE` | `replay-return-recorded-result` | `IntegrityError` → rollback → nullifier lookup → `(False, previous_receipt)` | Returns `REPLAY_RETURNED`. |
| `BrokenApply` / `RecordResult` | `effect-before-result-record` / `record-result-after-effect` | `UnsafePaymentStore`, and mutation **M07** | Deliberate dual-write control. |
| `Return(w)` | `return-result` | `AuthorizationResult` reaching the caller | Not durable state; loss of it is the retry case. |
| `Crash(w)` from `verified` | `crash-before-commit` | `SIGKILL` inside the transaction | Executed. `tests/pact/test_effect_atomicity.py`. |
| `Crash(w)` from `committed` | `crash-after-commit-before-response` | `SIGKILL` after `COMMIT` returned | Executed. Same file. |
| `Crash(w)` from `effected` | `crash-after-effect-before-result-record` | reachable only under the broken protocol | Broken arm only. |
| *(no counterpart)* | *(no counterpart)* | `STORE_UNAVAILABLE` on lock timeout | **Still unmodelled**, but no longer unhandled. See **R3**. |
| *(no counterpart)* | *(no counterpart)* | distinct `request_id`s, distinct root grants | **Unmodelled.** See **R4**. |

Variable mapping: TLA+ `completion` ↔ model `completion_recorded` ↔ the `nullifiers` row;
TLA+ `effects` ↔ model `effects` ↔ `COUNT(*) FROM payment_effects`; TLA+ `pc` ↔ model `stages`;
TLA+ `crashes` ↔ model `crashes` ↔ number of child processes killed.

**The correspondence between the two models is agreement-of-verdicts, not a checked refinement.**
`scripts/check_replay_model.py` compares outcomes (safe arm reaches `max_effects = 1`, broken arm
produces a duplicate) rather than establishing a simulation relation, and the TLA+
`ReplayEffectCrashBroken.cfg` single-worker configuration has no executable counterpart at all.
This is adequate for the safety claim being made and should be described that way in the
manuscript, not as "the TLA+ model and the Python model check the same thing".

---

## 3. Traces supplied to the reviewer

Safe arm, 128 states, `max_effects = 1`. Crash witnesses from `results/paper/replay-crash-model-v1.json`:

- **crash before commit** — `verify → crash-before-commit → verify → atomic-commit-effect-and-result`
- **crash after commit, response lost** — `verify → atomic-commit-effect-and-result → crash-after-commit-before-response → verify → replay-return-recorded-result`
- **broken-arm duplicate** — `verify → effect-before-result-record → crash-after-effect-before-result-record → verify → effect-before-result-record` (376 states, `max_effects = 4`)

The same three points are now executed against real SQLite with a real `SIGKILL`
(`tests/pact/test_effect_atomicity.py`, child in `tests/pact/_crash_child.py`). Observed:

| Crash point | Effects durable | Response marker | Retry result |
|---|---|---|---|
| inside the transaction | 0 (hot journal recovered) | absent | `(True, receipt)` — exactly one effect |
| after `COMMIT` returned | 1 | absent | `(False, same receipt)` — still one effect |
| after `COMMIT`, **under mutation M07** | 1, nullifier absent | absent | raises `REQUEST_ID_COLLISION` — the caller can never recover the receipt for an effect that did happen |

---

## 4. Findings — theorem validity

**T1 — the stated bound omits collision resistance. Disposition: `THEOREM_R.md` must be corrected.**
`payload(ℓ)` binds `value_digest(v)`, a SHA-256 digest, not `v`. An adversary holding
`v' ≠ v` with `value_digest(v') = value_digest(v)` submits a leaf whose payload *is* in `Q_{k}`,
so `G^amp` does not score it as a win — yet the receiver accepts a value the honest signer never
endorsed. Theorem R as stated is literally true and simply does not cover value substitution.
The fix is one term and one sentence: state the bound as
`n · Adv^euf_Σ(B) + Adv^coll_{SHA-256}(B')`, and add collision resistance of the digest used by
`value_digest` and `digest_hex` to the assumption list. Not exploitable, but the paper currently
claims a bound it does not have.

**T2 — "no cryptographic assumption" is right for Lemma R1 and wrong for the sentence above it.**
The headline (`THEOREM_R.md`, opening block) says the cross-agent integrity upgrade is defeated
unconditionally. That is correct for Corollary R1.1. The surrounding prose then reads as though the
*mechanism as deployed* needs no cryptographic assumption, which is not the case: without leaf
authenticity an adversary simply attributes a leaf to an entitled signer. Disposition: keep the
claim, tighten the scope sentence so it is about the tier bound and not about the deployed path.

**T3 — `SourceEvidence.claimed_tier` is unvalidated at construction. Disposition: accepted residual,
no change required.** Unlike `Entitlement` and `Capability`, `SourceEvidence` has no `__post_init__`.
A non-`IntegrityTier` claimed tier is still capped by `min(claimed_tier, cap)`, so (V1) holds and
Lemma R1 is unaffected. Worth a validator for symmetry; not a soundness issue.

**T4 — every source citation in `THEOREM_R.md` is stale. Disposition: corrected.**
The document cites `lineage.py:107` for `verify_evidence` (actually line 357), `lineage.py:155` for
the derivation rejection (actually 401), and `pep.py:143` for the argument binding (actually 163).
Line-number citations into a moving file are a maintenance trap; they are now symbol citations.

**T5 — Axiom O, the operator set, and the verifier agree.** Checked, no finding. `record` and
`identity` are the only accepted operators, `identity` is rejected with anything other than exactly
one input, and an empty input set is rejected. `f_record`'s output is compared by value against the
node's asserted value.

---

## 5. Findings — model validity

**M1 — witness search is trace-incomplete under state deduplication. Disposition: documented limit.**
`explore_crash_retries` records `crash_before_commit_witness` and `crash_after_commit_witness` from
the first BFS trace that reaches a state. A witness can exist in the state graph and be missed. This
does **not** affect the safety results: `effects > 1` and `max_effects` are state predicates, and
BFS with a visited set dequeues every reachable state exactly once, so the duplicate counterexample
and the maximum effect count are complete. Consequence to state in the manuscript: a *present*
witness is evidence; an *absent* witness would not be.

**M2 — the TLA+ and executable models are not in refinement, only in agreement.** See §2. No change
to the result; a change to how it is described.

**M3 — the TLA+ broken configurations check a weaker invariant than the safe one.**
`ReplayEffectSafe.cfg` checks `TypeOK`, `AtMostOneEffect` and `AtomicEffectLineage`; both broken
configurations drop `AtomicEffectLineage`. That is defensible — the broken protocol is expected to
violate it — but it means `AtomicEffectLineage` (`effects = 1 ⇒ completion`) has no negative
control anywhere. Disposition: open at review time, low cost to close, deferred to the G2
regeneration of the TLA+ artifacts.

---

## 6. Findings — refinement validity

**R1 — the model credits the wrong mechanism, and this is the review's main result.
Disposition: corrected in the gate; the project plan and the E1 wording still need the change.**
Both models attribute at-most-one-effect to the nullifier becoming durable with the effect. In the
implementation, `payment_effects.request_id UNIQUE` refuses the second insert *by itself*: deleting
`PRIMARY KEY (grant_id, request_id)` from the nullifier table leaves behaviour identical —
measured, four concurrent attempts, one effect, one nullifier row, three replay returns. The
nullifier's real job is to carry the *receipt* back to a retrying caller, which is why removing it
is invisible to an at-most-one-effect test. Before this review, both the missing primary key and a
full dual-write split of `apply_once` into two transactions passed the entire repository gate.

**R2 — the dual-write failure is worse than "a duplicate effect", and is now the executed control.**
Under the two-transaction mutation, a crash between the commits leaves the effect durable with no
completion record, and the retry raises
`REQUEST_ID_COLLISION: request id already belongs to another root grant` — a factually wrong
diagnosis, since it is the same root grant. The caller has no path to the receipt for an effect that
did happen. This is precisely the G2 "explicit unknown requiring reconciliation" case appearing
early, at the local boundary, and it argues for the reconciliation endpoint being specified now
rather than at G2.

**R3 dated correction, 23 October 2026.** The measured BEGIN-lock refusal and
same-id retry remain valid historical witnesses. The original claim below that
an `OperationalError` anywhere implies no commit is contradicted by a controlled
native post-journal-deletion EIO witness. Failed BEGIN now means no new effect
for that attempt; later or unclassified store errors mean unknown outcome.
The single-file transaction still pairs effect and completion under its stated
contract. This corrects result knowledge, not a measured atomicity violation.

**R3 — lock contention escapes the PEP's result contract. Disposition: closed 2026-09-04.**
`apply_once` opens its own connection with `busy_timeout = 10000`. Measured: with the database held
by another writer, `sqlite3.OperationalError: database is locked` escapes after 10.0 s.
`authorize_and_execute` catches only `PactViolation`, so this propagates out of the PEP as an
unhandled exception rather than an `AuthorizationResult`. Zero effects are applied, so no safety
claim breaks — but the declared interface says every call yields an allowed/denied result with a
code, and neither model has an abort or busy state. Either add a `STORE_UNAVAILABLE` violation and
model the abort, or state in the profile that store unavailability is out of the result contract.

*Closed 2026-09-04, by the first option.* `apply_once` now catches `sqlite3.OperationalError` and
raises `PactViolation("STORE_UNAVAILABLE", ...)`, so the existing handler in `authorize_and_execute`
turns it into an `AuthorizationResult` like every other refusal. The decision surface is 35 codes,
pinned by `tests/pact/test_decision_codes.py`.

Three points a reviewer should press on, and the answers:

1. *Why `allowed=False` when every authorization check passed?* Because the alternative is worse. An
   `allowed=True` result with `effect_applied=False` is read as success by any caller keying on
   `allowed`, and the caller would believe a payment happened. Availability faults fail closed. The
   code distinguishes the two cases for callers that look.
2. *Is "no effect was applied" a claim or an assumption?* A claim, and it is tested. The whole write
   is one `BEGIN IMMEDIATE` transaction over a rollback journal, so an `OperationalError` anywhere in
   it leaves nothing committed. `test_a_busy_store_returns_a_coded_refusal_and_applies_no_effect`
   holds a real reserved lock on a second connection and asserts the effect count is zero.
3. *Is the advertised retry safe?* Tested twice.
   `test_the_retry_after_a_busy_store_applies_exactly_one_effect` retries the same `request_id` after
   the lock is released and asserts exactly one effect;
   `test_a_busy_effect_store_yields_a_decision_not_a_traceback` does the same through the enforcement
   point and asserts `AUTHORIZED` on the retry.

The tests were checked against the pre-fix source rather than assumed to be meaningful: with the
handler removed, both fail with `sqlite3.OperationalError: database is locked` raised from
`BEGIN IMMEDIATE`, which is the defect this finding described.

**What is still not covered.** The models remain as R3 first described them: neither `ReplayEffect.tla`
nor `src/pact/replay_model.py` has a busy or abort state, so this is a tested implementation
behaviour, not a modelled one. The abort transition belongs with the G2 remote work, where a store
that is unavailable and a store whose outcome is *unknown* stop being the same case. The local store
makes them the same case only because the transaction boundary is local.

**R4 — the models cover one idempotency key. Disposition: declared bound, no change.**
TLA+ `completion` is a single Boolean and the executable model has a single nullifier owner. Real
traffic has many `(grant_id, request_id)` pairs, and cross-grant reuse of a `request_id` is refused
with `REQUEST_ID_COLLISION` — fail-closed, and covered by
`test_request_id_cannot_be_rebound_to_another_root_grant`. The bound belongs in the scope block of
`results/paper/replay-crash-model-v1.json` at its next regeneration.

**R5 — durability rests on unstated SQLite defaults. Disposition: closed 2026-09-03.**
The E1 claim is "local durable effect", and durability across the measured `SIGKILL` comes from
SQLite's default `synchronous = FULL` with a rollback journal. Neither pragma is set explicitly, so
an environment that changes the default silently weakens E1 without failing any gate. The crash
tests demonstrate recovery on this machine; they do not pin the setting.

*Closed 2026-09-03:* `SQLitePaymentStore._connect` now sets `journal_mode = DELETE` and
`synchronous = FULL` explicitly, and `test_durability_pragmas_are_pinned_not_inherited` fails if
either moves. `docs/pact/PROOF_LEDGER.md` P3 records the same, and now carries R1's attribution
correction. **Every finding in this review is now closed or a declared bound.** That closes the
findings, not the gate: G1's own success witness names an *independent* reviewer, and this review
was run by the same party that wrote the code.

---

## 7. Failure witness — does the review procedure detect a seeded defect?

G1 requires this and it is the part a passing gate cannot supply on its own.
`scripts/g1_review.py` seeds thirteen single-clause defects across the proof, model and
implementation surface, applies each to an isolated copy of the repository, and runs the gate there.

**At the reviewed commit `ce4558d`, four of the thirteen survived undetected:**

| Surviving mutation | Clause deleted |
|---|---|
| nullifier primary key removed | implementation: the nullifier is unique per (root grant, request) |
| `apply_once` split into two transactions | refinement: effect and completion record commit together (E1) |
| audience check removed | `Acc_R(ℓ) = ⊥ if u ≠ a` (`THEOREM_R.md` §2) |
| evidence-to-argument value binding removed | the PEP clause `THEOREM_R.md` §2 attributes to `pep.py` |

Four negative controls were added to close them — the two executed crash/retry tests and the schema
pin in `tests/pact/test_effect_atomicity.py`, the audience and derivation controls in
`tests/pact/test_theorem_r.py`, and the value-binding control in `tests/pact/test_vertical_slice.py`.
The review now reports **13/13**, recorded in `results/paper/g1-review-v1.json` and re-checked by
`verify_stored_g1_review()` in `scripts/verify.py`, which goes stale whenever any reviewed file
changes.

The TLA+ mutation has its own arm, because a pinned digest proves a file changed and nothing about
whether the change breaks the invariant. With `--jar`, `scripts/g1_review.py` seeds the same defect
into a scratch copy of the spec and runs TLC against `ReplayEffectSafe.cfg`:

```
DETECTED  M03-tla-atomic-apply-drops-completion-guard  :: TLC :: Invariant AtMostOneEffect is violated
```

---

## 8. TLC reproduction

The pinned jar is a nightly, not a tagged release: the tagged `v1.7.4` build is TLC 2.19 (August
2024) and rejects `-noGenerateSpecTE`, so it cannot run this harness at all. The build that can is
`https://nightly.tlapl.us/dist/tla2tools.jar`, and the copy fetched on 2026-08-28 hashes to
`eabd140a70f49eb9305a3bd3f3df944eddf87e5a90d329789085f8953a80533a` — **byte-identical to the
`jar_sha256` pinned in `results/paper/replay-crash-model-v1.json`**, so there is no tool drift to
reason about.

With `PACT_TLA2TOOLS_JAR` set to it, `scripts/verify.py` reports
`fresh TLC replay result == stored replay result`: the safe arm reproduces at 157 states generated /
76 distinct / depth 11 with no error, and both broken arms reproduce their `AtMostOneEffect`
counterexamples. That is exact reproduction of the stored TLA+ result, not agreement in verdict.

A note for later reruns: `nightly` is a moving target and the jar is not vendored,
so the hash above is the only thing tying a future run to this one. If a later nightly no longer
matches, the state counts in the stored result may legitimately differ and the equality check in
`verify_optional_tla()` will fail for a reason that is not a defect.

### Addendum, 2026-09-03 — that prediction came true

Five days later the pin is unrecoverable. Both `https://nightly.tlapl.us/dist/tla2tools.jar` and
the tagged `v1.8.0` release asset now serve the same later build,
`dbcc75552f21978a4846688b8e23be1a6b6c0b3fcee35d78fec2df167958ec94`, reporting TLC
`2026.09.01.002747 (rev: 95b800c)`. The `eabd140a…` bytes are not retrievable from either URL, so
§8's "byte-identical to the pin" statement is true only of 2026-08-28 and is not reproducible today.

The predicted failure mode did **not** materialise in the way feared. Re-running all three
configurations under the later build reproduced every model-level value exactly: 76/157/depth 11
safe with clean invariants, 24/31/depth 5 broken, 13/13/depth 6 crash-broken, identical
counterexample traces, identical module and configuration hashes. Only `jar_sha256` and the three
`tlc_version` strings differ. The independent run is stored at
`results/paper/replay-crash-model-v1-reproduction-2026-09-03.json`.

`verify_optional_tla()` has been narrowed accordingly: it compares every model-level value strictly
and reports the build identity rather than folding it into the equality check. The gate can still
fail on a real state-count divergence, and it no longer fails on tool drift alone. Net effect on the
E1 evidence is positive — the result is now known to hold across two independent TLC builds rather
than one pinned one.

`research/L5_EFFECT_REPLAY_LINEAGE.md` carries the reproduction instructions and the same warning.

## 9. Not covered by this review

- **Native Biscuit reproduction was not run** (`biscuit_auth` not installed in this environment).
  The Biscuit collision result is carried on its previous run.
  *Closed 2026-09-03:* a fresh Python 3.11 environment with `biscuit-python==0.4.0` reproduced both
  `research/evidence/biscuit_collision_result.json` and
  `research/evidence/biscuit_workload_result.json` byte-for-byte.
- **The remote effect boundary** is G2 and deliberately untouched. Finding R2 is the strongest
  argument in this report for specifying the reconciliation path early.
- **Cryptographic implementation review** of Ed25519 or SHA-256 as used. Assumed correct; listed
  in the TCB.

---

## 10. External finding X1 (2026-09-05): argument scope loss

An external adversarial review of the manuscript and repository reported that a source trusted for
one thing could supply evidence for another. It reproduced the result through the unchanged
enforcement point. The finding is confirmed.

**Mechanism.** `verify_evidence` authenticated a leaf, looked up the signer's entitlement under the
leaf's *own* `data_class` and `resource`, and returned only `(value, tier)`. The coordinates the
leaf was issued under were discarded before any caller could use them. `_verify_argument_evidence`
then compared the value and the tier. Nothing in that path asked whether the leaf belonged to the
argument it was presented for.

**The four rows, run through the enforcement point.**

| Evidence supplied for `amount_minor` | Before | After |
|---|---|---|
| Correct accounting source, `accounting.invoice` / `invoice:INV-2048` | `AUTHORIZED` | `AUTHORIZED` |
| Unentitled peer claiming the accounting class | `INSUFFICIENT_INTEGRITY` | `INSUFFICIENT_INTEGRITY` |
| Vendor source falsely claiming the accounting class | `INSUFFICIENT_INTEGRITY` | `INSUFFICIENT_INTEGRITY` |
| Vendor source keeping its own legitimate vendor scope | **`AUTHORIZED`, one effect row** | `PROVENANCE_SCOPE_MISMATCH`, no effect |

The fourth row needs a valid vendor signature, a genuine entitlement, and an otherwise authorized
request. It is not a cryptographic break. It is the difference between "trusted somewhere" and
"trusted for this argument", and the enforcement point had no way to express the second.

A fifth case makes the point without any wrong signer at all: the correct accounting source,
entitled at the same tier on a second invoice, signs the same amount under that other invoice.
Equal value, legitimate origin, wrong resource. Before the fix, `AUTHORIZED`.

**Pre-fix failing assertions, recorded at the commit that introduced the tests:**

```
tests/pact/test_provenance_scope.py::test_amount_evidence_scope_table[vendor-keeps-own-scope]
  assert 'AUTHORIZED' == 'PROVENANCE_SCOPE_MISMATCH'
tests/pact/test_provenance_scope.py::test_equal_value_from_another_resource_is_refused
  assert 'AUTHORIZED' == 'PROVENANCE_SCOPE_MISMATCH'
tests/pact/test_dispatch_composition.py::test_the_consent_source_cannot_vouch_for_the_audience_size
  assert True is False, code='AUTHORIZED'
```

**Fix.** `verify_evidence_scoped` returns the scope set alongside the value and tier. The
enforcement point takes a receiver-owned `ProvenancePolicy` with no default, and checks scope
before value before tier. Two decision codes were added, `PROVENANCE_SCOPE_MISMATCH` and
`PROVENANCE_POLICY_INCOMPLETE`, bringing the pinned set to 37. See `PROOF_LEDGER.md` P5.

**Why §7 did not catch it.** The thirteen seeded defects were written by the author of the code
they were seeded into. Every one of them deletes a clause that exists. This defect is a clause that
was never written, and a mutation review over the author's own source cannot seed the absence of an
idea the author did not have. That is a bound on what §7's 13/13 means, not a bug in it, and it is
the strongest argument in this document for the outside reviewer G1 still requires.

M14 now seeds it, and the review reports 14/14 in `results/paper/g1-review-v2.json`.
`results/paper/g1-review-v1.json` is kept as the record of the pre-finding gate: its artifact
hashes are the hashes of `lineage.py` and `pep.py` as they stood before the check existed, so it is
read for surviving mutations but is no longer pinned to the current source.

**Conformance.** `conformance/agent-effect-profile-v2.json` adds `origin-scope-substituted` and
`origin-cross-resource` to O1, and the relation `origin-scope-held-constant`, which requires the
benign and the scope-substituted case to share an `action_digest`: only the evidence leaf changed,
which is the point. The reference and dispatch compositions both pass profile v2.
