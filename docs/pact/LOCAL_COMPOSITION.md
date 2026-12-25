# Conditional local composition argument

**Dated correction, 23 October 2026.** This document adds C(v)-L and C(vi)-L,
two conditional local subcases of [obligation C](THEOREM_R.md#10-composition-obligation-c).
It does not close general C(v)/C(vi), independent human G1, or a checked PEP
refinement. The argument is a hand derivation over source semantics with bounded
behavioral negative controls. The 23 October evidence record held the exact source
hashes, commands, repair witnesses and gate results.
The inspected pre-repair base is `fa44b196278437042ab9878f4b8499112d65714a`.

## Scope and assumptions

Fix a finite history involving one database file and one local payment or
dispatch effect table. A durable state is a committed SQLite view after normal
operation or recovery, not a writer's tentative rows or unrecovered pages.

1. A request has exact type `PaymentRequest` or `DispatchRequest`, with its
   source-defined methods. Payload string fields are exact built-in `str`
   values; quantity and epoch are exact built-in `int` values. SQLite can
   represent the values in their declared columns. Evidence is a finite tree
   in the supported typed value language with `record` and `identity` only.
2. The request, evidence graph, finite nonempty well-formed grant chain,
   receiver epoch, keys, activated registry, provenance policy and model
   policy remain unchanged from admission through consumption. No subclass,
   callback, descriptor, monkeypatch, custom SQL adapter, concurrent mutation
   or reflective mutation supplies another view. Frozen dataclasses alone do
   not establish this assumption.
3. The safe PEP uses the matching standard provenance policy and unmodified
   `SQLitePaymentStore` or `SQLiteDispatchStore`. The audience identifies the
   intended receiver. Cryptography, canonical encoding and receiver policy
   satisfy Theorem R's existing assumptions. Tier-1 host evidence authenticates
   a host claim; it does not prove model execution.
4. The database is empty or initially satisfies the invariant below with an
   admitted history for existing rows. Its actual schema has the declared
   effect `request_id UNIQUE`, receipt constraint and nullifier primary key.
   `CREATE TABLE IF NOT EXISTS` does not verify an existing schema.
5. Only admitted calls through this PEP and matching store write the tables.
   There are no outside writers, triggers, row deletions, schema replacement,
   identity reuse after retention or multiple effect schemas in this database.
   The effect is the local row insertion, not payment or message delivery.
6. SQLite, its Python binding, VFS, filesystem, locking, journal, flush and
   recovery implement the assumed single-file atomic/durable transaction
   contract. DELETE journaling and FULL synchronous mode are effective.
   Recovery yields the entire old or entire new state. The selected tests do
   not establish hardware correctness or arbitrary I/O-fault recovery.

The structural `EffectRequest` and `EffectStore` protocols do not enforce these
premises. They are assumptions of this local argument, not universal Python
type guarantees. Grant/registry/model validity is checked at the PEP's sampled
`now = int(time())`; validity at COMMIT wall time is not proved.

## C(v)-L: admitted projections identify the concrete local target

Write `P(r) = r.action_payload()`, `A(r) = r.security_arguments()`,
`b(r) = r.bound_value`, and `d(r) = r.action_digest`. Under assumptions 1 to 3,
if an invocation newly commits its matching store's local effect, then:

- Its verified chain has a receiver-trusted root, issuer/subject continuity,
  exact-parent digest checks, current epochs, sampled-time expiry checks and
  finite attenuation. The last subject is the request actor. The final
  capability covers `(r.action, r.resource, r.audience, b(r), now)`; finite
  contraction carries that coverage to every ancestor.
- The actor signature verifies over the canonical encoding of `P(r)` in the
  concrete request's signing domain. For each argument, the PEP checks a
  supported evidence tree against its receiver-owned scope requirement,
  canonical typed value equality with `A(r)`, and required integrity tier.
- The concrete `validate_target()` check passes after coverage and before
  evidence and store execution. Payment requires `payment.submit` and
  `resource == "invoice:" + invoice_id`; dispatch requires
  `notification.dispatch` and `resource == "campaign:" + campaign_id`.
  Thus the named granted resource identifies the target the adapter records.
- The local row contains the same request id, concrete argument values and
  `d(r)`. Its nullifier contains the root grant id, request id, same digest
  and receipt. The host claim, when required, is checked against that digest.

**Derivation.** Substitute the concrete payload, security-argument, numeric-bound
and target-validator definitions. Each is a projection of the same stable
fields. Follow the PEP's sequence: chain and actor, coverage, target consistency,
typed/scoped argument evidence, host claim, then the sole store call. The
matching schema's `getattr(request, column)` reads those same scalar fields.
Set inclusion and non-increasing bounds in `Capability.is_subset_of` propagate
final coverage to all ancestors by induction on the finite chain.

Grant admission and argument evidence do not compare a shared action digest.
They read projections of the request. The digest binds the full actor payload
to the host/store path. Recomputing it from unchanged fields preserves the
argument; changing fields or exposing inconsistent views invalidates it. This
corrects the pre-23 October explanation in Theorem R section 10 and ledger P6.

The pre-repair counterexample used an exact stable request, a grant for invoice
or campaign A, and correctly entitled evidence for target B; the row recorded
B. It required neither a forged signature nor a lying source. The target
check repairs that missing domain relation for the concrete adapters. It does
not establish arbitrary adapter semantics, correct task/budget interpretation
or semantic truth of an entitled source. Fake release receives the same fixed
action/target guard. Its `deploy:<repository>:<environment>` namespace also
requires unambiguous component encoding: colon is rejected in repository and
environment names. Without that restriction, two distinct tuples can share a
resource string. Release's distinct field/evidence language remains outside
the payment/dispatch lemma.

## C(vi)-L: local committed-state correspondence

Under assumptions 1 to 6 and C(v)-L, every committed effect row has one paired
nullifier, comes from an admitted invocation with those arguments and digest,
and occurs at most once per request identifier in that effect table, across
root grants. A delivered `AUTHORIZED` follows that invocation's new commit.
A delivered `REPLAY_RETURNED` creates no effect and returns the receipt for
the same root, request id and digest. Neither implication is a converse.

**Invariant.** Let `E` be committed effect rows and `N` committed nullifier rows.
For each request identifier, there is at most one `E` row. Every `E` row has
exactly one `N` row with identical `(request_id, action_digest, receipt_id)`,
and conversely. A ghost history records an admitted invocation introducing
each pair; the effect row alone does not persist the chain or evidence.

**Induction.** The assumed initial state satisfies the invariant. Checks and
tentative inserts leave the durable projection unchanged. Each new pair is
written only after admission. The effect-table UNIQUE constraint prevents a
second effect for an occupied request id, including reuse under another root.
The single transaction publishes the effect and nullifier together at SQLite's
actual commit point. A conflict rolls tentative writes back before lookup;
only a matching root/id and digest returns a prior receipt. A different digest
or root is refused. No step changes an earlier retained pair.

A crash or operational error recovers the old state or complete new pair
under assumption 6. Record a commit in the ghost history even if the caller
gets no success response. The store's true-return path follows commit; its
false-return path follows rollback and matching receipt lookup. These facts
give the two response implications. Linearize new consumption at actual
commit and replay at the matching read after rollback. Other events stutter
in the durable projection. No fairness or eventual return follows.

The effect-table UNIQUE constraint supplies effect-count uniqueness. The
nullifier supplies keyed digest/receipt lookup. Atomic pairing supplies
receipt recoverability. These are separate properties; removal of the
nullifier primary key alone need not change observed effect counts.

## Failed attempts, unknown outcomes and retry

`STORE_UNAVAILABLE` is limited to an `OperationalError` from a failed
`BEGIN IMMEDIATE`: this attempt began no write transaction and applied no
new effect. An earlier attempt for that request may still have committed.
Other store `OperationalError` paths yield `STORE_OUTCOME_UNKNOWN`,
`allowed=False` and `effect_applied=None`. That response states uncertainty,
not zero effects. A controlled native error reported after actual journal
deletion leaves one durable pair; the corresponding before-deletion error
leaves zero. This is injected behavior, not a natural fault-rate estimate.

After an unknown or lost response, retain the same root, request id and
unchanged action. A fresh id can represent another effect and is not a safe
retry under this contract. A same-identity retry returns the old receipt only
if it passes admission again and reaches the store. Expiry, epoch changes,
revocation or policy changes can prevent that lookup. Neither liveness nor
unconditional reconciliation is established. Consumers must preserve the
unknown value rather than count it as zero.

## Evidence and remaining obligations

| Source symbols | Role in the hand argument |
| --- | --- |
| `PaymentRequest` and `DispatchRequest`: `action_payload`, `security_arguments`, `bound_value`, `validate_target` | Fixed projections and adapter action/target relation |
| `Capability.is_subset_of`, `Capability.covers`, `verify_grant_chain` | Finite contraction, chain checks and terminal coverage |
| `PACTPolicyEnforcementPoint.authorize_and_execute`, `_verify_actor`, `_verify_argument_evidence` | Ordered admission followed by the sole store call |
| `verify_evidence_scoped`, `values_equal`, concrete provenance policies | Supported evidence language, typed values and receiver-owned scope |
| `verify_host_claim` | Optional host claim bound to the stable digest, not execution attestation |
| `SQLiteEffectStore._initialize`, `_apply_once_atomically`, `apply_once` | Actual schema premise, transaction/lookup paths and result-knowledge split |
| `PAYMENT_SCHEMA`, `DISPATCH_SCHEMA` | Concrete row projections |

The source/evidence record kept pre-repair target-substitution acceptance,
benign admission/replay, stale-signature and stale-evidence refusals, the
M05 cross-root duplicate witness and M07 lost-pairing SIGKILL witness, plus
native before/after-journal error witnesses. Current repaired-source tests
and source-pinned G1 v4 are separate from historical G1 v1/v2/v3. G1 v4 adds
target-guard removal, unknown-to-unavailable substitution, release namespace
aliasing and baseline target-guard removal to the prior 17 seeded mutations.
Exact outcomes belong to its versioned result, not an inferred universal
security rate.

For a single fixed identity, the durable projection has the existing safe
model's paired state update and implies its `AtomicEffectLineage` predicate.
This is not a full simulation of its worker counters, crashes or outputs.
The existing TLA+ and Python models omit the complete PEP refusal, collision,
abort and unknown-result surface. The 24 October symbolic artifact
checked 20 UNSAT initiality/step/focus obligations for an abstract
admission/attempt/reset/output protocol, with seven SAT mutations and nine SAT
reachable paths. Its arbitrary-key extension is a hand frame argument over
serialized abstract attempts; semantic digest binding and the actual
source/concurrency/SQLite correspondence remain separate obligations. It is
not checked PEP refinement. Supplementary release codec proof returned UNKNOWN
and its failed gate is retained; release remains excluded. Finite
model checks remain independent experiments with their original bounds.

General C(v)/C(vi), arbitrary mutable/split-view request and store protocols,
remote effects, multiple stores, intent reuse under new identifiers, retention,
independent human G1 and substantial scientific contribution remain unproved.
No new combined cryptographic advantage bound is asserted.
