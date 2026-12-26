# PACT-MA v0 proof ledger

**Dated composition correction, 23 October 2026.** P3 and P6 now distinguish
conditional local [C(v)-L/C(vi)-L](LOCAL_COMPOSITION.md) from general composition
and checked refinement. The old R3 assertion that every local operational error
means no effect is superseded. All historical model results and findings are
retained; no independent human review or broad closure is inferred.

This ledger separates mathematical argument, executable model checking, implementation tests, and
open research claims. Passing tests do not turn an open theorem into a completed proof.

## P1 — capability contraction

**Statement.** If `child.is_subset_of(parent, delegated=True)` and a concrete request is accepted
under `child`, then the request's action, resource, audience, amount, and time bounds are also
accepted under `parent`; the child cannot weaken the parent's integrity or model-evidence
requirements, and it has at least one fewer remaining delegation.

**Argument.** The verifier checks set inclusion for action/resource/audience, non-increasing bounds
for amount/expiry/delegation, and non-decreasing minimum evidence tiers. Each accepted child field
therefore implies the corresponding parent predicate. Their conjunction gives semantic
contraction for the finite v0 language.

**Implementation witness.** `Capability.is_subset_of` and `verify_grant_chain`.

**Failure witness.** A correctly signed child raises its amount from ₹50,000 to ₹90,000 and is
rejected as `CAPABILITY_WIDENING`. Hypothesis checks the amount relation across generated bounds.

**Status.** Proof argument complete for the finite v0 policy language; not a proof for arbitrary
predicates or a standardized credential.

## P2 — receiver-scoped source non-amplification

**Statement.** In the safe verifier, if a source evidence path is accepted at or above
`TOOL_TRUSTED`, every leaf signature is valid and the receiver registry grants that signer at least
that tier for the exact class, resource, and audience. Deterministic lineage nodes cannot raise the
minimum accepted tier of their children.

**Argument.** A leaf is verified before its tier is computed. Its accepted tier is
`min(claimed_tier, receiver_cap)`, so acceptance at `TOOL_TRUSTED` implies a receiver cap at that
tier. A `record` or `identity` node is re-evaluated and receives the minimum child tier; induction
over the finite evidence tree preserves the claim. An attacker without an entitled key must forge
an entitled leaf signature, compromise the registry, or remain `UNTRUSTED`.

**Residual.** A compromised source entitled for its own class can lie inside that class. The
property confines the scope of trust; it does not prove semantic truth.

**Implementation witness.** `verify_evidence`, the immutable `EntitlementRegistry` returned only by
`verify_entitlement_snapshot`, and signed value/class/resource/audience payloads.

**Failure witness.** The valid malicious-signer request is rejected by the safe PEP and authorized
by the `trust_any_valid_source` mutation.

**Status.** **Closed for the v0 evidence language by Theorem R** (`docs/pact/THEOREM_R.md`). The
`G^amp` game and its reduction to EUF-CMA are written out, and the registry-domination step is
strengthened from a sketch to an unconditional lemma (Lemma R1) — the cross-agent integrity upgrade
is defeated with no cryptographic assumption at all, which is a stronger statement than the one
this entry originally claimed. Domain separation across the four signing domains is proved
separately as Lemma R4. Lemma R1 additionally carries executable evidence in
`tests/pact/test_theorem_r.py`, where Hypothesis searches for a tree that beats the registry cap.

Still open: the general data-class algebra, now isolated as **Axiom O** (operators must be
value-determined and tier-monotone). `record` and `identity` satisfy it; declassification,
aggregation, and redaction are the candidate operators that would not, and each would need its own
authorization story. Valid-capability misuse remains open. Assumption P now has a bounded
implementation witness: signed complete snapshots, receiver-pinned authority/version/digest state,
expiry, and replacement-as-revocation. It is not eliminated—the legitimate policy-authority key,
policy correctness, receiver activation state, and key-compromise recovery remain trusted.

## P2a — entitlement-registry distribution and revocation

**Statement.** A PEP can consume only an immutable entitlement snapshot signed by a receiver-trusted
policy authority at the receiver's exact active version and exact signed digest, within its validity
interval, with expiry rechecked before each effect. Replacing the PEP's activated registry with a
higher complete version revokes entries omitted from that version; an older version or a different
signed snapshot reusing the active version cannot be replayed.

**Implementation witness.** `EntitlementSnapshot`, `ReceiverRegistryState`,
`verify_entitlement_snapshot`, and the verified-only `EntitlementRegistry` construction path.

**Success witness.** A signed v1 containing the malicious peer entitlement authorizes the
held-constant request; signed v2 omits it, and the same request is refused as
`INSUFFICIENT_INTEGRITY` with zero effects.

**Failure witnesses.** Editing the signed v2 yields `REGISTRY_SIGNATURE_INVALID`; signing the same
policy as an untrusted issuer yields `REGISTRY_ISSUER_UNTRUSTED`; replaying v1 after v2 activation
yields `REGISTRY_ROLLBACK_DETECTED`; a same-version signed fork yields
`REGISTRY_SNAPSHOT_MISMATCH`. The activated registry is frozen and direct construction is rejected.
Run `scripts/pact_registry_demo.py`; focused gates are in
`tests/pact/test_entitlement_registry.py` and `tests/pact/test_registry_demo.py`.

**Status.** Resistance evidence for the bounded single-authority prototype. This does not prove
policy correctness, multi-party approval, key-compromise recovery, durable activation-state
storage/distribution, or hot-reload semantics.

## P2b — the discriminating experiment

**Statement.** Among the modelled competing disciplines — object-capability attenuation, signed
provenance with signer-asserted labels, and local information-flow control over recomputed
derivations — only receiver-scoped entitlement rejects an authenticated but unentitled peer's
integrity upgrade at a cross-agent boundary.

**Evidence.** A four-arm × four-attack matrix with a causal negative control, in
`docs/pact/C5_DISCRIMINATOR.md`; run with `scripts/pact_discriminator.py`; every cell pinned in
`tests/pact/test_discriminator.py`. Every arm authorizes benign traffic, the attack ladder is
strict, and deleting only the receiver entitlement check restores the attack.

**Status.** Gate A C5 supported; this met the entry condition for Gate B theorem work only. The arms are faithful
models of the published disciplines as read, not the real implementations, so **C4 remains the
binding gate** — a deployed system or standards draft that already does this closes the mechanism
route regardless of this matrix. No public novelty or priority claim is licensed. See §"What this
licenses, and what it does not" in the C5 document for the six ways the claim can still fail.

## P3 — at-most-once mock effect

**Statement.** Under one SQLite transactional boundary, a `(root_grant_id, request_id)` causes at
most one payment effect for one action digest.

**Argument.** The nullifier and payment row are inserted in one `BEGIN IMMEDIATE` transaction. The
constraint that actually refuses a second effect is `payment_effects.request_id UNIQUE`; a
competing insertion either commits first or violates it. The nullifier's unique primary key carries
the *receipt* back to a retrying caller — reuse with the same digest returns the recorded receipt,
while reuse with another digest fails as `REPLAY_MISMATCH`. Both constraints are pinned by
`test_effect_boundary_pins_both_uniqueness_constraints`, because a behavioural at-most-one-effect
test can only ever fail on one of them.

**Attribution correction (G1 finding R1, 2026-08-28).** Earlier wording here and in both replay
models credited at-most-once to the nullifier becoming durable with the effect. Measured: deleting
`PRIMARY KEY (grant_id, request_id)` leaves the observable behaviour identical — four concurrent
attempts, one effect, one nullifier row, three replay returns. The two constraints do different
jobs, and only the effect-table constraint bounds the effect count.

**Executable models.** The original instruction-level two-worker atomic model explores 22 states
with maximum effect count 1; its check-then-act control explores 33 states and finds a six-step
duplicate trace. The explicit crash/retry cross-check explores 128 safe states with at most one
effect and includes both crash-before-commit and crash-after-commit-before-response witnesses. Its
effect-before-record control explores 376 states and reaches four effects in the bounded space.

TLC 1.8.0 checks the corresponding two-worker, one-crash-per-worker TLA+ model. The atomic model
explores 76 distinct states (157 generated, depth 11) without violating `AtMostOneEffect` or
`AtomicEffectLineage`. The separated effect/record model violates `AtMostOneEffect` after 24
distinct states (31 generated, depth 5), with two effects and no completion record. A one-worker
configuration independently produces the crash/retry path in 13 distinct states (13 generated,
depth 6): effect, crash before result recording, retry, second effect. Exact tool, model, config
hashes, and traces are stored in `results/paper/replay-crash-model-v1.json`.

**Fresh bounded check, 23 October 2026.** A fresh run reproduces all three TLC
configurations with their original model values. A scratch completion-guard
mutation violates `AtMostOneEffect`; the existing dual-write model checked for
`AtomicEffectLineage` produces the previously missing broken-lineage witness.
The current G1 procedure detects all 17 seeded defects and its separate TLC
mutation. This is automated resistance evidence, not human G1 or a checked PEP
refinement; C(v)/C(vi) remain open.

**Failure witness.** `UnsafePaymentStore` omits the nullifier and creates two effects under two
concurrent requests.

**Durability settings (G1 finding R5, closed 2026-09-03).** `synchronous = FULL` and a rollback
journal are what make the committed effect survive the measured `SIGKILL`. Both were SQLite
defaults rather than explicit settings, so an environment that changed them would have weakened E1
without failing a gate. `SQLitePaymentStore._connect` now pins both, and
`test_durability_pragmas_are_pinned_not_inherited` fails if either moves.

**Status.** Resistance evidence for the local mock effect, with a checked safe invariant and broken
counterexample. Not a liveness proof or general exactly-once theorem for remote tools, distributed
databases, partitions, or arbitrary crash points.

**Current result contract, 23 October 2026.** A failed `BEGIN IMMEDIATE` yields
`STORE_UNAVAILABLE` and applies no new effect for that attempt. Other store
`OperationalError` paths yield `STORE_OUTCOME_UNKNOWN` with
`effect_applied=None`; they do not assert zero effects. A controlled native EIO
reported after successful journal deletion leaves one durable pair; failure
before deletion leaves zero. Both preserve paired atomicity in the observed
traces. Retry retains the same root, request id and unchanged action, and
reaches an existing receipt only after passing current PEP admission again.
The 23 October evidence record held the commands, source hashes and repaired-source
negative controls. These
injected observations establish neither natural failure frequency nor arbitrary
I/O-fault correctness. C(vi)-L supplies a conditional source induction, not
checked refinement or remote exactly once.

**Historical R3 wording, 4 September 2026, superseded by the dated correction
above.** Store unavailability is inside the result contract as of 2026-09-04, G1 finding R3: a lock timeout
raises `STORE_UNAVAILABLE` and is refused fail-closed with no effect applied, and the same
`request_id` may be retried. The statement that bounds it is narrow. It says the caller receives a
decision instead of an exception, and that this particular fault applies no effect because the write
is one transaction over a rollback journal. It does not say the store is available, does not make
the outcome of a *remote* effect knowable, and adds no busy or abort state to either replay model.
A local transaction boundary is why unavailable and unknown collapse into one case here; they
separate again at G2.

**Optional rule (2026-12-26).** The statement above is per request identifier. A receiver can also allow one
effect per record: `EffectSchema.once_per` (`once_per_invoice` for payments, `once_per_campaign` for dispatch)
adds a unique index on that argument, checked in the same transaction, and a further effect is refused with
`EFFECT_ALREADY_RECORDED`. The rule is off by default. `tests/pact/test_single_payment.py` carries it and `M29`
restores the defect. The TLA+ model covers one request key and does not cover this rule.

## P4 — tier-1 model claim

**Statement.** An accepted tier-1 claim is signed by a receiver-entitled host, names an allowed
model/version, is live, and binds the concrete action digest.

**Non-statement.** It does not prove that the host executed those weights.

**Failure witness.** An outsider host is rejected. A dishonest entitled host can sign the approved
identity while actually running another model; prototype evidence records this accepted residual.

**Status.** Policy composition implemented and tested. Model-execution soundness is open pending a
real tier-2 or tier-3 backend.

## P5: argument-scoped provenance

**Statement.** For each security-relevant argument of a request, the enforcement point admits an
evidence path only if the receiver's own requirement for that argument, a `(data_class, resource)`
pair, is among the scopes the path carries. A source leaf carries exactly its own pair; `identity`
carries its single input's scopes; `record` carries the union of its inputs' scopes.

**Argument.** `verify_evidence_scoped` computes the scope set structurally alongside the value and
the tier, so a leaf cannot lose the coordinates it was issued under on the way to the caller. The
receiver holds the requirement, not the request, for the same reason the receiver holds the epoch:
a requester that supplied the requirement would be supplying both sides of the comparison.

**Implementation witness.** `verify_evidence_scoped` in `src/pact/lineage.py`,
`PaymentProvenancePolicy` and `_verify_argument_evidence` in `src/pact/pep.py`,
`DispatchProvenancePolicy` in `src/pact/dispatch.py`.

**Second failure witness (2026-12-26).** The requirement itself must not be derived from the argument it
governs. The payment policy asked for `vendor:{request.vendor}`, so a genuine registry record about
any other vendor was accepted as the payee, and the dispatch policy used one register resource for every
campaign. Both now require the record of the invoice or campaign being acted on.
`tests/pact/test_payee_binding.py` carries both; `M27` and `M28` restore the defects.

**Failure witness.** A vendor source, entitled at `TOOL_TRUSTED` on `vendor.registry` for the
same invoice, signs the truthful payment amount under its own class and resource. Before the check
this was `AUTHORIZED` with one effect row. It is now `PROVENANCE_SCOPE_MISMATCH` with none.
`tests/pact/test_provenance_scope.py` carries the four-row table; `M14` in `scripts/g1_review.py`
deletes the check and the gate reports it.

**Non-statement.** It does not say the union carried by a `record` node is safe in general. It is
sound here only because the value equality check forces the argument's expected value to be that
whole dict, so no single input's scope can be borrowed for a different argument. Adding a
projection operator, which selects one field of a `record`, would reopen exactly this defect and
would need its own scope rule before it could be admitted.

**Status.** Implemented and tested for source leaves and the two derivation operators the v0 value
language has. It is one clause of composition obligation C and does not on its own establish C.

## P6: composition obligation C

**Abstract step, 24 October 2026.** The symbolic consume contract
has 20 checked UNSAT induction obligations, seven SAT one-law mutations and nine
SAT witness paths. A separate review reproduces the model and a
failing target-law break. Only the abstract single-attempt relation is checked;
cross-key framing is a hand argument, and source/concurrency/engine refinement
and digest-to-argument binding remain explicit. The supplementary release codec
query returns UNKNOWN. P6/general C(v)/C(vi) and human G1 are not closed.


**Statement.** Every committed effect uses, for each security-relevant argument, evidence that
(i) verifies under Lemma R2, (ii) is capped by the receiver registry under Lemma R1 at the
evidence's own coordinates, (iii) carries, by Lemma R6, a scope set containing the receiver's required pair
for that argument, (iv) binds the argument's value under Lemma R3, and is applied (v) under a grant
chain admitting the action, resource, audience and bound under Lemma R4 and the attenuation order,
and (vi) at most once per request identifier under the effect-consumption contract of the E1 model.

**Status, corrected 23 October 2026.** A proof obligation, not a proved theorem.
Clauses (i) to (iv) have the stated evidence-language arguments. Conditional
local subcases [C(v)-L and C(vi)-L](LOCAL_COMPOSITION.md) cover exact stable
payment/dispatch requests and an exclusively mediated, correctly initialized
single SQLite effect store under its transaction/recovery contract. General
(v)/(vi), machine-checked PEP refinement and independent human G1 remain open.
`THEOREM_R.md` section 10 carries the current distinction.

**Implementation correction, 19 October 2026.** The earlier implementation did not
establish clause (iv) for the typed value language: Python equality admitted a signed
Boolean `True` as integer `1`, including through derivation nodes. PACT and the local-taint
baseline now compare canonical typed bytes for derivations; all evidence-bearing arms use
typed equality at the concrete-argument boundary. Signed-provenance intentionally
does not recompute derivations. Regression cases
reject bool/int, nested container, Enum/string and set/frozenset substitutions while
preserving exact-value benign cases. The unconditional target-coordinate corollary also
now explicitly requires target-scope membership. These are correctness repairs, not a
new paper contribution or independent closure of G1 or C(v)/C(vi).

**Why it is recorded here.** The manuscript connected Theorem R's leaf-level bound to a claim about
unauthorized durable effects without writing the connecting argument down. The scope-substitution
witness of 2026-09-05 showed the gap was real: a leaf can satisfy Theorem R in full and be used for
an argument its issuer was never entitled to speak about. Stating C is what makes the remaining
distance visible rather than assumed.

**Local correction, 23 October 2026.** C(v)-L relies on common stable field
projections and the new concrete action/resource check, not a digest comparison
between grant and evidence verifiers. Target A in a grant could previously
accompany target B in an exact request and local row. C(vi)-L maps actual commits
to paired durable rows and admitted invocations; responses are separate events.
A commit can outlive a lost or unknown response. The effect-table UNIQUE
constraint supplies cross-root effect-count uniqueness; the nullifier supplies
keyed receipt lookup; atomic pairing supplies receipt recoverability. M05 and
M07 are distinct failure witnesses for those properties.

The following paragraphs retain the **pre-23 October rationale**. Their digest
explanation and local unavailable/unknown equivalence are superseded above.

**Historical open (v) rationale.** Attenuation is tested and widening is refused, but no lemma connects grant admission
to argument evidence. It holds today because `action_digest` covers both checks and one request
object reaches both, which is an implementation fact rather than an argument. An implementation
that recomputed the digest between the two checks would break C while passing every current test.

**Historical open (vi) rationale.** At-most-once holds in the TLA+ model, the executable replay model, and under a real
SIGKILL. All three are statements about the store. None links a PEP decision to a model
transition, so there is no claim of the form "every AUTHORIZED corresponds to exactly one Apply".
That refinement is G2 work, because the case that makes it interesting is the remote boundary where
unavailable and unknown stop coinciding.
