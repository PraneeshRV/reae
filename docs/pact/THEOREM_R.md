# Theorem R — receiver-scoped integrity soundness

**Dated composition correction, 23 October 2026.** Theorem R's evidence-language
result is unchanged. [C(v)-L and C(vi)-L](LOCAL_COMPOSITION.md) add a hand source
argument for stable exact payment/dispatch requests and a correctly initialized,
exclusively mediated local SQLite store. Concrete target consistency and unknown
store outcomes are explicit. General C(v)/C(vi), checked PEP refinement and
independent human G1 remain open. The 23 October evidence record kept pre-repair
counterexamples, repaired-source checks and historical results separate.

This closes the obligation the proof ledger records under P2 as *"the full Theorem R cryptographic
game/reduction and general data-class algebra remain open"*. The reduction below is complete for
the v0 evidence language. The general data-class algebra is **still open** and is isolated as
Axiom O so that closing it later does not disturb the rest of the argument.

The headline result is smaller and sharper than the informal statement it replaces, and the
difference matters for the paper:

> **The cross-agent integrity upgrade is defeated unconditionally — no cryptographic assumption is
> used.** Signature unforgeability is needed only for leaf authenticity, which is a property the
> baseline arms in `docs/pact/C5_DISCRIMINATOR.md` also have. The mechanism that separates PACT
> from those baselines rests on a lattice argument, not on Ed25519.

To be exact about the scope, because the sentence above is easy to over-read: it is the *tier bound*
that is unconditional. The deployed path is not assumption-free — an accepted tree still needs leaf
authenticity (Lemma R2, EUF-CMA) and value binding (Lemma R5, collision resistance). What Lemma R1
buys is that no amount of signing, delegation or chain-building lets an unentitled peer reach a tier
the receiver never granted it, and that part holds against an unbounded adversary.

That should be stated plainly rather than buried. A claim that needs *fewer* assumptions than
expected is stronger, and hiding it inside a cryptographic game would misrepresent where the work
is being done.

## 1. Syntax

Fix a receiver `R` with expected audience `a`.

Integrity tiers form the total order `T = {UNTRUSTED < TOOL_TRUSTED < PRINCIPAL}` (`types.py`).
Any bounded lattice with a greatest lower bound suffices; totality is not used.

Key identifiers `ID` partition into honest `H` and corrupted `C`, with `|H| = n`. `PK : ID → 𝒦`
maps identifiers to public keys and is fixed before the game. The adversary holds every secret key
in `C`.

The receiver's entitlement registry is a total function

    E : ID × Class × Resource × Audience → T

with `E(·) = UNTRUSTED` wherever no entry matches (`EntitlementRegistry.maximum_tier` returns
`max(tiers, default=UNTRUSTED)`). `E` is receiver-local: it is the receiver's opinion, never the
signer's.

An **evidence tree** `T` is either

- a **leaf** `ℓ = (v, τ_c, k, c, r, u, σ)` — value, claimed tier, signer id, data class, resource,
  audience, signature; or
- a **node** `(v, op, {name_i ↦ T_i})` with `op ∈ Ops = {record, identity}` and at least one child.

Write `leaves(T)` for the leaves of `T`.

Encoding is `canonical_bytes(dom, p) = len₂(dom) ‖ dom ‖ J_t(p)` where `J_t` is the deterministic,
type-tagged JSON tree encoding of `encoding.py` and `len₂` is a two-byte big-endian length.
`J_t` tags null, string, Boolean, integer, list, tuple, set, frozen set, map, and Enum values;
map keys are sorted and set members are sorted by their canonical tagged encodings. Enum semantics
include the fully qualified type identifier as well as the encoded member value. Floats,
non-string map keys, and unlisted Python objects are outside the supported value language and are
rejected before signing.
Leaf signatures are over `canonical_bytes(SOURCE_DOMAIN, payload(ℓ))` where

    payload(ℓ) = (value_digest(v), τ_c, k, c, r, u)

Note `payload` binds a *digest* of the value together with the claimed tier, the signer's own
identifier, and the receiver's class/resource/audience coordinates. Every field the registry is
indexed by is inside the signature. This is what makes Lemma R1 available.

The digest is where the second assumption enters, and it is easy to miss because `G^amp` does not
score it as a win. Write `H` for the hash used by `value_digest`.

> **Lemma R5 (value binding).** If `Acc_R(ℓ) ≠ ⊥` and `payload(ℓ) ∈ Q_{k_ℓ}` — that is, the honest
> signer really did sign this payload — then the value the receiver accepts is the value that
> signer endorsed, unless `A` exhibits a collision in `H`.

*Proof.* The payload fixes `value_digest(v) = H(canonical_bytes(VALUE_DOMAIN, {"value": v}))`.
Two accepted values `v ≠ v′` sharing a payload give `H`-inputs that differ, by Lemma R4's
injectivity of `canonical_bytes` on the supported value language, but hash to the same digest.
An adversary that produces such a leaf therefore yields a collision in `H` directly. ∎

`H` is SHA-256 in the v0 implementation. This is the only place a collision-resistance assumption
is used, and it does not touch Lemma R1: a substituted value still sits at the same
class/resource/audience coordinates, so the tier bound is unaffected. What it affects is *which*
value the receiver believes an entitled signer endorsed.

## 2. The verifier

`Acc_R(T)` is the accepted-tier function implemented by `verify_evidence` (`lineage.py`):

    Acc_R(ℓ) = ⊥                                  if Verify(PK[k], σ, canonical_bytes(SOURCE_DOMAIN, payload(ℓ))) fails
             = ⊥                                  if u ≠ a
             = min(τ_c, E(k, c, r, a))            otherwise

    Acc_R(node) = ⊥                               if some child is ⊥
                = ⊥                               if op ∉ Ops
                = ⊥                               if v ≠ f_op(child values)
                = ⋀_i Acc_R(T_i)                  otherwise

where `f_record` collects its inputs into a map and `f_identity` is the identity on a single input.
`⊥` denotes rejection. The PEP additionally requires `Acc_R(T) ≥ required_integrity` from the
capability, and that the tree's value equals the concrete request argument
(`_verify_argument_evidence`, `pep.py`).

Three structural facts, each read directly off the definition:

- **(V1)** A leaf's accepted tier is capped by `E` at the receiver's own coordinates.
- **(V2)** A node's accepted tier is the meet of its children's. No node raises a tier.
- **(V3)** A node's value is recomputed, never asserted.

Equality here is equality of the supported typed canonical encodings, not Python's
coercive `==`. The implementation uses `values_equal` at derivation and request-argument
boundaries. Thus a signed Boolean `True` cannot become integer `1`, including inside
containers. Comparing canonical bytes directly adds no hash-collision assumption to R3.
This implementation correspondence was repaired on 19 October 2026; earlier source
snapshots used Python equality and did not establish exact typed-value binding.

## 3. Lemma R1 — registry domination (unconditional)

> **Lemma R1.** If `Acc_R(T) ≥ τ` then for every `ℓ ∈ leaves(T)`, `E(k_ℓ, c_ℓ, r_ℓ, a) ≥ τ`.

*Proof.* Induction on the structure of `T`.

*Leaf.* `Acc_R(ℓ) = min(τ_c, E(k, c, r, a)) ≥ τ` forces `E(k, c, r, a) ≥ τ` directly.

*Node.* `Acc_R(node) = ⋀_i Acc_R(T_i) ≥ τ`, so `Acc_R(T_i) ≥ τ` for every child. Apply the
induction hypothesis to each child; `leaves(node) = ⋃_i leaves(T_i)`. ∎

> **Corollary R1.1 (scope-conditioned cross-agent non-amplification).** If
> `Acc_R(T) ≥ τ` and `(c,r) ∈ S(T)`, then some leaf `ℓ` has
> `(c_ℓ,r_ℓ) = (c,r)` and `E(k_ℓ,c,r,a) ≥ τ`. Consequently, if every corrupted key
> has `E(k,c,r,a) < τ`, that leaf is attributed to an uncorrupted key. The registry
> and key-attribution bound is unconditional; genuine honest signing still requires R2.

*Proof.* R6 supplies a leaf at the required coordinates; R1 bounds that leaf's
receiver entitlement. The corrupted-key premise excludes attribution to a corrupted key.
Without `(c,r) ∈ S(T)`, an accepted tree can concern an entirely different resource.
The scope premise corrects the broader corollary wording used before 19 October 2026.

Corollary R1.1 is the formal content of the `cross_agent_upgrade` row of the C5 matrix. The
malicious peer is authenticated, holds a valid key, and sits inside a valid attenuating chain — and
none of that appears in the argument. The peer loses because the receiver never wrote it into `E`,
and no amount of signing changes a function the peer does not control. No hardness assumption
is invoked, which is why the `pact_entitlement_removed` control flips the outcome while every
cryptographic check in the system stays intact.

## 4. Lemma R2 — leaf authenticity (reduction to EUF-CMA)

Corollary R1.1 says an accepted tree must contain a leaf attributed to an entitled key. It does not
yet say the attributed key actually signed it. That gap is exactly signature unforgeability.

**Game `G^amp`.** The challenger generates keys for all of `ID`, publishes `PK` and `E`, and hands
the adversary `A` every secret key in `C`. `A` gets a signing oracle `O_k` for each `k ∈ H`,
restricted to the `SOURCE_DOMAIN` encoding; let `Q_k` be the set of payloads queried to `O_k`.
`A` outputs an evidence tree `T`. `A` wins if `Acc_R(T) ≠ ⊥` and some `ℓ ∈ leaves(T)` has
`k_ℓ ∈ H` and `payload(ℓ) ∉ Q_{k_ℓ}`.

> **Lemma R2.** For every adversary `A` against `G^amp` running in time `t` there is an adversary
> `B` against EUF-CMA of `Σ` running in time `t + O(|T|)` with
>
>     Adv^amp(A) ≤ n · Adv^{euf}_Σ(B).

*Proof.* `B` receives an EUF-CMA challenge key `pk*`. It samples `i ←$ [n]`, assigns `pk*` to the
`i`-th honest identifier `k_i`, and generates all other key pairs itself. `B` answers `O_{k_j}` for
`j ≠ i` with its own secret keys and `O_{k_i}` with its EUF-CMA signing oracle, recording queries.
`A`'s view is identical to the real game, since `pk*` is distributed as a fresh public key and `i`
is independent of `A`'s view.

Suppose `A` wins. `B` runs `Acc_R` on the returned tree and collects the leaves with honest signers
and unqueried payloads; the win condition guarantees at least one. `B` picks one, say `ℓ*`. Because
`Acc_R(T) ≠ ⊥`, every leaf signature verified, so
`Verify(PK[k_{ℓ*}], σ_{ℓ*}, canonical_bytes(SOURCE_DOMAIN, payload(ℓ*))) = 1`. If `k_{ℓ*} = k_i`,
`B` outputs `(canonical_bytes(SOURCE_DOMAIN, payload(ℓ*)), σ_{ℓ*})`. That message was never sent to
`B`'s signing oracle — `payload(ℓ*) ∉ Q_{k_i}` and the tagged encoding is injective on supported payloads (Lemma R4
below) — so it is a valid EUF-CMA forgery. The event `k_{ℓ*} = k_i` occurs with probability at
least `1/n` by independence of `i`. ∎

The `1/n` loss is the standard multi-key guessing loss and can be removed by a random
self-reducibility argument for Ed25519, or avoided altogether by stating the theorem in the
multi-user EUF-CMA model. Neither changes the structure; the loose bound is kept because it is the
one that needs no additional assumption about the signature scheme.

## 5. Lemma R3 — derivation soundness (unconditional)

> **Lemma R3.** If `Acc_R(T) ≠ ⊥` then for every node `(v, op, {T_i})` in `T`,
> `v = f_op(value(T_1), …, value(T_m))`.

*Proof.* Immediate from (V3): the verifier recomputes `f_op` over the children's already-verified
values and rejects on inequality (`verify_evidence`, `lineage.py`). ∎

This is the `derivation_forgery` row of the C5 matrix, and it is the property the `local-taint`
baseline also has. It is not part of the contested delta.

## 6. Lemma R4 — domain separation

> **Lemma R4.** The message sets of the four signing domains — `SOURCE_DOMAIN`, `GRANT_DOMAIN`,
> `REQUEST_DOMAIN`, `MODEL_DOMAIN` — are pairwise disjoint, and `canonical_bytes(dom, ·)` is
> injective for fixed `dom` over the supported semantic value language.

*Proof.* `canonical_bytes` emits `len₂(dom) ‖ dom ‖ J_t(p)`. Reading two bytes yields `|dom|`, and
the next `|dom|` bytes yield `dom` exactly, so the domain is recoverable from the encoding and
distinct domains produce disjoint images. The four domain strings are pairwise distinct ASCII
literals. For fixed `dom`, every supported semantic type has a distinct outer tag; recursively
encoded children preserve order for lists/tuples, canonical order for sets, and sorted exact-string
keys for maps. Integers use decimal strings, Enum values also bind their type identifier, separators
are fixed, and `ensure_ascii` fixes escaping. Therefore decoding the tagged tree recovers one
supported semantic value. In particular, tuple/list, set/list, Enum/raw-value, Boolean/integer,
and integer/string aliases cannot share a signing message. ∎

Without R4 a grant signature could be replayed as source evidence. It is stated separately because
it is the obligation most often skipped, and because it is a property of the *encoding*, so it must
be re-proved for any real serialization that replaces the prototype JSON. The docstring in
`encoding.py` is right to refuse to present that JSON as a finished cross-language canonicalization.

## 6a. Lemma R6: scope preservation (unconditional)

Theorem R bounds the *tier* an evidence tree may reach. It says nothing about which argument the
tree belongs to, and until 2026-09-05 nothing else did either. An external review supplied the
witness: a leaf that satisfies Theorem R in full, signed by a genuinely entitled key at the correct
tier, accepted as evidence for an argument its issuer was never entitled to speak about.

Write `scope(ℓ) = (c_ℓ, r_ℓ)` for the coordinates a leaf was issued under, and lift it to trees:

> **Lemma R6 (scope preservation).** Define `S(T)` by `S(ℓ) = {(c_ℓ, r_ℓ)}` for a leaf, and
> `S((v, op, {T_i})) = ⋃_i S(T_i)` for a derivation node. If `Acc_R(T) ≠ ⊥` then `S(T)` is exactly
> the set of coordinates of `leaves(T)`, and for every `(c, r) ∈ S(T)` there is a leaf `ℓ ∈
> leaves(T)` with `c_ℓ = c` and `r_ℓ = r`.

*Proof.* Immediate by structural induction: the leaf case is the definition, and the node case is
the union over children, which the verifier computes on the same recursion that computes the tier
meet. Both `record` and `identity` are covered because neither introduces a coordinate that no
child carries. ∎

R6 is unconditional and, on its own, useless. It becomes a security statement only when a receiver
compares `S(T)` against a requirement it holds for the specific argument `T` is offered for. That
comparison is the enforcement-point clause:

> **Scope clause (implementation).** For a request with security arguments `args`, the receiver
> holds `Req: args → (class, resource)` and admits argument `n` only if `Req(n) ∈ S(T_n)`. The
> clause is *total*: if `dom(Req) ≠ args` the request is refused as `PROVENANCE_POLICY_INCOMPLETE`
> rather than applied to the arguments `Req` happens to name.

Totality is not decoration. A policy permitted to omit an argument would silently return that
argument to the pre-fix behaviour, so an incomplete policy has to fail closed. Both halves are
executable: `tests/pact/test_theorem_r.py` checks preservation through nested `identity` at random
depth and the union through `record`, and checks the clause over every proper subset of the payment
arguments.

**What R6 does not give.** It is sound for `Ops = {record, identity}` precisely because neither
operator can produce a value that depends on some but not all of its inputs' coordinates. A
`record` node's union is safe only in combination with the verifier's value-equality check, which
forces the argument's expected value to be the whole dict, so no single input's scope can be
borrowed. **A projection operator, selecting one field of a `record`, would reopen exactly this
defect**: its output would carry the union while depending on one member. Projection therefore
needs its own scope rule before it can be admitted, and this is a second reason, alongside Axiom
O's tier-monotonicity, that the operator set is not freely extensible.

## 7. Theorem R

> **Theorem R (receiver-scoped integrity soundness).** Let `A` run in time `t` against `G^amp`.
> If `Acc_R(T) ≥ τ` for `A`'s output `T`, then except with probability at most
> `n · Adv^{euf}_Σ(B) + Adv^{coll}_H(B′)` for `B` and `B′` running in time `t + O(|T|)`, every leaf
> `ℓ ∈ leaves(T)` satisfies both
>
> 1. `E(k_ℓ, c_ℓ, r_ℓ, a) ≥ τ` — the receiver itself authorized that signer to confer tier `τ` for
>    those exact coordinates; and
> 2. `k_ℓ ∈ C`, or `payload(ℓ) ∈ Q_{k_ℓ}` — the leaf was signed by a key the adversary holds, or
>    genuinely produced by its honest signer;
>
> and every derivation node in `T` carries the true `f_op` image of its children.

*Proof.* Part 1 is Lemma R1, which is unconditional. Part 2 is the complement of the `G^amp` win
condition, bounded by Lemma R2. The node claim is Lemma R3. Lemma R4 ensures signatures from the
grant, request, and model-evidence domains cannot be repurposed as the leaf signatures Part 2
quantifies over. Lemma R5 covers the value-binding event. Union-bound over the two
probabilistic events — leaf forgery and digest collision — gives the stated bound. ∎

### Axiom O — the open generalization

Theorem R is proved for `Ops = {record, identity}`. The general form requires:

> **Axiom O.** Every operator `f ∈ Ops` is (i) *value-determined* — `f`'s output is a function of
> its inputs alone, computable by the verifier — and (ii) *tier-monotone* — the accepted tier of
> `f`'s output is at most the meet of its inputs' accepted tiers.

`record` and `identity` satisfy Axiom O by inspection. Lemmas R1 and R3 go through verbatim for any
`Ops` satisfying it. **What is open is not the proof but the design question of which operators a
real system needs and whether useful ones violate (ii).** Declassification, aggregation, and
redaction are the obvious candidates that do, and a declassifier is precisely an operator that
raises integrity — the thing Lemma R1 exists to forbid. Any operator set containing one needs a
separate authorization story, and that story is the general data-class algebra the ledger records
as open. This is the honest boundary: the algebra is not a gap in the reduction, it is unfinished
design.

## 8. What Theorem R does not say

Each item below is a way the claim can still be wrong or useless, not a caveat for form's sake.

1. **Nothing about truth.** A corrupted key with `E(k, c, r, a) ≥ τ` may sign whatever it likes
   within those coordinates, and Theorem R accepts it. This is the entitled-compromised-source
   residual already recorded in P2. The theorem confines *scope of trust*; it never establishes
   that an accepted value is correct.
2. **The theorem still assumes the accepted registry is intact.** The v0 implementation now admits
   `E` to the PEP only through a signed, immutable complete snapshot whose authority, active
   version, and exact signed digest are pinned in receiver-held state; replacing a PEP's activated
   version can revoke entries, while tampering, an untrusted issuer, expiry, and rollback fail
   closed. This is an implementation witness outside the theorem, not trust elimination. The
   policy-authority key, policy correctness, receiver activation state, durable distribution,
   key-compromise recovery, and cross-receiver agreement remain in the TCB. A legitimate authority
   can still sign a bad `E`. A running PEP retains its activated snapshot until configuration
   replacement or signed expiry; expiry is checked again before every effect.
3. **`a` is assumed correct.** The receiver must know its own audience identifier. Audience
   confusion at deployment reduces the scope check to nothing.
4. **No liveness or availability claim.** A receiver with an over-tight `E` rejects legitimate
   traffic. Theorem R says nothing about false rejections, and usability is the failure mode that
   killed the distributed-MAC lineage.
5. **Value binding is only as good as the hash.** The signature covers `value_digest(v)`, not
   `v`. Lemma R5 reduces value substitution to a collision in `H`, which is why the theorem's bound
   carries an `Adv^{coll}_H` term. If `H` is ever replaced, that term must be re-argued, and a
   truncated digest would weaken it quadratically in the truncation.
6. **Prototype encoding.** R4 holds for the tagged encoding in `encoding.py`. It is deliberately
   Python-oriented; a standardized wire format must define the same type semantics and re-prove
   injectivity. Regression tests preserve ordinary payment integer/string behavior and make the
   tuple/list, set/list, and Enum/raw-value substitutions fail signature verification.
7. **Theorem R does not say that an authenticated, registry-capped leaf is evidence for the
   argument it is presented for.** This is the correction of 2026-09-05. The wording of §7 invited
   the reading that a leaf passing Theorem R is fit for the use it is put to; it is not, and the
   scope-substitution witness is the counterexample. Lemma R6 plus the enforcement point's scope
   clause closes the gap for source leaves and the two derivation operators. A projection operator
   would reopen it.
8. **Not a priority claim.** Receiver-scoped endorsement is `A controls s ≡ (A says s) ⊃ s` in the
   ABLP calculus (Abadi–Burrows–Lampson–Plotkin, TOPLAS 1993), and Taos (TOCS 1994) shipped a
   distributed reference monitor over an authentication logic. Theorem R is that idea instantiated
   for a per-value integrity lattice at an agent-protocol boundary and composed with public-key
   attenuation and effect-bound consumption. **Read ABLP and Taos before writing any novelty
   sentence.** Presenting Lemma R1 as new would be caught immediately by a reviewer who knows the
   lineage; presenting it as a known principle correctly re-composed will not be.

## 9. Ledger effect

| Obligation | Before | After |
|---|---|---|
| Theorem R cryptographic game and reduction | open | **closed** (§4, §7) |
| Registry-domination argument | proof sketch inside P2 | **closed and strengthened to unconditional** (§3) |
| Domain separation | implicit | **closed** (§6) |
| General data-class algebra | open | **open**, isolated as Axiom O (§7) |
| Assumption P (registry integrity) | open | **bounded implementation witness**; theorem assumption narrowed, not eliminated (§8.2) |
| Value binding under the payload digest | implicit | **closed** as Lemma R5, and the bound now carries its term (§1, §7) |
| Valid-capability misuse | open | open, unchanged (§8.1) |
| Scope preservation through derivation | not stated | **closed** as Lemma R6, unconditional (§6a) |
| Evidence fits the argument it backs | implicitly assumed by §7's wording | **stated** as obligation C, (i) to (iv) discharged, (v) and (vi) open (§10) |

## 10. Composition obligation C

Theorem R is a statement about leaves. The manuscript connected it to a claim about unauthorized
durable effects, and that connection was never written down. It needs additional arguments about
grants, argument semantics, and execution traces, and the scope-substitution witness of 2026-09-05
is the proof that the gap was real rather than pedantic: a leaf passed its theorem while being used
for the wrong thing.

The obligation is stated here so that what is proved and what is assumed can be told apart.

> **Obligation C (composition).** Every committed effect uses, for each security-relevant argument,
> evidence that (i) verifies under Lemma R2, (ii) is capped by the receiver registry under Lemma R1
> at the evidence's own coordinates, (iii) carries, by Lemma R6, a scope set containing the receiver's
> required pair for that argument, (iv) binds the argument's value under Lemma R3, and is applied
> (v) under a grant chain admitting the action, resource, audience and bound under Lemma R4 and the
> attenuation order, and (vi) at most once per request identifier under the effect-consumption
> contract of the E1 model.

**C is a proof obligation, not a proved theorem.** The 23 October 2026 correction
adds conditional local subcases for (v) and (vi), not a general discharge. The
table distinguishes the evidence-language lemmas from those local arguments.

| Clause | Discharged by | Status |
|---|---|---|
| (i) leaf authenticity | Lemma R2, reduction to EUF-CMA (§4) | proved, under the stated assumption |
| (ii) registry cap at the leaf's own coordinates | Lemma R1, unconditional (§3) | proved |
| (iii) scope set contains the receiver's required pair | Lemma R6 (§6a) plus the enforcement point's total scope clause; `test_provenance_scope.py`, mutant M14 | proved for `Ops = {record, identity}` |
| (iv) value binding to the argument | Lemma R3 (§5) and Lemma R5 (§1); `test_evidence_binding_a_different_value_than_the_request_is_refused`, mutant M12 | proved |
| (v) applied under an admitting, attenuated grant chain | [C(v)-L](LOCAL_COMPOSITION.md), conditional concrete request/source argument | **open in general**; local subcase under explicit premises |
| (vi) applied at most once per request identifier | [C(vi)-L](LOCAL_COMPOSITION.md), conditional local durable-state induction | **open in general**; no checked PEP refinement |

**Current local result, 23 October 2026.** C(v)-L substitutes the concrete
payload, argument, bound and target-validation definitions into the PEP sequence.
Grant/evidence checks read stable request projections; they do not compare a
shared digest. Recomputing the digest from unchanged fields is harmless.
`validate_target()` binds fixed adapter action and canonical resource to the
recorded invoice/campaign; without it, exact stable target substitution was accepted.
C(vi)-L pairs each new durable row with its admitted invocation and completion
record. A delivered `AUTHORIZED` follows a new commit; a commit need not deliver
`AUTHORIZED`. Failed BEGIN applies no new effect for that attempt; other store
operational errors have unknown outcomes. Stability, trusted schema, complete
mediation and local SQLite transaction/recovery remain assumptions.

The paragraphs below preserve the **pre-23 October rationale**. Their digest
explanation and local unavailable/unknown equivalence are superseded above;
their conclusion that general C(v)/C(vi) remain open still stands.

**Historical rationale for (v).** Attenuation is tested, and the widening case is refused
(`test_widening_child_is_rejected_even_when_signature_is_valid`, mutants M01 and M02). What is
missing is a lemma connecting *grant admission* to *argument evidence*. The enforcement point
checks both, in sequence, in one function; nothing states that the action a chain admits is the
action the evidence describes. Today that holds because `action_digest` covers both and the same
request object is passed to both checks, which is an implementation fact rather than an argument.
An implementation that recomputed the digest between the two checks would break C while passing
every current test.

**Historical rationale for (vi).** The at-most-once property holds in the TLA+ model, in the executable replay
model, and under a SIGKILL between the two writes. All three are about the store. None of them is
a trace argument linking a PEP decision to a model state, so there is no statement of the form
"every `AUTHORIZED` corresponds to exactly one `Apply` transition". The refinement map in
`G1_REVIEW.md` §2 is the closest thing and it is a map between the models, not from the decision.

Closing (v) needs a lemma over the enforcement point's own sequence. Closing (vi) needs a
refinement from decisions to model transitions, which is G2 work because the interesting case is
the remote boundary where unavailable and unknown separate.
