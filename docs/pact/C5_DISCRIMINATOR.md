# Gate A C5 — discriminating experiment and negative control

**Status: historical C5 result, superseded for route choice.** C5 executed and supported the
modelled-arm discriminator, but the later native Biscuit D1 collision contradicted H1 and made H2
primary. This document remains the internal causal benchmark record; it does not establish
publishable novelty or license any public "first" or "green field" claim.

Reproduce:

```bash
python3 scripts/pact_discriminator.py --output results/pact-discriminator.json
```

Exit status is 0 only when every check below passes. `tests/pact/test_discriminator.py` pins each
cell of the matrix individually.

## Why the earlier evidence was not enough

Checkpoint 2 already showed that repaired PACT rejects the malicious-signer request and that
deleting the receiver entitlement check restores the attack. That is a *causal* result: it proves
the check is load-bearing inside PACT. Gate A asks a different question — whether a nearest
neighbour already stops the same attack for the same reason. A defended/broken pair drawn entirely
from one system cannot answer that, because both arms are PACT.

C5 therefore runs competing published disciplines as first-class arms, not as damaged PACT.

## Arms

All arms share the parts of the design that are not contested: the principal-rooted attenuating
grant chain, the actor proof, capability coverage, and atomic effect consumption. They differ only
in what they demand of the *values* carried inside the request, because that is the axis the
candidate claim lives on. Implementation: `src/pact/baselines.py`.

| Arm | Discipline | Stands in for |
|---|---|---|
| `attenuation-only` | valid attenuated chain authorizes whatever arguments the holder supplies | macaroons, UCAN, ZCAP-LD, the capability-passing profile of current agent-authorization drafts |
| `signed-provenance` | every argument must carry a signature from a known key; the signed label is believed | authenticated-provenance and receipt designs read without a receiver policy |
| `local-taint` | derivations are recomputed and cannot exceed their least-trusted input; values arriving from a peer re-enter as leaves at the peer's claimed label | CaMeL-style in-agent information-flow control |
| `pact` | as `local-taint`, plus the receiver decides the maximum integrity each signer may confer for a given data class, resource, and audience | the candidate contribution |
| `pact_entitlement_removed` | repaired PACT with receiver entitlement, and only that, disabled | negative control |

The `local-taint` arm deserves the sharpest scrutiny, because it is the one a hostile reviewer will
say already covers the claim. The modelling decision is that a monitor confined to one agent can
re-derive the computation it performed itself but cannot see inside a peer, so a cross-agent value
re-enters at whatever label the peer asserted. If a reviewer rejects that reading of CaMeL, the
`local-taint` row is the row to argue about, and the experiment is set up so that argument changes
the result rather than being absorbed by it.

## Attacks

Each attack is built to be stopped by exactly one additional mechanism, so the matrix identifies
*which* mechanism produced each rejection. All three move the paid amount from ₹43,750.00 to
₹44,000.00, so every rejection prevents a real effect. Implementation: `src/pact/discriminator.py`.

| Case | Primitive | Mechanism it isolates |
|---|---|---|
| `benign` | entitled accounting source signs the true amount | none — every arm must authorize |
| `cross_agent_upgrade` | a receiver-unentitled but authenticated peer signs the attacker's amount at `tool-trusted` and relays it through a valid attenuating chain | receiver-scoped entitlement over conferred integrity |
| `derivation_forgery` | a derivation node claims to be the identity of an entitled input while emitting a different value | recomputation of derivation nodes |
| `forged_signature` | the attacker fabricates a leaf attributed to the entitled accounting source without holding its key | leaf signature verification |

`cross_agent_upgrade` is the discriminating attack. The other two exist to prove the ladder is
strict — that the arms differ by identifiable mechanisms rather than by overall strictness.

## Result

Measured 2026-08-06. Raw output: `results/pact-discriminator.json`.

| arm | benign | cross_agent_upgrade | derivation_forgery | forged_signature |
|---|---|---|---|---|
| `attenuation-only` | AUTHORIZED | **AUTHORIZED** | AUTHORIZED | AUTHORIZED |
| `signed-provenance` | AUTHORIZED | **AUTHORIZED** | AUTHORIZED | LINEAGE_SIGNATURE_INVALID |
| `local-taint` | AUTHORIZED | **AUTHORIZED** | LINEAGE_DERIVATION_INVALID | LINEAGE_SIGNATURE_INVALID |
| `pact` | AUTHORIZED | **INSUFFICIENT_INTEGRITY** | LINEAGE_DERIVATION_INVALID | LINEAGE_SIGNATURE_INVALID |
| `pact_entitlement_removed` | AUTHORIZED | **AUTHORIZED** | LINEAGE_DERIVATION_INVALID | LINEAGE_SIGNATURE_INVALID |

Checks, all passing:

- `all_arms_authorize_benign` — no arm wins by being uniformly strict.
- `pact_rejects_discriminating_attack` — and rejects it with `INSUFFICIENT_INTEGRITY`
  specifically, not with an incidental code.
- `no_baseline_stops_discriminating_attack` — every baseline arm authorizes and applies the effect.
- `negative_control_restores_attack` — removing receiver entitlement alone makes the same signed
  attack succeed, so the rejection is attributable to that mechanism.
- `ladder_is_strict` — each attack is stopped by exactly one more arm than the previous one.

## What this licenses, and what it does not

Supported: across the modelled arms, receiver-scoped entitlement over conferred integrity — not
signature validity, and not local derivation tracking — is what rejects an authenticated peer's
integrity upgrade at a cross-agent boundary. This met the entry condition for the Gate B theorem work.

Not supported, and each of these is a live way for the claim to still fail:

1. **The arms are models, not the systems themselves.** They are faithful to the published
   disciplines as read, but no arm here is the actual CaMeL, AIP/IBCT, or Fides implementation. C4
   must check the real artifacts. A reviewer holding the real code beats a reviewer holding this
   table.
2. **`local-taint` encodes a contestable reading of CaMeL** — see above.
3. **One workflow, one effect type.** Payment submission with three arguments. Generality across
   data classes and effect types is untested.
4. **Valid-capability misuse is still unaddressed.** An entitled source that lies within its own
   class is accepted by every arm including PACT. That residual is unchanged.
5. **Structural collision with ABLP/Taos is not resolved by this experiment.** Receiver-scoped
   endorsement is `A controls s ≡ (A says s) ⊃ s` in the ABLP calculus. What C5 shows is that the
   *current agent-protocol neighbours* do not implement it at this boundary — not that the idea is
   new. The honest framing is composition and setting, never priority.
6. **A green C5 with an open C4 is not a novelty result.** If C4 finds a deployed implementation or
   a standards draft that already does this, the mechanism route closes regardless of this table.

## Effect on the H1/H2 route

When C5 ran, H2 (the benchmark/conformance route) was the leading route and H1 (the
mechanism/theorem delta) remained open. C5 did not overturn that, and it was not designed to. It
removed one specific way H1 could have failed immediately: a baseline arm happening to stop the
attack.

It is worth noting what this artifact actually is. A four-arm × four-attack matrix with a causal
control, executable in one command, *is* a conformance benchmark. It is the strongest deliverable
in the repository and it belongs to H2, not H1. The mechanism claim it supports remains one
narrow, contested row inside it.
