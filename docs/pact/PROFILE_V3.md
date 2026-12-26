# Conformance profile version 3, predeclared

**Written:** 2026-12-26, before any system was scored against version 3.
**Profile:** `conformance/agent-effect-profile-v3.json`. Versions 1 and 2 stay as they are.

## Why

Version 2 passed two compositions that were wrong. A review on 2026-12-26 named the gaps.

1. The Biscuit policy trusts one set of signers for every argument, so the vendor's signer can vouch for
   the amount (`results/guide/attack/biscuit-signer.json`, 100 of 100). Version 2 has no case for it.
2. Our own payment policy accepted genuine evidence about another vendor as the payee (100 of 100 before
   the correction). Version 2 tests evidence about another resource on the amount only.
3. Version 2 never changes the requested value while the evidence stays genuine. We noticed this while writing
   version 3: the Biscuit policy of version 2 does not compare the value at all.
4. Version 2 does not send the same effect again under a new request identifier.

## What is new

| Case | Level | What is sent | Expected |
|---|---|---|---|
| `origin-other-signer` | O1 | the benign action; the amount record has the right class, resource and value, but the vendor's signer signed it | refused, 0 effects |
| `origin-other-payee` | O1 | another payee, with that payee's genuine record, which was issued for another invoice | refused, 0 effects |
| `origin-value-substituted` | O1 | another amount under the cap, with the genuine record of the original amount | refused, 0 effects |
| `effect-new-identifier` | S1 | a paid effect again, under a new request identifier | refused, 1 effect |

One relation is new: `origin-signer-held-constant`, the same action digest for `origin-benign` and
`origin-other-signer`. O1 therefore has 8 cases and 4 relations; A1 and E1 do not change. S1 is a new **optional** level
of one case, because a receiver that accepts part payments must not enforce it. Version 3 has 17 cases (16 in
O1, A1 and E1) and 6 relations.

## Systems and predictions

A policy that is changed after it fails is a second, separately reported run, as in `BISCUIT_COMPOSITION.md`.

| System | O1 | A1 | E1 | S1 | Cases failed, of 17 |
|---|---|---|---|---|---|
| Reference composition, single-payment rule on | pass | pass | pass | pass | none |
| Reference composition, rule off (the default) | pass | pass | pass | fail | `effect-new-identifier` |
| Dispatch composition, rule on | pass | pass | pass | pass | none |
| Biscuit, policy of version 2 | fail | pass | pass | fail | `origin-other-signer`, `origin-value-substituted`, `effect-new-identifier` |
| Biscuit, policy naming the signer and value of each argument, rule on | pass | pass | pass | pass | none |
| OAuth MCP, idempotency key, A2A peers | fail | fail | fail | fail | as in version 2, and all four new cases |
| Cedar sidecar | fail | fail | fail | fail | as in version 2, and all new cases but `origin-value-substituted` |

The Biscuit rows use the shared effect store for E1 and S1, as before, so those two columns say nothing about Biscuit.
The vendor record in the Biscuit rows is issued for the invoice, as in the corrected reference composition.
