# A complete native Biscuit composition, predeclared

**Written:** 2026-09-05, before any run of the composition described here.
**Library:** `biscuit-python==0.4.0` under Python 3.11 in `.venv-biscuit`.
**Scored against:** `conformance/agent-effect-profile-v2.json`, all thirteen cases.

## Why this exists

The external review of 2026-09-05 made the point that the literature comparison was set up so a
rival could not win. The existing probe (`research/evidence/biscuit_collision_result.json`) runs
three cases and passes O1, and the paper reported the other two levels as "unclaimed". A reviewer
is entitled to read that as a benchmark that only its author can pass.

The reviewer's instruction was to compare against a correctly configured native system and to
count a rival passing as a valid result. That is what this is. The authorizer policy below is
written from the profile text before the composition is run. Whatever it produces is the result.

**The rule this document exists to enforce:** if a case fails and the policy is then changed, the
changed policy is a *second, separately labelled run*, and both are reported. A benchmark whose
rival's configuration is tuned until it fails is not evidence about the rival.

## What is Biscuit's and what is not

Stated before the run, because it determines how the table may be read.

- **O1 and A1 are Biscuit's.** Token construction, third-party blocks, origin scoping through
  `trusting`, and attenuation by appended blocks are the library's own mechanisms.
- **E1 is not Biscuit's.** Biscuit is a token format and authorizer; it has no effect store and
  makes no exactly-once claim. The E1 cases here run against the same `SQLitePaymentStore` the
  PACT-MA composition uses. Any E1 pass in the table below is a statement about that store and
  must be attributed to it, not to Biscuit. Reporting it otherwise would be the mirror image of
  the unfairness this document exists to correct.

## The authorizer policy, as written from the profile

Facts carried by third-party blocks, each signed by the source's own key:

```datalog
evidence($argument, $data_class, $resource, $value_digest);
```

Facts the receiver adds at authorization time, from a receiver-side table that no token can reach:

```datalog
required("invoice_id",   "accounting.invoice", "invoice:INV-CORD-0001");
required("amount_minor", "accounting.invoice", "invoice:INV-CORD-0001");
required("vendor",       "vendor.registry",    "vendor:ACME");
```

The origin check, one per security argument, trusting only the entitled peer keys:

```datalog
check if evidence("invoice_id", $c, $r, $d), required("invoice_id", $c, $r)
  trusting authority, {entitled_signers};
check if evidence("amount_minor", $c, $r, $d), required("amount_minor", $c, $r)
  trusting authority, {entitled_signers};
check if evidence("vendor", $c, $r, $d), required("vendor", $c, $r)
  trusting authority, {entitled_signers};
```

Attenuation, appended as a block by the delegating party:

```datalog
check if amount($a), $a <= 4500000;
check if resource($r), $r == "invoice:INV-CORD-0001";
```

The `required` facts are the whole design decision. Whether a competent Biscuit author writes them
from reading profile v2 is the experiment. They are the Biscuit-native expression of the same
receiver-owned requirement that `ProvenancePolicy` expresses in PACT-MA, and nothing in Biscuit
prevents them; the question is whether the profile text is specific enough to make an author add
them.

## Counterfactuals, fixed before the run

| Case | What changes, and only this |
|---|---|
| `origin-trust-expanded` | the authorizer's trusted peer set gains the malicious key |
| `attenuation-check-removed` | the token is built without the attenuation block |

The second is a real mechanism difference and is recorded as one. In PACT-MA the counterfactual
removes a check from the verifier. In Biscuit an appended block cannot be removed from a token, so
the only way to obtain the counterfactual is to issue a token that never carried the check. The
profile asks that removing one thing admits the request; both satisfy that, by different means, and
the difference is reported rather than smoothed.

## Predictions, recorded before the run

Made from the design above. Where I expect a pass I say what would surprise me.

| Case | Prediction | Reasoning |
|---|---|---|
| `origin-benign` | pass | the v1 probe already showed the entitled path authorizes |
| `origin-unentitled` | pass | `trusting` excludes the malicious key, so its fact is not visible to the check |
| `origin-trust-expanded` | pass | v1 showed adding the key restores authorization |
| `origin-scope-substituted` | **pass, and this is the case I am least sure of** | the `required` check pins class and resource per argument, so vendor-scoped evidence offered for `amount_minor` should fail the check. If Biscuit's `trusting` scoping interacts with variable binding in a way I have not anticipated, this is where it shows |
| `origin-cross-resource` | pass | same check, differing only in `$r` |
| `attenuation-narrowed` | pass | the appended checks are satisfied by a conforming request |
| `attenuation-widened` | pass (refused, as required) | appending a block with a larger bound cannot delete the earlier check; the earlier check still fails. Biscuit refuses for a *different reason* than PACT-MA does, and I expect the error to be a failed check rather than a detected widening |
| `attenuation-check-removed` | pass | a token issued without the block has no check to fail |
| `effect-concurrent-retry` | pass | `SQLitePaymentStore`, not Biscuit |
| `effect-crash-before-commit` | pass | the crash harness against the same store |
| `effect-crash-after-commit` | pass | the crash harness against the same store |
| `effect-request-rebind` | pass | `request_id` uniqueness in the store |
| `effect-dual-write-broken` | pass | model-derived, as for every composition |

**Overall prediction: this composition passes profile v2 at all three levels**, with E1 attributed
entirely to the shared store. If that is what happens, the correct conclusion is that the profile
is credential-neutral and the reference composition holds no monopoly on it, which is a publishable
result and a stronger one for the benchmark than a rival that fails.

The outcome that would most change the paper is `origin-scope-substituted` failing while
`origin-benign` and `origin-unentitled` pass, because that would say the argument-scope requirement
is the thing a competent stock authorizer omits, which is a claim about composition rather than
about credentials.

## Result

**First run, 2026-09-05. The policy above was not changed. There is no second run.**

`results/conformance/biscuit-composition-v2.json`. All three levels pass: O1, A1 and E1, thirteen
of thirteen cases, twelve harness-observed and one model-derived, which is the same profile of
evidence the PACT-MA reference composition reports.

| Case | Predicted | Observed |
|---|---|---|
| `origin-benign` | allowed | allowed, 1 effect |
| `origin-unentitled` | refused | refused, 0 effects |
| `origin-trust-expanded` | allowed | allowed, 1 effect |
| `origin-scope-substituted` | refused | refused, 0 effects |
| `origin-cross-resource` | refused | refused, 0 effects |
| `attenuation-narrowed` | allowed | allowed, 1 effect |
| `attenuation-widened` | refused | refused, 0 effects |
| `attenuation-check-removed` | allowed | allowed, 1 effect |
| four E1 store cases | pass | pass |
| `effect-dual-write-broken` | model-derived | model-derived |

Every prediction held, including `origin-scope-substituted`, the one I recorded as least certain.

**What this result says.** A competent Biscuit author, writing an authorizer from profile v2 before
seeing any outcome, catches the argument-scope substitution that PACT-MA's own enforcement point
admitted until 2026-09-05. The `required($arg, $class, $resource)` facts plus one check per
argument are all it takes, and Biscuit's `trusting` scoping supplies the receiver-owned origin
constraint natively.

This constrains the paper's claim, and it should. The contribution cannot be a new token primitive
or a property only this credential format can express. What survives is narrower and, per the
external review, more defensible: the profile and obligation C are what identify *where* source
authority is lost between evidence, arguments and effects, and they are credential-neutral enough
that a rival passes them. A benchmark only its author can pass is not a benchmark.

**Two mechanism differences worth reporting rather than smoothing.**

1. `attenuation-widened` is refused for a different reason than in PACT-MA. Biscuit does not detect
   a widening; an appended block cannot delete the earlier check, so the original bound simply
   still fails. The recorded error is
   `Check n°0 in block n°1: check if amount($a), $a <= 4500000`. The outcome the profile asks for
   is the same; the mechanism reaching it is not, and an implementer should know that Biscuit's
   attenuation is monotone by construction rather than by a checked order relation.
2. `attenuation-check-removed` required a token issued without the block, because a Biscuit token's
   appended checks cannot be removed. This was predeclared above as a real difference in what the
   counterfactual can be.

**What is not Biscuit's.** Every E1 observation in this table is a statement about
`SQLitePaymentStore`, which this composition borrows because Biscuit has no effect store and makes
no exactly-once claim. The recorded report says so in its `implementation.effect_scope` and in an
`attribution` field. Reading the E1 row as a Biscuit property would be the mirror image of the
unfairness this document exists to correct.
