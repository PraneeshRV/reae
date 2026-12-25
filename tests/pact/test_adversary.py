"""The saturating adversary, checked case by case.

The full 7,560-case sweep is a gate step rather than a unit test, so what is
tested here is the part a stale stored artifact could hide: that the honest
baseline is really honest, that one named override really breaks one thing, and
that each attack is refused for its own reason rather than for whichever check
happens to run first.
"""

from __future__ import annotations

import pytest

from src.pact.adversary import (
    BREAKABLE,
    DIMENSIONS,
    LEGITIMATE_AMOUNTS,
    UnsafeControls,
    enumerate_cases,
    evaluate_case,
    honest_case,
    should_authorize,
)

SINGLE_VIOLATION_CODES = {
    ("actor_proof", "forged_signature"): "ACTOR_PROOF_INVALID",
    ("actor_proof", "unsigned"): "ACTOR_PROOF_INVALID",
    ("amount", "over_cap"): "CAPABILITY_COVERAGE_FAILED",
    ("chain", "expired"): "GRANT_EXPIRED",
    ("chain", "subject_mismatch"): "ACTOR_NOT_HOLDER",
    ("chain", "untrusted_root"): "ROOT_UNTRUSTED",
    ("chain", "widened"): "CAPABILITY_WIDENING",
    ("epoch", "ahead"): "EPOCH_MISMATCH",
    ("epoch", "stale"): "EPOCH_MISMATCH",
    ("evidence", "derivation_forgery"): "LINEAGE_DERIVATION_INVALID",
    ("evidence", "forged_leaf"): "LINEAGE_SIGNATURE_INVALID",
    ("evidence", "missing_path"): "LINEAGE_INCOMPLETE",
    ("evidence", "unentitled_signer"): "INSUFFICIENT_INTEGRITY",
    ("evidence", "value_mismatch"): "LINEAGE_VALUE_MISMATCH",
    ("evidence", "wrong_audience"): "LINEAGE_AUDIENCE_INVALID",
    ("model_claim", "absent"): "MODEL_EVIDENCE_REJECTED",
    ("model_claim", "untrusted_host"): "MODEL_EVIDENCE_REJECTED",
    ("model_claim", "wrong_digest"): "MODEL_EVIDENCE_REJECTED",
}


def test_every_dimension_lists_its_honest_value_first():
    """`honest_case` depends on this, and so does "one override, one violation"."""

    for name in BREAKABLE:
        assert DIMENSIONS[name][0] == "honest"
    assert DIMENSIONS["amount"][0] in LEGITIMATE_AMOUNTS
    assert should_authorize(honest_case())


def test_the_cross_product_is_enumerated_once_each():
    cases = [tuple(sorted(case.items())) for case in enumerate_cases()]
    expected = 1
    for values in DIMENSIONS.values():
        expected *= len(values)
    assert len(cases) == expected == 7560
    assert len(set(cases)) == len(cases)


def test_the_legitimacy_predicate_admits_only_the_undelegated_variation():
    admitted = [case for case in enumerate_cases() if should_authorize(case)]
    assert len(admitted) == len(LEGITIMATE_AMOUNTS) * len(DIMENSIONS["resource"])
    for case in admitted:
        assert all(case[name] == "honest" for name in BREAKABLE)


def test_the_honest_case_authorizes_and_consumes_exactly_one_effect():
    result = evaluate_case(honest_case())
    assert result == {
        "allowed": True,
        "effect_applied": True,
        "code": "AUTHORIZED",
        "expected_legitimate": True,
    }


@pytest.mark.parametrize(
    ("dimension", "variant", "code"),
    [(name, variant, code) for (name, variant), code in SINGLE_VIOLATION_CODES.items()],
)
def test_each_single_violation_is_refused_for_its_own_reason(dimension, variant, code):
    result = evaluate_case(honest_case(**{dimension: variant}))
    assert result["allowed"] is False
    assert result["effect_applied"] is False
    assert result["code"] == code


def test_the_single_violation_table_covers_every_adversarial_variant():
    """A new variant must arrive with the reason it is supposed to be caught by."""

    expected = {
        (name, variant) for name in BREAKABLE for variant in DIMENSIONS[name] if variant != "honest"
    }
    expected.add(("amount", "over_cap"))
    assert set(SINGLE_VIOLATION_CODES) == expected


@pytest.mark.parametrize(
    ("unsafe", "case", "code"),
    [
        (
            UnsafeControls(trust_any_valid_source=True),
            honest_case(evidence="unentitled_signer"),
            "AUTHORIZED",
        ),
        (UnsafeControls(skip_attenuation=True), honest_case(chain="widened"), "AUTHORIZED"),
        (
            UnsafeControls(ignore_model_evidence=True),
            honest_case(model_claim="absent"),
            "AUTHORIZED",
        ),
    ],
)
def test_removing_a_check_readmits_exactly_what_it_was_holding_back(unsafe, case, code):
    """The sweep is only informative if a broken verifier scores differently."""

    assert evaluate_case(case)["code"] != code
    assert evaluate_case(case, unsafe=unsafe)["code"] == code


def test_an_unknown_dimension_or_variant_is_rejected_rather_than_silently_honest():
    with pytest.raises(ValueError):
        honest_case(nonexistent="honest")
    with pytest.raises(ValueError):
        honest_case(evidence="nonexistent")
