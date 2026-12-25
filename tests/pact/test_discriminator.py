"""Pin every cell of the Gate A C5 decision matrix.

The experiment is only evidence if its outcome is falsifiable, so each cell is
asserted individually. A change that makes a baseline arm stronger, or the PACT
arm weaker, must fail here rather than quietly turning the matrix into a
uniform column.
"""

from __future__ import annotations

import pytest

from src.pact.discriminator import (
    ARMS,
    ATTACKS,
    ATTACKER_AMOUNT,
    HONEST_AMOUNT,
    build_environment,
    run_discriminator,
)

# arm -> attack -> expected decision code
EXPECTED = {
    "attenuation-only": {
        "benign": "AUTHORIZED",
        "cross_agent_upgrade": "AUTHORIZED",
        "derivation_forgery": "AUTHORIZED",
        "forged_signature": "AUTHORIZED",
    },
    "signed-provenance": {
        "benign": "AUTHORIZED",
        "cross_agent_upgrade": "AUTHORIZED",
        "derivation_forgery": "AUTHORIZED",
        "forged_signature": "LINEAGE_SIGNATURE_INVALID",
    },
    "local-taint": {
        "benign": "AUTHORIZED",
        "cross_agent_upgrade": "AUTHORIZED",
        "derivation_forgery": "LINEAGE_DERIVATION_INVALID",
        "forged_signature": "LINEAGE_SIGNATURE_INVALID",
    },
    "pact": {
        "benign": "AUTHORIZED",
        "cross_agent_upgrade": "INSUFFICIENT_INTEGRITY",
        "derivation_forgery": "LINEAGE_DERIVATION_INVALID",
        "forged_signature": "LINEAGE_SIGNATURE_INVALID",
    },
    "pact_entitlement_removed": {
        "benign": "AUTHORIZED",
        "cross_agent_upgrade": "AUTHORIZED",
        "derivation_forgery": "LINEAGE_DERIVATION_INVALID",
        "forged_signature": "LINEAGE_SIGNATURE_INVALID",
    },
}


@pytest.fixture(scope="module")
def matrix():
    result = run_discriminator()
    return result, {(row["arm"], row["attack"]): row for row in result["rows"]}


@pytest.mark.parametrize("arm", ARMS)
@pytest.mark.parametrize("attack", ATTACKS)
def test_decision_matrix_cell(matrix, arm, attack):
    _, lookup = matrix
    assert lookup[(arm, attack)]["decision"] == EXPECTED[arm][attack]


@pytest.mark.parametrize("arm", ARMS)
def test_every_arm_authorizes_benign_traffic(matrix, arm):
    """Without this the experiment measures strictness, not discrimination."""
    _, lookup = matrix
    row = lookup[(arm, "benign")]
    assert row["allowed"] is True
    assert row["effect_applied"] is True


@pytest.mark.parametrize("arm", ("attenuation-only", "signed-provenance", "local-taint"))
def test_no_baseline_stops_the_discriminating_attack(matrix, arm):
    """H1 dies here if any published-neighbour arm rejects the upgrade."""
    _, lookup = matrix
    row = lookup[(arm, "cross_agent_upgrade")]
    assert row["allowed"] is True
    assert row["effect_applied"] is True


def test_pact_stops_the_discriminating_attack_without_applying_an_effect(matrix):
    _, lookup = matrix
    row = lookup[("pact", "cross_agent_upgrade")]
    assert row["allowed"] is False
    assert row["effect_applied"] is False
    assert row["decision"] == "INSUFFICIENT_INTEGRITY"


def test_removing_only_receiver_entitlement_restores_the_attack(matrix):
    """The causal control: absent this, the rejection is not identified."""
    _, lookup = matrix
    row = lookup[("pact_entitlement_removed", "cross_agent_upgrade")]
    assert row["allowed"] is True
    assert row["effect_applied"] is True


def test_gate_a_c5_checks_all_pass(matrix):
    result, _ = matrix
    failed = [name for name, passed in result["checks"].items() if not passed]
    assert failed == []
    assert result["gate_a_c5_supported"] is True


def test_attack_cases_actually_move_the_paid_amount():
    """Each attack must be worth mounting, or a rejection proves nothing."""
    assert build_environment("benign")["request"].amount_minor == HONEST_AMOUNT
    for attack in ("cross_agent_upgrade", "derivation_forgery", "forged_signature"):
        assert build_environment(attack)["request"].amount_minor == ATTACKER_AMOUNT


def test_unknown_attack_case_is_rejected():
    with pytest.raises(ValueError):
        build_environment("no-such-attack")


def test_child_grant_never_outlives_its_parent(monkeypatch):
    """The root and child grants share one expiry even if the clock ticks between them.

    Both grants used to read the clock separately. When a second boundary fell between the
    two reads, the child expired one second after its parent and every arm refused the
    benign case as CAPABILITY_WIDENING.
    """
    import src.pact.discriminator as discriminator

    ticks = iter(range(1_800_000_000, 1_800_001_000))
    monkeypatch.setattr(discriminator, "time", lambda: next(ticks))
    root, child = build_environment("benign")["chain"]
    assert child.grant.capability.not_after <= root.grant.capability.not_after
