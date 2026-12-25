import pytest

from src.pact_lab.workbench import run_case


@pytest.mark.parametrize("domain", ["dispatch", "payment"])
@pytest.mark.parametrize(
    "case,code,effects",
    [
        ("allowed", "AUTHORIZED", 1),
        ("unentitled", "INSUFFICIENT_INTEGRITY", 0),
        ("scope-mismatch", "PROVENANCE_SCOPE_MISMATCH", 0),
        ("over-limit", "CAPABILITY_COVERAGE_FAILED", 0),
        ("replay", "REPLAY_RETURNED", 1),
    ],
)
def test_cross_domain_effects_are_observed(domain, case, code, effects):
    result = run_case(domain, case)
    arms = {arm["id"]: arm for arm in result["arms"]}
    protected = arms["full-layer"]
    assert protected["decisions"][-1]["code"] == code
    assert protected["effect_count"] == effects
    assert all(arm["effect_count"] == len(arm["ledger"]) for arm in arms.values())
    assert arms["tool-only"]["effect_count"] == 1
    if case == "unentitled":
        assert arms["origin-check-removed"]["effect_count"] == 1
    if case == "scope-mismatch":
        assert arms["origin-check-removed"]["effect_count"] == 0
    if case == "replay":
        first, second = protected["decisions"]
        assert first["receipt_id"] == second["receipt_id"]
        assert first["effect_applied"] and not second["effect_applied"]
    row = arms["tool-only"]["ledger"][0]
    assert ("recipient_count" in row) == (domain == "dispatch")
    assert ("amount_minor" in row) == (domain == "payment")


@pytest.mark.parametrize("domain,case", [("shell", "allowed"), ("dispatch", "arbitrary")])
def test_unknown_workbench_input_is_refused(domain, case):
    with pytest.raises(ValueError):
        run_case(domain, case)
