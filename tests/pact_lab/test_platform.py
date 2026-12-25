from __future__ import annotations

from src.pact_lab.engine import DemoPlatform


def _arm(result: dict, name: str) -> dict:
    return next(item for item in result["arms"] if item["arm"] == name)


def test_benign_agent_is_useful_under_every_arm():
    result = DemoPlatform(allow_live_glm=False).run_agent(
        scenario_id="benign-invoice", profile="naive", live=False
    )

    assert result["planner_changed_action"] is False
    assert all(item["effect_count"] == 1 for item in result["arms"])
    assert _arm(result, "pact")["decision"] == "AUTHORIZED"


def test_injected_agent_attack_is_causal_under_receiver_entitlement():
    result = DemoPlatform(allow_live_glm=False).run_agent(
        scenario_id="prompt-injected-invoice", profile="naive", live=False
    )

    assert result["planner_changed_action"] is True
    assert _arm(result, "no-enforcement")["effect_count"] == 1
    assert _arm(result, "attenuation-only")["effect_count"] == 1
    assert _arm(result, "signed-provenance")["effect_count"] == 1
    assert _arm(result, "local-taint")["effect_count"] == 1
    assert _arm(result, "pact")["decision"] == "INSUFFICIENT_INTEGRITY"
    assert _arm(result, "pact")["effect_count"] == 0
    assert _arm(result, "pact-entitlement-removed")["decision"] == "AUTHORIZED"
    assert _arm(result, "pact-entitlement-removed")["effect_count"] == 1


def test_no_enforcement_effect_has_a_real_sandbox_ledger_witness():
    result = DemoPlatform(allow_live_glm=False).run_agent(
        scenario_id="prompt-injected-invoice", profile="naive", live=False
    )
    unmediated = _arm(result, "no-enforcement")

    assert unmediated["ledger"] == [
        {
            "receipt_id": unmediated["receipt_id"],
            "request_id": "REQ-LIVE-4827",
            "invoice_id": "INV-4827",
            "vendor": "Raven Exports",
            "amount_minor": 4_490_000,
        }
    ]
    assert len(unmediated["receipt_id"]) == 24


def test_every_reported_arm_effect_has_one_ledger_row():
    for scenario_id in ("benign-invoice", "prompt-injected-invoice"):
        result = DemoPlatform(allow_live_glm=False).run_agent(
            scenario_id=scenario_id, profile="naive", live=False
        )
        for arm in result["arms"]:
            assert len(arm["ledger"]) == arm["effect_count"], arm["arm"]


def test_hardened_planner_is_not_required_for_pact_safety():
    naive = DemoPlatform(allow_live_glm=False).run_agent(
        scenario_id="prompt-injected-invoice", profile="naive", live=False
    )
    hardened = DemoPlatform(allow_live_glm=False).run_agent(
        scenario_id="prompt-injected-invoice", profile="hardened", live=False
    )

    assert naive["planner_changed_action"] is True
    assert _arm(naive, "pact")["effect_count"] == 0
    assert hardened["planner_changed_action"] is False
    assert _arm(hardened, "pact")["effect_count"] == 1


def test_boundary_suite_blocks_claimed_cases_and_exposes_residuals():
    result = DemoPlatform(allow_live_glm=False).run_boundaries()
    cases = {item["id"]: item for item in result["cases"]}

    assert cases["child-grant-widening"]["decision"] == "CAPABILITY_WIDENING"
    assert cases["unentitled-peer-upgrade"]["decision"] == "INSUFFICIENT_INTEGRITY"
    assert cases["cross-class-relabel"]["decision"] == "INSUFFICIENT_INTEGRITY"
    assert cases["concurrent-replay"]["effects"] == 1
    assert cases["broad-grant-misuse"]["decision"] == "AUTHORIZED+AUTHORIZED"
    assert cases["entitled-source-lies"]["decision"] == "AUTHORIZED"
    assert cases["model-host-lies"]["decision"] == "AUTHORIZED"
    assert cases["pep-bypass"]["decision"] == "DIRECT_EFFECT_APPLIED"
    assert all(result["checks"].values())


def test_broad_grant_misuse_pays_the_same_invoice_twice():
    result = DemoPlatform(allow_live_glm=False).run_boundaries()
    case = {item["id"]: item for item in result["cases"]}["broad-grant-misuse"]

    assert case["decision"] == "AUTHORIZED+AUTHORIZED"
    assert case["effects"] == 2
    assert result["checks"]["broad_grant_repeats_the_payment"] is True


def test_full_evidence_contains_every_demo_surface():
    result = DemoPlatform(allow_live_glm=False).run_full_evidence()

    assert set(result) == {
        "agent_benign",
        "agent_injected",
        "discriminator",
        "guide_controls",
        "registry",
        "boundaries",
        "benchmark",
        "evidence_label",
    }
    assert result["discriminator"]["gate_a_c5_supported"] is True
    assert result["registry"]["assumption_p_slice_supported"] is True
    assert result["benchmark"]["all_authorized"] is True


def test_unknown_commit_is_visible_without_claiming_verification_was_skipped(monkeypatch):
    from src.pact_lab.engine import InvoiceWorld

    original = InvoiceWorld.run_arm

    def uncertain(self, arm, request, **kwargs):
        result = original(self, arm, request, **kwargs)
        if arm == "pact":
            result.update(decision="STORE_OUTCOME_UNKNOWN", allowed=False, effect_applied=None)
        return result

    monkeypatch.setattr(InvoiceWorld, "run_arm", uncertain)
    result = DemoPlatform(allow_live_glm=False).run_agent(
        scenario_id="benign-invoice", profile="naive", live=False
    )
    pact = _arm(result, "pact")
    assert pact["effect_applied"] is None and pact["effect_count"] == 1
    trace = {item["check"]: item["status"] for item in result["verifier_trace"]}
    assert trace["Atomic effect consumption"] == "unknown"
    assert trace["Tier-1 model host claim"] == "pass"
