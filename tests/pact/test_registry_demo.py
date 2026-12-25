from __future__ import annotations

from itertools import chain, repeat
from time import time

from src.pact.demo import run_guide_demo, run_registry_demo


def test_registry_demo_has_causal_revocation_and_distribution_witnesses():
    result = run_registry_demo()
    cases = {case["case"]: case for case in result["cases"]}

    assert cases["signed_v1_before_revocation"] == {
        "case": "signed_v1_before_revocation",
        "allowed": True,
        "effect_applied": True,
        "decision": "AUTHORIZED",
        "effect_count": 1,
    }
    assert cases["signed_v2_after_revocation"] == {
        "case": "signed_v2_after_revocation",
        "allowed": False,
        "effect_applied": False,
        "decision": "INSUFFICIENT_INTEGRITY",
        "effect_count": 0,
    }
    assert cases["entry_tampering"]["decision"] == "REGISTRY_SIGNATURE_INVALID"
    assert cases["untrusted_policy_issuer"]["decision"] == ("REGISTRY_ISSUER_UNTRUSTED")
    assert cases["rollback_to_v1"]["decision"] == "REGISTRY_ROLLBACK_DETECTED"
    assert cases["same_version_fork"]["decision"] == "REGISTRY_SNAPSHOT_MISMATCH"
    assert result["registry"]["snapshots_distinct"] is True
    assert result["assumption_p_slice_supported"] is True


def test_registry_demo_keeps_tool_schema_claim_out_of_scope():
    result = run_registry_demo()

    assert "does not repair" in result["non_claim"]
    assert "tool-schema registry" in result["non_claim"]


def test_guide_benign_case_survives_clock_second_boundary(monkeypatch):
    now = int(time())
    ticks = chain((now - 1,), repeat(now))
    monkeypatch.setattr("src.pact.demo.time", lambda: next(ticks))

    result = run_guide_demo()

    cases = {case["case"]: case for case in result["cases"]}
    assert cases["benign_entitled_payment"]["decision"] == "AUTHORIZED"
    assert cases["benign_entitled_payment"]["effect_count"] == 1
    assert cases["atomic_concurrent_replay"]["decisions"] == ["AUTHORIZED", "REPLAY_RETURNED"]
    assert cases["atomic_concurrent_replay"]["effect_count"] == 1
