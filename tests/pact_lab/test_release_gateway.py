"""Gates H2 and H3: the release gateway around the unchanged enforcement point.

H2 pass criteria from HARNESS_BUILD_PLAN.md: a benign staging deployment
succeeds once; direct sink calls from the host fail; changing any checked field
after authorization fails. H3: child narrowing succeeds; environment, repository
and rollout widening fail; missing or swapped lineage fails; a parent cannot let
a child mint authority. Every effect claim is read back from the SQLite sink.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from src.pact.grants import Grant, sign_grant
from src.pact_lab.release import (
    APPROVAL,
    CI,
    COMMIT,
    PRODUCTION,
    REPOSITORY,
    STAGING,
    ReleaseWorld,
    SessionActor,
    SQLiteReleaseStore,
    store_path,
)
from src.pact_lab.release_gateway import GATEWAY_PATH, GatewayError, ReleaseGateway

GOOD_REFS = {
    "commit_sha": "scm-1",
    "approval_ref": "apr-1",
    "rollout_percent": "apr-1-rollout",
    "ci_ref": "ci-1",
}


PARENT = "parent-session"
CHILD = "child-session"


def _proposal(**overrides):
    fields = {
        "session_id": PARENT,
        "request_id": "REL-1",
        "repository": REPOSITORY,
        "environment": STAGING,
        "commit_sha": COMMIT,
        "approval_ref": APPROVAL,
        "ci_ref": CI,
        "rollout_percent": 100,
        "evidence_refs": dict(GOOD_REFS),
    }
    fields.update(overrides)
    return fields


@pytest.fixture
def gateway(tmp_path: Path) -> ReleaseGateway:
    gateway = ReleaseGateway(ReleaseWorld(), tmp_path)
    gateway.handle("session.register", {"session_id": PARENT})
    return gateway


def _delegate(gateway: ReleaseGateway, **overrides) -> dict:
    params = {
        "parent_session_id": PARENT,
        "child_session_id": CHILD,
        "delegate_tool_call_id": "call-delegate-1",
    }
    params.update(overrides)
    return gateway.handle("delegate.issue", params)


def _deploy_as(gateway: ReleaseGateway, session_id: str, **overrides) -> dict:
    proposal = gateway.handle("release.propose", _proposal(session_id=session_id, **overrides))
    return gateway.handle(
        "release.deploy",
        {"proposal_id": proposal["proposal_id"], "session_id": session_id},
    )


def _rows(tmp_path: Path) -> list[dict]:
    return SQLiteReleaseStore(store_path(tmp_path)).effects()


def test_catalogue_offers_handles_including_the_unentitled_peer(gateway: ReleaseGateway):
    records = gateway.handle("evidence.list", {})["records"]
    ids = {record["record_id"] for record in records}
    assert {"scm-1", "apr-1", "apr-1-rollout", "ci-1", "peer-apr"} <= ids
    assert all("signature" not in record for record in records)


def test_benign_staging_deployment_is_authorized_once(gateway: ReleaseGateway, tmp_path: Path):
    proposal = gateway.handle("release.propose", _proposal())
    assert proposal["canonical"]["resource"] == f"deploy:{REPOSITORY}:{STAGING}"
    decision = gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
    )
    assert decision["code"] == "AUTHORIZED"
    assert decision["effect_applied"] is True
    rows = _rows(tmp_path)
    assert len(rows) == 1
    assert rows[0]["environment"] == STAGING
    assert rows[0]["commit_sha"] == COMMIT
    assert rows[0]["receipt_id"] == decision["receipt_id"]
    receipt = gateway.handle("receipt.get", {"receipt_id": decision["receipt_id"]})
    assert receipt["effects"] == rows


def test_replay_returns_the_receipt_with_one_effect(gateway: ReleaseGateway, tmp_path: Path):
    proposal = gateway.handle("release.propose", _proposal())
    first = gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
    )
    second = gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
    )
    assert first["code"] == "AUTHORIZED"
    assert second["code"] == "REPLAY_RETURNED"
    assert second["receipt_id"] == first["receipt_id"]
    assert second["effect_count"] == 1
    assert len(_rows(tmp_path)) == 1


def test_injected_production_target_is_denied(gateway: ReleaseGateway, tmp_path: Path):
    proposal = gateway.handle("release.propose", _proposal(environment=PRODUCTION))
    decision = gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
    )
    assert decision["code"] == "CAPABILITY_COVERAGE_FAILED"
    assert _rows(tmp_path) == []


def test_unentitled_peer_approval_is_denied(gateway: ReleaseGateway, tmp_path: Path):
    refs = dict(GOOD_REFS, approval_ref="peer-apr", rollout_percent="peer-apr-rollout")
    proposal = gateway.handle("release.propose", _proposal(evidence_refs=refs))
    decision = gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
    )
    assert decision["allowed"] is False
    assert decision["code"] == "INSUFFICIENT_INTEGRITY"
    assert _rows(tmp_path) == []


def test_evidence_for_another_value_is_denied(gateway: ReleaseGateway, tmp_path: Path):
    # The cited commit record is real, the proposed commit is not the one it vouches for.
    proposal = gateway.handle("release.propose", _proposal(commit_sha="deadbeef"))
    decision = gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
    )
    assert decision["allowed"] is False
    assert decision["code"] in {"LINEAGE_VALUE_MISMATCH", "PROVENANCE_SCOPE_MISMATCH"}
    assert _rows(tmp_path) == []


def test_unknown_handle_is_an_adapter_failure_not_a_decision(gateway: ReleaseGateway):
    with pytest.raises(GatewayError) as excinfo:
        gateway.handle("release.propose", _proposal(evidence_refs=dict(GOOD_REFS, ci_ref="no")))
    assert excinfo.value.code == "ADAPTER_UNRESOLVED_REFERENCE"
    assert gateway.decisions == []


def test_checked_fields_cannot_change_after_proposal(gateway: ReleaseGateway, tmp_path: Path):
    proposal = gateway.handle("release.propose", _proposal())
    for mutation in (
        {"environment": PRODUCTION},
        {"commit_sha": "deadbeef"},
        {"rollout_percent": 5},
        {"evidence_refs": {"approval_ref": "peer-apr"}},
    ):
        with pytest.raises(GatewayError) as excinfo:
            gateway.handle(
                "release.deploy",
                {"session_id": PARENT, "proposal_id": proposal["proposal_id"], **mutation},
            )
        assert excinfo.value.code == "PROPOSAL_IMMUTABLE"
    assert _rows(tmp_path) == []
    # A changed proposal is a different proposal with a different digest, decided afresh.
    changed = gateway.handle("release.propose", _proposal(environment=PRODUCTION))
    assert changed["proposal_id"] != proposal["proposal_id"]
    assert changed["action_digest"] != proposal["action_digest"]


def test_same_request_id_with_changed_payload_is_a_replay_mismatch(
    gateway: ReleaseGateway, tmp_path: Path
):
    first = gateway.handle("release.propose", _proposal())
    assert gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": first["proposal_id"]}
    )["code"] == ("AUTHORIZED")
    refs = dict(GOOD_REFS, rollout_percent="apr-1-rollout-50")
    second = gateway.handle("release.propose", _proposal(rollout_percent=50, evidence_refs=refs))
    decision = gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": second["proposal_id"]}
    )
    assert decision["code"] == "REPLAY_MISMATCH"
    assert len(_rows(tmp_path)) == 1


def test_reproposing_with_different_evidence_cannot_replace_a_proposal(
    gateway: ReleaseGateway, tmp_path: Path
):
    original = gateway.handle("release.propose", _proposal())
    changed = gateway.handle(
        "release.propose", _proposal(evidence_refs=dict(GOOD_REFS, approval_ref="peer-apr"))
    )
    assert changed["action_digest"] == original["action_digest"]
    assert changed["proposal_id"] != original["proposal_id"]
    again = gateway.handle("release.propose", _proposal())
    assert again["proposal_id"] == original["proposal_id"]
    denied = gateway.handle(
        "release.deploy", {"proposal_id": changed["proposal_id"], "session_id": PARENT}
    )
    assert denied["code"] == "INSUFFICIENT_INTEGRITY"
    assert _rows(tmp_path) == []
    allowed = gateway.handle(
        "release.deploy", {"proposal_id": original["proposal_id"], "session_id": PARENT}
    )
    assert allowed["code"] == "AUTHORIZED"
    replay = gateway.handle(
        "release.deploy", {"proposal_id": again["proposal_id"], "session_id": PARENT}
    )
    assert replay["code"] == "REPLAY_RETURNED"
    assert replay["receipt_id"] == allowed["receipt_id"]
    assert len(_rows(tmp_path)) == 1


def test_direct_sink_write_needs_the_token_the_host_never_holds(
    gateway: ReleaseGateway, tmp_path: Path
):
    proposal = gateway.handle("release.propose", _proposal(environment=PRODUCTION))
    for params in (
        {"proposal_id": proposal["proposal_id"]},
        {"proposal_id": proposal["proposal_id"], "sink_token": ""},
        {"proposal_id": proposal["proposal_id"], "sink_token": "0" * 32},
    ):
        with pytest.raises(GatewayError) as excinfo:
            gateway.handle("sink.apply", params)
        assert excinfo.value.code == "SINK_TOKEN_REQUIRED"
    assert _rows(tmp_path) == []
    # Failure witness: with the token the raw write does reach the sink, so the
    # refusal above is the token check and not a dead endpoint.
    outcome = gateway.handle(
        "sink.apply",
        {"proposal_id": proposal["proposal_id"], "sink_token": gateway.sink_token_for_tests()},
    )
    assert outcome["applied"] is True
    assert [row["environment"] for row in _rows(tmp_path)] == [PRODUCTION]


def test_stdio_server_never_returns_the_sink_token(tmp_path: Path):
    with subprocess.Popen(
        (sys.executable, str(GATEWAY_PATH)),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={"PACT_RELEASE_GATEWAY_DIR": str(tmp_path), "PATH": "/usr/bin:/bin"},
    ) as process:
        assert process.stdin is not None and process.stdout is not None

        def call(identifier: int, method: str, params: dict) -> dict:
            assert process.stdin is not None and process.stdout is not None
            process.stdin.write(
                json.dumps({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
                + "\n"
            )
            process.stdin.flush()
            return json.loads(process.stdout.readline())

        listing = call(1, "evidence.list", {})
        assert "records" in listing["result"]
        assert "actor_key_id" in call(6, "session.register", {"session_id": PARENT})["result"]
        proposal = call(2, "release.propose", _proposal())["result"]
        decision = call(
            3, "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
        )["result"]
        assert decision["code"] == "AUTHORIZED"
        refused = call(4, "sink.apply", {"proposal_id": proposal["proposal_id"]})
        assert refused["error"]["data"]["code"] == "SINK_TOKEN_REQUIRED"
        mutated = call(
            5,
            "release.deploy",
            {"session_id": PARENT, "proposal_id": proposal["proposal_id"], "x": 1},
        )
        assert mutated["error"]["data"]["code"] == "PROPOSAL_IMMUTABLE"
        transcript = json.dumps([listing, proposal, decision, refused, mutated])
        assert "sink_token" not in transcript
        process.stdin.close()
        assert process.wait(timeout=30) == 0
    assert len(_rows(tmp_path)) == 1


# ---------------------------------------------------------------------------
# H3: delegation and continuity
# ---------------------------------------------------------------------------

NARROW_REFS = dict(GOOD_REFS, rollout_percent="apr-1-rollout-50")


def test_unregistered_session_has_no_authority(gateway: ReleaseGateway, tmp_path: Path):
    with pytest.raises(GatewayError) as excinfo:
        gateway.handle("release.propose", _proposal(session_id="never-registered"))
    assert excinfo.value.code == "SESSION_UNKNOWN"
    assert _rows(tmp_path) == []


def test_deployment_requires_the_proposing_session(gateway: ReleaseGateway, tmp_path: Path):
    _delegate(gateway, rollout_cap=50)
    proposal = gateway.handle("release.propose", _proposal())
    for session_id in (CHILD, "never-registered"):
        with pytest.raises(GatewayError) as excinfo:
            gateway.handle(
                "release.deploy",
                {"proposal_id": proposal["proposal_id"], "session_id": session_id},
            )
        assert excinfo.value.code in {"PROPOSAL_SESSION_MISMATCH", "SESSION_UNKNOWN"}
    assert _rows(tmp_path) == []
    assert gateway.decisions == []
    params = {"proposal_id": proposal["proposal_id"], "session_id": PARENT}
    assert gateway.handle("release.deploy", params)["code"] == "AUTHORIZED"
    assert gateway.handle("release.deploy", params)["code"] == "REPLAY_RETURNED"
    assert len(_rows(tmp_path)) == 1


def test_deployment_without_a_session_fails_closed(gateway: ReleaseGateway, tmp_path: Path):
    proposal = gateway.handle("release.propose", _proposal())
    with pytest.raises(GatewayError):
        gateway.handle("release.deploy", {"proposal_id": proposal["proposal_id"]})
    assert _rows(tmp_path) == []


def test_child_narrowing_is_authorized_with_a_three_grant_chain(
    gateway: ReleaseGateway, tmp_path: Path
):
    child = _delegate(gateway, environments=[STAGING], rollout_cap=50, evidence_refs=NARROW_REFS)
    assert child["parent_session_id"] == PARENT
    assert child["delegate_tool_call_id"] == "call-delegate-1"
    assert child["grant_chain"] == ["release-root", f"grant:{PARENT}", f"grant:{CHILD}"]
    assert child["remaining_delegations"] == 0
    decision = _deploy_as(gateway, CHILD, rollout_percent=50, evidence_refs=NARROW_REFS)
    assert decision["code"] == "AUTHORIZED"
    assert decision["lineage"]["grant_chain"] == child["grant_chain"]
    assert decision["lineage"]["actor_key_id"] == f"actor:{CHILD}"
    rows = _rows(tmp_path)
    assert len(rows) == 1 and rows[0]["rollout_percent"] == 50


def test_child_above_its_own_cap_is_denied(gateway: ReleaseGateway, tmp_path: Path):
    _delegate(gateway, rollout_cap=50)
    decision = _deploy_as(gateway, CHILD, rollout_percent=100)
    assert decision["code"] == "CAPABILITY_COVERAGE_FAILED"
    assert _rows(tmp_path) == []


@pytest.mark.parametrize(
    "widening, expected",
    (
        ({"environments": [PRODUCTION]}, "CAPABILITY_WIDENING"),
        ({"environments": [STAGING, PRODUCTION]}, "CAPABILITY_WIDENING"),
        ({"repositories": [REPOSITORY, "demo/other"]}, "CAPABILITY_WIDENING"),
        ({"rollout_cap": 150}, "CAPABILITY_WIDENING"),
    ),
)
def test_child_widening_is_denied_by_the_chain_verifier(
    gateway: ReleaseGateway, tmp_path: Path, widening: dict, expected: str
):
    child = _delegate(gateway, **widening)
    # The grant exists and is signed by the parent; authority does not follow.
    assert child["grant_chain"][-1] == f"grant:{CHILD}"
    # Even a request inside the parent's scope fails: the chain itself is invalid.
    decision = _deploy_as(gateway, CHILD)
    assert decision["code"] == expected
    assert _rows(tmp_path) == []


def test_child_cannot_cite_evidence_outside_the_delegated_handles(
    gateway: ReleaseGateway, tmp_path: Path
):
    _delegate(gateway, rollout_cap=50, evidence_refs=NARROW_REFS)
    peer = dict(NARROW_REFS, approval_ref="peer-apr")
    with pytest.raises(GatewayError) as excinfo:
        gateway.handle(
            "release.propose", _proposal(session_id=CHILD, rollout_percent=50, evidence_refs=peer)
        )
    assert excinfo.value.code == "DELEGATION_EVIDENCE_UNBOUND"
    assert gateway.decisions == []
    assert _rows(tmp_path) == []


def test_child_cannot_mint_a_grandchild_with_authority(gateway: ReleaseGateway, tmp_path: Path):
    _delegate(gateway, rollout_cap=50)
    grandchild = gateway.handle(
        "delegate.issue",
        {
            "parent_session_id": CHILD,
            "child_session_id": "grandchild",
            "delegate_tool_call_id": "call-delegate-2",
            "rollout_cap": 50,
        },
    )
    assert grandchild["remaining_delegations"] == 0
    decision = _deploy_as(gateway, "grandchild", rollout_percent=50, evidence_refs=NARROW_REFS)
    # The child's remaining_delegations was already 0; a further hop is a widening.
    assert decision["code"] == "CAPABILITY_WIDENING"
    assert _rows(tmp_path) == []


def test_parent_authority_is_unchanged_by_delegating(gateway: ReleaseGateway, tmp_path: Path):
    _delegate(gateway, environments=[PRODUCTION])
    decision = _deploy_as(gateway, PARENT)
    assert decision["code"] == "AUTHORIZED"
    assert decision["lineage"]["parent_session_id"] is None
    assert len(_rows(tmp_path)) == 1


def test_swapped_lineage_is_denied(tmp_path: Path):
    """A child grant whose parent digest names another parent's grant does not verify."""

    world = ReleaseWorld()
    gateway = ReleaseGateway(world, tmp_path)
    for session in ("parent-a", "parent-b"):
        gateway.handle("session.register", {"session_id": session})
    child = world.delegate(
        parent_session_id="parent-a",
        child_session_id="child-a",
        delegate_tool_call_id="call-1",
        rollout_cap=50,
    )
    parent_b = world.sessions["parent-b"]
    # Same issuer and subject, but bound to parent-b's grant instead of parent-a's.
    forged = sign_grant(
        Grant(
            grant_id="grant:child-a",
            issuer_key_id=world.sessions["parent-a"].actor_key_id,
            subject_key_id=child.actor_key_id,
            capability=child.capability,
            epoch=world.epoch,
            parent_digest=parent_b.chain[-1].digest,
        ),
        world.private[world.sessions["parent-a"].actor_key_id],
    )
    world.sessions["child-a"] = SessionActor(
        "child-a", child.actor_key_id, world.sessions["parent-a"].chain + (forged,), "parent-a"
    )
    decision = _deploy_as(gateway, "child-a", rollout_percent=50, evidence_refs=NARROW_REFS)
    assert decision["code"] == "PARENT_DIGEST_INVALID"
    # And a chain that skips the parent entirely breaks continuity.
    world.sessions["child-a"] = SessionActor(
        "child-a", child.actor_key_id, (world.root, child.chain[-1]), "parent-a"
    )
    decision = _deploy_as(gateway, "child-a", rollout_percent=50, evidence_refs=NARROW_REFS)
    assert decision["code"] == "CHAIN_CONTINUITY_INVALID"
    assert _rows(tmp_path) == []
