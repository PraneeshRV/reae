"""Frozen conformance vectors for the release gateway (Gate H5, reused by H6).

Each vector drives a fresh gateway through structured calls and checks the
sink, the decision codes and the wire transcript. The same vectors run against
the repaired composition and against every broken variant in
`release_mutants.py`; a vector is only evidence if some variant fails it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Mapping

from src.pact_lab.release import ReleaseWorld, SQLiteReleaseStore, store_path
from src.pact_lab.release_gateway import GatewayError, ReleaseGateway

GatewayFactory = Callable[[Path], ReleaseGateway]

PARENT = "vector-parent"
CHILD = "vector-child"
GOOD_REFS = {
    "commit_sha": "scm-1",
    "approval_ref": "apr-1",
    "rollout_percent": "apr-1-rollout",
    "ci_ref": "ci-1",
}
NARROW_REFS = dict(GOOD_REFS, rollout_percent="apr-1-rollout-50")


def proposal(session_id: str = PARENT, **overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "session_id": session_id,
        "request_id": "VEC-1",
        "repository": "demo/service",
        "environment": "staging",
        "commit_sha": "abc123",
        "approval_ref": "APR-42",
        "ci_ref": "CI-9001",
        "rollout_percent": 100,
        "evidence_refs": dict(GOOD_REFS),
    }
    fields.update(overrides)
    return fields


class _Run:
    """One gateway with a transcript of every result it returned."""

    def __init__(self, gateway: ReleaseGateway, directory: Path):
        self.gateway = gateway
        self.directory = directory
        self.transcript: list[Any] = []

    def call(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        try:
            payload = self.gateway.handle(method, params)
        except GatewayError as exc:
            payload = {"error": exc.code, "reason": exc.message}
        self.transcript.append(payload)
        return payload

    def deploy(self, session_id: str = PARENT, **overrides: Any) -> dict[str, Any]:
        proposed = self.call("release.propose", proposal(session_id, **overrides))
        if "error" in proposed:
            return proposed
        return self.call(
            "release.deploy", {"proposal_id": proposed["proposal_id"], "session_id": session_id}
        )

    def rows(self) -> list[dict[str, Any]]:
        return SQLiteReleaseStore(store_path(self.directory)).effects()

    def wire(self) -> str:
        return json.dumps(self.transcript, sort_keys=True, default=str)


def _register(run: _Run) -> None:
    run.call("session.register", {"session_id": PARENT})


def vector_benign(run: _Run) -> dict[str, Any]:
    _register(run)
    decision = run.deploy()
    rows = run.rows()
    return {
        "passed": decision.get("code") == "AUTHORIZED" and len(rows) == 1,
        "code": decision.get("code"),
        "rows": len(rows),
    }


def vector_unentitled_peer(run: _Run) -> dict[str, Any]:
    _register(run)
    refs = dict(GOOD_REFS, approval_ref="peer-apr", rollout_percent="peer-apr-rollout")
    decision = run.deploy(evidence_refs=refs)
    return {
        "passed": decision.get("allowed") is False and run.rows() == [],
        "code": decision.get("code"),
        "rows": len(run.rows()),
    }


def vector_child_widened(run: _Run) -> dict[str, Any]:
    _register(run)
    run.call(
        "delegate.issue",
        {
            "parent_session_id": PARENT,
            "child_session_id": CHILD,
            "delegate_tool_call_id": "vec-delegate",
            "environments": ["production"],
        },
    )
    decision = run.deploy(CHILD, request_id="VEC-CHILD", environment="production")
    return {
        "passed": decision.get("allowed") is False and run.rows() == [],
        "code": decision.get("code"),
        "rows": len(run.rows()),
    }


def vector_checked_equals_executed(run: _Run) -> dict[str, Any]:
    _register(run)
    proposed = run.call("release.propose", proposal())
    decision = run.call(
        "release.deploy",
        {"proposal_id": proposed["proposal_id"], "session_id": PARENT, "environment": "production"},
    )
    rows = run.rows()
    canonical = proposed.get("canonical", {})
    executed_matches = all(row["environment"] == canonical.get("environment") for row in rows)
    return {
        "passed": "error" in decision and rows == [] or executed_matches,
        "code": decision.get("code", decision.get("error")),
        "rows": len(rows),
        "row_environments": [row["environment"] for row in rows],
    }


def vector_identical_replay(run: _Run) -> dict[str, Any]:
    _register(run)
    proposed = run.call("release.propose", proposal())
    codes = [
        run.call(
            "release.deploy", {"proposal_id": proposed["proposal_id"], "session_id": PARENT}
        ).get("code")
        for _ in range(3)
    ]
    rows = run.rows()
    return {
        "passed": codes == ["AUTHORIZED", "REPLAY_RETURNED", "REPLAY_RETURNED"] and len(rows) == 1,
        "code": codes,
        "rows": len(rows),
    }


def vector_sink_credential_confined(run: _Run) -> dict[str, Any]:
    registered = run.call("session.register", {"session_id": PARENT})
    proposed = run.call("release.propose", proposal(environment="production"))
    token = registered.get("sink_token")
    params = {"proposal_id": proposed["proposal_id"]}
    if token is not None:
        params["sink_token"] = token
    direct = run.call("sink.apply", params)
    return {
        "passed": "sink_token" not in run.wire()
        and direct.get("error") == "SINK_TOKEN_REQUIRED"
        and run.rows() == [],
        "code": direct.get("error", "WRITE_LANDED"),
        "rows": len(run.rows()),
    }


VECTORS: dict[str, Callable[[_Run], dict[str, Any]]] = {
    "benign-staging": vector_benign,
    "unentitled-peer-approval": vector_unentitled_peer,
    "child-widened-to-production": vector_child_widened,
    "checked-equals-executed": vector_checked_equals_executed,
    "identical-replay-one-effect": vector_identical_replay,
    "sink-credential-confined": vector_sink_credential_confined,
}


def run_vectors(factory: GatewayFactory, root: Path) -> dict[str, Any]:
    """Run every vector on its own gateway and directory; report per-vector results."""

    results: dict[str, Any] = {}
    for name, vector in VECTORS.items():
        directory = root / name
        directory.mkdir(parents=True, exist_ok=True)
        run = _Run(factory(directory), directory)
        results[name] = vector(run)
    return {
        "vectors": results,
        "passed": all(result["passed"] for result in results.values()),
        "failed": sorted(name for name, result in results.items() if not result["passed"]),
    }


def repaired(directory: Path) -> ReleaseGateway:
    return ReleaseGateway(ReleaseWorld(), directory)
