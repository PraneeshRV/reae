"""Gate H4: effects and replay on the release path.

Pass criteria from HARNESS_BUILD_PLAN.md: one authorized request creates at
most one local effect; a conflicting payload is not treated as the same
successful request. The matrix is identical replay, changed-payload replay,
concurrent submission (threads on one store, and separate gateway processes on
one sink file), gateway restart, and a SIGKILL before and after the commit.
Every count is read from the SQLite sink.
"""

from __future__ import annotations

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from src.pact_lab.crash_harness import run_crash_case
from src.pact_lab.release import ReleaseWorld, SQLiteReleaseStore, store_path
from src.pact_lab.release_gateway import GATEWAY_PATH, ReleaseGateway

PARENT = "parent-session"
GOOD_REFS = {
    "commit_sha": "scm-1",
    "approval_ref": "apr-1",
    "rollout_percent": "apr-1-rollout",
    "ci_ref": "ci-1",
}
NARROW_REFS = dict(GOOD_REFS, rollout_percent="apr-1-rollout-50")


def _proposal(**overrides):
    fields = {
        "session_id": PARENT,
        "request_id": "REL-1",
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


def _gateway(directory: Path) -> ReleaseGateway:
    gateway = ReleaseGateway(ReleaseWorld(), directory)
    gateway.handle("session.register", {"session_id": PARENT})
    return gateway


def _rows(directory: Path) -> list[dict]:
    return SQLiteReleaseStore(store_path(directory)).effects()


def test_identical_replay_returns_the_same_receipt_with_one_effect(tmp_path: Path):
    gateway = _gateway(tmp_path)
    proposal = gateway.handle("release.propose", _proposal())
    outcomes = [
        gateway.handle(
            "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
        )
        for _ in range(5)
    ]
    assert [o["code"] for o in outcomes] == ["AUTHORIZED"] + ["REPLAY_RETURNED"] * 4
    assert len({o["receipt_id"] for o in outcomes}) == 1
    assert len(_rows(tmp_path)) == 1


def test_changed_payload_replay_is_refused_and_leaves_the_original_effect(tmp_path: Path):
    gateway = _gateway(tmp_path)
    first = gateway.handle("release.propose", _proposal())
    assert gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": first["proposal_id"]}
    )["code"] == ("AUTHORIZED")
    conflicting = gateway.handle(
        "release.propose", _proposal(rollout_percent=50, evidence_refs=NARROW_REFS)
    )
    decision = gateway.handle(
        "release.deploy", {"session_id": PARENT, "proposal_id": conflicting["proposal_id"]}
    )
    assert decision["code"] == "REPLAY_MISMATCH"
    assert decision["allowed"] is False
    assert decision["receipt_id"] is None
    rows = _rows(tmp_path)
    assert len(rows) == 1 and rows[0]["rollout_percent"] == 100


def test_concurrent_identical_submissions_apply_exactly_one_effect(tmp_path: Path):
    gateway = _gateway(tmp_path)
    proposal = gateway.handle("release.propose", _proposal())
    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(
            pool.map(
                lambda _: gateway.handle(
                    "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
                ),
                range(16),
            )
        )
    codes = sorted(o["code"] for o in outcomes)
    assert codes.count("AUTHORIZED") == 1
    assert codes.count("REPLAY_RETURNED") == 15
    assert len({o["receipt_id"] for o in outcomes}) == 1
    assert len(_rows(tmp_path)) == 1


def test_concurrent_conflicting_submissions_admit_one_and_refuse_the_rest(tmp_path: Path):
    gateway = _gateway(tmp_path)
    full = gateway.handle("release.propose", _proposal())
    half = gateway.handle(
        "release.propose", _proposal(rollout_percent=50, evidence_refs=NARROW_REFS)
    )
    proposals = [full["proposal_id"], half["proposal_id"]] * 8
    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(
            pool.map(
                lambda pid: gateway.handle(
                    "release.deploy", {"session_id": PARENT, "proposal_id": pid}
                ),
                proposals,
            )
        )
    codes = [o["code"] for o in outcomes]
    assert codes.count("AUTHORIZED") == 1
    assert codes.count("REPLAY_RETURNED") == 7
    assert codes.count("REPLAY_MISMATCH") == 8
    rows = _rows(tmp_path)
    assert len(rows) == 1
    winner = next(o for o in outcomes if o["code"] == "AUTHORIZED")
    assert rows[0]["receipt_id"] == winner["receipt_id"]


class _Process:
    """One stdio gateway on a shared sink directory."""

    def __init__(self, directory: Path):
        self.process = subprocess.Popen(
            (sys.executable, str(GATEWAY_PATH)),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={"PACT_RELEASE_GATEWAY_DIR": str(directory), "PATH": "/usr/bin:/bin"},
        )
        self.next_id = 0

    def send(self, method: str, params: dict) -> None:
        assert self.process.stdin is not None
        self.next_id += 1
        self.process.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
            + "\n"
        )
        self.process.stdin.flush()

    def receive(self) -> dict:
        assert self.process.stdout is not None
        return json.loads(self.process.stdout.readline())

    def call(self, method: str, params: dict) -> dict:
        self.send(method, params)
        return self.receive()

    def close(self) -> int:
        assert self.process.stdin is not None
        self.process.stdin.close()
        code = self.process.wait(timeout=60)
        assert self.process.stdout is not None and self.process.stderr is not None
        self.process.stdout.close()
        self.process.stderr.close()
        return code


def test_separate_gateway_processes_on_one_sink_apply_exactly_one_effect(tmp_path: Path):
    """Four processes, four worlds, one nullifier file: SQLite serialises the write."""

    processes = [_Process(tmp_path) for _ in range(4)]
    try:
        proposal_ids = []
        for process in processes:
            process.call("session.register", {"session_id": PARENT})
            proposal_ids.append(
                process.call("release.propose", _proposal())["result"]["proposal_id"]
            )
        assert len(set(proposal_ids)) == 1, "same canonical content in every process"
        # Send every deploy before reading any reply so the writes overlap.
        for process, proposal_id in zip(processes, proposal_ids):
            process.send("release.deploy", {"session_id": PARENT, "proposal_id": proposal_id})
        outcomes = [process.receive()["result"] for process in processes]
    finally:
        for process in processes:
            assert process.close() == 0
    codes = sorted(o["code"] for o in outcomes)
    assert codes == ["AUTHORIZED", "REPLAY_RETURNED", "REPLAY_RETURNED", "REPLAY_RETURNED"]
    assert len({o["receipt_id"] for o in outcomes}) == 1
    assert len(_rows(tmp_path)) == 1


def test_gateway_restart_keeps_the_nullifier_and_loses_only_proposals(tmp_path: Path):
    first = _Process(tmp_path)
    try:
        first.call("session.register", {"session_id": PARENT})
        proposal = first.call("release.propose", _proposal())["result"]
        decision = first.call(
            "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
        )["result"]
        assert decision["code"] == "AUTHORIZED"
    finally:
        assert first.close() == 0

    second = _Process(tmp_path)
    try:
        # The old proposal id is unknown to the new process: no deploy without a fresh check.
        stale = second.call(
            "release.deploy", {"session_id": PARENT, "proposal_id": proposal["proposal_id"]}
        )
        assert stale["error"]["data"]["code"] == "PROPOSAL_UNKNOWN"
        second.call("session.register", {"session_id": PARENT})
        again = second.call("release.propose", _proposal())["result"]
        replay = second.call(
            "release.deploy", {"session_id": PARENT, "proposal_id": again["proposal_id"]}
        )["result"]
        assert replay["code"] == "REPLAY_RETURNED"
        assert replay["receipt_id"] == decision["receipt_id"]
        receipt = second.call("receipt.get", {"receipt_id": decision["receipt_id"]})["result"]
        assert receipt["effects"][0]["request_id"] == "REL-1"
        conflicting = second.call(
            "release.propose", _proposal(rollout_percent=50, evidence_refs=NARROW_REFS)
        )["result"]
        mismatch = second.call(
            "release.deploy", {"session_id": PARENT, "proposal_id": conflicting["proposal_id"]}
        )
        assert mismatch["result"]["code"] == "REPLAY_MISMATCH"
    finally:
        assert second.close() == 0
    assert len(_rows(tmp_path)) == 1


def test_sigkill_before_and_after_commit_leaves_at_most_one_release_effect(tmp_path: Path):
    before = run_crash_case("before-commit", tmp_path / "before", store="release")
    after = run_crash_case("after-commit", tmp_path / "after", store="release")
    for observation in (before, after):
        assert observation["crash_returncode"] == -9
        assert observation["crash_marker_written"] is False
        assert observation["max_effects"] == 1
    assert before["effects_after_crash"] == 0 and before["recovered"] is True
    assert after["effects_after_crash"] == 1 and after["recorded_result_returned"] is True
