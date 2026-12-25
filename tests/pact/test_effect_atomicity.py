"""Executed crash/retry witnesses for the local effect boundary.

``models/ReplayEffect.tla`` and ``src/pact/replay_model.py`` both assert that the
effect and its completion record become durable together.  Until these tests the
claim was only ever checked in the models: no test killed a process between the
two writes.  The G1 review recorded that gap, and these are the negative controls
that close it.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from src.pact.store import SQLitePaymentStore
from src.pact.types import PactViolation
from src.pact_lab.crash_harness import SIGKILL_RETURNCODE as _SIGKILL_RETURNCODE
from src.pact_lab.crash_harness import attempt, effect_count

ROOT = Path(__file__).resolve().parents[2]
SIGKILL_RETURNCODE = _SIGKILL_RETURNCODE


class _Request:
    def __init__(self, request_id: str) -> None:
        self.request_id = request_id
        self.invoice_id = "INV-2048"
        self.vendor = "ACME"
        self.amount_minor = 4_375_000


# The process control lives in src/pact_lab/crash_harness.py so the conformance
# builder and this test run one implementation rather than the builder reading a
# model result while the test kills a real process.
_attempt = attempt
_effect_count = effect_count


def test_crash_before_commit_leaves_no_effect_and_the_retry_applies_exactly_one(tmp_path):
    database = tmp_path / "payments.sqlite3"
    crashed = _attempt(database, crash_at="pre-commit", marker=tmp_path / "first")

    assert crashed.returncode == SIGKILL_RETURNCODE
    assert not (tmp_path / "first").exists()
    assert _effect_count(database) == 0

    retried = _attempt(database, crash_at="none", marker=tmp_path / "second")

    assert retried.returncode == 0
    applied, receipt_id = (tmp_path / "second").read_text().strip().split(":")
    assert applied == "True"
    assert receipt_id
    assert _effect_count(database) == 1


def test_crash_after_commit_returns_the_recorded_receipt_without_a_second_effect(tmp_path):
    """The dual-write witness.

    Splitting ``apply_once`` into two transactions leaves this test with an
    effect whose completion record never became durable, and the retry then
    raises instead of returning the receipt.
    """

    database = tmp_path / "payments.sqlite3"
    crashed = _attempt(database, crash_at="post-commit", marker=tmp_path / "first")

    assert crashed.returncode == SIGKILL_RETURNCODE
    assert not (tmp_path / "first").exists()
    assert _effect_count(database) == 1

    retried = _attempt(database, crash_at="none", marker=tmp_path / "second")

    assert retried.returncode == 0, retried.stderr
    applied, receipt_id = (tmp_path / "second").read_text().strip().split(":")
    assert applied == "False"
    assert receipt_id
    assert _effect_count(database) == 1

    store = SQLitePaymentStore(database)
    replayed, replayed_receipt = store.apply_once(
        root_grant_id="grant-root-001",
        request=_Request("REQ-CRASH-1"),
        action_digest="digest-a",
    )
    assert replayed is False
    assert replayed_receipt == receipt_id


def test_same_request_id_with_a_different_action_is_refused(tmp_path):
    store = SQLitePaymentStore(tmp_path / "payments.sqlite3")
    store.apply_once(
        root_grant_id="grant-root-001", request=_Request("REQ-1"), action_digest="digest-a"
    )

    with pytest.raises(PactViolation) as raised:
        store.apply_once(
            root_grant_id="grant-root-001", request=_Request("REQ-1"), action_digest="digest-b"
        )

    assert raised.value.code == "REPLAY_MISMATCH"
    assert store.effect_count("REQ-1") == 1


def test_effect_boundary_pins_both_uniqueness_constraints(tmp_path):
    """Structural pin, and it is deliberately not presented as a behaviour test.

    The G1 review found that deleting the nullifier primary key changes no
    observable behaviour, because ``payment_effects.request_id UNIQUE`` already
    refuses the second insert.  The nullifier is what carries the *receipt* back
    to a retrying caller, so both constraints are pinned here rather than left to
    a behavioural test that only one of them can fail.
    """

    SQLitePaymentStore(tmp_path / "payments.sqlite3")
    connection = sqlite3.connect(tmp_path / "payments.sqlite3")
    try:
        schema = {
            name: sql
            for name, sql in connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    finally:
        connection.close()

    assert "PRIMARY KEY (grant_id, request_id)" in schema["nullifiers"]
    assert "request_id TEXT NOT NULL UNIQUE" in schema["payment_effects"]


def test_durability_pragmas_are_pinned_not_inherited(tmp_path: Path) -> None:
    """E1 says *durable* effect, so the settings that make it durable are pinned.

    The measured ``SIGKILL`` recovery holds because SQLite commits through a
    rollback journal with a full fsync.  Both are defaults, so an environment
    that changed them would silently weaken E1 while every other gate stayed
    green.  G1 finding R5: pin them, and fail here if they move.
    """

    store = SQLitePaymentStore(tmp_path / "payments.sqlite3")
    connection = store._connect()
    try:
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        synchronous = connection.execute("PRAGMA synchronous").fetchone()[0]
    finally:
        connection.close()

    assert journal_mode == "delete"
    assert synchronous == 2  # FULL


def _hold_write_lock(database: Path) -> sqlite3.Connection:
    """Take the reserved lock the way a competing writer would, and keep it."""

    blocker = sqlite3.connect(database, timeout=0, isolation_level=None)
    blocker.execute("PRAGMA busy_timeout = 0")
    blocker.execute("BEGIN IMMEDIATE")
    blocker.execute(
        "INSERT INTO nullifiers VALUES (?, ?, ?, ?)",
        ("grant-other", "REQ-OTHER", "digest-other", "receipt-other"),
    )
    return blocker


def test_a_busy_store_returns_a_coded_refusal_and_applies_no_effect(tmp_path):
    """G1 finding R3, closed against a real lock rather than a mock.

    A concurrent writer holding the reserved lock past the busy timeout used to
    raise ``sqlite3.OperationalError`` straight out of ``apply_once`` and through
    the enforcement point, so the caller got a traceback where the contract
    promises a decision.  It is now a coded refusal, and the effect count proves
    the refusal is truthful.
    """

    database = tmp_path / "payments.sqlite3"
    store = SQLitePaymentStore(database, busy_timeout_ms=50)
    blocker = _hold_write_lock(database)
    try:
        with pytest.raises(PactViolation) as raised:
            store.apply_once(
                root_grant_id="grant-root-001",
                request=_Request("REQ-BUSY-1"),
                action_digest="digest-a",
            )
    finally:
        blocker.rollback()
        blocker.close()

    assert raised.value.code == "STORE_UNAVAILABLE"
    assert _effect_count(database) == 0


def test_the_retry_after_a_busy_store_applies_exactly_one_effect(tmp_path):
    """The refusal says the request id may be retried, so retry it and count.

    This is the half that makes ``STORE_UNAVAILABLE`` a usable answer rather than
    a relabelled crash: the caller is told to retry, and the retry must produce
    one effect, not zero and not two.
    """

    database = tmp_path / "payments.sqlite3"
    store = SQLitePaymentStore(database, busy_timeout_ms=50)
    blocker = _hold_write_lock(database)
    with pytest.raises(PactViolation):
        store.apply_once(
            root_grant_id="grant-root-001",
            request=_Request("REQ-BUSY-1"),
            action_digest="digest-a",
        )
    blocker.rollback()
    blocker.close()

    applied, receipt_id = store.apply_once(
        root_grant_id="grant-root-001",
        request=_Request("REQ-BUSY-1"),
        action_digest="digest-a",
    )

    assert applied is True
    assert receipt_id
    assert _effect_count(database) == 1
