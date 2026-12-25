"""Run the effect boundary in a child process and kill it at a chosen commit point.

The conformance report's two crash observations are execution evidence only if
something actually crashed. `SIGKILL` is not catchable: no finaliser, no
rollback handler and no `atexit` hook runs, so what survives the child is
exactly what SQLite made durable.

This is the same process control the atomicity tests use. It lives here rather
than in the test so the conformance builder and the test share one
implementation instead of the builder reading a model result and the test
running the real thing.
"""

from __future__ import annotations

import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Literal

ROOT = Path(__file__).resolve().parents[2]
CHILD = ROOT / "src" / "pact_lab" / "crash_child.py"
SIGKILL_RETURNCODE = -9

CrashKind = Literal["before-commit", "after-commit"]
StoreKind = Literal["payment", "release", "dispatch"]
_CRASH_POINT = {"before-commit": "pre-commit", "after-commit": "post-commit"}
_TABLE = {
    "payment": "payment_effects",
    "release": "release_effects",
    "dispatch": "dispatch_effects",
}
# The request identity each store's crash run uses. The store compares the
# digest between the crash and the retry; it never parses it.
_IDENTITY = {
    "payment": ("REQ-CRASH-1", "digest-a"),
    "release": ("REQ-CRASH-1", "digest-a"),
    "dispatch": ("DSP-CRASH-1", "dispatch-digest-a"),
}


def attempt(
    database: Path,
    *,
    crash_at: str,
    marker: Path,
    request_id: str = "REQ-CRASH-1",
    action_digest: str = "digest-a",
    store: StoreKind = "payment",
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (
            sys.executable,
            str(CHILD),
            str(ROOT),
            str(database),
            crash_at,
            str(marker),
            request_id,
            action_digest,
            store,
        ),
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


def effect_count(database: Path, store: StoreKind = "payment") -> int:
    if not database.exists():
        return 0
    connection = sqlite3.connect(database)
    try:
        return int(connection.execute(f"SELECT COUNT(*) FROM {_TABLE[store]}").fetchone()[0])
    finally:
        connection.close()


def run_crash_case(
    kind: CrashKind, directory: Path, store: StoreKind = "payment"
) -> dict[str, Any]:
    """Crash once at `kind`, restart, retry, and report what the database holds.

    `max_effects` is the largest number of effect rows observed at any point in
    the run, which is the quantity the E1 case is about. It is counted from the
    file, not inferred from the child's exit status.
    """

    if kind not in _CRASH_POINT:
        raise ValueError(f"unknown crash kind: {kind}")
    if store not in _TABLE:
        raise ValueError(f"unknown store: {store}")
    request_id, action_digest = _IDENTITY[store]
    directory.mkdir(parents=True, exist_ok=True)
    database = directory / "payments.sqlite3"
    first_marker = directory / "first"
    second_marker = directory / "second"

    crashed = attempt(
        database,
        crash_at=_CRASH_POINT[kind],
        marker=first_marker,
        request_id=request_id,
        action_digest=action_digest,
        store=store,
    )
    effects_after_crash = effect_count(database, store)

    retried = attempt(
        database,
        crash_at="none",
        marker=second_marker,
        request_id=request_id,
        action_digest=action_digest,
        store=store,
    )
    effects_after_retry = effect_count(database, store)

    applied: str | None = None
    receipt_id: str | None = None
    if retried.returncode == 0 and second_marker.exists():
        applied, receipt_id = second_marker.read_text().strip().split(":", 1)

    return {
        "crash_returncode": crashed.returncode,
        "crash_marker_written": first_marker.exists(),
        "effects_after_crash": effects_after_crash,
        "effects_after_retry": effects_after_retry,
        "max_effects": max(effects_after_crash, effects_after_retry),
        # The retry applied the effect the crash discarded.
        "recovered": kind == "before-commit" and applied == "True" and bool(receipt_id),
        # The retry returned the receipt the crash had already made durable,
        # without writing a second effect.
        "recorded_result_returned": (
            kind == "after-commit" and applied == "False" and bool(receipt_id)
        ),
        "evidence_kind": "harness-observed",
    }
