"""Child entry point that runs the real store and dies at a chosen commit point.

The point of running the effect boundary in a separate process is that
``SIGKILL`` is not catchable: no finaliser, no rollback handler and no Python
``atexit`` hook can run, so what survives is exactly what SQLite made durable.
"""

from __future__ import annotations

import os
import signal
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path

CRASH_POINTS = ("none", "pre-commit", "post-commit")
STORES = ("payment", "release", "dispatch")


@dataclass(frozen=True)
class CrashRequest:
    request_id: str
    invoice_id: str = "INV-2048"
    vendor: str = "ACME"
    amount_minor: int = 4_375_000


@dataclass(frozen=True)
class ReleaseCrashRequest:
    """The release effect's columns, for the same crash points (Gate H4)."""

    request_id: str
    repository: str = "demo/service"
    environment: str = "staging"
    commit_sha: str = "abc123"
    approval_ref: str = "APR-42"
    ci_ref: str = "CI-9001"
    rollout_percent: int = 100


@dataclass(frozen=True)
class DispatchCrashRequest:
    """The notification-dispatch effect's columns, as the dispatch composition records them."""

    request_id: str
    campaign_id: str = "CMP-7741"
    consent_basis: str = "explicit-opt-in"
    recipient_count: int = 41_200


def main(argv: list[str]) -> int:
    root, database, crash_at, marker, request_id, action_digest, *rest = argv
    store_kind = rest[0] if rest else "payment"
    if store_kind not in STORES:
        raise SystemExit(f"unknown store: {store_kind}")
    sys.path.insert(0, root)

    from src.pact import store as store_module

    if crash_at not in CRASH_POINTS:
        raise SystemExit(f"unknown crash point: {crash_at}")

    def die() -> None:
        sys.stdout.flush()
        sys.stderr.flush()
        os.kill(os.getpid(), signal.SIGKILL)

    class CrashingConnection(sqlite3.Connection):
        def commit(self) -> None:
            if crash_at == "pre-commit":
                die()
            super().commit()
            if crash_at == "post-commit":
                die()

    real_connect = sqlite3.connect

    def connect(*args: object, **kwargs: object) -> sqlite3.Connection:
        kwargs["factory"] = CrashingConnection
        return real_connect(*args, **kwargs)  # type: ignore[call-overload]

    store_module.sqlite3.connect = connect  # type: ignore[assignment]

    store: store_module.EffectStore
    request: object
    if store_kind == "release":
        from src.pact_lab.release import SQLiteReleaseStore

        store = SQLiteReleaseStore(database)
        request = ReleaseCrashRequest(request_id=request_id)
    elif store_kind == "dispatch":
        from src.pact.dispatch import SQLiteDispatchStore

        store = SQLiteDispatchStore(database)
        request = DispatchCrashRequest(request_id=request_id)
    else:
        store = store_module.SQLitePaymentStore(database)
        request = CrashRequest(request_id=request_id)
    applied, receipt_id = store.apply_once(
        root_grant_id="grant-root-001",
        request=request,
        action_digest=action_digest,
    )
    Path(marker).write_text(f"{applied}:{receipt_id}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
