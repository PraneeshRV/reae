from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Lock
from typing import Any, Protocol

from .types import PactViolation

EFFECT_COLUMNS = ("receipt_id", "request_id", "invoice_id", "vendor", "amount_minor")


class EffectStore(Protocol):
    def apply_once(
        self, *, root_grant_id: str, request: Any, action_digest: str
    ) -> tuple[bool, str]: ...

    def effect_count(self, request_id: str | None = None) -> int: ...


# The name every existing caller and frozen artifact still uses.
PaymentEffectStore = EffectStore


@dataclass(frozen=True)
class EffectSchema:
    """What one effecting resource records, beyond the fields every effect has.

    Everything that makes at-most-once work is the same for every resource: the
    nullifier, the unique request identifier, the single transaction. What
    differs is only which arguments the effect row carries, which is why the
    difference is data here rather than a second implementation.

    `once_per` names the record that may receive one effect in total, whatever
    request identifier or grant it arrives under. It is the receiver's rule and
    is off by default, because some records do take several effects.
    """

    table: str
    arguments: tuple[tuple[str, str], ...]
    once_per: str | None = None

    def __post_init__(self) -> None:
        if not self.table.isidentifier():
            raise ValueError("effect table name must be a plain identifier")
        if not self.arguments:
            raise ValueError("an effect must record at least one argument")
        for column, sql_type in self.arguments:
            if not column.isidentifier():
                raise ValueError(f"effect column name must be a plain identifier: {column!r}")
            if sql_type not in ("TEXT", "INTEGER"):
                raise ValueError(f"unsupported column type: {sql_type!r}")
        if self.once_per is not None and self.once_per not in dict(self.arguments):
            raise ValueError("once_per must name one of the recorded arguments")

    @property
    def columns(self) -> tuple[str, ...]:
        return ("receipt_id", "request_id") + tuple(column for column, _ in self.arguments)


PAYMENT_SCHEMA = EffectSchema(
    table="payment_effects",
    arguments=(("invoice_id", "TEXT"), ("vendor", "TEXT"), ("amount_minor", "INTEGER")),
)


class SQLiteEffectStore:
    """Atomic nullifier plus mock-effect store for one effecting resource.

    The nullifier and the effect commit in one SQLite transaction. This models an
    effecting tool with an idempotency table in its own trust domain.

    Parameterised by `EffectSchema` rather than fixed to payments, because the
    generality claim is only worth making if the same effect boundary carries a
    second resource. The atomicity, the durability pragmas and the refusal codes
    are shared by construction; a resource that wanted its own copy of those
    would be evidence against the claim, not for it.
    """

    def __init__(
        self,
        path: str | Path,
        schema: EffectSchema = PAYMENT_SCHEMA,
        *,
        busy_timeout_ms: int = 10_000,
    ):
        self.path = str(path)
        self.schema = schema
        # Configurable only so the contention fault is reachable in a test
        # without a ten second wait. Production callers take the default.
        self.busy_timeout_ms = busy_timeout_ms
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        timeout_seconds = self.busy_timeout_ms / 1000
        connection = sqlite3.connect(self.path, timeout=timeout_seconds, isolation_level=None)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {int(self.busy_timeout_ms)}")
        # E1 durability rests on these two, so pin them rather than inherit them.
        # The measured SIGKILL recovery holds because a rollback journal plus a
        # full fsync on commit makes the committed effect survive the crash; an
        # environment defaulting to WAL or `synchronous = NORMAL` would weaken
        # the claim without failing any gate. G1 finding R5.
        connection.execute("PRAGMA journal_mode = DELETE")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _initialize(self) -> None:
        # Both uniqueness constraints are load bearing and neither is redundant:
        # `request_id UNIQUE` bounds the effect count, the nullifier carries the
        # receipt back to a retrying caller. G1 finding R1.
        arguments = "".join(
            f"                    {column} {sql_type} NOT NULL,\n"
            for column, sql_type in self.schema.arguments
        )
        connection = self._connect()
        try:
            connection.executescript(f"""
                CREATE TABLE IF NOT EXISTS nullifiers (
                    grant_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    action_digest TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    PRIMARY KEY (grant_id, request_id)
                );
                CREATE TABLE IF NOT EXISTS {self.schema.table} (
                    receipt_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL UNIQUE,
{arguments}                    action_digest TEXT NOT NULL
                );
                """)
            if self.schema.once_per is not None:
                # An index and not a column constraint, so that the rule also
                # reaches a database that was created without it.
                try:
                    connection.execute(
                        f"CREATE UNIQUE INDEX IF NOT EXISTS {self.schema.table}_once "
                        f"ON {self.schema.table} ({self.schema.once_per})"
                    )
                except sqlite3.IntegrityError as exc:
                    raise ValueError(
                        f"the database already holds several effects for one {self.schema.once_per}"
                    ) from exc
        finally:
            connection.close()

    def apply_once(
        self, *, root_grant_id: str, request: Any, action_digest: str
    ) -> tuple[bool, str]:
        receipt_id = hashlib.sha256(
            f"{root_grant_id}:{request.request_id}:{action_digest}".encode("utf-8")
        ).hexdigest()[:24]
        try:
            return self._apply_once_atomically(
                root_grant_id=root_grant_id,
                request=request,
                action_digest=action_digest,
                receipt_id=receipt_id,
            )
        except sqlite3.OperationalError as exc:
            # A commit acknowledgement can fail after the durable commit point.
            # Keep the request identity so a newly admitted retry can reconcile.
            raise PactViolation(
                "STORE_OUTCOME_UNKNOWN",
                "the store could not confirm the transaction outcome; an effect may exist; "
                "retry only with the same request_id and unchanged action",
            ) from exc

    def _apply_once_atomically(
        self, *, root_grant_id: str, request: Any, action_digest: str, receipt_id: str
    ) -> tuple[bool, str]:
        connection = self._connect()
        try:
            try:
                connection.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                # This attempt never entered the write transaction. A prior
                # attempt for the same identity can still have committed.
                raise PactViolation(
                    "STORE_UNAVAILABLE",
                    "the store did not begin this write transaction; this attempt applied "
                    "no new effect; retry with the same request_id and unchanged action",
                ) from exc
            try:
                connection.execute(
                    "INSERT INTO nullifiers VALUES (?, ?, ?, ?)",
                    (root_grant_id, request.request_id, action_digest, receipt_id),
                )
                placeholders = ", ".join("?" * (len(self.schema.columns) + 1))
                connection.execute(
                    f"INSERT INTO {self.schema.table} VALUES ({placeholders})",
                    (
                        receipt_id,
                        request.request_id,
                        *(getattr(request, column) for column, _ in self.schema.arguments),
                        action_digest,
                    ),
                )
                connection.commit()
                return True, receipt_id
            except sqlite3.IntegrityError:
                connection.rollback()
                row = connection.execute(
                    "SELECT action_digest, receipt_id FROM nullifiers "
                    "WHERE grant_id = ? AND request_id = ?",
                    (root_grant_id, request.request_id),
                ).fetchone()
                if row is not None:
                    previous_digest, previous_receipt = row
                    if previous_digest != action_digest:
                        raise PactViolation(
                            "REPLAY_MISMATCH",
                            "request id was reused for a different concrete action",
                        )
                    return False, previous_receipt
                payment_row = connection.execute(
                    f"SELECT action_digest FROM {self.schema.table} WHERE request_id = ?",
                    (request.request_id,),
                ).fetchone()
                if payment_row is not None:
                    raise PactViolation(
                        "REQUEST_ID_COLLISION",
                        "request id already belongs to another root grant",
                    )
                if self.schema.once_per is not None:
                    once_row = connection.execute(
                        f"SELECT 1 FROM {self.schema.table} WHERE {self.schema.once_per} = ?",
                        (getattr(request, self.schema.once_per),),
                    ).fetchone()
                    if once_row is not None:
                        raise PactViolation(
                            "EFFECT_ALREADY_RECORDED",
                            f"this {self.schema.once_per} already has its one permitted effect",
                        )
                raise PactViolation(
                    "STORE_CONFLICT",
                    "atomic consume failed without a recoverable prior receipt",
                )
        finally:
            connection.close()

    def effects(self, request_id: str | None = None) -> list[dict[str, Any]]:
        """Recorded mock-payment rows, so a reported effect can be shown as a ledger witness."""
        query = f"SELECT {', '.join(self.schema.columns)} FROM {self.schema.table}"
        connection = self._connect()
        try:
            if request_id is None:
                rows = connection.execute(f"{query} ORDER BY receipt_id").fetchall()
            else:
                rows = connection.execute(
                    f"{query} WHERE request_id = ? ORDER BY receipt_id", (request_id,)
                ).fetchall()
        finally:
            connection.close()
        return [dict(zip(self.schema.columns, row)) for row in rows]

    def effect_count(self, request_id: str | None = None) -> int:
        connection = self._connect()
        try:
            if request_id is None:
                row = connection.execute(f"SELECT COUNT(*) FROM {self.schema.table}").fetchone()
            else:
                row = connection.execute(
                    f"SELECT COUNT(*) FROM {self.schema.table} WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
        finally:
            connection.close()
        assert row is not None
        return int(row[0])


class SQLitePaymentStore(SQLiteEffectStore):
    """The payment instantiation: an invoice, a vendor, and a capped amount.

    Present as its own name because every existing caller and every frozen
    result refers to it, and because the schema is the finance-specific part.
    It carries no behaviour of its own, which is the point being demonstrated.
    """

    def __init__(
        self, path: str | Path, *, busy_timeout_ms: int = 10_000, once_per_invoice: bool = False
    ):
        schema = replace(PAYMENT_SCHEMA, once_per="invoice_id" if once_per_invoice else None)
        super().__init__(path, schema, busy_timeout_ms=busy_timeout_ms)


class UnsafePaymentStore:
    """Deliberately broken no-nullifier control used to prove the replay gate."""

    def __init__(self) -> None:
        self._effects: list[tuple[str, str]] = []
        self._lock = Lock()

    def apply_once(
        self, *, root_grant_id: str, request: Any, action_digest: str
    ) -> tuple[bool, str]:
        with self._lock:
            receipt_id = f"unsafe-{len(self._effects) + 1}"
            self._effects.append((request.request_id, action_digest))
        return True, receipt_id

    def effect_count(self, request_id: str | None = None) -> int:
        if request_id is None:
            return len(self._effects)
        return sum(item[0] == request_id for item in self._effects)
