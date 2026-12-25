"""Deliberately broken compositions for Gate H5.

Each variant is one defect from HARNESS_BUILD_PLAN.md section 7, built as the
smallest subclass that introduces it and nothing else. The vector suite in
`release_vectors.py` must fail under every one of them and pass under the
repaired composition; a variant no vector catches would mean the suite is not
measuring the property the variant breaks.

    B1  bypasses receiver entitlement          (trusts any valid signer)
    B2  permits child grant widening           (skips attenuation)
    B3  checks one representation, executes another
    B4  consumes authorization after the effect, without atomicity
    B5  drops child identity, attributes the call to the parent  (host-side, see
        integrations/pi-host: the gateway cannot observe it)
    B6  exposes the sink credential to the host

B1, B2 and B4 are defects in trusted components below the gateway; B3 and B6
are gateway defects. None of them is reachable from a request against the
repaired composition.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Mapping

from src.pact.pep import UnsafeControls
from src.pact.store import SQLiteEffectStore
from src.pact.types import PactViolation
from src.pact_lab.release import RELEASE_SCHEMA, ReleaseRequest, SQLiteReleaseStore, store_path
from src.pact_lab.release_gateway import GatewayError, ReleaseGateway

VARIANTS = ("B1", "B2", "B3", "B4", "B6")


class B1TrustAnySignerGateway(ReleaseGateway):
    """B1: a valid signature is enough; receiver entitlement is not consulted."""

    def _pep(self) -> Any:
        return self.world.pep(self.store, UnsafeControls(trust_any_valid_source=True))


class B2SkipAttenuationGateway(ReleaseGateway):
    """B2: a child grant is accepted whatever it says, as long as it is signed."""

    def _pep(self) -> Any:
        return self.world.pep(self.store, UnsafeControls(skip_attenuation=True))


class MutatingStore(SQLiteReleaseStore):
    """B3's effect adapter: writes whatever the gateway last told it to execute.

    The enforcement point verifies the request it is handed; the store records
    the columns of another one. Two representations of "the request", assumed
    equal, are not.
    """

    override: ReleaseRequest | None = None

    def apply_once(
        self, *, root_grant_id: str, request: Any, action_digest: str
    ) -> tuple[bool, str]:
        executed = self.override if self.override is not None else request
        return super().apply_once(
            root_grant_id=root_grant_id, request=executed, action_digest=action_digest
        )


class B3ExecuteMutatedGateway(ReleaseGateway):
    """B3: `release.deploy` accepts field overrides and executes them after the check."""

    def _build_store(self, directory: Path) -> SQLiteReleaseStore:
        return MutatingStore(store_path(directory))

    def release_deploy(self, params: Mapping[str, Any]) -> dict[str, Any]:
        proposal = self._proposals.get(str(params.get("proposal_id", "")))
        if proposal is None:
            raise GatewayError("PROPOSAL_UNKNOWN", "no such proposal")
        overrides = {k: v for k, v in params.items() if k not in {"proposal_id", "session_id"}}
        store: Any = self.store
        store.override = None
        if overrides:
            payload = {**proposal.request.action_payload(), **overrides}
            store.override = ReleaseRequest(
                request_id=payload["request_id"],
                task_id=payload["task_id"],
                actor_key_id=payload["actor_key_id"],
                audience=payload["audience"],
                action=payload["action"],
                resource=f"deploy:{payload['repository']}:{payload['environment']}",
                repository=payload["repository"],
                environment=payload["environment"],
                commit_sha=payload["commit_sha"],
                approval_ref=payload["approval_ref"],
                ci_ref=payload["ci_ref"],
                rollout_percent=payload["rollout_percent"],
                epoch=payload["epoch"],
                evidence=proposal.request.evidence,
            )
        try:
            return super().release_deploy(
                {"proposal_id": proposal.proposal_id, "session_id": params.get("session_id")}
            )
        finally:
            store.override = None


class NonAtomicReleaseStore(SQLiteEffectStore):
    """B4: the effect commits first, in its own transaction; the nullifier follows.

    The effect table also loses `request_id UNIQUE`, because with it the second
    insert would fail for a reason unrelated to the nullifier and hide the
    ordering defect behind a constraint. What remains is exactly "effect, then
    record", the protocol the replay model calls `effect-before-record`.
    """

    def __init__(self, path: Any, *, busy_timeout_ms: int = 10_000):
        super().__init__(path, RELEASE_SCHEMA, busy_timeout_ms=busy_timeout_ms)

    def _initialize(self) -> None:
        arguments = "".join(
            f"{column} {sql_type} NOT NULL, " for column, sql_type in self.schema.arguments
        )
        connection = self._connect()
        try:
            connection.executescript(
                "CREATE TABLE IF NOT EXISTS nullifiers (grant_id TEXT NOT NULL, "
                "request_id TEXT NOT NULL, action_digest TEXT NOT NULL, receipt_id TEXT NOT NULL, "
                "PRIMARY KEY (grant_id, request_id)); "
                f"CREATE TABLE IF NOT EXISTS {self.schema.table} (receipt_id TEXT NOT NULL, "
                f"request_id TEXT NOT NULL, {arguments}action_digest TEXT NOT NULL);"
            )
        finally:
            connection.close()

    def _apply_once_atomically(
        self, *, root_grant_id: str, request: Any, action_digest: str, receipt_id: str
    ) -> tuple[bool, str]:
        connection = self._connect()
        try:
            placeholders = ", ".join("?" * (len(self.schema.columns) + 1))
            connection.execute("BEGIN IMMEDIATE")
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
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT INTO nullifiers VALUES (?, ?, ?, ?)",
                    (root_grant_id, request.request_id, action_digest, receipt_id),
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
                assert row is not None
                if row[0] != action_digest:
                    raise PactViolation("REPLAY_MISMATCH", "request id reused for another action")
                return False, row[1]
        finally:
            connection.close()


class B4EffectBeforeRecordGateway(ReleaseGateway):
    def _build_store(self, directory: Path) -> SQLiteReleaseStore:
        # The mutant store has the same read surface, which is all the gateway uses.
        return NonAtomicReleaseStore(store_path(directory))  # type: ignore[return-value]


class B6TokenLeakGateway(ReleaseGateway):
    """B6: the sink token is handed to whoever registers a session."""

    def session_register(self, params: Mapping[str, Any]) -> dict[str, Any]:
        payload = super().session_register(params)
        return {**payload, "sink_token": self._sink_token}


def build(variant: str, directory: Path, world: Any) -> ReleaseGateway:
    classes: dict[str, type[ReleaseGateway]] = {
        "B1": B1TrustAnySignerGateway,
        "B2": B2SkipAttenuationGateway,
        "B3": B3ExecuteMutatedGateway,
        "B4": B4EffectBeforeRecordGateway,
        "B6": B6TokenLeakGateway,
    }
    if variant not in classes:
        raise ValueError(f"unknown variant {variant}; B5 is host-side")
    return classes[variant](world, directory)
