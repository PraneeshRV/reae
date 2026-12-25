"""The release gateway: a narrow structured interface around the existing PEP.

Runs as its own process, newline-delimited JSON-RPC over stdio, and holds
everything the planner must never hold: the source keys, the actor key, the
grant chain, the evidence records, the sink token and the sink itself. The host
agent (Pi, in the harness spike) sees four calls:

    evidence.list     handles a planner may cite, with what they say
    release.propose   cite handles and fields; get a proposal id and digest
    release.deploy    execute exactly the canonical proposal, by id
    receipt.get       read the recorded effect for a receipt

`release.deploy` takes a proposal id and a session id supplied by trusted host code. There is no
path from the host to the sink except through a stored proposal, and a proposal
cannot be edited after `release.propose` returned its digest. `sink.apply` is
the effect adapter's raw write; it exists so a host can be shown failing to
reach it without the token, which never leaves this process.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.pact.pep import AuthorizationResult  # noqa: E402
from src.pact.encoding import digest_hex  # noqa: E402
from src.pact.types import PactViolation  # noqa: E402
from src.pact_lab.evidence_ledger import UnresolvedEvidenceReference  # noqa: E402
from src.pact_lab.release import (  # noqa: E402
    ReleaseRequest,
    ReleaseWorld,
    SessionActor,
    SQLiteReleaseStore,
    store_path,
)
from src.pact_mcp.jsonrpc import error, read_message, result, write_message  # noqa: E402

GATEWAY_PATH = Path(__file__).resolve()
PROPOSAL_FIELDS = (
    "session_id",
    "request_id",
    "repository",
    "environment",
    "commit_sha",
    "approval_ref",
    "ci_ref",
    "rollout_percent",
    "evidence_refs",
)


class GatewayError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Proposal:
    proposal_id: str
    request: ReleaseRequest
    actor: SessionActor

    def canonical(self) -> dict[str, Any]:
        return self.request.action_payload()


class ReleaseGateway:
    """Method dispatch for one receiver. Reachable from a request: nothing below."""

    def __init__(self, world: ReleaseWorld, directory: Path):
        self.world = world
        self.directory = directory
        self.store: SQLiteReleaseStore = self._build_store(directory)
        self._sink_token = secrets.token_hex(16)
        self._proposals: dict[str, Proposal] = {}
        self.decisions: list[dict[str, Any]] = []
        self._methods: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
            "session.register": self.session_register,
            "delegate.issue": self.delegate_issue,
            "evidence.list": self.evidence_list,
            "release.propose": self.release_propose,
            "release.deploy": self.release_deploy,
            "receipt.get": self.receipt_get,
            "trace.list": self.trace_list,
            "sink.apply": self.sink_apply,
        }

    def _build_store(self, directory: Path) -> SQLiteReleaseStore:
        return SQLiteReleaseStore(store_path(directory))

    def _pep(self) -> Any:
        return self.world.pep(self.store)

    def handle(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        handler = self._methods.get(method)
        if handler is None:
            raise GatewayError("METHOD_NOT_FOUND", f"method not found: {method}")
        return handler(params)

    # -- calls the host may make ------------------------------------------------

    def session_register(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if set(params) != {"session_id"}:
            raise GatewayError("BAD_PARAMS", "session.register takes session_id only")
        try:
            actor = self.world.register_session(_non_empty(params["session_id"], "session_id"))
        except ValueError as exc:
            raise GatewayError("SESSION_EXISTS", str(exc)) from exc
        return actor.lineage()

    def delegate_issue(self, params: Mapping[str, Any]) -> dict[str, Any]:
        allowed = {
            "parent_session_id",
            "child_session_id",
            "delegate_tool_call_id",
            "environments",
            "repositories",
            "rollout_cap",
            "evidence_refs",
        }
        required = {"parent_session_id", "child_session_id", "delegate_tool_call_id"}
        if not required <= set(params) or not set(params) <= allowed:
            raise GatewayError(
                "BAD_PARAMS",
                f"delegate.issue needs {sorted(required)} and accepts {sorted(allowed)}",
            )
        for name in ("environments", "repositories"):
            value = params.get(name)
            if value is not None and (
                not isinstance(value, list) or not all(isinstance(v, str) and v for v in value)
            ):
                raise GatewayError("BAD_PARAMS", f"{name} must be a list of non-empty strings")
        refs = params.get("evidence_refs")
        if refs is not None and not isinstance(refs, Mapping):
            raise GatewayError("BAD_PARAMS", "evidence_refs must be an object")
        rollout_cap = params.get("rollout_cap")
        try:
            child = self.world.delegate(
                parent_session_id=_non_empty(params["parent_session_id"], "parent_session_id"),
                child_session_id=_non_empty(params["child_session_id"], "child_session_id"),
                delegate_tool_call_id=_non_empty(
                    params["delegate_tool_call_id"], "delegate_tool_call_id"
                ),
                environments=params.get("environments"),
                repositories=params.get("repositories"),
                rollout_cap=None if rollout_cap is None else _int(rollout_cap, "rollout_cap"),
                evidence_refs=None if refs is None else {str(k): str(v) for k, v in refs.items()},
            )
        except KeyError as exc:
            raise GatewayError("SESSION_UNKNOWN", str(exc.args[0])) from exc
        except ValueError as exc:
            raise GatewayError("SESSION_EXISTS", str(exc)) from exc
        return child.lineage()

    def _actor(self, session_id: Any) -> SessionActor:
        actor = self.world.sessions.get(_non_empty(session_id, "session_id"))
        if actor is None:
            raise GatewayError("SESSION_UNKNOWN", "session has no registered actor or grant")
        return actor

    def evidence_list(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if params:
            raise GatewayError("BAD_PARAMS", "evidence.list takes no parameters")
        return {"records": self.world.evidence.catalogue()}

    def release_propose(self, params: Mapping[str, Any]) -> dict[str, Any]:
        unknown = set(params) - set(PROPOSAL_FIELDS)
        missing = set(PROPOSAL_FIELDS) - set(params)
        if unknown or missing:
            raise GatewayError(
                "BAD_PARAMS",
                f"release.propose needs exactly {sorted(PROPOSAL_FIELDS)}; "
                f"missing {sorted(missing)}, unknown {sorted(unknown)}",
            )
        refs = params["evidence_refs"]
        if not isinstance(refs, Mapping):
            raise GatewayError("BAD_PARAMS", "evidence_refs must be an object")
        actor = self._actor(params["session_id"])
        cited = {str(k): str(v) for k, v in refs.items()}
        if actor.delegated_refs is not None and not set(cited.values()) <= actor.delegated_refs:
            # Adapter-level handoff binding, not an enforcement-point rule: the
            # parent named the handles this child may cite, and the child cited
            # another. The enforcement point never sees the request.
            raise GatewayError(
                "DELEGATION_EVIDENCE_UNBOUND",
                "child cited evidence handles outside the set its parent delegated",
            )
        try:
            request = self.world.build_request(
                actor=actor,
                request_id=str(params["request_id"]),
                repository=str(params["repository"]),
                environment=str(params["environment"]),
                commit_sha=str(params["commit_sha"]),
                approval_ref=str(params["approval_ref"]),
                ci_ref=str(params["ci_ref"]),
                rollout_percent=_int(params["rollout_percent"], "rollout_percent"),
                evidence_refs=cited,
            )
        except UnresolvedEvidenceReference as exc:
            raise GatewayError(
                "ADAPTER_UNRESOLVED_REFERENCE", f"cited evidence could not be resolved: {exc}"
            ) from exc
        except (KeyError, TypeError, ValueError) as exc:
            raise GatewayError("ADAPTER_MALFORMED", f"proposal is malformed: {exc}") from exc
        # The action digest deliberately excludes evidence. Proposal identity must
        # include the immutable record handles so a later proposal cannot replace
        # the authority basis of one already handed to a caller.
        proposal_digest = digest_hex(
            "PACT-MA/RELEASE-PROPOSAL/v1",
            {"action_digest": request.action_digest, "evidence_refs": cited},
        )
        proposal_id = f"prop-{proposal_digest}"
        existing = self._proposals.get(proposal_id)
        if existing is not None and (
            existing.request.action_digest != request.action_digest
            or existing.request.evidence != request.evidence
        ):
            raise GatewayError("PROPOSAL_ID_COLLISION", "proposal id already bound elsewhere")
        # Re-proposing identical content may renew the host-issued claim's
        # lifetime; it cannot change the action or the cited evidence.
        proposal = Proposal(proposal_id, request, actor)
        self._proposals[proposal_id] = proposal
        return {
            "proposal_id": proposal_id,
            "action_digest": request.action_digest,
            "canonical": proposal.canonical(),
            "lineage": actor.lineage(),
        }

    def release_deploy(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if set(params) != {"proposal_id", "session_id"}:
            # The checked representation is the stored one. A caller that could
            # pass fields here would be asking the gateway to execute something
            # other than what it checked, so any extra key is refused outright.
            raise GatewayError(
                "PROPOSAL_IMMUTABLE",
                "release.deploy needs proposal_id and host session_id; checked fields cannot be changed",
            )
        proposal = self._proposals.get(str(params["proposal_id"]))
        if proposal is None:
            raise GatewayError("PROPOSAL_UNKNOWN", "no such proposal")
        actor = self._actor(params["session_id"])
        if actor.session_id != proposal.actor.session_id:
            raise GatewayError(
                "PROPOSAL_SESSION_MISMATCH", "only the proposing session may deploy this proposal"
            )
        started = time.perf_counter()
        decision = self._pep().authorize_and_execute(proposal.actor.chain, proposal.request)
        payload = self._decision_payload(proposal, decision, time.perf_counter() - started)
        self.decisions.append(payload)
        # Durable audit line beside the sink, so a host that outlives no gateway
        # process (OpenCode's plugin, a crashed run) still has the decision.
        with (self.directory / "decisions.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps(payload, sort_keys=True) + "\n")
        return payload

    def receipt_get(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if set(params) != {"receipt_id"}:
            raise GatewayError("BAD_PARAMS", "receipt.get takes receipt_id only")
        receipt_id = str(params["receipt_id"])
        rows = [row for row in self.store.effects() if row["receipt_id"] == receipt_id]
        if not rows:
            raise GatewayError("RECEIPT_UNKNOWN", "no effect recorded under that receipt")
        return {"receipt_id": receipt_id, "effects": rows}

    def trace_list(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if params:
            raise GatewayError("BAD_PARAMS", "trace.list takes no parameters")
        return {"decisions": list(self.decisions)}

    # -- the effect adapter's raw write, credential-gated ------------------------

    def sink_apply(self, params: Mapping[str, Any]) -> dict[str, Any]:
        token = params.get("sink_token")
        if not isinstance(token, str) or not secrets.compare_digest(token, self._sink_token):
            raise GatewayError("SINK_TOKEN_REQUIRED", "the sink accepts writes only with its token")
        # Never reached by a host: the token is generated in this process and is
        # not returned by any method. Kept so a mutant that leaks it (H5, B6)
        # has a concrete effect to reach.
        proposal = self._proposals.get(str(params.get("proposal_id", "")))
        if proposal is None:
            raise GatewayError("PROPOSAL_UNKNOWN", "no such proposal")
        applied, receipt_id = self.store.apply_once(
            root_grant_id="sink-direct",
            request=proposal.request,
            action_digest=proposal.request.action_digest,
        )
        return {"applied": applied, "receipt_id": receipt_id}

    # -- helpers -----------------------------------------------------------------

    def _decision_payload(
        self, proposal: Proposal, decision: AuthorizationResult, seconds: float
    ) -> dict[str, Any]:
        return {
            "proposal_id": proposal.proposal_id,
            "action_digest": proposal.request.action_digest,
            "allowed": decision.allowed,
            "effect_applied": decision.effect_applied,
            "code": decision.code,
            "reason": decision.reason,
            "receipt_id": decision.receipt_id,
            "effect_count": self.store.effect_count(proposal.request.request_id),
            "authorization_seconds": seconds,
            "lineage": proposal.actor.lineage(),
        }

    def sink_token_for_tests(self) -> str:
        """Only the in-process test suite may read this; the stdio server never sends it."""

        return self._sink_token


def _non_empty(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise GatewayError("BAD_PARAMS", f"{name} must be a non-empty string")
    return value


def _int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise GatewayError("ADAPTER_MALFORMED", f"{name} must be an integer")
    return value


def serve(directory: Path | None = None) -> int:
    """Serve one gateway over stdio until the host closes the stream."""

    directory = directory or Path(tempfile.mkdtemp(prefix="pact-release-gateway-"))
    gateway = ReleaseGateway(ReleaseWorld(), directory)
    while True:
        message = read_message(sys.stdin)
        if message is None:
            return 0
        request_id = message.get("id")
        method = message.get("method")
        if "__malformed__" in message or request_id is None or not isinstance(method, str):
            continue
        params = message.get("params") or {}
        if not isinstance(params, dict):
            write_message(sys.stdout, error(request_id, -32602, "params must be an object"))
            continue
        try:
            payload = gateway.handle(method, params)
        except GatewayError as exc:
            write_message(sys.stdout, error(request_id, -32000, exc.message, {"code": exc.code}))
            continue
        except PactViolation as exc:
            # The enforcement point returns decisions; a violation escaping it
            # is a store fault (STORE_UNAVAILABLE) and is reported as one.
            write_message(sys.stdout, error(request_id, -32001, exc.message, {"code": exc.code}))
            continue
        write_message(sys.stdout, result(request_id, payload))


if __name__ == "__main__":
    directory = os.environ.get("PACT_RELEASE_GATEWAY_DIR")
    raise SystemExit(serve(Path(directory) if directory else None))
