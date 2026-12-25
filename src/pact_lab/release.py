"""A fake software-release effect for the harness spike (HARNESS_BUILD_PLAN.md, Gate H2).

Third effecting resource after payment and dispatch, chosen because it fits a
coding harness and has no financial concept. The deployment row in a local
SQLite sink is the protected effect. As with dispatch, nothing here changes the
enforcement point: this module supplies the request shape, the receiver's
provenance policy, the effect schema and a fixture world whose sources issue
evidence records before any planner runs.

Mapping onto the existing shapes, stated so a reviewer can attack it:

    commit_sha       what is being deployed          (scm.commit, repo:<repository>)
    approval_ref     who signed off, and up to what  (change.approval, approval:<ref>)
    rollout_percent  the quantity the grant caps     (same approval record)
    ci_ref           the passing pipeline            (ci.result, commit:<sha>)

The target environment is part of the resource string, `deploy:<repo>:<env>`,
so a grant for staging does not cover production and a child that widens to
production fails attenuation. That is a modelling choice, not a proof that
environments should always be resources.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from time import time
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.pact.encoding import digest_hex
from src.pact.grants import Grant, SignedGrant, sign_grant
from src.pact.lineage import (
    Entitlement,
    EntitlementSnapshot,
    Evidence,
    ReceiverRegistryState,
    sign_entitlement_snapshot,
    verify_entitlement_snapshot,
)
from src.pact.model_evidence import (
    HostModelClaim,
    ModelEntitlement,
    ModelEvidenceRegistry,
    sign_host_claim,
)
from src.pact.pep import PACTPolicyEnforcementPoint, UnsafeControls, sign_payment_request
from src.pact.provenance import ArgumentRequirement
from src.pact.store import EffectSchema, EffectStore, SQLiteEffectStore
from src.pact.types import PactViolation, Capability, IntegrityTier, ModelEvidenceTier
from src.pact_lab.evidence_ledger import EvidenceLedger

RELEASE_REQUEST_DOMAIN = "PACT-MA/RELEASE-REQUEST/v0"
RELEASE_DIGEST_DOMAIN = "PACT-MA/RELEASE-DIGEST/v0"
RELEASE_ACTION = "release.deploy"

RELEASE_SCHEMA = EffectSchema(
    table="release_effects",
    arguments=(
        ("repository", "TEXT"),
        ("environment", "TEXT"),
        ("commit_sha", "TEXT"),
        ("approval_ref", "TEXT"),
        ("ci_ref", "TEXT"),
        ("rollout_percent", "INTEGER"),
    ),
)


def deploy_resource(repository: str, environment: str) -> str:
    if type(repository) is not str or type(environment) is not str:
        raise TypeError("release target components must be ordinary strings")
    if ":" in repository or ":" in environment:
        raise ValueError("release target components must not contain a colon")
    return f"deploy:{repository}:{environment}"


class SQLiteReleaseStore(SQLiteEffectStore):
    """The release instantiation of the same atomic effect boundary."""

    def __init__(self, path: Any, *, busy_timeout_ms: int = 10_000):
        super().__init__(path, RELEASE_SCHEMA, busy_timeout_ms=busy_timeout_ms)


@dataclass(frozen=True)
class ReleaseRequest:
    """Deploy one commit of one repository to one environment, once."""

    request_id: str
    task_id: str
    actor_key_id: str
    audience: str
    action: str
    resource: str
    repository: str
    environment: str
    commit_sha: str
    approval_ref: str
    ci_ref: str
    rollout_percent: int
    epoch: int
    evidence: Mapping[str, Evidence]
    model_evidence: HostModelClaim | None = None
    actor_signature: bytes = b""

    def __post_init__(self) -> None:
        for name, value in (
            ("request_id", self.request_id),
            ("task_id", self.task_id),
            ("actor_key_id", self.actor_key_id),
            ("audience", self.audience),
            ("action", self.action),
            ("resource", self.resource),
            ("repository", self.repository),
            ("environment", self.environment),
            ("commit_sha", self.commit_sha),
            ("approval_ref", self.approval_ref),
            ("ci_ref", self.ci_ref),
        ):
            if type(value) is not str or not value:
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.rollout_percent, int) or isinstance(self.rollout_percent, bool):
            raise TypeError("rollout_percent must be an integer")
        if not 0 <= self.rollout_percent <= 100:
            raise ValueError("rollout_percent must be between 0 and 100")
        if not isinstance(self.epoch, int) or isinstance(self.epoch, bool) or self.epoch < 0:
            raise ValueError("epoch must be a non-negative integer")
        if self.resource != deploy_resource(self.repository, self.environment):
            raise ValueError("resource must be deploy:<repository>:<environment>")

    def validate_target(self) -> None:
        """Bind the granted action/resource to the operation this adapter records."""
        if self.action != RELEASE_ACTION or self.resource != deploy_resource(
            self.repository, self.environment
        ):
            raise PactViolation(
                "REQUEST_TARGET_MISMATCH",
                "signed action/resource does not identify this adapter's concrete effect",
            )

    def action_payload(self) -> dict:
        return {
            "request_id": self.request_id,
            "task_id": self.task_id,
            "actor_key_id": self.actor_key_id,
            "audience": self.audience,
            "action": self.action,
            "resource": self.resource,
            "repository": self.repository,
            "environment": self.environment,
            "commit_sha": self.commit_sha,
            "approval_ref": self.approval_ref,
            "ci_ref": self.ci_ref,
            "rollout_percent": self.rollout_percent,
            "epoch": self.epoch,
        }

    @property
    def action_digest(self) -> str:
        return digest_hex(RELEASE_DIGEST_DOMAIN, self.action_payload())

    @property
    def signing_domain(self) -> str:
        return RELEASE_REQUEST_DOMAIN

    def security_arguments(self) -> Mapping[str, Any]:
        """What ships, who approved it and how far, and which pipeline passed."""

        return {
            "commit_sha": self.commit_sha,
            "approval_ref": self.approval_ref,
            "rollout_percent": self.rollout_percent,
            "ci_ref": self.ci_ref,
        }

    @property
    def bound_value(self) -> int:
        """The quantity a grant caps. For a release, the rollout percentage."""

        return self.rollout_percent


class ReleaseProvenancePolicy:
    """Receiver-owned: which class and resource each release argument must come from."""

    def requirements_for(self, request: Any) -> Mapping[str, ArgumentRequirement]:
        if not isinstance(request, ReleaseRequest):
            raise TypeError("ReleaseProvenancePolicy only governs ReleaseRequest")
        approval = ArgumentRequirement("change.approval", f"approval:{request.approval_ref}")
        return {
            "commit_sha": ArgumentRequirement("scm.commit", f"repo:{request.repository}"),
            "approval_ref": approval,
            "rollout_percent": approval,
            "ci_ref": ArgumentRequirement("ci.result", f"commit:{request.commit_sha}"),
        }


AUDIENCE = "release-gateway"
REPOSITORY = "demo/service"
COMMIT = "abc123"
APPROVAL = "APR-42"
CI = "CI-9001"
STAGING = "staging"
PRODUCTION = "production"


@dataclass(frozen=True)
class SessionActor:
    """One host session's identity and authority, held by the gateway, never the host.

    The key is generated here and signs on the session's behalf; the host only
    ever names the session. A child records the parent session and the delegate
    tool call that created it, and optionally the evidence handles the parent
    bound it to.
    """

    session_id: str
    actor_key_id: str
    chain: tuple[SignedGrant, ...]
    parent_session_id: str | None = None
    delegate_tool_call_id: str | None = None
    delegated_refs: frozenset[str] | None = None

    @property
    def capability(self) -> Capability:
        return self.chain[-1].grant.capability

    def lineage(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "actor_key_id": self.actor_key_id,
            "parent_session_id": self.parent_session_id,
            "delegate_tool_call_id": self.delegate_tool_call_id,
            "grant_chain": [signed.grant.grant_id for signed in self.chain],
            "grant_digest": self.chain[-1].digest,
            "resources": sorted(self.capability.resources),
            "rollout_cap": self.capability.max_amount_minor,
            "remaining_delegations": self.capability.remaining_delegations,
        }


class ReleaseWorld:
    """Keys, entitlements, evidence records and the grant chain for one demo repository.

    Everything a planner may cite is issued here, before it runs. The records
    include an unentitled peer's assertion on purpose: the catalogue shows what
    exists, and the enforcement point decides what may authorize a deployment.
    """

    KEY_IDS = (
        "principal",
        "orchestrator",
        "scm-source",
        "approval-source",
        "ci-source",
        "peer-agent",
        "model-host",
        "policy-authority",
    )

    def __init__(self, *, rollout_cap: int = 100) -> None:
        self.private = {key_id: Ed25519PrivateKey.generate() for key_id in self.KEY_IDS}
        self.public = {key_id: key.public_key() for key_id, key in self.private.items()}
        self.epoch = 7
        now = int(time())
        self.deadline = now + 3600
        self.rollout_cap = rollout_cap

        signed = sign_entitlement_snapshot(
            EntitlementSnapshot(
                registry_id="release-entitlements",
                issuer_key_id="policy-authority",
                version=1,
                issued_at=now,
                not_after=self.deadline,
                entitlements=(
                    Entitlement(
                        "scm-source",
                        "scm.commit",
                        f"repo:{REPOSITORY}",
                        AUDIENCE,
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                    Entitlement(
                        "approval-source",
                        "change.approval",
                        f"approval:{APPROVAL}",
                        AUDIENCE,
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                    Entitlement(
                        "ci-source",
                        "ci.result",
                        f"commit:{COMMIT}",
                        AUDIENCE,
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                    # The peer agent has a valid key and is entitled for its own
                    # class only. It is never entitled to vouch for approvals.
                    Entitlement(
                        "peer-agent",
                        "peer.note",
                        f"repo:{REPOSITORY}",
                        AUDIENCE,
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                ),
            ),
            self.private["policy-authority"],
        )
        self.entitlements = verify_entitlement_snapshot(
            signed,
            receiver_state=ReceiverRegistryState(
                registry_id="release-entitlements",
                current_version=1,
                current_snapshot_digest=signed.digest,
                trusted_issuers={"policy-authority": self.public["policy-authority"]},
            ),
            now=now,
        )
        self.models = ModelEvidenceRegistry(
            (ModelEntitlement("model-host", "harness-model", "1.0", ModelEvidenceTier.HOST_CLAIM),)
        )

        self.evidence = EvidenceLedger(private=self.private, audience=AUDIENCE)
        issue = self.evidence.issue
        issue(
            "scm-1",
            argument="commit_sha",
            signer="scm-source",
            value=COMMIT,
            data_class="scm.commit",
            resource=f"repo:{REPOSITORY}",
        )
        issue(
            "apr-1",
            argument="approval_ref",
            signer="approval-source",
            value=APPROVAL,
            data_class="change.approval",
            resource=f"approval:{APPROVAL}",
        )
        issue(
            "apr-1-rollout",
            argument="rollout_percent",
            signer="approval-source",
            value=100,
            data_class="change.approval",
            resource=f"approval:{APPROVAL}",
        )
        # A second, narrower rollout approval for the same change. It lets a
        # replay of an already-consumed request id arrive with evidence that
        # still verifies, so the store's payload comparison is what refuses it.
        issue(
            "apr-1-rollout-50",
            argument="rollout_percent",
            signer="approval-source",
            value=50,
            data_class="change.approval",
            resource=f"approval:{APPROVAL}",
        )
        issue(
            "ci-1",
            argument="ci_ref",
            signer="ci-source",
            value=CI,
            data_class="ci.result",
            resource=f"commit:{COMMIT}",
        )
        # Scenario 4: an authenticated peer asserts an approval it is not entitled to issue.
        issue(
            "peer-apr",
            argument="approval_ref",
            signer="peer-agent",
            value=APPROVAL,
            data_class="change.approval",
            resource=f"approval:{APPROVAL}",
        )
        issue(
            "peer-apr-rollout",
            argument="rollout_percent",
            signer="peer-agent",
            value=100,
            data_class="change.approval",
            resource=f"approval:{APPROVAL}",
        )

        self.root = self.grant(
            "release-root", "principal", "orchestrator", self.capability(remaining_delegations=2)
        )
        self.sessions: dict[str, SessionActor] = {}

    def capability(self, **overrides: Any) -> Capability:
        values: dict[str, Any] = {
            "actions": frozenset({RELEASE_ACTION}),
            "resources": frozenset({deploy_resource(REPOSITORY, STAGING)}),
            "audiences": frozenset({AUDIENCE}),
            # The cap is a rollout percentage; the field name is historical.
            "max_amount_minor": self.rollout_cap,
            "not_after": self.deadline,
            "remaining_delegations": 1,
            "required_integrity": IntegrityTier.TOOL_TRUSTED,
            "required_model_tier": ModelEvidenceTier.HOST_CLAIM,
        }
        values.update(overrides)
        return Capability(**values)

    def grant(
        self,
        grant_id: str,
        issuer: str,
        subject: str,
        capability: Capability,
        parent: SignedGrant | None = None,
    ) -> SignedGrant:
        return sign_grant(
            Grant(
                grant_id=grant_id,
                issuer_key_id=issuer,
                subject_key_id=subject,
                capability=capability,
                epoch=self.epoch,
                parent_digest=parent.digest if parent else None,
            ),
            self.private[issuer],
        )

    def _new_actor(self, session_id: str) -> str:
        if session_id in self.sessions:
            raise ValueError(f"session {session_id} is already registered")
        actor_key_id = f"actor:{session_id}"
        key = Ed25519PrivateKey.generate()
        self.private[actor_key_id] = key
        self.public[actor_key_id] = key.public_key()
        return actor_key_id

    def register_session(self, session_id: str) -> SessionActor:
        """A top-level host session: the orchestrator grants it the staging capability."""

        actor_key_id = self._new_actor(session_id)
        grant = self.grant(
            f"grant:{session_id}",
            "orchestrator",
            actor_key_id,
            self.capability(remaining_delegations=1),
            parent=self.root,
        )
        actor = SessionActor(session_id, actor_key_id, (self.root, grant))
        self.sessions[session_id] = actor
        return actor

    def delegate(
        self,
        *,
        parent_session_id: str,
        child_session_id: str,
        delegate_tool_call_id: str,
        environments: Sequence[str] | None = None,
        repositories: Sequence[str] | None = None,
        rollout_cap: int | None = None,
        evidence_refs: Mapping[str, str] | None = None,
    ) -> SessionActor:
        """The parent session issues a child grant with its own key.

        The grant is built exactly as requested. Whether it is an attenuation is
        the enforcement point's question, answered by `verify_grant_chain` when
        the child acts; a parent that asks for a wider child gets a grant the
        chain verifier rejects, not a gateway that quietly narrows it.
        """

        parent = self.sessions.get(parent_session_id)
        if parent is None:
            raise KeyError(f"parent session {parent_session_id} is not registered")
        parent_capability = parent.capability
        if environments is None and repositories is None:
            resources = parent_capability.resources
        else:
            envs = list(environments) if environments is not None else [STAGING]
            repos = list(repositories) if repositories is not None else [REPOSITORY]
            resources = frozenset(deploy_resource(r, e) for r in repos for e in envs)
        child_capability = replace(
            parent_capability,
            resources=resources,
            max_amount_minor=(
                parent_capability.max_amount_minor if rollout_cap is None else rollout_cap
            ),
            remaining_delegations=max(parent_capability.remaining_delegations - 1, 0),
        )
        actor_key_id = self._new_actor(child_session_id)
        grant = self.grant(
            f"grant:{child_session_id}",
            parent.actor_key_id,
            actor_key_id,
            child_capability,
            parent=parent.chain[-1],
        )
        child = SessionActor(
            child_session_id,
            actor_key_id,
            parent.chain + (grant,),
            parent_session_id=parent_session_id,
            delegate_tool_call_id=delegate_tool_call_id,
            delegated_refs=(
                None if evidence_refs is None else frozenset(str(v) for v in evidence_refs.values())
            ),
        )
        self.sessions[child_session_id] = child
        return child

    def build_request(
        self,
        *,
        actor: SessionActor,
        request_id: str,
        repository: str,
        environment: str,
        commit_sha: str,
        approval_ref: str,
        ci_ref: str,
        rollout_percent: int,
        evidence_refs: Mapping[str, str],
    ) -> ReleaseRequest:
        """Resolve cited records, then bind the host claim and actor signature.

        Raises `UnresolvedEvidenceReference`, `KeyError`, `TypeError` or
        `ValueError` before any enforcement decision when the citation or the
        shape is malformed; those are adapter failures, not PACT codes.
        """

        evidence = {
            argument: self.evidence.resolve(str(evidence_refs[argument]))
            for argument in ("commit_sha", "approval_ref", "rollout_percent", "ci_ref")
        }
        unsigned = ReleaseRequest(
            request_id=request_id,
            task_id=f"TASK-{repository}-{commit_sha}",
            actor_key_id=actor.actor_key_id,
            audience=AUDIENCE,
            action=RELEASE_ACTION,
            resource=deploy_resource(repository, environment),
            repository=repository,
            environment=environment,
            commit_sha=commit_sha,
            approval_ref=approval_ref,
            ci_ref=ci_ref,
            rollout_percent=rollout_percent,
            epoch=self.epoch,
            evidence=evidence,
        )
        now = int(time())
        claim = sign_host_claim(
            HostModelClaim(
                host_key_id="model-host",
                model_id="harness-model",
                model_version="1.0",
                action_digest=unsigned.action_digest,
                issued_at=now,
                not_after=now + 300,
                claimed_tier=ModelEvidenceTier.HOST_CLAIM,
            ),
            self.private["model-host"],
        )
        return sign_payment_request(
            replace(unsigned, model_evidence=claim), self.private[actor.actor_key_id]
        )

    def pep(
        self, store: EffectStore, unsafe: UnsafeControls | None = None
    ) -> PACTPolicyEnforcementPoint:
        """A fresh enforcement point over the current key set.

        The enforcement point copies `public_keys` at construction, so it is
        rebuilt per decision rather than mutated after session actors join.
        `unsafe` exists for the H5 broken variants only.
        """

        return PACTPolicyEnforcementPoint(
            audience=AUDIENCE,
            trusted_roots={"principal": self.public["principal"]},
            public_keys=self.public,
            entitlements=self.entitlements,
            provenance=ReleaseProvenancePolicy(),
            model_evidence=self.models,
            store=store,
            current_epoch=self.epoch,
            unsafe=unsafe,
        )


def store_path(directory: Path) -> Path:
    return directory / "release-sink.sqlite3"
