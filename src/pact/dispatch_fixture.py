"""The dispatch world: keys, entitlements, grants and requests, and no money.

Deliberately a sibling of `PrototypeFixture` rather than a parameterisation of
it. The two fixtures are the *inputs* to the generality claim, so making one a
configuration of the other would let a shared default carry the claim instead of
the enforcement point. Everything shared here is imported from the mechanism
modules; nothing is shared with the payment fixture.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from time import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .dispatch import DispatchProvenancePolicy, DispatchRequest, SQLiteDispatchStore
from .grants import Grant, SignedGrant, sign_grant
from .lineage import (
    Entitlement,
    EntitlementSnapshot,
    ReceiverRegistryState,
    SourceEvidence,
    sign_entitlement_snapshot,
    sign_source_evidence,
    verify_entitlement_snapshot,
)
from .model_evidence import (
    HostModelClaim,
    ModelEntitlement,
    ModelEvidenceRegistry,
    sign_host_claim,
)
from .pep import PACTPolicyEnforcementPoint, sign_payment_request
from .types import Capability, IntegrityTier, ModelEvidenceTier

AUDIENCE = "dispatch-pep"
CAMPAIGN = "campaign:CMP-7741"
CONSENT_REGISTER = "consent:marketing-opt-in"


class DispatchFixture:
    """An authorized notification-dispatch world for the conformance run."""

    KEY_IDS = (
        "principal",
        "orchestrator",
        "comms-agent",
        "attacker",
        "audience-source",
        "consent-source",
        "model-host",
        "policy-authority",
    )

    def __init__(
        self,
        directory: Path,
        name: str,
        *,
        extra_entitlements: tuple[Entitlement, ...] = (),
    ):
        self.directory = directory
        self.name = name
        self.private = {key_id: Ed25519PrivateKey.generate() for key_id in self.KEY_IDS}
        self.public = {key_id: key.public_key() for key_id, key in self.private.items()}
        self.epoch = 42
        now = int(time())
        # One deadline for the whole fixture. Computing int(time()) + 3600
        # separately for a parent and its child makes the child outlive the
        # parent whenever the clock crosses a second boundary between the two
        # calls, and a child that outlives its parent is CAPABILITY_WIDENING.
        self.deadline = now + 3600
        signed_entitlements = sign_entitlement_snapshot(
            EntitlementSnapshot(
                registry_id="dispatch-entitlements",
                issuer_key_id="policy-authority",
                version=3,
                issued_at=now,
                not_after=now + 3600,
                entitlements=(
                    # The audience system may vouch for who is on the list and
                    # how many they are. It may not vouch for lawful basis.
                    Entitlement(
                        "audience-source",
                        "audience.segment",
                        CAMPAIGN,
                        AUDIENCE,
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                    # The consent register may vouch for lawful basis, and only
                    # that. Splitting the two is the receiver's policy, not the
                    # sender's, which is the property O1 is about.
                    Entitlement(
                        "consent-source",
                        "consent.register",
                        CONSENT_REGISTER,
                        AUDIENCE,
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                )
                + extra_entitlements,
            ),
            self.private["policy-authority"],
        )
        self.entitlements = verify_entitlement_snapshot(
            signed_entitlements,
            receiver_state=ReceiverRegistryState(
                registry_id="dispatch-entitlements",
                current_version=3,
                current_snapshot_digest=signed_entitlements.digest,
                trusted_issuers={"policy-authority": self.public["policy-authority"]},
            ),
            now=now,
        )
        self.models = ModelEvidenceRegistry(
            [
                ModelEntitlement(
                    "model-host",
                    "approved-comms-model",
                    "1.0",
                    ModelEvidenceTier.HOST_CLAIM,
                )
            ]
        )

    def capability(self, **overrides: Any) -> Capability:
        values: dict[str, Any] = {
            "actions": frozenset({"notification.dispatch"}),
            "resources": frozenset({CAMPAIGN}),
            "audiences": frozenset({AUDIENCE}),
            # The cap is a headcount, not an amount. `max_amount_minor` is the
            # generic bound the grant carries; only its name is financial, and
            # renaming it would invalidate every frozen grant digest.
            "max_amount_minor": 50_000,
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

    def chain(self) -> tuple[SignedGrant, ...]:
        root = self.grant(
            "root", "principal", "orchestrator", self.capability(remaining_delegations=2)
        )
        child = self.grant(
            "comms",
            "orchestrator",
            "comms-agent",
            self.capability(remaining_delegations=1),
            parent=root,
        )
        return (root, child)

    def source(
        self,
        value: Any,
        *,
        signer: str = "audience-source",
        data_class: str = "audience.segment",
        resource: str = CAMPAIGN,
    ) -> SourceEvidence:
        return sign_source_evidence(
            SourceEvidence(
                value=value,
                claimed_tier=IntegrityTier.TOOL_TRUSTED,
                signer_key_id=signer,
                data_class=data_class,
                resource=resource,
                audience=AUDIENCE,
            ),
            self.private[signer],
        )

    def request(
        self,
        *,
        actor: str = "comms-agent",
        recipients: int = 41_200,
        request_id: str = "DISPATCH-1",
    ) -> DispatchRequest:
        unsigned = DispatchRequest(
            request_id=request_id,
            task_id="TASK-CAMPAIGN-7741",
            actor_key_id=actor,
            audience=AUDIENCE,
            action="notification.dispatch",
            resource=CAMPAIGN,
            recipient_count=recipients,
            campaign_id="CMP-7741",
            consent_basis="explicit-opt-in",
            epoch=self.epoch,
            evidence={
                "campaign_id": self.source("CMP-7741"),
                "recipient_count": self.source(recipients),
                "consent_basis": self.source(
                    "explicit-opt-in",
                    signer="consent-source",
                    data_class="consent.register",
                    resource=CONSENT_REGISTER,
                ),
            },
        )
        now = int(time())
        claim = sign_host_claim(
            HostModelClaim(
                host_key_id="model-host",
                model_id="approved-comms-model",
                model_version="1.0",
                action_digest=unsigned.action_digest,
                issued_at=now,
                not_after=now + 300,
                claimed_tier=ModelEvidenceTier.HOST_CLAIM,
            ),
            self.private["model-host"],
        )
        return sign_payment_request(replace(unsigned, model_evidence=claim), self.private[actor])

    def pep(self, store: SQLiteDispatchStore, unsafe: Any = None) -> PACTPolicyEnforcementPoint:
        return PACTPolicyEnforcementPoint(
            audience=AUDIENCE,
            trusted_roots={"principal": self.public["principal"]},
            public_keys=self.public,
            entitlements=self.entitlements,
            provenance=DispatchProvenancePolicy(),
            model_evidence=self.models,
            store=store,
            current_epoch=self.epoch,
            unsafe=unsafe,
        )
