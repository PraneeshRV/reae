"""A second effecting resource, chosen to have nothing to do with money.

The paper argues that PACT-MA is a general authority layer and that the payment
flow is one instantiation. Until this module that argument rested on the module
boundary: `grants.py`, `lineage.py`, `encoding.py` and `model_evidence.py`
contain no financial concept, so the mechanism *ought* to carry a different
effect. An argument from what code does not contain is weaker than a run.

This is the run. Notification dispatch is a durable, security-relevant,
non-financial effect where duplication is the harm: sending the same campaign to
the same recipients twice is the failure at-most-once exists to prevent, and no
part of it is a payment. It reuses the enforcement point, the grant chain, the
entitlement registry, the evidence lineage, the canonical encoding, the model
evidence check and the atomic effect boundary without modification. What it
supplies is what a resource is supposed to supply: its own security-relevant
arguments, its own numeric bound, its own signing domain, and its own effect
table.

The mapping onto the payment shape is worth stating plainly, because it is the
thing a reviewer should attack:

    invoice_id    ->  campaign_id     what the effect is against
    amount_minor  ->  recipient_count the quantity the grant caps
    vendor        ->  consent_basis   the policy the effect must satisfy

That is a structural analogy, not a proof of generality for all resources. It
establishes that the enforcement point holds no financial concept, which is
exactly the claim section 3.1 makes, and no more than that.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Mapping

from .encoding import digest_hex
from .lineage import Evidence
from .model_evidence import HostModelClaim
from .provenance import ArgumentRequirement
from .store import EffectSchema, SQLiteEffectStore
from .types import PactViolation

DISPATCH_REQUEST_DOMAIN = "PACT-MA/DISPATCH-REQUEST/v0"
DISPATCH_DIGEST_DOMAIN = "PACT-MA/DISPATCH-DIGEST/v0"

DISPATCH_SCHEMA = EffectSchema(
    table="dispatch_effects",
    arguments=(
        ("campaign_id", "TEXT"),
        ("consent_basis", "TEXT"),
        ("recipient_count", "INTEGER"),
    ),
)


class SQLiteDispatchStore(SQLiteEffectStore):
    """The dispatch instantiation of the same atomic effect boundary."""

    def __init__(
        self, path: Any, *, busy_timeout_ms: int = 10_000, once_per_campaign: bool = False
    ):
        schema = replace(DISPATCH_SCHEMA, once_per="campaign_id" if once_per_campaign else None)
        super().__init__(path, schema, busy_timeout_ms=busy_timeout_ms)


@dataclass(frozen=True)
class DispatchRequest:
    """A request to send one campaign to one audience, once.

    Field for field this is the same shape as `PaymentRequest` with the three
    finance-specific arguments replaced. It deliberately does not subclass or
    otherwise share code with it: sharing an implementation would make the two
    pass or fail together for reasons that have nothing to do with the
    enforcement point, and the enforcement point is what is under test.
    """

    request_id: str
    task_id: str
    actor_key_id: str
    audience: str
    action: str
    resource: str
    recipient_count: int
    campaign_id: str
    consent_basis: str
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
            ("campaign_id", self.campaign_id),
            ("consent_basis", self.consent_basis),
        ):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.recipient_count, int) or isinstance(self.recipient_count, bool):
            raise TypeError("recipient_count must be an integer")
        if self.recipient_count < 0:
            raise ValueError("recipient_count must be non-negative")
        if not isinstance(self.epoch, int) or isinstance(self.epoch, bool) or self.epoch < 0:
            raise ValueError("epoch must be a non-negative integer")

    def validate_target(self) -> None:
        """Bind the granted action/resource to the operation this adapter records."""
        if (
            self.action != "notification.dispatch"
            or self.resource != f"campaign:{self.campaign_id}"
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
            "recipient_count": self.recipient_count,
            "campaign_id": self.campaign_id,
            "consent_basis": self.consent_basis,
            "epoch": self.epoch,
        }

    @property
    def action_digest(self) -> str:
        return digest_hex(DISPATCH_DIGEST_DOMAIN, self.action_payload())

    @property
    def signing_domain(self) -> str:
        return DISPATCH_REQUEST_DOMAIN

    def security_arguments(self) -> Mapping[str, Any]:
        """Which campaign, to how many people, under what lawful basis."""

        return {
            "campaign_id": self.campaign_id,
            "recipient_count": self.recipient_count,
            "consent_basis": self.consent_basis,
        }

    @property
    def bound_value(self) -> int:
        """The quantity a grant caps. For a dispatch, the size of the audience."""

        return self.recipient_count


class DispatchProvenancePolicy:
    """Receiver-owned: which class and resource each dispatch argument must come from.

    The campaign arguments come from the audience segment for that campaign. The
    lawful basis comes from the consent register's record for that same campaign,
    so a genuine record about another campaign cannot supply this one's basis.
    """

    def requirements_for(self, request: Any) -> Mapping[str, ArgumentRequirement]:
        if not isinstance(request, DispatchRequest):
            raise TypeError("DispatchProvenancePolicy only governs DispatchRequest")
        segment = ArgumentRequirement("audience.segment", f"campaign:{request.campaign_id}")
        return {
            "campaign_id": segment,
            "recipient_count": segment,
            "consent_basis": ArgumentRequirement(
                "consent.register", f"campaign:{request.campaign_id}"
            ),
        }
