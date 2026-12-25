from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .encoding import canonical_bytes
from .types import ModelEvidenceTier, PactViolation

MODEL_DOMAIN = "PACT-MA/HOST-MODEL-CLAIM/v0"


@dataclass(frozen=True)
class ModelEntitlement:
    host_key_id: str
    model_id: str
    model_version: str
    max_tier: ModelEvidenceTier


class ModelEvidenceRegistry:
    def __init__(self, entries: Sequence[ModelEntitlement]):
        self._entries = tuple(entries)

    def maximum_tier(self, claim: "HostModelClaim") -> ModelEvidenceTier:
        tiers = [
            entry.max_tier
            for entry in self._entries
            if entry.host_key_id == claim.host_key_id
            and entry.model_id == claim.model_id
            and entry.model_version == claim.model_version
        ]
        return max(tiers, default=ModelEvidenceTier.NONE)


@dataclass(frozen=True)
class HostModelClaim:
    host_key_id: str
    model_id: str
    model_version: str
    action_digest: str
    issued_at: int
    not_after: int
    claimed_tier: ModelEvidenceTier
    signature: bytes = b""

    def signing_payload(self) -> dict:
        return {
            "host_key_id": self.host_key_id,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "action_digest": self.action_digest,
            "issued_at": self.issued_at,
            "not_after": self.not_after,
            "claimed_tier": int(self.claimed_tier),
        }


def sign_host_claim(claim: HostModelClaim, private_key: Ed25519PrivateKey) -> HostModelClaim:
    return replace(
        claim,
        signature=private_key.sign(canonical_bytes(MODEL_DOMAIN, claim.signing_payload())),
    )


def verify_host_claim(
    claim: HostModelClaim | None,
    *,
    action_digest: str,
    required_tier: ModelEvidenceTier,
    registry: ModelEvidenceRegistry,
    public_keys: Mapping[str, Ed25519PublicKey],
    now: int,
) -> ModelEvidenceTier:
    if claim is None:
        raise PactViolation("MODEL_EVIDENCE_REJECTED", "model evidence is required")
    key = public_keys.get(claim.host_key_id)
    if key is None:
        raise PactViolation("MODEL_EVIDENCE_REJECTED", "model host key is unknown")
    try:
        key.verify(
            claim.signature,
            canonical_bytes(MODEL_DOMAIN, claim.signing_payload()),
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise PactViolation(
            "MODEL_EVIDENCE_REJECTED", "model claim signature or encoding is invalid"
        ) from exc
    if claim.action_digest != action_digest:
        raise PactViolation("MODEL_EVIDENCE_REJECTED", "model claim is bound to another action")
    if claim.issued_at > now or now > claim.not_after:
        raise PactViolation("MODEL_EVIDENCE_REJECTED", "model claim is not currently valid")
    accepted = min(claim.claimed_tier, registry.maximum_tier(claim))
    if accepted < required_tier:
        raise PactViolation(
            "MODEL_EVIDENCE_REJECTED",
            "host/model entitlement does not meet the required evidence tier",
        )
    return accepted
