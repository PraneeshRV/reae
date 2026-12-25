from __future__ import annotations

from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .encoding import canonical_bytes, digest_hex, value_digest, values_equal
from .provenance import VerifiedEvidence
from .types import IntegrityTier, PactViolation

SOURCE_DOMAIN = "PACT-MA/SOURCE-EVIDENCE/v0"
ENTITLEMENT_REGISTRY_DOMAIN = "PACT-MA/ENTITLEMENT-REGISTRY/v0"


@dataclass(frozen=True)
class Entitlement:
    signer_key_id: str
    data_class: str
    resource: str
    audience: str
    max_tier: IntegrityTier

    def __post_init__(self) -> None:
        for name, value in (
            ("signer_key_id", self.signer_key_id),
            ("data_class", self.data_class),
            ("resource", self.resource),
            ("audience", self.audience),
        ):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.max_tier, IntegrityTier):
            raise TypeError("max_tier must be an IntegrityTier")

    @property
    def selector(self) -> tuple[str, str, str, str]:
        return (
            self.signer_key_id,
            self.data_class,
            self.resource,
            self.audience,
        )

    def to_payload(self) -> dict[str, Any]:
        return {
            "signer_key_id": self.signer_key_id,
            "data_class": self.data_class,
            "resource": self.resource,
            "audience": self.audience,
            "max_tier": int(self.max_tier),
        }


@dataclass(frozen=True)
class EntitlementSnapshot:
    """Complete, signed policy state for one receiver-consumed registry.

    A version replaces the previous version rather than patching it. Omitting an
    entry is therefore an explicit revocation once the receiver activates the
    new version.
    """

    registry_id: str
    issuer_key_id: str
    version: int
    issued_at: int
    not_after: int
    entitlements: tuple[Entitlement, ...]

    def __post_init__(self) -> None:
        for name, value in (
            ("registry_id", self.registry_id),
            ("issuer_key_id", self.issuer_key_id),
        ):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        for name, numeric_value in (
            ("version", self.version),
            ("issued_at", self.issued_at),
            ("not_after", self.not_after),
        ):
            if not isinstance(numeric_value, int) or isinstance(numeric_value, bool):
                raise TypeError(f"{name} must be an integer")
        if self.version < 1:
            raise ValueError("version must be positive")
        if self.issued_at < 0 or self.not_after < self.issued_at:
            raise ValueError("registry validity interval is invalid")
        if not isinstance(self.entitlements, tuple):
            raise TypeError("entitlements must be a tuple")
        if not all(isinstance(entry, Entitlement) for entry in self.entitlements):
            raise TypeError("entitlements must contain only Entitlement values")
        selectors = [entry.selector for entry in self.entitlements]
        if len(selectors) != len(set(selectors)):
            raise ValueError("registry contains duplicate entitlement selectors")

    def to_payload(self) -> dict[str, Any]:
        entries = sorted(
            (entry.to_payload() for entry in self.entitlements),
            key=lambda item: (
                item["signer_key_id"],
                item["data_class"],
                item["resource"],
                item["audience"],
            ),
        )
        return {
            "registry_id": self.registry_id,
            "issuer_key_id": self.issuer_key_id,
            "version": self.version,
            "issued_at": self.issued_at,
            "not_after": self.not_after,
            "entitlements": entries,
        }


@dataclass(frozen=True)
class SignedEntitlementSnapshot:
    snapshot: EntitlementSnapshot
    signature: bytes = b""

    @property
    def digest(self) -> str:
        return digest_hex(
            "PACT-MA/SIGNED-ENTITLEMENT-REGISTRY-DIGEST/v0",
            {
                "snapshot": self.snapshot.to_payload(),
                "signature": self.signature.hex(),
            },
        )


@dataclass(frozen=True)
class ReceiverRegistryState:
    """Receiver-held activation state; never supplied by an agent request."""

    registry_id: str
    current_version: int
    current_snapshot_digest: str
    trusted_issuers: Mapping[str, Ed25519PublicKey]

    def __post_init__(self) -> None:
        if not isinstance(self.registry_id, str) or not self.registry_id:
            raise ValueError("registry_id must be a non-empty string")
        if (
            not isinstance(self.current_version, int)
            or isinstance(self.current_version, bool)
            or self.current_version < 1
        ):
            raise ValueError("current_version must be a positive integer")
        if (
            not isinstance(self.current_snapshot_digest, str)
            or len(self.current_snapshot_digest) != 64
            or any(
                character not in "0123456789abcdef" for character in self.current_snapshot_digest
            )
        ):
            raise ValueError("current_snapshot_digest must be a lowercase SHA-256 hex digest")
        copied = dict(self.trusted_issuers)
        if not copied:
            raise ValueError("at least one registry issuer must be trusted")
        if not all(
            isinstance(key_id, str) and key_id and isinstance(key, Ed25519PublicKey)
            for key_id, key in copied.items()
        ):
            raise TypeError("trusted_issuers must map key ids to Ed25519 public keys")
        object.__setattr__(self, "trusted_issuers", MappingProxyType(copied))


@dataclass(frozen=True, init=False)
class EntitlementRegistry:
    """An immutable registry that exists only after snapshot verification."""

    __verification_token = object()
    _entries: tuple[Entitlement, ...]
    registry_id: str
    version: int
    snapshot_digest: str
    encoded_size: int
    not_after: int

    def __init__(
        self,
        entitlements: Sequence[Entitlement],
        *,
        registry_id: str,
        version: int,
        snapshot_digest: str,
        encoded_size: int,
        not_after: int,
        _token: object,
    ):
        if _token is not self.__verification_token:
            raise TypeError("EntitlementRegistry must come from verify_entitlement_snapshot")
        object.__setattr__(self, "_entries", tuple(entitlements))
        object.__setattr__(self, "registry_id", registry_id)
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "snapshot_digest", snapshot_digest)
        object.__setattr__(self, "encoded_size", encoded_size)
        object.__setattr__(self, "not_after", not_after)

    @classmethod
    def _from_verified(cls, signed: SignedEntitlementSnapshot) -> "EntitlementRegistry":
        registry = cls(
            signed.snapshot.entitlements,
            registry_id=signed.snapshot.registry_id,
            version=signed.snapshot.version,
            snapshot_digest=signed.digest,
            encoded_size=len(signed.signature)
            + len(canonical_bytes(ENTITLEMENT_REGISTRY_DOMAIN, signed.snapshot.to_payload())),
            not_after=signed.snapshot.not_after,
            _token=cls.__verification_token,
        )
        return registry

    def ensure_current(self, *, now: int) -> None:
        if now > self.not_after:
            raise PactViolation("REGISTRY_EXPIRED", "registry snapshot has expired")

    def maximum_tier(
        self,
        *,
        signer_key_id: str,
        data_class: str,
        resource: str,
        audience: str,
    ) -> IntegrityTier:
        tiers = [
            entry.max_tier
            for entry in self._entries
            if entry.signer_key_id == signer_key_id
            and entry.data_class == data_class
            and entry.resource == resource
            and entry.audience == audience
        ]
        return max(tiers, default=IntegrityTier.UNTRUSTED)


def sign_entitlement_snapshot(
    snapshot: EntitlementSnapshot, private_key: Ed25519PrivateKey
) -> SignedEntitlementSnapshot:
    signature = private_key.sign(
        canonical_bytes(ENTITLEMENT_REGISTRY_DOMAIN, snapshot.to_payload())
    )
    return SignedEntitlementSnapshot(snapshot=snapshot, signature=signature)


def verify_entitlement_snapshot(
    signed: SignedEntitlementSnapshot,
    *,
    receiver_state: ReceiverRegistryState,
    now: int,
) -> EntitlementRegistry:
    """Verify authority, freshness, and the receiver's active registry version."""

    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise ValueError("now must be a non-negative integer")
    snapshot = signed.snapshot
    if snapshot.registry_id != receiver_state.registry_id:
        raise PactViolation("REGISTRY_ID_MISMATCH", "snapshot is for a different registry")
    issuer = receiver_state.trusted_issuers.get(snapshot.issuer_key_id)
    if issuer is None:
        raise PactViolation(
            "REGISTRY_ISSUER_UNTRUSTED",
            "registry issuer is not trusted by this receiver",
        )
    try:
        issuer.verify(
            signed.signature,
            canonical_bytes(ENTITLEMENT_REGISTRY_DOMAIN, snapshot.to_payload()),
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise PactViolation(
            "REGISTRY_SIGNATURE_INVALID", "registry signature or encoding is invalid"
        ) from exc
    if snapshot.version < receiver_state.current_version:
        raise PactViolation(
            "REGISTRY_ROLLBACK_DETECTED",
            "snapshot version is older than the receiver's active version",
        )
    if snapshot.version > receiver_state.current_version:
        raise PactViolation(
            "REGISTRY_VERSION_NOT_ACTIVE",
            "snapshot version has not been activated by this receiver",
        )
    if signed.digest != receiver_state.current_snapshot_digest:
        raise PactViolation(
            "REGISTRY_SNAPSHOT_MISMATCH",
            "snapshot is not the exact policy activated by this receiver",
        )
    if now < snapshot.issued_at:
        raise PactViolation("REGISTRY_NOT_YET_VALID", "registry snapshot was issued in the future")
    if now > snapshot.not_after:
        raise PactViolation("REGISTRY_EXPIRED", "registry snapshot has expired")
    return EntitlementRegistry._from_verified(signed)


@dataclass(frozen=True)
class SourceEvidence:
    value: Any
    claimed_tier: IntegrityTier
    signer_key_id: str
    data_class: str
    resource: str
    audience: str
    signature: bytes = b""

    def signing_payload(self) -> dict:
        return {
            "value_digest": value_digest(self.value),
            "claimed_tier": int(self.claimed_tier),
            "signer_key_id": self.signer_key_id,
            "data_class": self.data_class,
            "resource": self.resource,
            "audience": self.audience,
        }


@dataclass(frozen=True)
class OperationEvidence:
    value: Any
    operation: str
    inputs: Mapping[str, "Evidence"]


Evidence = SourceEvidence | OperationEvidence


def require_operation_encoding(*values: Any) -> None:
    """Refuse an operation node whose value or input names have no canonical encoding.

    A source leaf proves its value encodes by verifying a signature over it. An
    operation node is unsigned, so nothing upstream did, and an unencodable value
    used to escape the derivation comparison as a raw ValueError.
    """

    try:
        for value in values:
            value_digest(value)
    except (TypeError, ValueError) as exc:
        raise PactViolation(
            "LINEAGE_OPERATION_INVALID", "operation value or input names have no canonical encoding"
        ) from exc


def sign_source_evidence(
    evidence: SourceEvidence, private_key: Ed25519PrivateKey
) -> SourceEvidence:
    signature = private_key.sign(canonical_bytes(SOURCE_DOMAIN, evidence.signing_payload()))
    return replace(evidence, signature=signature)


def _verify_source_signature(
    evidence: SourceEvidence, public_keys: Mapping[str, Ed25519PublicKey]
) -> None:
    key = public_keys.get(evidence.signer_key_id)
    if key is None:
        raise PactViolation("LINEAGE_SIGNATURE_INVALID", "source signer key is unknown")
    try:
        key.verify(
            evidence.signature,
            canonical_bytes(SOURCE_DOMAIN, evidence.signing_payload()),
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise PactViolation(
            "LINEAGE_SIGNATURE_INVALID", "source evidence signature or encoding is invalid"
        ) from exc


def verify_evidence_scoped(
    evidence: Evidence,
    *,
    entitlements: EntitlementRegistry,
    public_keys: Mapping[str, Ed25519PublicKey],
    expected_audience: str,
    unsafe_trust_any_valid_source: bool = False,
) -> VerifiedEvidence:
    if not isinstance(entitlements, EntitlementRegistry):
        raise TypeError("entitlements must be a registry returned by verify_entitlement_snapshot")
    if isinstance(evidence, SourceEvidence):
        _verify_source_signature(evidence, public_keys)
        if evidence.audience != expected_audience:
            raise PactViolation("LINEAGE_AUDIENCE_INVALID", "source audience is not this PEP")
        scope = frozenset({(evidence.data_class, evidence.resource)})
        if unsafe_trust_any_valid_source:
            return VerifiedEvidence(evidence.value, evidence.claimed_tier, scope)
        cap = entitlements.maximum_tier(
            signer_key_id=evidence.signer_key_id,
            data_class=evidence.data_class,
            resource=evidence.resource,
            audience=evidence.audience,
        )
        return VerifiedEvidence(evidence.value, min(evidence.claimed_tier, cap), scope)

    verified_inputs = {
        name: verify_evidence_scoped(
            child,
            entitlements=entitlements,
            public_keys=public_keys,
            expected_audience=expected_audience,
            unsafe_trust_any_valid_source=unsafe_trust_any_valid_source,
        )
        for name, child in evidence.inputs.items()
    }
    if not verified_inputs:
        raise PactViolation("LINEAGE_OPERATION_INVALID", "operation requires at least one input")

    values = {name: item.value for name, item in verified_inputs.items()}
    if evidence.operation == "record":
        expected_value: Any = values
    elif evidence.operation == "identity" and len(values) == 1:
        expected_value = next(iter(values.values()))
    else:
        raise PactViolation("LINEAGE_OPERATION_INVALID", "operation is unsupported or malformed")
    require_operation_encoding(evidence.value, expected_value)
    if not values_equal(evidence.value, expected_value):
        raise PactViolation("LINEAGE_DERIVATION_INVALID", "operation output does not match inputs")

    tier = min(item.tier for item in verified_inputs.values())
    scopes: frozenset[tuple[str, str]] = frozenset().union(
        *(item.scopes for item in verified_inputs.values())
    )
    return VerifiedEvidence(evidence.value, tier, scopes)


def verify_evidence(
    evidence: Evidence,
    *,
    entitlements: EntitlementRegistry,
    public_keys: Mapping[str, Ed25519PublicKey],
    expected_audience: str,
    unsafe_trust_any_valid_source: bool = False,
) -> tuple[Any, IntegrityTier]:
    verified = verify_evidence_scoped(
        evidence,
        entitlements=entitlements,
        public_keys=public_keys,
        expected_audience=expected_audience,
        unsafe_trust_any_valid_source=unsafe_trust_any_valid_source,
    )
    return verified.value, verified.tier
