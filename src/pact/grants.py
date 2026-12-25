from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .encoding import canonical_bytes, digest_hex
from .types import Capability, PactViolation

GRANT_DOMAIN = "PACT-XD/GRANT/v0"


@dataclass(frozen=True)
class Grant:
    grant_id: str
    issuer_key_id: str
    subject_key_id: str
    capability: Capability
    epoch: int
    parent_digest: str | None = None

    def to_payload(self) -> dict:
        return {
            "grant_id": self.grant_id,
            "issuer_key_id": self.issuer_key_id,
            "subject_key_id": self.subject_key_id,
            "capability": self.capability.to_payload(),
            "epoch": self.epoch,
            "parent_digest": self.parent_digest,
        }


@dataclass(frozen=True)
class SignedGrant:
    grant: Grant
    signature: bytes = b""

    @property
    def digest(self) -> str:
        return digest_hex(
            "PACT-XD/SIGNED-GRANT-DIGEST/v0",
            {
                "grant": self.grant.to_payload(),
                "signature": self.signature.hex(),
            },
        )


def sign_grant(grant: Grant, private_key: Ed25519PrivateKey) -> SignedGrant:
    signature = private_key.sign(canonical_bytes(GRANT_DOMAIN, grant.to_payload()))
    return SignedGrant(grant=grant, signature=signature)


def _verify_signature(signed: SignedGrant, public_key: Ed25519PublicKey) -> None:
    try:
        public_key.verify(
            signed.signature,
            canonical_bytes(GRANT_DOMAIN, signed.grant.to_payload()),
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        # An unencodable grant cannot have been signed, so, as for source
        # evidence, its encoding failure is a signature refusal.
        raise PactViolation(
            "GRANT_SIGNATURE_INVALID", "grant signature or encoding is invalid"
        ) from exc


def verify_grant_chain(
    chain: Sequence[SignedGrant],
    *,
    trusted_roots: Mapping[str, Ed25519PublicKey],
    public_keys: Mapping[str, Ed25519PublicKey],
    now: int,
    expected_epoch: int,
    unsafe_skip_attenuation: bool = False,
) -> Capability:
    if not chain:
        raise PactViolation("GRANT_CHAIN_EMPTY", "a principal-rooted grant chain is required")

    root = chain[0]
    if root.grant.parent_digest is not None:
        raise PactViolation("ROOT_PARENT_INVALID", "root grant cannot have a parent")
    root_key = trusted_roots.get(root.grant.issuer_key_id)
    if root_key is None:
        raise PactViolation("ROOT_UNTRUSTED", "root issuer is not trusted by this receiver")
    _verify_signature(root, root_key)

    if root.grant.epoch != expected_epoch:
        raise PactViolation("EPOCH_MISMATCH", "root grant epoch is not current")
    if now > root.grant.capability.not_after:
        raise PactViolation("GRANT_EXPIRED", "root grant has expired")

    previous = root
    for signed in chain[1:]:
        grant = signed.grant
        issuer_key = public_keys.get(grant.issuer_key_id)
        if issuer_key is None:
            raise PactViolation("ISSUER_UNKNOWN", f"unknown issuer key {grant.issuer_key_id}")
        _verify_signature(signed, issuer_key)
        if grant.issuer_key_id != previous.grant.subject_key_id:
            raise PactViolation("CHAIN_CONTINUITY_INVALID", "issuer is not the parent subject")
        if grant.parent_digest != previous.digest:
            raise PactViolation("PARENT_DIGEST_INVALID", "child does not bind the exact parent")
        if grant.epoch != previous.grant.epoch or grant.epoch != expected_epoch:
            raise PactViolation("EPOCH_MISMATCH", "child epoch differs from the chain epoch")
        if now > grant.capability.not_after:
            raise PactViolation("GRANT_EXPIRED", "child grant has expired")
        if not unsafe_skip_attenuation and not grant.capability.is_subset_of(
            previous.grant.capability, delegated=True
        ):
            raise PactViolation(
                "CAPABILITY_WIDENING",
                "child authority is not a semantic subset of its parent",
            )
        previous = signed

    return previous.grant.capability
