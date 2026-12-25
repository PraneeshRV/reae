from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from time import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.pact.lineage import (
    Entitlement,
    EntitlementRegistry,
    EntitlementSnapshot,
    ReceiverRegistryState,
    sign_entitlement_snapshot,
    verify_entitlement_snapshot,
)
from src.pact.demo import PrototypeFixture
from src.pact.pep import PACTPolicyEnforcementPoint, PaymentProvenancePolicy
from src.pact.types import IntegrityTier, PactViolation


def _entry(signer: str = "accounting-source") -> Entitlement:
    return Entitlement(
        signer_key_id=signer,
        data_class="accounting.invoice",
        resource="invoice:INV-2048",
        audience="payment-pep",
        max_tier=IntegrityTier.TOOL_TRUSTED,
    )


@pytest.fixture
def authority():
    private = Ed25519PrivateKey.generate()
    return private, private.public_key()


def _snapshot(private, *, version: int = 2, entries=None, issuer: str = "policy-authority"):
    now = int(time())
    return sign_entitlement_snapshot(
        EntitlementSnapshot(
            registry_id="payment-entitlements",
            issuer_key_id=issuer,
            version=version,
            issued_at=now,
            not_after=now + 300,
            entitlements=tuple(entries if entries is not None else [_entry()]),
        ),
        private,
    )


def _state(public, signed, *, current_version: int | None = None):
    return ReceiverRegistryState(
        registry_id="payment-entitlements",
        current_version=(signed.snapshot.version if current_version is None else current_version),
        current_snapshot_digest=signed.digest,
        trusted_issuers={"policy-authority": public},
    )


def test_current_signed_snapshot_becomes_receiver_usable_registry(authority):
    private, public = authority
    signed = _snapshot(private)

    registry = verify_entitlement_snapshot(
        signed, receiver_state=_state(public, signed), now=int(time())
    )

    assert registry.registry_id == "payment-entitlements"
    assert registry.version == 2
    assert (
        registry.maximum_tier(
            signer_key_id="accounting-source",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience="payment-pep",
        )
        == IntegrityTier.TOOL_TRUSTED
    )


def test_activated_registry_cannot_be_mutated(authority):
    private, public = authority
    signed = _snapshot(private)
    registry = verify_entitlement_snapshot(
        signed, receiver_state=_state(public, signed), now=int(time())
    )

    with pytest.raises(FrozenInstanceError):
        registry._entries = registry._entries + (_entry("malicious-peer"),)


def test_callers_cannot_construct_a_registry_without_verification():
    with pytest.raises(TypeError, match="verify_entitlement_snapshot"):
        EntitlementRegistry(
            [_entry()],
            registry_id="payment-entitlements",
            version=2,
            snapshot_digest="attacker-controlled",
            encoded_size=0,
            not_after=0,
            _token=object(),
        )


def test_pep_rejects_an_unverified_registry_substitute():
    class FakeRegistry:
        def maximum_tier(self, **_):
            return IntegrityTier.PRINCIPAL

    with pytest.raises(TypeError, match="verify_entitlement_snapshot"):
        PACTPolicyEnforcementPoint(
            audience="payment-pep",
            trusted_roots={},
            public_keys={},
            entitlements=FakeRegistry(),
            provenance=PaymentProvenancePolicy(),
            model_evidence=None,
            store=None,
            current_epoch=1,
        )


def test_entry_tampering_breaks_registry_signature(authority):
    private, public = authority
    signed = _snapshot(private)
    tampered = replace(
        signed,
        snapshot=replace(
            signed.snapshot,
            entitlements=signed.snapshot.entitlements + (_entry("malicious-peer"),),
        ),
    )

    with pytest.raises(PactViolation, match="REGISTRY_SIGNATURE_INVALID"):
        verify_entitlement_snapshot(
            tampered, receiver_state=_state(public, signed), now=int(time())
        )


def test_unencodable_registry_entry_is_a_signature_refusal_not_an_exception(authority):
    """Finding 6 at registry activation: an unencodable entry cannot carry a valid signature."""

    private, public = authority
    signed = _snapshot(private)
    tampered = replace(
        signed,
        snapshot=replace(
            signed.snapshot,
            entitlements=(replace(_entry(), resource="invoice:INV-2048" + chr(0xD800)),),
        ),
    )

    with pytest.raises(PactViolation, match="REGISTRY_SIGNATURE_INVALID"):
        verify_entitlement_snapshot(
            tampered, receiver_state=_state(public, signed), now=int(time())
        )


def test_attacker_signed_registry_is_not_a_trusted_policy(authority):
    _, public = authority
    attacker = Ed25519PrivateKey.generate()
    signed = _snapshot(attacker, issuer="attacker-authority")

    with pytest.raises(PactViolation, match="REGISTRY_ISSUER_UNTRUSTED"):
        verify_entitlement_snapshot(signed, receiver_state=_state(public, signed), now=int(time()))


def test_receiver_version_pin_rejects_rollback(authority):
    private, public = authority
    stale = _snapshot(private, version=1)
    active = _snapshot(private, version=2)

    with pytest.raises(PactViolation, match="REGISTRY_ROLLBACK_DETECTED"):
        verify_entitlement_snapshot(
            stale,
            receiver_state=_state(public, active),
            now=int(time()),
        )


def test_receiver_digest_pin_rejects_same_version_equivocation(authority):
    private, public = authority
    active = _snapshot(private, version=2, entries=[_entry()])
    rival = _snapshot(private, version=2, entries=[_entry("malicious-peer")])

    with pytest.raises(PactViolation, match="REGISTRY_SNAPSHOT_MISMATCH"):
        verify_entitlement_snapshot(
            rival,
            receiver_state=_state(public, active),
            now=int(time()),
        )


def test_unactivated_future_version_is_rejected(authority):
    private, public = authority
    active = _snapshot(private, version=2)
    future = _snapshot(private, version=3)

    with pytest.raises(PactViolation, match="REGISTRY_VERSION_NOT_ACTIVE"):
        verify_entitlement_snapshot(
            future,
            receiver_state=_state(public, active),
            now=int(time()),
        )


def test_new_version_revokes_omitted_entitlement(authority):
    private, public = authority
    signed_before = _snapshot(private, version=1, entries=[_entry("malicious-peer")])
    signed_after = _snapshot(private, version=2, entries=[])
    before = verify_entitlement_snapshot(
        signed_before,
        receiver_state=_state(public, signed_before),
        now=int(time()),
    )
    after = verify_entitlement_snapshot(
        signed_after,
        receiver_state=_state(public, signed_after),
        now=int(time()),
    )

    query = dict(
        signer_key_id="malicious-peer",
        data_class="accounting.invoice",
        resource="invoice:INV-2048",
        audience="payment-pep",
    )
    assert before.maximum_tier(**query) == IntegrityTier.TOOL_TRUSTED
    assert after.maximum_tier(**query) == IntegrityTier.UNTRUSTED


def test_expired_registry_snapshot_fails_closed(authority):
    private, public = authority
    signed = _snapshot(private)

    with pytest.raises(PactViolation, match="REGISTRY_EXPIRED"):
        verify_entitlement_snapshot(
            signed,
            receiver_state=_state(public, signed),
            now=signed.snapshot.not_after + 1,
        )


def test_pep_rechecks_registry_expiry_before_each_effect(tmp_path, monkeypatch):
    world = PrototypeFixture(tmp_path, "registry-expiry")
    now = int(time())
    signed = sign_entitlement_snapshot(
        EntitlementSnapshot(
            registry_id="payment-entitlements",
            issuer_key_id="policy-authority",
            version=4,
            issued_at=now,
            not_after=now + 1,
            entitlements=world.entitlements._entries,
        ),
        world.private["policy-authority"],
    )
    world.entitlements = verify_entitlement_snapshot(
        signed,
        receiver_state=ReceiverRegistryState(
            registry_id="payment-entitlements",
            current_version=4,
            current_snapshot_digest=signed.digest,
            trusted_issuers={"policy-authority": world.public["policy-authority"]},
        ),
        now=now,
    )
    chain = world.chain()
    request = world.request()
    monkeypatch.setattr("src.pact.pep.time", lambda: now + 2)

    result = world.pep().authorize_and_execute(chain, request)

    assert result.code == "REGISTRY_EXPIRED"
    assert result.effect_applied is False
