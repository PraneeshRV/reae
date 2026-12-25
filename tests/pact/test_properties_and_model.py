from __future__ import annotations

from time import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, strategies as st

from src.pact.encoding import canonical_bytes
from src.pact.demo import benchmark_guide_slice
from src.pact.lineage import (
    Entitlement,
    EntitlementSnapshot,
    ReceiverRegistryState,
    SourceEvidence,
    sign_entitlement_snapshot,
    sign_source_evidence,
    verify_entitlement_snapshot,
    verify_evidence,
)
from src.pact.replay_model import explore_crash_retries, explore_replay_interleavings
from src.pact.types import Capability, IntegrityTier, ModelEvidenceTier
from src.pact.pep import PaymentRequest
from src.pact.store import SQLitePaymentStore
from src.pact.types import PactViolation


def _capability(amount: int, remaining: int) -> Capability:
    return Capability(
        actions=frozenset({"payment.submit"}),
        resources=frozenset({"invoice:INV-2048"}),
        audiences=frozenset({"payment-pep"}),
        max_amount_minor=amount,
        not_after=int(time()) + 3600,
        remaining_delegations=remaining,
        required_integrity=IntegrityTier.TOOL_TRUSTED,
        required_model_tier=ModelEvidenceTier.HOST_CLAIM,
    )


def _verified_registry(entries):
    authority = Ed25519PrivateKey.generate()
    now = int(time())
    signed = sign_entitlement_snapshot(
        EntitlementSnapshot(
            registry_id="test-entitlements",
            issuer_key_id="test-policy-authority",
            version=1,
            issued_at=now,
            not_after=now + 3600,
            entitlements=tuple(entries),
        ),
        authority,
    )
    return verify_entitlement_snapshot(
        signed,
        receiver_state=ReceiverRegistryState(
            registry_id="test-entitlements",
            current_version=1,
            current_snapshot_digest=signed.digest,
            trusted_issuers={"test-policy-authority": authority.public_key()},
        ),
        now=now,
    )


@given(
    parent_amount=st.integers(min_value=1, max_value=10_000_000),
    child_amount=st.integers(min_value=0, max_value=10_000_000),
)
def test_amount_attenuation_matches_numeric_subset(parent_amount, child_amount):
    parent = _capability(parent_amount, remaining=2)
    child = _capability(child_amount, remaining=1)

    assert child.is_subset_of(parent) is (child_amount <= parent_amount)


def test_receiver_entitlement_caps_even_a_higher_signed_claim():
    private = Ed25519PrivateKey.generate()
    evidence = sign_source_evidence(
        SourceEvidence(
            value=4_375_000,
            claimed_tier=IntegrityTier.PRINCIPAL,
            signer_key_id="accounting",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience="payment-pep",
        ),
        private,
    )
    registry = _verified_registry(
        [
            Entitlement(
                signer_key_id="accounting",
                data_class="accounting.invoice",
                resource="invoice:INV-2048",
                audience="payment-pep",
                max_tier=IntegrityTier.TOOL_TRUSTED,
            )
        ]
    )

    _, accepted = verify_evidence(
        evidence,
        entitlements=registry,
        public_keys={"accounting": private.public_key()},
        expected_audience="payment-pep",
    )

    assert accepted is IntegrityTier.TOOL_TRUSTED


def test_prototype_encoding_rejects_floats():
    with pytest.raises(TypeError, match="floats are not permitted"):
        canonical_bytes("PACT-TEST/v0", {"amount": 43750.0})


def test_payment_request_rejects_negative_minor_units():
    with pytest.raises(ValueError, match="amount_minor must be non-negative"):
        PaymentRequest(
            request_id="REQ-NEGATIVE",
            task_id="TASK-1",
            actor_key_id="actor",
            audience="payment-pep",
            action="payment.submit",
            resource="invoice:1",
            amount_minor=-1,
            invoice_id="1",
            vendor="ACME",
            epoch=1,
            evidence={},
        )


def test_atomic_replay_model_holds_for_every_two_worker_interleaving():
    result = explore_replay_interleavings(atomic=True)

    assert result.states_explored > 1
    assert result.max_effects == 1
    assert result.counterexample is None


def test_broken_check_then_act_model_produces_a_duplicate_effect_counterexample():
    result = explore_replay_interleavings(atomic=False)

    assert result.max_effects == 2
    assert result.counterexample is not None
    assert "worker-0: check-empty" in result.counterexample
    assert "worker-1: check-empty" in result.counterexample


def test_atomic_effect_record_survives_crash_and_retry_interleavings():
    result = explore_crash_retries(protocol="atomic-effect-record")

    assert result.max_effects == 1
    assert result.duplicate_counterexample is None
    assert result.crash_before_commit_witness is not None
    assert result.crash_after_commit_witness is not None


def test_effect_before_record_has_a_crash_or_concurrency_duplicate_trace():
    result = explore_crash_retries(protocol="effect-before-record")

    assert result.max_effects > 1
    assert result.duplicate_counterexample is not None
    assert result.crash_duplicate_counterexample is not None
    assert any(
        "crash-after-effect-before-result-record" in step
        for step in result.crash_duplicate_counterexample
    )
    assert any("effect-before-result-record" in step for step in result.duplicate_counterexample)


def test_benchmark_harness_executes_unique_authorizations():
    result = benchmark_guide_slice(iterations=5)

    assert result["all_authorized"] is True
    assert result["effects"] == 5
    assert result["verification_and_atomic_effect_ms"]["p99"] >= 0
    sizes = result["prototype_encoded_bytes"]
    assert sizes["per_request_total"] > 0
    assert sizes["receiver_policy_snapshot"] > 0
    assert sizes["total"] == (sizes["per_request_total"] + sizes["receiver_policy_snapshot"])


def test_request_id_cannot_be_rebound_to_another_root_grant(tmp_path):
    class Request:
        request_id = "REQ-GLOBAL-1"
        invoice_id = "INV-1"
        vendor = "ACME"
        amount_minor = 100

    store = SQLitePaymentStore(tmp_path / "request-collision.sqlite3")
    store.apply_once(root_grant_id="root-a", request=Request(), action_digest="a" * 64)

    with pytest.raises(PactViolation, match="REQUEST_ID_COLLISION"):
        store.apply_once(root_grant_id="root-b", request=Request(), action_digest="a" * 64)
