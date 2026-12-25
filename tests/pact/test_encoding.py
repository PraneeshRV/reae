from __future__ import annotations

from dataclasses import replace
from enum import Enum
from time import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.pact.lineage import (
    Entitlement,
    EntitlementSnapshot,
    OperationEvidence,
    ReceiverRegistryState,
    SourceEvidence,
    sign_entitlement_snapshot,
    sign_source_evidence,
    verify_entitlement_snapshot,
    verify_evidence,
)
from src.pact.types import IntegrityTier, PactViolation
from src.pact.encoding import canonical_bytes, value_digest


class VendorCode(str, Enum):
    APPROVED = "approved"


@pytest.mark.parametrize("surrogate", ("\ud800", "\ud83d", "\ude00", "\udfff", "\ud83d\ude00"))
@pytest.mark.parametrize(
    "container", ("value", "key", "nested-value", "nested-key", "tuple", "set")
)
def test_canonical_encoding_rejects_surrogates(surrogate, container):
    payloads = {
        "value": {"value": surrogate},
        "key": {surrogate: 1},
        "nested-value": {"outer": [{"inner": surrogate}]},
        "nested-key": {"outer": [{surrogate: 1}]},
        "tuple": {"value": (surrogate,)},
        "set": {"value": frozenset({surrogate})},
    }
    assert canonical_bytes("test", {"value": chr(0x1F600)})
    with pytest.raises((TypeError, ValueError), match="(?i)surrogate"):
        canonical_bytes("test", payloads[container])


def test_surrogate_substitution_of_signed_leaf_is_refused_at_tier_one(tmp_path):
    from src.pact.demo import PrototypeFixture
    from src.pact.model_evidence import sign_host_claim
    from src.pact.pep import sign_payment_request

    original = chr(0x1F600)
    substitute = chr(0xD83D) + chr(0xDE00)
    world = PrototypeFixture(
        tmp_path,
        "surrogate",
        extra_entitlements=(
            Entitlement(
                "vendor-source",
                "vendor.registry",
                f"vendor:{original}",
                "payment-pep",
                IntegrityTier.TOOL_TRUSTED,
            ),
        ),
    )
    signed = world.source(
        original,
        signer="vendor-source",
        data_class="vendor.registry",
        resource=f"vendor:{original}",
    )
    request = world.request()
    request = replace(request, vendor=original, evidence={**request.evidence, "vendor": signed})
    request = replace(
        request,
        model_evidence=sign_host_claim(
            replace(request.model_evidence, action_digest=request.action_digest),
            world.private["model-host"],
        ),
    )
    request = sign_payment_request(request, world.private["finance-agent"])
    benign = world.pep("-benign").authorize_and_execute(world.chain(), request)
    assert benign.allowed and benign.effect_applied

    tampered = replace(
        request, evidence={**request.evidence, "vendor": replace(signed, value=substitute)}
    )
    receiver = world.pep("-tampered")
    refused = receiver.authorize_and_execute(world.chain(), tampered)
    assert not refused.allowed
    assert refused.code == "LINEAGE_SIGNATURE_INVALID"
    assert refused.effect_applied is False
    assert receiver.store.effect_count(request.request_id) == 0


@pytest.fixture
def signing_context():
    source = Ed25519PrivateKey.generate()
    authority = Ed25519PrivateKey.generate()
    now = int(time())
    snapshot = sign_entitlement_snapshot(
        EntitlementSnapshot(
            registry_id="encoding-test",
            issuer_key_id="policy-authority",
            version=1,
            issued_at=now,
            not_after=now + 60,
            entitlements=(
                Entitlement(
                    signer_key_id="source",
                    data_class="accounting.invoice",
                    resource="invoice:1",
                    audience="payment-pep",
                    max_tier=IntegrityTier.TOOL_TRUSTED,
                ),
            ),
        ),
        authority,
    )
    registry = verify_entitlement_snapshot(
        snapshot,
        receiver_state=ReceiverRegistryState(
            registry_id="encoding-test",
            current_version=1,
            current_snapshot_digest=snapshot.digest,
            trusted_issuers={"policy-authority": authority.public_key()},
        ),
        now=now,
    )
    return source, registry


def _signed(value, source):
    return sign_source_evidence(
        SourceEvidence(
            value=value,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id="source",
            data_class="accounting.invoice",
            resource="invoice:1",
            audience="payment-pep",
        ),
        source,
    )


@pytest.mark.parametrize(
    ("original", "substitute"),
    (
        (("approved", 43_750), ["approved", 43_750]),
        ({"approved"}, ["approved"]),
        (VendorCode.APPROVED, "approved"),
        (43_750, "43750"),
    ),
)
def test_signature_cannot_cross_semantic_value_types(signing_context, original, substitute):
    source, registry = signing_context
    signed = _signed(original, source)

    value, tier = verify_evidence(
        signed,
        entitlements=registry,
        public_keys={"source": source.public_key()},
        expected_audience="payment-pep",
    )
    assert value == original
    assert tier == IntegrityTier.TOOL_TRUSTED

    with pytest.raises(PactViolation) as raised:
        verify_evidence(
            replace(signed, value=substitute),
            entitlements=registry,
            public_keys={"source": source.public_key()},
            expected_audience="payment-pep",
        )
    assert raised.value.code == "LINEAGE_SIGNATURE_INVALID"


@pytest.mark.parametrize("verifier", ("pact", "local-taint"))
@pytest.mark.parametrize("operation", ("identity", "record"))
@pytest.mark.parametrize(
    ("original", "substitute"),
    (
        (True, 1),
        ({"n": True}, {"n": 1}),
        ([True], [1]),
        ({1}, frozenset({1})),
        (VendorCode.APPROVED, "approved"),
    ),
)
def test_derivation_preserves_typed_value_identity(
    signing_context, operation, original, substitute, verifier
):
    source, registry = signing_context
    assert original == substitute
    assert value_digest(original) != value_digest(substitute)
    signed = _signed(original, source)
    for value, accepted in ((original, True), (substitute, False)):
        tree = OperationEvidence(
            value={"x": value} if operation == "record" else value,
            operation=operation,
            inputs={"x": signed},
        )
        kwargs = dict(
            entitlements=registry,
            public_keys={"source": source.public_key()},
            expected_audience="payment-pep",
        )
        evaluate = verify_evidence
        if verifier == "local-taint":
            from src.pact.baselines import _evaluate_local_taint

            evaluate = _evaluate_local_taint
            kwargs.pop("entitlements")
        if accepted:
            evaluate(tree, **kwargs)
        else:
            with pytest.raises(PactViolation) as raised:
                evaluate(tree, **kwargs)
            assert raised.value.code == "LINEAGE_DERIVATION_INVALID"


@pytest.mark.parametrize("arm", ("pact", "signed-provenance", "local-taint"))
def test_effect_requires_exact_typed_argument_evidence(tmp_path, arm):
    from src.pact.baselines import BaselineArm, BaselinePolicyEnforcementPoint
    from src.pact.pep import sign_payment_request
    from tests.pact.test_vertical_slice import _fixture, _source, _model_claim

    private, public, chain, request, pep, store, registry, models = _fixture(tmp_path)
    if arm != "pact":
        pep = BaselinePolicyEnforcementPoint(
            arm=(
                BaselineArm.SIGNED_PROVENANCE
                if arm == "signed-provenance"
                else BaselineArm.LOCAL_TAINT
            ),
            trusted_roots={"principal": public["principal"]},
            public_keys=public,
            store=store,
            current_epoch=42,
        )
    for signed_value, expected_code in ((True, "LINEAGE_VALUE_MISMATCH"), (1, "AUTHORIZED")):
        evidence = dict(request.evidence)
        evidence["amount_minor"] = _source(
            private,
            key_id="accounting-source",
            value=signed_value,
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
        )
        unsigned = replace(
            request, amount_minor=1, evidence=evidence, model_evidence=None, actor_signature=b""
        )
        modeled = replace(unsigned, model_evidence=_model_claim(private, unsigned.action_digest))
        resigned = sign_payment_request(modeled, private["finance-agent"])
        result = pep.authorize_and_execute(chain, resigned)
        assert result.code == expected_code
        assert store.effect_count(request.request_id) == (expected_code == "AUTHORIZED")
