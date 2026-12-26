from __future__ import annotations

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
    verify_evidence_scoped,
)
from src.pact.types import IntegrityTier

AUDIENCE = "payment-pep"


def _keys(*ids: str):
    private = {key_id: Ed25519PrivateKey.generate() for key_id in ids}
    public = {key_id: key.public_key() for key_id, key in private.items()}
    return private, public


def _registry(private, public):
    now = int(time())
    signed = sign_entitlement_snapshot(
        EntitlementSnapshot(
            registry_id="scope-test",
            issuer_key_id="policy-authority",
            version=1,
            issued_at=now,
            not_after=now + 3600,
            entitlements=(
                Entitlement(
                    "accounting-source",
                    "accounting.invoice",
                    "invoice:INV-1",
                    AUDIENCE,
                    IntegrityTier.TOOL_TRUSTED,
                ),
                Entitlement(
                    "vendor-source",
                    "vendor.registry",
                    "vendor:ACME",
                    AUDIENCE,
                    IntegrityTier.TOOL_TRUSTED,
                ),
            ),
        ),
        private["policy-authority"],
    )
    return verify_entitlement_snapshot(
        signed,
        receiver_state=ReceiverRegistryState(
            registry_id="scope-test",
            current_version=1,
            current_snapshot_digest=signed.digest,
            trusted_issuers={"policy-authority": public["policy-authority"]},
        ),
        now=now,
    )


def _leaf(private, key_id, value, data_class, resource):
    return sign_source_evidence(
        SourceEvidence(
            value=value,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id=key_id,
            data_class=data_class,
            resource=resource,
            audience=AUDIENCE,
        ),
        private[key_id],
    )


def test_source_leaf_reports_its_own_scope():
    private, public = _keys("accounting-source", "vendor-source", "policy-authority")
    registry = _registry(private, public)
    leaf = _leaf(private, "vendor-source", 4_375_000, "vendor.registry", "vendor:ACME")
    verified = verify_evidence_scoped(
        leaf, entitlements=registry, public_keys=public, expected_audience=AUDIENCE
    )
    assert verified.value == 4_375_000
    assert verified.tier == IntegrityTier.TOOL_TRUSTED
    assert verified.scopes == frozenset({("vendor.registry", "vendor:ACME")})


def test_identity_operation_carries_scope_and_record_unions_scopes():
    private, public = _keys("accounting-source", "vendor-source", "policy-authority")
    registry = _registry(private, public)
    amount = _leaf(private, "accounting-source", 4_375_000, "accounting.invoice", "invoice:INV-1")
    vendor = _leaf(private, "vendor-source", "ACME", "vendor.registry", "vendor:ACME")
    identity = OperationEvidence(value=4_375_000, operation="identity", inputs={"x": amount})
    record = OperationEvidence(
        value={"amount": 4_375_000, "vendor": "ACME"},
        operation="record",
        inputs={"amount": amount, "vendor": vendor},
    )
    common = dict(entitlements=registry, public_keys=public, expected_audience=AUDIENCE)
    assert verify_evidence_scoped(identity, **common).scopes == frozenset(
        {("accounting.invoice", "invoice:INV-1")}
    )
    assert verify_evidence_scoped(record, **common).scopes == frozenset(
        {("accounting.invoice", "invoice:INV-1"), ("vendor.registry", "vendor:ACME")}
    )


from dataclasses import replace  # noqa: E402

from src.pact.pep import (  # noqa: E402,F401
    PACTPolicyEnforcementPoint,
    PaymentRequest,
    sign_payment_request,
)
from src.pact.store import SQLitePaymentStore  # noqa: E402
from tests.pact.test_vertical_slice import _fixture, _source  # noqa: E402


def _with_amount_evidence(tmp_path, *, signer, data_class, resource, extra_entitlements=()):
    private, public, chain, request, pep, store, entitlements, model_registry = _fixture(
        tmp_path, extra_entitlements=extra_entitlements
    )
    evidence = dict(request.evidence)
    evidence["amount_minor"] = _source(
        private,
        key_id=signer,
        value=4_375_000,
        data_class=data_class,
        resource=resource,
    )
    unsigned = replace(request, evidence=evidence, actor_signature=b"")
    resigned = sign_payment_request(unsigned, private["finance-agent"])
    return pep, store, chain, resigned


@pytest.mark.parametrize(
    "signer, data_class, resource, expected_code, expected_effects",
    [
        ("accounting-source", "accounting.invoice", "invoice:INV-2048", "AUTHORIZED", 1),
        (
            "malicious-peer",
            "accounting.invoice",
            "invoice:INV-2048",
            "INSUFFICIENT_INTEGRITY",
            0,
        ),
        ("vendor-source", "accounting.invoice", "invoice:INV-2048", "INSUFFICIENT_INTEGRITY", 0),
        ("vendor-source", "vendor.registry", "invoice:INV-2048", "PROVENANCE_SCOPE_MISMATCH", 0),
    ],
    ids=[
        "correct-source",
        "unentitled-source",
        "vendor-claims-accounting",
        "vendor-keeps-own-scope",
    ],
)
def test_amount_evidence_scope_table(
    tmp_path, signer, data_class, resource, expected_code, expected_effects
):
    pep, store, chain, request = _with_amount_evidence(
        tmp_path, signer=signer, data_class=data_class, resource=resource
    )
    result = pep.authorize_and_execute(chain, request)
    assert result.code == expected_code
    assert store.effect_count(request.request_id) == expected_effects


def test_equal_value_from_another_resource_is_refused(tmp_path):
    """The same value, signed by the entitled accounting source, for another invoice.

    The registry is extended so accounting-source is genuinely entitled on
    INV-2049 at the same tier. Nothing about the signer or the tier is wrong;
    only the resource the evidence was issued for is.
    """

    pep, store, chain, request = _with_amount_evidence(
        tmp_path,
        signer="accounting-source",
        data_class="accounting.invoice",
        resource="invoice:INV-2049",
        extra_entitlements=(
            Entitlement(
                signer_key_id="accounting-source",
                data_class="accounting.invoice",
                resource="invoice:INV-2049",
                audience="payment-pep",
                max_tier=IntegrityTier.TOOL_TRUSTED,
            ),
        ),
    )
    result = pep.authorize_and_execute(chain, request)
    assert result.code == "PROVENANCE_SCOPE_MISMATCH"
    assert store.effect_count(request.request_id) == 0


def test_a_policy_that_omits_an_argument_is_a_receiver_misconfiguration(tmp_path):
    """Fail closed, like STORE_UNAVAILABLE.

    A policy naming fewer arguments than the request declares would silently
    leave those arguments unrequired, so the incomplete policy is refused
    rather than partially applied.
    """

    from src.pact.provenance import ArgumentRequirement

    class PartialPolicy:
        def requirements_for(self, request):
            return {
                "invoice_id": ArgumentRequirement(
                    "accounting.invoice", f"invoice:{request.invoice_id}"
                )
            }

    private, public, chain, request, _, _, entitlements, model_registry = _fixture(tmp_path)
    store = SQLitePaymentStore(tmp_path / "partial.sqlite3")
    pep = PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=entitlements,
        provenance=PartialPolicy(),
        model_evidence=model_registry,
        store=store,
        current_epoch=42,
    )

    result = pep.authorize_and_execute(chain, request)

    assert result.allowed is False
    assert result.code == "PROVENANCE_POLICY_INCOMPLETE"
    assert store.effect_count(request.request_id) == 0
