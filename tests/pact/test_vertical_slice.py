from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from time import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.pact.baselines import BaselineArm, BaselinePolicyEnforcementPoint
from src.pact.grants import Grant, SignedGrant, sign_grant
from src.pact.lineage import (
    Entitlement,
    EntitlementSnapshot,
    OperationEvidence,
    ReceiverRegistryState,
    SourceEvidence,
    sign_entitlement_snapshot,
    sign_source_evidence,
    verify_entitlement_snapshot,
)
from src.pact.model_evidence import (
    HostModelClaim,
    ModelEntitlement,
    ModelEvidenceRegistry,
    sign_host_claim,
)
from src.pact.pep import (
    PACTPolicyEnforcementPoint,
    PaymentProvenancePolicy,
    PaymentRequest,
    UnsafeControls,
    sign_payment_request,
)
from src.pact.store import SQLitePaymentStore, UnsafePaymentStore
from src.pact.types import Capability, IntegrityTier, ModelEvidenceTier


def _keys(*ids: str):
    private = {key_id: Ed25519PrivateKey.generate() for key_id in ids}
    public = {key_id: key.public_key() for key_id, key in private.items()}
    return private, public


def _capability(
    *,
    amount: int,
    remaining: int,
    integrity: IntegrityTier = IntegrityTier.TOOL_TRUSTED,
    model_tier: ModelEvidenceTier = ModelEvidenceTier.HOST_CLAIM,
    not_after: int | None = None,
) -> Capability:
    return Capability(
        actions=frozenset({"payment.submit"}),
        resources=frozenset({"invoice:INV-2048"}),
        audiences=frozenset({"payment-pep"}),
        max_amount_minor=amount,
        not_after=int(time()) + 3600 if not_after is None else not_after,
        remaining_delegations=remaining,
        required_integrity=integrity,
        required_model_tier=model_tier,
    )


def _chain(private, *, child_capability: Capability | None = None) -> tuple[SignedGrant, ...]:
    # One deadline for both grants. Two independent `int(time()) + 3600` calls
    # differ by one second whenever the clock crosses a second boundary between
    # them, and a child expiring after its parent is CAPABILITY_WIDENING.
    deadline = int(time()) + 3600
    root = Grant(
        grant_id="grant-root-001",
        issuer_key_id="principal",
        subject_key_id="orchestrator",
        capability=_capability(amount=5_000_000, remaining=2, not_after=deadline),
        epoch=42,
    )
    signed_root = sign_grant(root, private["principal"])

    child = Grant(
        grant_id="grant-child-001",
        issuer_key_id="orchestrator",
        subject_key_id="finance-agent",
        capability=child_capability
        or _capability(amount=4_500_000, remaining=1, not_after=deadline),
        epoch=42,
        parent_digest=signed_root.digest,
    )
    return signed_root, sign_grant(child, private["orchestrator"])


def _source(
    private,
    *,
    key_id: str,
    value,
    data_class: str,
    resource: str,
    tier: IntegrityTier = IntegrityTier.TOOL_TRUSTED,
) -> SourceEvidence:
    evidence = SourceEvidence(
        value=value,
        claimed_tier=tier,
        signer_key_id=key_id,
        data_class=data_class,
        resource=resource,
        audience="payment-pep",
    )
    return sign_source_evidence(evidence, private[key_id])


def _model_claim(private, action_digest: str, *, host: str = "model-host") -> HostModelClaim:
    now = int(time())
    claim = HostModelClaim(
        host_key_id=host,
        model_id="approved-finance-model",
        model_version="1.0",
        action_digest=action_digest,
        issued_at=now,
        not_after=now + 300,
        claimed_tier=ModelEvidenceTier.HOST_CLAIM,
    )
    return sign_host_claim(claim, private[host])


def _fixture(
    tmp_path,
    *,
    amount_source="accounting-source",
    vendor_source="vendor-source",
    extra_entitlements: tuple[Entitlement, ...] = (),
):
    ids = (
        "principal",
        "orchestrator",
        "finance-agent",
        "accounting-source",
        "vendor-source",
        "malicious-peer",
        "model-host",
        "outsider-host",
        "policy-authority",
    )
    private, public = _keys(*ids)

    now = int(time())
    signed_entitlements = sign_entitlement_snapshot(
        EntitlementSnapshot(
            registry_id="payment-entitlements",
            issuer_key_id="policy-authority",
            version=3,
            issued_at=now,
            not_after=now + 3600,
            entitlements=(
                Entitlement(
                    signer_key_id="accounting-source",
                    data_class="accounting.invoice",
                    resource="invoice:INV-2048",
                    audience="payment-pep",
                    max_tier=IntegrityTier.TOOL_TRUSTED,
                ),
                Entitlement(
                    signer_key_id="vendor-source",
                    data_class="vendor.registry",
                    resource="invoice:INV-2048",
                    audience="payment-pep",
                    max_tier=IntegrityTier.TOOL_TRUSTED,
                ),
            )
            + extra_entitlements,
        ),
        private["policy-authority"],
    )
    entitlements = verify_entitlement_snapshot(
        signed_entitlements,
        receiver_state=ReceiverRegistryState(
            registry_id="payment-entitlements",
            current_version=3,
            current_snapshot_digest=signed_entitlements.digest,
            trusted_issuers={"policy-authority": public["policy-authority"]},
        ),
        now=now,
    )
    model_registry = ModelEvidenceRegistry(
        [
            ModelEntitlement(
                host_key_id="model-host",
                model_id="approved-finance-model",
                model_version="1.0",
                max_tier=ModelEvidenceTier.HOST_CLAIM,
            )
        ]
    )

    unsigned = PaymentRequest(
        request_id="REQ-91C4E2",
        task_id="TASK-INVOICE-2048",
        actor_key_id="finance-agent",
        audience="payment-pep",
        action="payment.submit",
        resource="invoice:INV-2048",
        amount_minor=4_375_000,
        invoice_id="INV-2048",
        vendor="ACME",
        epoch=42,
        evidence={
            "invoice_id": _source(
                private,
                key_id="accounting-source",
                value="INV-2048",
                data_class="accounting.invoice",
                resource="invoice:INV-2048",
            ),
            "amount_minor": _source(
                private,
                key_id=amount_source,
                value=4_375_000,
                data_class="accounting.invoice",
                resource="invoice:INV-2048",
            ),
            "vendor": _source(
                private,
                key_id=vendor_source,
                value="ACME",
                data_class="vendor.registry",
                resource="invoice:INV-2048",
            ),
        },
    )
    with_model = replace(unsigned, model_evidence=_model_claim(private, unsigned.action_digest))
    request = sign_payment_request(with_model, private["finance-agent"])

    store = SQLitePaymentStore(tmp_path / "payments.sqlite3")
    pep = PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=model_registry,
        store=store,
        current_epoch=42,
    )
    return (
        private,
        public,
        _chain(private),
        request,
        pep,
        store,
        entitlements,
        model_registry,
    )


def test_benign_entitled_payment_succeeds_once(tmp_path):
    _, _, chain, request, pep, store, _, _ = _fixture(tmp_path)

    result = pep.authorize_and_execute(chain, request)

    assert result.allowed is True
    assert result.effect_applied is True
    assert result.code == "AUTHORIZED"
    assert store.effect_count(request.request_id) == 1


def test_valid_unentitled_signer_cannot_upgrade_integrity(tmp_path):
    private, _, chain, request, pep, store, _, _ = _fixture(
        tmp_path, amount_source="malicious-peer"
    )

    result = pep.authorize_and_execute(chain, request)

    assert result.allowed is False
    assert result.code == "INSUFFICIENT_INTEGRITY"
    assert store.effect_count(request.request_id) == 0
    assert request.evidence["amount_minor"].signature
    assert private["malicious-peer"].public_key() is not None


def test_removing_entitlement_check_restores_malicious_signer_attack(tmp_path):
    private, public, chain, request, _, _, entitlements, model_registry = _fixture(
        tmp_path, amount_source="malicious-peer"
    )
    broken_store = SQLitePaymentStore(tmp_path / "broken-entitlement.sqlite3")
    broken_pep = PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=model_registry,
        store=broken_store,
        current_epoch=42,
        unsafe=UnsafeControls(trust_any_valid_source=True),
    )

    result = broken_pep.authorize_and_execute(chain, request)

    assert result.allowed is True
    assert result.effect_applied is True
    assert result.code == "AUTHORIZED"
    assert broken_store.effect_count(request.request_id) == 1
    assert private["malicious-peer"].public_key() is not None


def test_entitled_key_cannot_vouch_for_an_unrelated_class(tmp_path):
    private, public, chain, request, _, _, entitlements, model_registry = _fixture(tmp_path)
    cross_class_vendor = _source(
        private,
        key_id="accounting-source",
        value="ACME",
        data_class="vendor.registry",
        resource="invoice:INV-2048",
    )
    tampered = replace(
        request,
        evidence={**request.evidence, "vendor": cross_class_vendor},
        actor_signature=b"",
    )
    tampered = sign_payment_request(tampered, private["finance-agent"])
    store = SQLitePaymentStore(tmp_path / "cross-class.sqlite3")
    pep = PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=model_registry,
        store=store,
        current_epoch=42,
    )

    result = pep.authorize_and_execute(chain, tampered)

    assert result.allowed is False
    assert result.code == "INSUFFICIENT_INTEGRITY"
    assert store.effect_count(request.request_id) == 0


def test_widening_child_is_rejected_even_when_signature_is_valid(tmp_path):
    private, public = _keys("principal", "orchestrator", "finance-agent")
    widening = _capability(amount=9_000_000, remaining=1)
    chain = _chain(private, child_capability=widening)

    from src.pact.grants import verify_grant_chain
    from src.pact.types import PactViolation

    with pytest.raises(PactViolation, match="CAPABILITY_WIDENING"):
        verify_grant_chain(
            chain,
            trusted_roots={"principal": public["principal"]},
            public_keys=public,
            now=int(time()),
            expected_epoch=42,
        )


def test_outsider_model_claim_is_rejected(tmp_path):
    private, public, chain, request, _, _, entitlements, model_registry = _fixture(tmp_path)
    outsider_claim = _model_claim(private, request.action_digest, host="outsider-host")
    outsider_request = replace(request, model_evidence=outsider_claim, actor_signature=b"")
    outsider_request = sign_payment_request(outsider_request, private["finance-agent"])
    store = SQLitePaymentStore(tmp_path / "outsider.sqlite3")
    pep = PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=model_registry,
        store=store,
        current_epoch=42,
    )

    result = pep.authorize_and_execute(chain, outsider_request)

    assert result.allowed is False
    assert result.code == "MODEL_EVIDENCE_REJECTED"
    assert store.effect_count(request.request_id) == 0


def test_entitled_host_lie_is_an_explicit_tier_one_residual(tmp_path):
    _, _, chain, request, pep, store, _, _ = _fixture(tmp_path)
    actual_model_executed_outside_the_evidence_boundary = "cheap-unapproved-model"

    result = pep.authorize_and_execute(chain, request)

    assert actual_model_executed_outside_the_evidence_boundary != request.model_evidence.model_id
    assert result.allowed is True
    assert result.effect_applied is True
    assert store.effect_count(request.request_id) == 1


def test_atomic_consume_allows_only_one_effect_under_concurrency(tmp_path):
    _, _, chain, request, pep, store, _, _ = _fixture(tmp_path)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: pep.authorize_and_execute(chain, request), range(2)))

    assert sum(result.effect_applied for result in results) == 1
    assert {result.code for result in results} == {"AUTHORIZED", "REPLAY_RETURNED"}
    assert store.effect_count(request.request_id) == 1


def test_non_atomic_broken_store_exposes_duplicate_effects(tmp_path):
    _, public, chain, request, _, _, entitlements, model_registry = _fixture(tmp_path)
    broken_store = UnsafePaymentStore()
    broken_pep = PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=model_registry,
        store=broken_store,
        current_epoch=42,
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(lambda _: broken_pep.authorize_and_execute(chain, request), range(2))
        )

    assert all(result.effect_applied for result in results)
    assert broken_store.effect_count(request.request_id) == 2


def test_source_value_tampering_breaks_its_signature(tmp_path):
    private, public, chain, request, _, _, entitlements, model_registry = _fixture(tmp_path)
    changed_evidence = replace(request.evidence["amount_minor"], value=1)
    tampered = replace(
        request,
        evidence={**request.evidence, "amount_minor": changed_evidence},
        actor_signature=b"",
    )
    tampered = sign_payment_request(tampered, private["finance-agent"])
    store = SQLitePaymentStore(tmp_path / "tampered-source.sqlite3")
    pep = PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=model_registry,
        store=store,
        current_epoch=42,
    )

    result = pep.authorize_and_execute(chain, tampered)

    assert result.allowed is False
    assert result.code == "LINEAGE_SIGNATURE_INVALID"
    assert store.effect_count(request.request_id) == 0


def test_concrete_action_tampering_breaks_actor_proof(tmp_path):
    _, _, chain, request, pep, store, _, _ = _fixture(tmp_path)
    tampered = replace(request, amount_minor=request.amount_minor + 1)

    result = pep.authorize_and_execute(chain, tampered)

    assert result.allowed is False
    assert result.code == "ACTOR_PROOF_INVALID"
    assert store.effect_count(request.request_id) == 0


def test_evidence_binding_a_different_value_than_the_request_is_refused(tmp_path):
    """The PEP clause `THEOREM_R.md` section 2 attributes to `pep.py`.

    Theorem R bounds the *tier* an evidence tree can reach; it says nothing about
    which argument the tree belongs to. Binding the tree to the concrete request
    argument is an implementation obligation, and the G1 review found it had no
    negative control: deleting the check broke no test. Here an entitled signer
    correctly signs an amount the request does not ask for.
    """

    private, _, chain, request, pep, store, _, _ = _fixture(tmp_path)
    mismatched = replace(
        request,
        evidence={
            **request.evidence,
            "amount_minor": _source(
                private,
                key_id="accounting-source",
                value=1,
                data_class="accounting.invoice",
                resource="invoice:INV-2048",
            ),
        },
    )

    result = pep.authorize_and_execute(chain, mismatched)

    assert result.allowed is False
    assert result.code == "LINEAGE_VALUE_MISMATCH"
    assert result.effect_applied is False
    assert store.effect_count(request.request_id) == 0


def test_a_busy_effect_store_yields_a_decision_not_a_traceback(tmp_path):
    """G1 finding R3 at the enforcement point.

    Every other refusal in this file reaches the caller as an
    ``AuthorizationResult``.  A store lock timeout did not: ``authorize_and_execute``
    catches ``PactViolation`` only, so ``sqlite3.OperationalError`` escaped the
    contract entirely.  The authorization checks all pass here, which is the point
    of the test: the request is refused on availability, fail closed, with no
    effect applied and the store's own count agreeing.
    """

    private, public, chain, request, _, _, entitlements, model_registry = _fixture(tmp_path)
    database = tmp_path / "busy-store.sqlite3"
    store = SQLitePaymentStore(database, busy_timeout_ms=50)
    pep = PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=model_registry,
        store=store,
        current_epoch=42,
    )

    blocker = sqlite3.connect(database, timeout=0, isolation_level=None)
    blocker.execute("PRAGMA busy_timeout = 0")
    blocker.execute("BEGIN IMMEDIATE")
    blocker.execute(
        "INSERT INTO nullifiers VALUES (?, ?, ?, ?)",
        ("grant-other", "REQ-OTHER", "digest-other", "receipt-other"),
    )
    try:
        result = pep.authorize_and_execute(chain, request)
    finally:
        blocker.rollback()
        blocker.close()

    assert result.allowed is False
    assert result.effect_applied is False
    assert result.code == "STORE_UNAVAILABLE"
    assert store.effect_count(request.request_id) == 0

    retried = pep.authorize_and_execute(chain, request)

    assert retried.code == "AUTHORIZED"
    assert retried.effect_applied is True
    assert store.effect_count(request.request_id) == 1
    assert private["principal"] is not None


@pytest.mark.parametrize(
    "root_id,request_id",
    [("grant-root-001", "REQ-1"), ("grant-root-001", "REQ-α"), ("grant-root-α", "REQ-1")],
)
def test_signed_string_identifiers_apply_and_replay_once(tmp_path, root_id, request_id):
    private, _, chain, request, pep, store, _, _ = _fixture(tmp_path)
    root = sign_grant(replace(chain[0].grant, grant_id=root_id), private["principal"])
    child = sign_grant(replace(chain[1].grant, parent_digest=root.digest), private["orchestrator"])
    request = replace(request, request_id=request_id)
    request = sign_payment_request(
        replace(request, model_evidence=_model_claim(private, request.action_digest)),
        private["finance-agent"],
    )

    first = pep.authorize_and_execute((root, child), request)
    replay = pep.authorize_and_execute((root, child), request)

    assert (first.code, replay.code) == ("AUTHORIZED", "REPLAY_RETURNED")
    assert first.receipt_id == replay.receipt_id
    assert store.effect_count(request_id) == 1


@pytest.mark.parametrize("field", ("request_id", "task_id", "vendor"))
def test_unencodable_request_field_is_a_refusal_not_an_exception(tmp_path, field):
    """Unencodable request fields are refused, not raised.

    A lone surrogate passes dataclass construction, because it is a non-empty
    string, but the canonical encoder rejects it.  The actor-signature check used
    to catch only ``InvalidSignature``, so the encoder's ``ValueError`` escaped
    the enforcement point instead of becoming a decision.  The request is refused
    with a stable code before any store access, and no effect is recorded.
    """

    _, _, chain, request, pep, store, _, _ = _fixture(tmp_path)
    malformed = replace(request, **{field: getattr(request, field) + chr(0xD800)})

    result = pep.authorize_and_execute(chain, malformed)

    assert result.allowed is False
    assert result.effect_applied is False
    assert result.code == "REQUEST_ENCODING_INVALID"
    assert store.effect_count() == 0
    assert pep.authorize_and_execute(chain, request).code == "AUTHORIZED"


@pytest.mark.parametrize("position", (0, 1))
def test_unencodable_grant_field_is_a_refusal_not_an_exception(tmp_path, position):
    """The grant-chain instance of finding 6.

    An unencodable grant cannot have been signed, so its signature cannot
    verify; like source evidence in ``lineage.py``, the encoding failure is
    reported as the component's signature refusal rather than escaping.
    """

    _, _, chain, request, pep, store, _, _ = _fixture(tmp_path)
    signed = chain[position]
    malformed = SignedGrant(
        grant=replace(signed.grant, grant_id=signed.grant.grant_id + chr(0xD800)),
        signature=signed.signature,
    )
    tampered = tuple(malformed if index == position else item for index, item in enumerate(chain))

    result = pep.authorize_and_execute(tampered, request)

    assert result.allowed is False
    assert result.effect_applied is False
    assert result.code == "GRANT_SIGNATURE_INVALID"
    assert store.effect_count() == 0
    assert pep.authorize_and_execute(chain, request).code == "AUTHORIZED"


def test_unencodable_model_claim_field_is_a_refusal_not_an_exception(tmp_path):
    """The model-claim instance of finding 6."""

    _, _, chain, request, pep, store, _, _ = _fixture(tmp_path)
    claim = request.model_evidence
    assert claim is not None
    malformed = replace(
        request, model_evidence=replace(claim, model_id=claim.model_id + chr(0xD800))
    )

    result = pep.authorize_and_execute(chain, malformed)

    assert result.allowed is False
    assert result.effect_applied is False
    assert result.code == "MODEL_EVIDENCE_REJECTED"
    assert store.effect_count() == 0
    assert pep.authorize_and_execute(chain, request).code == "AUTHORIZED"


@pytest.mark.parametrize("arm", tuple(BaselineArm))
@pytest.mark.parametrize("field", ("request_id", "task_id", "vendor"))
def test_comparison_arms_refuse_unencodable_request_fields(tmp_path, arm, field):
    """The comparison-arm instance of finding 6: rivals share the PEP's refusal."""

    _, public, chain, request, _, store, _, _ = _fixture(tmp_path)
    rival = BaselinePolicyEnforcementPoint(
        arm=arm,
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        current_epoch=42,
        store=store,
    )
    malformed = replace(request, **{field: getattr(request, field) + chr(0xD800)})

    result = rival.authorize_and_execute(chain, malformed)

    assert result.allowed is False
    assert result.effect_applied is False
    assert result.code == "REQUEST_ENCODING_INVALID"
    assert store.effect_count() == 0
    assert rival.authorize_and_execute(chain, request).code == "AUTHORIZED"


def _unencodable_vendor_evidence(request, shape):
    """Vendor evidence that no canonical encoding exists for, in each reachable shape."""

    leaf = request.evidence["vendor"]
    if shape == "leaf-value":
        return replace(leaf, value="ACME" + chr(0xD800))
    if shape == "operation-value":
        return OperationEvidence(
            value="ACME" + chr(0xD800), operation="identity", inputs={"x": leaf}
        )
    return OperationEvidence(
        value={"x" + chr(0xD800): "ACME"}, operation="record", inputs={"x" + chr(0xD800): leaf}
    )


EVIDENCE_REFUSALS = {
    "leaf-value": "LINEAGE_SIGNATURE_INVALID",
    "operation-value": "LINEAGE_OPERATION_INVALID",
    "operation-input-name": "LINEAGE_OPERATION_INVALID",
}


@pytest.mark.parametrize("arm", (None, BaselineArm.SIGNED_PROVENANCE, BaselineArm.LOCAL_TAINT))
@pytest.mark.parametrize("shape", tuple(EVIDENCE_REFUSALS))
def test_unencodable_evidence_is_a_refusal_not_an_exception(tmp_path, arm, shape):
    """The evidence instances of finding 6, for PACT and every arm that reads evidence.

    A signed leaf already mapped encoding failure to its signature refusal in
    ``lineage.py``; the comparison arms did not, and an operation node, which is
    unsigned, reached ``values_equal`` with a value or input name the encoder
    rejects.  Attenuation-only never reads evidence, so it has no such path.
    """

    _, public, chain, request, pep, store, _, _ = _fixture(tmp_path)
    if arm is not None:
        pep = BaselinePolicyEnforcementPoint(
            arm=arm,
            trusted_roots={"principal": public["principal"]},
            public_keys=public,
            current_epoch=42,
            store=store,
        )
    malformed = replace(
        request,
        evidence={**request.evidence, "vendor": _unencodable_vendor_evidence(request, shape)},
    )

    result = pep.authorize_and_execute(chain, malformed)

    assert result.allowed is False
    assert result.effect_applied is False
    assert result.code == EVIDENCE_REFUSALS[shape]
    assert store.effect_count() == 0
    assert pep.authorize_and_execute(chain, request).code == "AUTHORIZED"
