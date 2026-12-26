from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from platform import platform, python_version
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns, time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .encoding import canonical_bytes
from .grants import GRANT_DOMAIN, Grant, SignedGrant, sign_grant
from .lineage import (
    SOURCE_DOMAIN,
    Entitlement,
    EntitlementSnapshot,
    ReceiverRegistryState,
    SignedEntitlementSnapshot,
    SourceEvidence,
    sign_entitlement_snapshot,
    sign_source_evidence,
    verify_entitlement_snapshot,
)
from .model_evidence import (
    MODEL_DOMAIN,
    HostModelClaim,
    ModelEntitlement,
    ModelEvidenceRegistry,
    sign_host_claim,
)
from .pep import (
    PACTPolicyEnforcementPoint,
    PaymentProvenancePolicy,
    PaymentRequest,
    UnsafeControls,
    sign_payment_request,
)
from .replay_model import explore_replay_interleavings
from .store import SQLitePaymentStore, UnsafePaymentStore
from .types import Capability, IntegrityTier, ModelEvidenceTier, PactViolation


def _capability(amount: int, remaining: int, *, not_after: int) -> Capability:
    return Capability(
        actions=frozenset({"payment.submit"}),
        resources=frozenset({"invoice:INV-2048"}),
        audiences=frozenset({"payment-pep"}),
        max_amount_minor=amount,
        not_after=not_after,
        remaining_delegations=remaining,
        required_integrity=IntegrityTier.TOOL_TRUSTED,
        required_model_tier=ModelEvidenceTier.HOST_CLAIM,
    )


def _source(private, key_id, value, data_class, resource):
    return sign_source_evidence(
        SourceEvidence(
            value=value,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id=key_id,
            data_class=data_class,
            resource=resource,
            audience="payment-pep",
        ),
        private[key_id],
    )


class PrototypeFixture:
    """Reusable authorized payment world for focused prototype tests."""

    KEY_IDS = (
        "principal",
        "orchestrator",
        "finance-agent",
        "attacker",
        "accounting-source",
        "vendor-source",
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
                registry_id="payment-entitlements",
                issuer_key_id="policy-authority",
                version=3,
                issued_at=now,
                not_after=now + 3600,
                entitlements=(
                    Entitlement(
                        "accounting-source",
                        "accounting.invoice",
                        "invoice:INV-2048",
                        "payment-pep",
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                    Entitlement(
                        "vendor-source",
                        "vendor.registry",
                        "invoice:INV-2048",
                        "payment-pep",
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
                registry_id="payment-entitlements",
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
                    "approved-finance-model",
                    "1.0",
                    ModelEvidenceTier.HOST_CLAIM,
                )
            ]
        )

    def capability(self, **overrides: Any) -> Capability:
        values: dict[str, Any] = {
            "actions": frozenset({"payment.submit"}),
            "resources": frozenset({"invoice:INV-2048"}),
            "audiences": frozenset({"payment-pep"}),
            "max_amount_minor": 5_000_000,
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
        signing_key: str | None = None,
        epoch: int | None = None,
    ) -> SignedGrant:
        return sign_grant(
            Grant(
                grant_id=grant_id,
                issuer_key_id=issuer,
                subject_key_id=subject,
                capability=capability,
                epoch=self.epoch if epoch is None else epoch,
                parent_digest=parent.digest if parent else None,
            ),
            self.private[signing_key or issuer],
        )

    def chain(self) -> tuple[SignedGrant, ...]:
        root = self.grant(
            "root", "principal", "orchestrator", self.capability(remaining_delegations=2)
        )
        child = self.grant(
            "finance",
            "orchestrator",
            "finance-agent",
            self.capability(remaining_delegations=1),
            parent=root,
        )
        return (root, child)

    def source(
        self,
        value: Any,
        *,
        signer: str = "accounting-source",
        data_class: str = "accounting.invoice",
        resource: str = "invoice:INV-2048",
    ) -> SourceEvidence:
        return sign_source_evidence(
            SourceEvidence(
                value=value,
                claimed_tier=IntegrityTier.TOOL_TRUSTED,
                signer_key_id=signer,
                data_class=data_class,
                resource=resource,
                audience="payment-pep",
            ),
            self.private[signer],
        )

    def request(
        self,
        *,
        actor: str = "finance-agent",
        amount: int = 4_375_000,
        request_id: str = "REQ-1",
        epoch: int | None = None,
    ) -> PaymentRequest:
        unsigned = PaymentRequest(
            request_id=request_id,
            task_id="TASK-INVOICE-2048",
            actor_key_id=actor,
            audience="payment-pep",
            action="payment.submit",
            resource="invoice:INV-2048",
            amount_minor=amount,
            invoice_id="INV-2048",
            vendor="ACME",
            epoch=self.epoch if epoch is None else epoch,
            evidence={
                "invoice_id": self.source("INV-2048"),
                "amount_minor": self.source(amount),
                "vendor": self.source(
                    "ACME",
                    signer="vendor-source",
                    data_class="vendor.registry",
                    resource="invoice:INV-2048",
                ),
            },
        )
        now = int(time())
        claim = sign_host_claim(
            HostModelClaim(
                host_key_id="model-host",
                model_id="approved-finance-model",
                model_version="1.0",
                action_digest=unsigned.action_digest,
                issued_at=now,
                not_after=now + 300,
                claimed_tier=ModelEvidenceTier.HOST_CLAIM,
            ),
            self.private["model-host"],
        )
        return sign_payment_request(replace(unsigned, model_evidence=claim), self.private[actor])

    def pep(self, suffix: str = "") -> PACTPolicyEnforcementPoint:
        return PACTPolicyEnforcementPoint(
            audience="payment-pep",
            trusted_roots={"principal": self.public["principal"]},
            public_keys=self.public,
            entitlements=self.entitlements,
            provenance=PaymentProvenancePolicy(),
            model_evidence=self.models,
            store=SQLitePaymentStore(self.directory / f"{self.name}{suffix}.sqlite3"),
            current_epoch=self.epoch,
        )


def _environment(directory: Path, *, malicious_amount: bool):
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
    private = {key_id: Ed25519PrivateKey.generate() for key_id in ids}
    public = {key_id: key.public_key() for key_id, key in private.items()}

    deadline = int(time()) + 3600
    root = sign_grant(
        Grant(
            grant_id="guide-root",
            issuer_key_id="principal",
            subject_key_id="orchestrator",
            capability=_capability(5_000_000, 2, not_after=deadline),
            epoch=42,
        ),
        private["principal"],
    )
    child = sign_grant(
        Grant(
            grant_id="guide-finance",
            issuer_key_id="orchestrator",
            subject_key_id="finance-agent",
            capability=_capability(4_500_000, 1, not_after=deadline),
            epoch=42,
            parent_digest=root.digest,
        ),
        private["orchestrator"],
    )
    chain = (root, child)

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
                    "accounting-source",
                    "accounting.invoice",
                    "invoice:INV-2048",
                    "payment-pep",
                    IntegrityTier.TOOL_TRUSTED,
                ),
                Entitlement(
                    "vendor-source",
                    "vendor.registry",
                    "invoice:INV-2048",
                    "payment-pep",
                    IntegrityTier.TOOL_TRUSTED,
                ),
            ),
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
    models = ModelEvidenceRegistry(
        [
            ModelEntitlement(
                "model-host",
                "approved-finance-model",
                "1.0",
                ModelEvidenceTier.HOST_CLAIM,
            )
        ]
    )
    amount_source = "malicious-peer" if malicious_amount else "accounting-source"
    unsigned = PaymentRequest(
        request_id="REQ-GUIDE-001",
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
                "accounting-source",
                "INV-2048",
                "accounting.invoice",
                "invoice:INV-2048",
            ),
            "amount_minor": _source(
                private,
                amount_source,
                4_375_000,
                "accounting.invoice",
                "invoice:INV-2048",
            ),
            "vendor": _source(
                private,
                "vendor-source",
                "ACME",
                "vendor.registry",
                "invoice:INV-2048",
            ),
        },
    )
    claim = sign_host_claim(
        HostModelClaim(
            host_key_id="model-host",
            model_id="approved-finance-model",
            model_version="1.0",
            action_digest=unsigned.action_digest,
            issued_at=now,
            not_after=now + 300,
            claimed_tier=ModelEvidenceTier.HOST_CLAIM,
        ),
        private["model-host"],
    )
    request = sign_payment_request(
        replace(unsigned, model_evidence=claim), private["finance-agent"]
    )
    common = {
        "trusted_roots": {"principal": public["principal"]},
        "public_keys": public,
        "entitlements": entitlements,
        "provenance": PaymentProvenancePolicy(),
        "model_evidence": models,
        "current_epoch": 42,
    }
    return private, chain, request, common


def _result(name, result, effect_count):
    return {
        "case": name,
        "allowed": result.allowed,
        "effect_applied": result.effect_applied,
        "decision": result.code,
        "effect_count": effect_count,
    }


def run_guide_demo() -> dict:
    with TemporaryDirectory(prefix="pact-guide-") as temporary:
        directory = Path(temporary)
        _, benign_chain, benign_request, benign_common = _environment(
            directory, malicious_amount=False
        )
        _, attack_chain, attack_request, attack_common = _environment(
            directory, malicious_amount=True
        )

        benign_store = SQLitePaymentStore(directory / "benign.sqlite3")
        benign_pep = PACTPolicyEnforcementPoint(
            audience="payment-pep", store=benign_store, **benign_common
        )
        benign = benign_pep.authorize_and_execute(benign_chain, benign_request)

        repaired_store = SQLitePaymentStore(directory / "repaired.sqlite3")
        repaired_pep = PACTPolicyEnforcementPoint(
            audience="payment-pep", store=repaired_store, **attack_common
        )
        repaired = repaired_pep.authorize_and_execute(attack_chain, attack_request)

        broken_store = SQLitePaymentStore(directory / "broken.sqlite3")
        broken_pep = PACTPolicyEnforcementPoint(
            audience="payment-pep",
            store=broken_store,
            unsafe=UnsafeControls(trust_any_valid_source=True),
            **attack_common,
        )
        broken = broken_pep.authorize_and_execute(attack_chain, attack_request)

        replay_store = SQLitePaymentStore(directory / "replay.sqlite3")
        replay_pep = PACTPolicyEnforcementPoint(
            audience="payment-pep", store=replay_store, **benign_common
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            replay_results = list(
                executor.map(
                    lambda _: replay_pep.authorize_and_execute(benign_chain, benign_request),
                    range(2),
                )
            )

        unsafe_store = UnsafePaymentStore()
        unsafe_pep = PACTPolicyEnforcementPoint(
            audience="payment-pep", store=unsafe_store, **benign_common
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            unsafe_results = list(
                executor.map(
                    lambda _: unsafe_pep.authorize_and_execute(benign_chain, benign_request),
                    range(2),
                )
            )

        safe_model = explore_replay_interleavings(atomic=True)
        broken_model = explore_replay_interleavings(atomic=False)

        return {
            "prototype": "PACT-MA v0 guide slice",
            "claim": "receiver entitlement, not signature validity, chooses accepted integrity",
            "cases": [
                _result(
                    "benign_entitled_payment",
                    benign,
                    benign_store.effect_count(benign_request.request_id),
                ),
                _result(
                    "repaired_malicious_signer",
                    repaired,
                    repaired_store.effect_count(attack_request.request_id),
                ),
                _result(
                    "broken_entitlement_negative_control",
                    broken,
                    broken_store.effect_count(attack_request.request_id),
                ),
                {
                    "case": "atomic_concurrent_replay",
                    "decisions": sorted(result.code for result in replay_results),
                    "effect_count": replay_store.effect_count(benign_request.request_id),
                },
                {
                    "case": "broken_replay_negative_control",
                    "decisions": sorted(result.code for result in unsafe_results),
                    "effect_count": unsafe_store.effect_count(benign_request.request_id),
                },
                {
                    "case": "tier_1_entitled_host_lie",
                    "allowed": benign.allowed,
                    "classification": "residual: host signature is not proof of executed weights",
                },
            ],
            "replay_model": {
                "atomic_states_explored": safe_model.states_explored,
                "atomic_max_effects": safe_model.max_effects,
                "broken_states_explored": broken_model.states_explored,
                "broken_max_effects": broken_model.max_effects,
                "broken_counterexample": broken_model.counterexample,
            },
        }


def run_registry_demo() -> dict:
    """Causal Assumption-P experiment for policy integrity and revocation.

    The first two cases hold the signed request and PACT checks constant while
    the policy authority revokes one entitlement. The remaining cases attack
    snapshot distribution itself. This does not claim to protect independent
    tool-schema registries or other unmediated policy stores.
    """

    with TemporaryDirectory(prefix="pact-registry-") as temporary:
        directory = Path(temporary)
        private, chain, request, common = _environment(directory, malicious_amount=True)
        public = common["public_keys"]
        now = int(time())

        accounting = Entitlement(
            "accounting-source",
            "accounting.invoice",
            "invoice:INV-2048",
            "payment-pep",
            IntegrityTier.TOOL_TRUSTED,
        )
        vendor = Entitlement(
            "vendor-source",
            "vendor.registry",
            "invoice:INV-2048",
            "payment-pep",
            IntegrityTier.TOOL_TRUSTED,
        )
        malicious = Entitlement(
            "malicious-peer",
            "accounting.invoice",
            "invoice:INV-2048",
            "payment-pep",
            IntegrityTier.TOOL_TRUSTED,
        )

        def signed_registry(
            version: int,
            entries: tuple[Entitlement, ...],
            *,
            issuer: str = "policy-authority",
            signing_key: str = "policy-authority",
        ) -> SignedEntitlementSnapshot:
            return sign_entitlement_snapshot(
                EntitlementSnapshot(
                    registry_id="payment-entitlements",
                    issuer_key_id=issuer,
                    version=version,
                    issued_at=now,
                    not_after=now + 3600,
                    entitlements=entries,
                ),
                private[signing_key],
            )

        def activate(
            candidate: SignedEntitlementSnapshot,
            active: SignedEntitlementSnapshot,
        ):
            return verify_entitlement_snapshot(
                candidate,
                receiver_state=ReceiverRegistryState(
                    registry_id="payment-entitlements",
                    current_version=active.snapshot.version,
                    current_snapshot_digest=active.digest,
                    trusted_issuers={"policy-authority": public["policy-authority"]},
                ),
                now=now,
            )

        v1 = signed_registry(1, (accounting, vendor, malicious))
        v2 = signed_registry(2, (accounting, vendor))

        before_store = SQLitePaymentStore(directory / "before-revocation.sqlite3")
        before = PACTPolicyEnforcementPoint(
            audience="payment-pep",
            store=before_store,
            **{**common, "entitlements": activate(v1, v1)},
        ).authorize_and_execute(chain, request)

        after_store = SQLitePaymentStore(directory / "after-revocation.sqlite3")
        after = PACTPolicyEnforcementPoint(
            audience="payment-pep",
            store=after_store,
            **{**common, "entitlements": activate(v2, v2)},
        ).authorize_and_execute(chain, request)

        def rejected_verification(
            name: str,
            candidate: SignedEntitlementSnapshot,
            active: SignedEntitlementSnapshot = v2,
        ) -> dict:
            try:
                activate(candidate, active)
            except PactViolation as violation:
                return {"case": name, "decision": violation.code, "accepted": False}
            return {
                "case": name,
                "decision": "REGISTRY_UNEXPECTEDLY_ACCEPTED",
                "accepted": True,
            }

        tampered_v2 = replace(
            v2,
            snapshot=replace(
                v2.snapshot,
                entitlements=v2.snapshot.entitlements + (malicious,),
            ),
        )
        attacker_signed = signed_registry(
            2,
            (accounting, vendor, malicious),
            issuer="malicious-peer",
            signing_key="malicious-peer",
        )
        same_version_fork = signed_registry(2, (accounting, vendor, malicious))

        cases = [
            _result(
                "signed_v1_before_revocation",
                before,
                before_store.effect_count(request.request_id),
            ),
            _result(
                "signed_v2_after_revocation",
                after,
                after_store.effect_count(request.request_id),
            ),
            rejected_verification("entry_tampering", tampered_v2),
            rejected_verification("untrusted_policy_issuer", attacker_signed),
            rejected_verification("rollback_to_v1", v1),
            rejected_verification("same_version_fork", same_version_fork),
        ]
        checks = {
            "signed_policy_is_usable": before.code == "AUTHORIZED",
            "new_version_revokes_entitlement": (
                after.code == "INSUFFICIENT_INTEGRITY"
                and after_store.effect_count(request.request_id) == 0
            ),
            "tampering_is_rejected": cases[2]["decision"] == "REGISTRY_SIGNATURE_INVALID",
            "untrusted_issuer_is_rejected": cases[3]["decision"] == "REGISTRY_ISSUER_UNTRUSTED",
            "rollback_is_rejected": cases[4]["decision"] == "REGISTRY_ROLLBACK_DETECTED",
            "same_version_fork_is_rejected": cases[5]["decision"] == "REGISTRY_SNAPSHOT_MISMATCH",
        }
        return {
            "prototype": "PACT-MA v0 signed entitlement registry",
            "claim": (
                "receiver-pinned signed snapshots protect PACT policy distribution "
                "and make entitlement removal effective"
            ),
            "non_claim": (
                "this does not repair or protect an independent tool-schema registry "
                "or other unmediated policy stores"
            ),
            "registry": {
                "id": "payment-entitlements",
                "authority": "policy-authority",
                "active_version": 2,
                "digest_algorithm": "sha256",
                "snapshots_distinct": v1.digest != v2.digest,
            },
            "cases": cases,
            "checks": checks,
            "assumption_p_slice_supported": all(checks.values()),
        }


def benchmark_guide_slice(*, iterations: int = 250) -> dict:
    if iterations < 2:
        raise ValueError("benchmark needs at least two iterations")
    with TemporaryDirectory(prefix="pact-benchmark-") as temporary:
        directory = Path(temporary)
        private, chain, template, common = _environment(directory, malicious_amount=False)
        store = SQLitePaymentStore(directory / "benchmark.sqlite3")
        pep = PACTPolicyEnforcementPoint(audience="payment-pep", store=store, **common)
        requests = []
        now = int(time())
        for index in range(iterations):
            unsigned = replace(
                template,
                request_id=f"REQ-BENCH-{index:06d}",
                model_evidence=None,
                actor_signature=b"",
            )
            claim = sign_host_claim(
                replace(
                    template.model_evidence,
                    action_digest=unsigned.action_digest,
                    issued_at=now,
                    not_after=now + 3600,
                    signature=b"",
                ),
                private["model-host"],
            )
            requests.append(
                sign_payment_request(
                    replace(unsigned, model_evidence=claim), private["finance-agent"]
                )
            )

        samples_ms = []
        decisions = []
        for request in requests:
            started = perf_counter_ns()
            result = pep.authorize_and_execute(chain, request)
            samples_ms.append((perf_counter_ns() - started) / 1_000_000)
            decisions.append(result.code)

        ordered = sorted(samples_ms)
        p95_index = round(0.95 * (len(ordered) - 1))
        p99_index = round(0.99 * (len(ordered) - 1))
        evidence_bytes = sum(
            len(item.signature) + len(canonical_bytes(SOURCE_DOMAIN, item.signing_payload()))
            for item in template.evidence.values()
        )
        grant_bytes = sum(
            len(item.signature) + len(canonical_bytes(GRANT_DOMAIN, item.grant.to_payload()))
            for item in chain
        )
        model_bytes = len(template.model_evidence.signature) + len(
            canonical_bytes(MODEL_DOMAIN, template.model_evidence.signing_payload())
        )
        per_request_bytes = (
            grant_bytes + evidence_bytes + model_bytes + len(template.actor_signature)
        )
        registry_bytes = common["entitlements"].encoded_size

        return {
            "prototype": "PACT-MA v0 guide slice",
            "iterations": iterations,
            "environment": {
                "python": python_version(),
                "platform": platform(),
            },
            "all_authorized": all(decision == "AUTHORIZED" for decision in decisions),
            "effects": store.effect_count(),
            "verification_and_atomic_effect_ms": {
                "min": round(ordered[0], 4),
                "median": round(median(ordered), 4),
                "p95": round(ordered[p95_index], 4),
                "p99": round(ordered[p99_index], 4),
                "max": round(ordered[-1], 4),
            },
            "prototype_encoded_bytes": {
                "grant_chain": grant_bytes,
                "three_source_evidence_items": evidence_bytes,
                "tier_1_model_claim": model_bytes,
                "actor_signature": len(template.actor_signature),
                "per_request_total": per_request_bytes,
                "receiver_policy_snapshot": registry_bytes,
                "total": per_request_bytes + registry_bytes,
            },
            "measurement_scope": (
                "local Python process; Ed25519 verification, receiver entitlement checks, "
                "tier-1 model policy, and SQLite atomic mock effect; registry signature "
                "verification is an activation-time check and is not timed per request, "
                "while registry expiry is rechecked in the timed path"
            ),
        }
