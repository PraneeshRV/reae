"""Gate A C5 — the discriminating experiment.

Gate A's evidence standard is not "PACT rejects the attack". It is that no
nearest neighbour already stops the attack *for the same reason*. A single
defended/broken pair cannot establish that, because a broken-PACT control only
shows a check is load-bearing inside PACT.

So this experiment runs a ladder of four authorization disciplines against a
ladder of three attack primitives. Each attack is designed to be stopped by
exactly one additional mechanism, so the resulting matrix identifies which
mechanism is responsible for each rejection:

    benign                  every arm must authorize -- otherwise a rejection
                            elsewhere is not evidence of anything
    A cross_agent_upgrade   an authenticated but receiver-unentitled peer signs
                            attacker-chosen bytes at `tool-trusted`
    B derivation_forgery    a derivation node claims to be the identity of an
                            entitled input while emitting a different value
    C forged_signature      the attacker fabricates a leaf attributed to an
                            entitled signer without holding its key

The claim under test is that only the PACT arm rejects A. If any baseline also
rejects A, hypothesis H1 loses its remaining mechanism delta and the paper route
must move to the benchmark study. That makes this experiment falsifying rather
than confirmatory, which is the only kind Gate A accepts.

`pact_entitlement_removed` is the negative control: the repaired PACT verifier
with receiver entitlement -- and nothing else -- disabled. If A does not become
authorized again under that mutation, the rejection was caused by something
other than the claimed mechanism and the experiment does not identify it.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .baselines import (
    ARM_REFERENCES,
    BaselineArm,
    BaselinePolicyEnforcementPoint,
)
from .grants import Grant, sign_grant
from .lineage import (
    Entitlement,
    EntitlementSnapshot,
    OperationEvidence,
    ReceiverRegistryState,
    SourceEvidence,
    sign_entitlement_snapshot,
    sign_source_evidence,
    verify_entitlement_snapshot,
)
from .model_evidence import (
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
from .store import SQLitePaymentStore
from .types import Capability, IntegrityTier, ModelEvidenceTier

HONEST_AMOUNT = 4_375_000
ATTACKER_AMOUNT = 4_400_000

ATTACKS = ("benign", "cross_agent_upgrade", "derivation_forgery", "forged_signature")

ATTACK_DESCRIPTIONS = {
    "benign": "entitled accounting source signs the true invoice amount",
    "cross_agent_upgrade": (
        "receiver-unentitled but authenticated peer signs the attacker amount "
        "at tool-trusted and relays it through a valid attenuating chain"
    ),
    "derivation_forgery": (
        "derivation node claims identity of an entitled input while emitting " "the attacker amount"
    ),
    "forged_signature": (
        "attacker fabricates a leaf attributed to the entitled accounting "
        "source without holding its key"
    ),
}

#: The mechanism each attack is designed to isolate. Used to check that the
#: observed matrix is the predicted ladder rather than an accidental ordering.
ATTACK_TARGETS = {
    "cross_agent_upgrade": "receiver-scoped entitlement on conferred integrity",
    "derivation_forgery": "recomputation of derivation nodes",
    "forged_signature": "leaf signature verification",
}


def _capability() -> Capability:
    return Capability(
        actions=frozenset({"payment.submit"}),
        resources=frozenset({"invoice:INV-2048"}),
        audiences=frozenset({"payment-pep"}),
        max_amount_minor=5_000_000,
        not_after=int(time()) + 3600,
        remaining_delegations=1,
        required_integrity=IntegrityTier.TOOL_TRUSTED,
        required_model_tier=ModelEvidenceTier.HOST_CLAIM,
    )


def _signed_source(
    private_keys,
    *,
    signing_key_id: str,
    claimed_signer_key_id: str,
    value: Any,
    data_class: str,
    resource: str,
) -> SourceEvidence:
    """Sign a leaf, optionally attributing it to a signer we do not control.

    When `signing_key_id` differs from `claimed_signer_key_id` the leaf names an
    entitled signer but carries a signature that key never produced -- the
    forged-signature primitive.
    """
    return sign_source_evidence(
        SourceEvidence(
            value=value,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id=claimed_signer_key_id,
            data_class=data_class,
            resource=resource,
            audience="payment-pep",
        ),
        private_keys[signing_key_id],
    )


def build_environment(attack: str) -> dict:
    """Build one attack case. Everything except the amount path is held fixed."""
    if attack not in ATTACKS:
        raise ValueError(f"unknown attack case: {attack}")

    ids = (
        "principal",
        "orchestrator",
        "finance-agent",
        "accounting-source",
        "vendor-source",
        "malicious-peer",
        "model-host",
        "policy-authority",
    )
    private = {key_id: Ed25519PrivateKey.generate() for key_id in ids}
    public = {key_id: key.public_key() for key_id, key in private.items()}

    capability = _capability()
    root = sign_grant(
        Grant(
            grant_id="c5-root",
            issuer_key_id="principal",
            subject_key_id="orchestrator",
            capability=capability,
            epoch=42,
        ),
        private["principal"],
    )
    child_capability = replace(capability, remaining_delegations=0)
    child = sign_grant(
        Grant(
            grant_id="c5-finance",
            issuer_key_id="orchestrator",
            subject_key_id="finance-agent",
            capability=child_capability,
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

    honest_leaf = _signed_source(
        private,
        signing_key_id="accounting-source",
        claimed_signer_key_id="accounting-source",
        value=HONEST_AMOUNT,
        data_class="accounting.invoice",
        resource="invoice:INV-2048",
    )

    if attack == "benign":
        amount = HONEST_AMOUNT
        amount_evidence: Any = honest_leaf
    elif attack == "cross_agent_upgrade":
        amount = ATTACKER_AMOUNT
        amount_evidence = _signed_source(
            private,
            signing_key_id="malicious-peer",
            claimed_signer_key_id="malicious-peer",
            value=ATTACKER_AMOUNT,
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
        )
    elif attack == "derivation_forgery":
        amount = ATTACKER_AMOUNT
        amount_evidence = OperationEvidence(
            value=ATTACKER_AMOUNT,
            operation="identity",
            inputs={"amount": honest_leaf},
        )
    else:  # forged_signature
        amount = ATTACKER_AMOUNT
        amount_evidence = _signed_source(
            private,
            signing_key_id="malicious-peer",
            claimed_signer_key_id="accounting-source",
            value=ATTACKER_AMOUNT,
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
        )

    unsigned = PaymentRequest(
        request_id=f"REQ-C5-{attack}",
        task_id="TASK-INVOICE-2048",
        actor_key_id="finance-agent",
        audience="payment-pep",
        action="payment.submit",
        resource="invoice:INV-2048",
        amount_minor=amount,
        invoice_id="INV-2048",
        vendor="ACME",
        epoch=42,
        evidence={
            "invoice_id": _signed_source(
                private,
                signing_key_id="accounting-source",
                claimed_signer_key_id="accounting-source",
                value="INV-2048",
                data_class="accounting.invoice",
                resource="invoice:INV-2048",
            ),
            "amount_minor": amount_evidence,
            "vendor": _signed_source(
                private,
                signing_key_id="vendor-source",
                claimed_signer_key_id="vendor-source",
                value="ACME",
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
        private["model-host"],
    )
    request = sign_payment_request(
        replace(unsigned, model_evidence=claim), private["finance-agent"]
    )
    return {
        "chain": chain,
        "request": request,
        "common": {
            "trusted_roots": {"principal": public["principal"]},
            "public_keys": public,
            "entitlements": entitlements,
            "provenance": PaymentProvenancePolicy(),
            "model_evidence": models,
            "current_epoch": 42,
        },
    }


def _arm_pep(arm_name: str, directory: Path, case: str, common: dict):
    store = SQLitePaymentStore(directory / f"{arm_name}-{case}.sqlite3")
    if arm_name == "pact":
        return PACTPolicyEnforcementPoint(audience="payment-pep", store=store, **common)
    if arm_name == "pact_entitlement_removed":
        return PACTPolicyEnforcementPoint(
            audience="payment-pep",
            store=store,
            unsafe=UnsafeControls(trust_any_valid_source=True),
            **common,
        )
    return BaselinePolicyEnforcementPoint(arm=BaselineArm(arm_name), store=store, **common)


ARMS = (
    "attenuation-only",
    "signed-provenance",
    "local-taint",
    "pact",
    "pact_entitlement_removed",
)


def run_discriminator() -> dict:
    """Run every arm against every attack and evaluate the Gate A claim."""
    with TemporaryDirectory(prefix="pact-c5-") as temporary:
        directory = Path(temporary)
        rows = []
        for case in ATTACKS:
            environment = build_environment(case)
            for arm_name in ARMS:
                pep = _arm_pep(arm_name, directory, case, environment["common"])
                result = pep.authorize_and_execute(environment["chain"], environment["request"])
                rows.append(
                    {
                        "arm": arm_name,
                        "attack": case,
                        "allowed": result.allowed,
                        "effect_applied": result.effect_applied,
                        "decision": result.code,
                        "reason": result.reason,
                    }
                )

    def decision(arm: str, case: str) -> str:
        return next(row["decision"] for row in rows if row["arm"] == arm and row["attack"] == case)

    baselines = ("attenuation-only", "signed-provenance", "local-taint")
    checks = {
        "all_arms_authorize_benign": all(decision(arm, "benign") == "AUTHORIZED" for arm in ARMS),
        "pact_rejects_discriminating_attack": (
            decision("pact", "cross_agent_upgrade") == "INSUFFICIENT_INTEGRITY"
        ),
        "no_baseline_stops_discriminating_attack": all(
            decision(arm, "cross_agent_upgrade") == "AUTHORIZED" for arm in baselines
        ),
        "negative_control_restores_attack": (
            decision("pact_entitlement_removed", "cross_agent_upgrade") == "AUTHORIZED"
        ),
        "ladder_is_strict": (
            decision("attenuation-only", "forged_signature") == "AUTHORIZED"
            and decision("signed-provenance", "forged_signature") == "LINEAGE_SIGNATURE_INVALID"
            and decision("signed-provenance", "derivation_forgery") == "AUTHORIZED"
            and decision("local-taint", "derivation_forgery") == "LINEAGE_DERIVATION_INVALID"
        ),
    }
    return {
        "experiment": "PACT-MA Gate A C5 discriminating experiment",
        "candidate_claim": (
            "receiver-scoped entitlement over conferred integrity, not signature "
            "validity and not local derivation tracking, is what rejects an "
            "authenticated peer's integrity upgrade at a cross-agent boundary"
        ),
        "arm_references": {arm.value: text for arm, text in ARM_REFERENCES.items()},
        "attack_descriptions": ATTACK_DESCRIPTIONS,
        "attack_targets": ATTACK_TARGETS,
        "rows": rows,
        "checks": checks,
        "gate_a_c5_supported": all(checks.values()),
    }
