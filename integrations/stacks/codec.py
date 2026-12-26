"""Carry one signed payment request over a protocol's metadata, and rebuild it.

The authorization object holds the grant chain, the per-argument evidence, the
model claim and the actor proof. The four payment arguments travel as ordinary
tool or task arguments. The receiver's entitlement snapshot is never sent: it is
read from the receiver's own configuration file.
"""

from __future__ import annotations

import json
from pathlib import Path
from time import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.pact.grants import Grant, SignedGrant
from src.pact.lineage import (
    Entitlement,
    EntitlementSnapshot,
    OperationEvidence,
    ReceiverRegistryState,
    SignedEntitlementSnapshot,
    SourceEvidence,
    sign_entitlement_snapshot,
    verify_entitlement_snapshot,
)
from src.pact.model_evidence import HostModelClaim, ModelEntitlement, ModelEvidenceRegistry
from src.pact.pep import (
    PACTPolicyEnforcementPoint,
    PaymentProvenancePolicy,
    PaymentRequest,
    UnsafeControls,
)
from src.pact.store import SQLitePaymentStore
from src.pact.types import Capability, IntegrityTier, ModelEvidenceTier

MCP_META_KEY = "reae.example/authorization"
A2A_EXTENSION = "https://reae.example/extensions/authorization/v1"
ARGUMENTS = ("request_id", "invoice_id", "vendor", "amount_minor")


def write_receiver_config(fixture, path: Path) -> None:
    """The receiver's own state: public keys, epoch and its signed snapshot."""

    now = int(time())
    signed = sign_entitlement_snapshot(
        EntitlementSnapshot(
            registry_id="payment-entitlements",
            issuer_key_id="policy-authority",
            version=3,
            issued_at=now,
            not_after=fixture.deadline,
            entitlements=tuple(fixture.entitlements._entries),
        ),
        fixture.private["policy-authority"],
    )
    path.write_text(
        json.dumps(
            {
                "public_keys": {k: v.public_bytes_raw().hex() for k, v in fixture.public.items()},
                "epoch": fixture.epoch,
                "snapshot": signed.snapshot.to_payload(),
                "signature": signed.signature.hex(),
                "active_digest": signed.digest,
            }
        )
    )


def load_pep(
    config: Path, database: Path, unsafe: UnsafeControls, *, once_per_invoice: bool = False
) -> PACTPolicyEnforcementPoint:
    state = json.loads(config.read_text())
    public = {
        k: Ed25519PublicKey.from_public_bytes(bytes.fromhex(v))
        for k, v in state["public_keys"].items()
    }
    fields = dict(state["snapshot"])
    fields["entitlements"] = tuple(
        Entitlement(**{**e, "max_tier": IntegrityTier(e["max_tier"])})
        for e in fields["entitlements"]
    )
    registry = verify_entitlement_snapshot(
        SignedEntitlementSnapshot(EntitlementSnapshot(**fields), bytes.fromhex(state["signature"])),
        receiver_state=ReceiverRegistryState(
            registry_id="payment-entitlements",
            current_version=3,
            current_snapshot_digest=state["active_digest"],
            trusted_issuers={"policy-authority": public["policy-authority"]},
        ),
        now=int(time()),
    )
    return PACTPolicyEnforcementPoint(
        trusted_roots={"principal": public["principal"]},
        public_keys=public,
        entitlements=registry,
        provenance=PaymentProvenancePolicy(),
        model_evidence=ModelEvidenceRegistry(
            [
                ModelEntitlement(
                    "model-host", "approved-finance-model", "1.0", ModelEvidenceTier.HOST_CLAIM
                )
            ]
        ),
        store=SQLitePaymentStore(database, once_per_invoice=once_per_invoice),
        current_epoch=state["epoch"],
        audience="payment-pep",
        unsafe=unsafe,
    )


def _evidence_out(e: Any) -> dict:
    if isinstance(e, SourceEvidence):
        return {
            "value": e.value,
            "claimed_tier": int(e.claimed_tier),
            "signer_key_id": e.signer_key_id,
            "data_class": e.data_class,
            "resource": e.resource,
            "audience": e.audience,
            "signature": e.signature.hex(),
        }
    return {
        "value": e.value,
        "operation": e.operation,
        "inputs": {k: _evidence_out(v) for k, v in e.inputs.items()},
    }


def _evidence_in(p: dict, depth: int = 0) -> Any:
    if depth > 16:
        raise ValueError("evidence tree too deep")
    p = dict(p)
    if "operation" in p:
        p["inputs"] = {k: _evidence_in(v, depth + 1) for k, v in p["inputs"].items()}
        return OperationEvidence(**p)
    p["claimed_tier"] = IntegrityTier(p["claimed_tier"])
    p["signature"] = bytes.fromhex(p["signature"])
    return SourceEvidence(**p)


def _grant_in(p: dict) -> SignedGrant:
    grant = dict(p["grant"])
    cap = dict(grant["capability"])
    for name in ("actions", "resources", "audiences"):
        cap[name] = frozenset(cap[name])
    cap["required_integrity"] = IntegrityTier(cap["required_integrity"])
    cap["required_model_tier"] = ModelEvidenceTier(cap["required_model_tier"])
    grant["capability"] = Capability(**cap)
    return SignedGrant(Grant(**grant), bytes.fromhex(p["signature"]))


def encode(chain, request: PaymentRequest) -> tuple[dict, str]:
    """Split a request into protocol arguments and one JSON authorization string.

    The authorization is a string because A2A metadata is a protobuf Struct,
    which turns every number into a double. A signed integer must survive.
    """

    payload = request.action_payload()
    arguments = {name: payload.pop(name) for name in ARGUMENTS}
    claim = request.model_evidence
    return arguments, json.dumps(
        {
            "request": payload,
            "actor_signature": request.actor_signature.hex(),
            "grants": [
                {"grant": g.grant.to_payload(), "signature": g.signature.hex()} for g in chain
            ],
            "evidence": {k: _evidence_out(v) for k, v in request.evidence.items()},
            "model": claim and {**claim.signing_payload(), "signature": claim.signature.hex()},
        },
        default=sorted,
    )


def decode(arguments: dict, authorization: str) -> tuple[tuple, PaymentRequest]:
    auth = json.loads(authorization)
    if set(arguments) != set(ARGUMENTS) or set(auth["request"]) & set(ARGUMENTS):
        raise ValueError("arguments must be exactly the payment fields and are not repeatable")
    model = auth["model"]
    if model is not None:
        model = HostModelClaim(
            **{
                **model,
                "claimed_tier": ModelEvidenceTier(model["claimed_tier"]),
                "signature": bytes.fromhex(model["signature"]),
            }
        )
    request = PaymentRequest(
        **auth["request"],
        **arguments,
        evidence={k: _evidence_in(v) for k, v in auth["evidence"].items()},
        model_evidence=model,
        actor_signature=bytes.fromhex(auth["actor_signature"]),
    )
    return tuple(_grant_in(g) for g in auth["grants"]), request
