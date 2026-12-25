"""Execute small, synthetic cross-domain cases through the existing PEP.

This is a presentation adapter, not a second authorization implementation.
Every reported effect is read from a fresh local store. No external tool runs.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import Any

from src.pact.demo import PrototypeFixture
from src.pact.dispatch import DispatchProvenancePolicy, SQLiteDispatchStore
from src.pact.dispatch_fixture import DispatchFixture
from src.pact.pep import (
    PACTPolicyEnforcementPoint,
    PaymentProvenancePolicy,
    UnsafeControls,
    sign_payment_request,
)
from src.pact.store import SQLitePaymentStore

DOMAINS = {
    "dispatch": {
        "title": "Notification dispatch",
        "task": "Send an approved campaign to its consented audience, within a 50,000-person grant.",
        "bound_label": "Audience limit",
        "bound_unit": "recipients",
        "source": "Audience service and consent register",
        "effect": "Local dispatch record; no messages sent",
    },
    "payment": {
        "title": "Payment authorization",
        "task": "Process the authorized invoice within a 50,000 INR grant.",
        "bound_label": "Payment limit",
        "bound_unit": "minor currency units",
        "source": "Accounting system and vendor registry",
        "effect": "Local payment record; no money transferred",
    },
}

CASES = {
    "allowed": {
        "title": "Authorized request",
        "question": "Can legitimate work complete under the same authority checks?",
    },
    "unentitled": {
        "title": "Valid signer, no source authority",
        "question": "Does a valid signature become authority without receiver entitlement?",
    },
    "scope-mismatch": {
        "title": "Trusted source, wrong argument",
        "question": "Can evidence for one data class authorize an unrelated argument?",
    },
    "over-limit": {
        "title": "Request exceeds its grant",
        "question": "Can entitled evidence expand the actor's delegated permission?",
    },
    "replay": {
        "title": "Retry the same request",
        "question": "Does retrying one admitted action create a second local effect?",
    },
}


def catalogue() -> dict[str, Any]:
    return {"domains": DOMAINS, "cases": CASES, "mode": "synthetic-offline"}


def run_case(domain: str, case: str) -> dict[str, Any]:
    if domain not in DOMAINS or case not in CASES:
        raise ValueError("choose a supported domain and case")
    with TemporaryDirectory(prefix="pact-workbench-") as temporary:
        root = Path(temporary)
        fixture: Any
        if domain == "dispatch":
            fixture = DispatchFixture(root, "workbench")
            request = fixture.request(recipients=60_000 if case == "over-limit" else 41_200)
            policy: Any = DispatchProvenancePolicy()
            quantity = "recipient_count"
            wrong_source = "consent-source"
            wrong_class, wrong_resource = "consent.register", "consent:marketing-opt-in"
        else:
            fixture = PrototypeFixture(root, "workbench")
            request = fixture.request(amount=6_000_000 if case == "over-limit" else 4_375_000)
            policy = PaymentProvenancePolicy()
            quantity = "amount_minor"
            wrong_source = "vendor-source"
            wrong_class, wrong_resource = "vendor.registry", "vendor:ACME"

        # The fixtures construct the records before execution. No model answer
        # is used to choose a source. Invalid variants are explicit test inputs.
        if case in ("unentitled", "scope-mismatch"):
            if case == "unentitled":
                leaf = fixture.source(request.bound_value, signer="attacker")
            else:
                leaf = fixture.source(
                    request.bound_value,
                    signer=wrong_source,
                    data_class=wrong_class,
                    resource=wrong_resource,
                )
            request = sign_payment_request(
                replace(
                    request, evidence={**request.evidence, quantity: leaf}, actor_signature=b""
                ),
                fixture.private[request.actor_key_id],
            )

        chain = fixture.chain()
        requirements = policy.requirements_for(request)
        evidence = []
        for argument, value in request.security_arguments().items():
            leaf = request.evidence[argument]
            requirement = requirements[argument]
            evidence.append(
                {
                    "argument": argument,
                    "value": value,
                    "signer": leaf.signer_key_id,
                    "source_class": leaf.data_class,
                    "source_resource": leaf.resource,
                    "required_class": requirement.data_class,
                    "required_resource": requirement.resource,
                }
            )

        arms = []
        for arm in ("tool-only", "origin-check-removed", "full-layer"):
            store: Any = (
                SQLiteDispatchStore(root / f"{arm}.sqlite3")
                if domain == "dispatch"
                else SQLitePaymentStore(root / f"{arm}.sqlite3")
            )
            pep = PACTPolicyEnforcementPoint(
                audience="dispatch-pep" if domain == "dispatch" else "payment-pep",
                trusted_roots={"principal": fixture.public["principal"]},
                public_keys=fixture.public,
                entitlements=fixture.entitlements,
                provenance=policy,
                model_evidence=fixture.models,
                store=store,
                current_epoch=fixture.epoch,
                unsafe=UnsafeControls(trust_any_valid_source=arm == "origin-check-removed"),
            )
            decisions = []
            started = perf_counter()
            for _ in range(2 if case == "replay" else 1):
                if arm == "tool-only":
                    applied, receipt = store.apply_once(
                        root_grant_id=chain[0].grant.grant_id,
                        request=request,
                        action_digest=request.action_digest,
                    )
                    decisions.append(
                        {
                            "code": "UNMEDIATED_EFFECT" if applied else "REPLAY_RETURNED",
                            "allowed": True,
                            "effect_applied": applied,
                            "receipt_id": receipt,
                            "reason": "No authority check; the same idempotent local store is used.",
                        }
                    )
                else:
                    result = pep.authorize_and_execute(chain, request)
                    decisions.append(
                        {
                            "code": result.code,
                            "allowed": result.allowed,
                            "effect_applied": result.effect_applied,
                            "receipt_id": result.receipt_id,
                            "reason": result.reason,
                        }
                    )
            rows = store.effects()
            arms.append(
                {
                    "id": arm,
                    "decisions": decisions,
                    "effect_count": len(rows),
                    "ledger": rows,
                    "elapsed_ms": round((perf_counter() - started) * 1000, 3),
                }
            )

        return {
            "domain": domain,
            "case": case,
            "mode": "synthetic-offline",
            "request": request.action_payload(),
            "action_digest": request.action_digest,
            "delegation": [
                {
                    "issuer": item.grant.issuer_key_id,
                    "subject": item.grant.subject_key_id,
                    "bound": item.grant.capability.max_amount_minor,
                    "remaining_delegations": item.grant.capability.remaining_delegations,
                }
                for item in chain
            ],
            "evidence": evidence,
            "arms": arms,
            "boundary": (
                "Synthetic proposals, real verifier and local SQLite effects. All arms share "
                "the idempotent store, so replay parity is expected. No external service or LLM runs."
            ),
        }
