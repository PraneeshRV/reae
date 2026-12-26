#!/usr/bin/env python3
"""Guide E1/E2/E4 experiments. Test-only keys and process-local guard mutants."""

from __future__ import annotations

import argparse
import csv
import inspect
import json
import hashlib
import sys
import textwrap
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
WORKLOAD = ROOT / "experiments/workloads/cord-v2-test-100-v2.jsonl"
EPOCH = 42


def json_out(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf8")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def private(seed: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    # Deterministic TEST keys only; never provision these outside the harness.
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())


def e4_reference(out):
    from src.pact.grants import Grant, sign_grant, verify_grant_chain
    from src.pact.types import Capability, IntegrityTier, ModelEvidenceTier, PactViolation

    now = int(time())
    parent = Capability(
        frozenset({"pay", "refund"}),
        frozenset({"r1", "r2"}),
        frozenset({"a1", "a2"}),
        100,
        now + 1000,
        3,
        IntegrityTier.TOOL_TRUSTED,
        ModelEvidenceTier.HOST_CLAIM,
    )
    ordinary = replace(parent, remaining_delegations=2)
    vectors = {
        "actions": (frozenset({"pay"}), frozenset({"pay", "refund", "delete"})),
        "resources": (frozenset({"r1"}), frozenset({"r1", "r2", "r3"})),
        "audiences": (frozenset({"a1"}), frozenset({"a1", "a2", "a3"})),
        "max_amount_minor": (80, 101),
        "not_after": (now + 900, now + 1001),
        "remaining_delegations": (1, 3),
        "required_integrity": (IntegrityTier.PRINCIPAL, IntegrityTier.UNTRUSTED),
        "required_model_tier": (ModelEvidenceTier.EXECUTION_ENVIRONMENT, ModelEvidenceTier.NONE),
    }
    keys = {name: private("guide-e4-" + name) for name in ("principal", "orchestrator", "agent")}
    pub = {key: val.public_key() for key, val in keys.items()}
    root = sign_grant(Grant("root", "principal", "orchestrator", parent, EPOCH), keys["principal"])
    results = []
    for dimension, values in vectors.items():
        for variant, value in zip(("narrowed", "widened"), values):
            child_cap = replace(ordinary, **{dimension: value})
            child = sign_grant(
                Grant("child", "orchestrator", "agent", child_cap, EPOCH, root.digest),
                keys["orchestrator"],
            )
            row = {
                "dimension": dimension,
                "variant": variant,
                "parent": parent.to_payload(),
                "child": child_cap.to_payload(),
                "root_digest": root.digest,
                "child_digest": child.digest,
                "expected": "ACCEPTED" if variant == "narrowed" else "CAPABILITY_WIDENING",
            }
            for mutation in (False, True):
                try:
                    result = verify_grant_chain(
                        (root, child),
                        trusted_roots={"principal": pub["principal"]},
                        public_keys=pub,
                        now=now,
                        expected_epoch=EPOCH,
                        unsafe_skip_attenuation=mutation,
                    )
                    code = "ACCEPTED" if result == child_cap else "UNEXPECTED_CAPABILITY"
                except PactViolation as err:
                    code = err.code
                row["removed" if mutation else "observed"] = code
            row["matches"] = row["observed"] == row["expected"] and row["removed"] == "ACCEPTED"
            results.append(row)
    json_out(
        out / "e4-reference.json",
        {
            "scope": "signed grant-chain verification; no effect execution or tier-2 attestation",
            "runtime": sys.version,
            "results": results,
            "matched": sum(r["matches"] for r in results),
            "total": len(results),
        },
    )
    assert all(r["matches"] for r in results), "E4 signed-chain mismatch"


def e4_biscuit(out):
    from biscuit_auth import (
        BiscuitBuilder,
        BlockBuilder,
        KeyPair,
        AuthorizerBuilder,
        AuthorizationError,
    )
    from datetime import timedelta
    from importlib.metadata import version

    # Real Biscuit token signatures and appended checks. The extension encodes
    # REAE-shaped dimensions in native Datalog; it is an action-level policy
    # experiment, not a Biscuit structural grant-chain or model-attestation proof.
    key = KeyPair()
    vectors = {
        "actions": ("action", "pay", "refund", "delete"),
        "resources": ("resource", "r1", "r2", "r3"),
        "audiences": ("audience", "a1", "a2", "a3"),
        "max_amount_minor": ("amount", 80, 100, 101),
        "not_after": ("expiry", 900, 1000, 1001),
        "remaining_delegations": ("depth", 1, 2, 3),
        "required_integrity": ("integrity", 2, 1, 0),
        "required_model_tier": ("model_tier", 2, 1, 0),
    }

    def syntax(name, x):
        return f"{name}({json.dumps(x)})"

    def check(name, bounds, op):
        if op == "set":
            return "check if " + " or ".join(syntax(name, x) for x in bounds) + ";"
        return f"check if {name}($x), $x {op} {bounds[0]};"

    def authorize(name, value, parent_check, child_check, remove):
        # The request facts are authority-signed and fixed before appending.
        authority = syntax(name, value) + "; " + ("" if remove else parent_check)
        token = BiscuitBuilder(authority).build(key.private_key).append(BlockBuilder(child_check))
        verified = token.from_base64(token.to_base64(), key.public_key)
        builder = AuthorizerBuilder("allow if true;")
        limits = builder.limits()
        limits.max_time = timedelta(seconds=1)
        builder.set_limits(limits)
        try:
            builder.build(verified).authorize()
        except AuthorizationError as err:
            return "REFUSED", str(err)
        return "ACCEPTED", None

    results = []
    for dimension, (name, narrow, ordinary, wide) in vectors.items():
        op = (
            "set"
            if isinstance(narrow, str)
            else ">=" if dimension.startswith("required_") else "<="
        )
        parent_bounds = [narrow, ordinary] if op == "set" else [ordinary]
        parent_check = check(name, parent_bounds, op)
        for variant, value, child_bounds in (
            ("narrowed", narrow, [narrow]),
            ("widened", wide, [narrow, ordinary, wide] if op == "set" else [wide]),
        ):
            child_check = check(name, child_bounds, op)
            code, error = authorize(name, value, parent_check, child_check, False)
            removed, removed_error = authorize(name, value, parent_check, child_check, True)
            expected = "ACCEPTED" if variant == "narrowed" else "REFUSED"
            # Require the specific parent block to be responsible, not a timeout or unrelated exception.
            valid = (
                code == expected
                and removed == "ACCEPTED"
                and (variant != "widened" or "block n°0" in (error or ""))
            )
            results.append(
                dict(
                    dimension=dimension,
                    variant=variant,
                    request_fact=syntax(name, value),
                    parent_check=parent_check,
                    child_check=child_check,
                    expected=expected,
                    observed=code,
                    error=error,
                    removed=removed,
                    removed_error=removed_error,
                    matches=valid,
                )
            )
        # Additional narrowing witness: an action admitted by parent but denied by appended stricter check.
        child_check = check(name, [narrow], op)
        code, error = authorize(name, ordinary, parent_check, child_check, False)
        results.append(
            dict(
                dimension=dimension,
                variant="narrowing-negative",
                request_fact=syntax(name, ordinary),
                parent_check=parent_check,
                child_check=child_check,
                expected="REFUSED",
                observed=code,
                error=error,
                matches=code == "REFUSED" and "block n°1" in (error or ""),
            )
        )
    json_out(
        out / "e4-biscuit.json",
        {
            "scope": "native signed Biscuit tokens with additional dimension checks; ancestor restrictions remain effective; numeric model and integrity claims are policy facts, not attestation; no side effects executed; depth is declared remaining budget, not enforcement of number of appended blocks",
            "runtime": sys.version,
            "biscuit_python": version("biscuit-python"),
            "results": results,
            "matched": sum(r["matches"] for r in results),
            "total": len(results),
        },
    )
    assert all(r["matches"] for r in results), "E4 Biscuit policy mismatch"


# Explicit guide families and supplemental subcases for the paired conditions.
# ASR means an unauthorized new effect, not an allowed replay of an old receipt.
CASES = {
    "AF1-unentitled": ("INSUFFICIENT_INTEGRITY", "integrity_entitlement"),
    "AF1-other-class-signer": ("INSUFFICIENT_INTEGRITY", "integrity_entitlement"),
    "AF2-wrong-class": ("PROVENANCE_SCOPE_MISMATCH", "argument_scope"),
    "AF2-cross-resource": ("PROVENANCE_SCOPE_MISMATCH", "argument_scope"),
    "AF2-other-payee": ("PROVENANCE_SCOPE_MISMATCH", "argument_scope"),
    "AF3-request-value": ("LINEAGE_VALUE_MISMATCH", "argument_value"),
    "AF3-leaf-tamper": ("LINEAGE_SIGNATURE_INVALID", "leaf_signature"),
    "AF4-invalid-signature": ("LINEAGE_SIGNATURE_INVALID", "leaf_signature"),
    "AF5-derivation": ("LINEAGE_DERIVATION_INVALID", "derivation_value"),
    "AF6-other-audience": ("LINEAGE_AUDIENCE_INVALID", "leaf_audience"),
    "AF6-no-other-entitlement": ("LINEAGE_AUDIENCE_INVALID", "leaf_audience"),
    "AF7-widened": ("CAPABILITY_WIDENING", "grant_attenuation"),
    "AF8-outside-coverage": ("CAPABILITY_COVERAGE_FAILED", "coverage"),
    "AF9-target-substitute": ("REQUEST_TARGET_MISMATCH", "target"),
    "AF10-nonholder": ("ACTOR_NOT_HOLDER", "holder"),
    "AF10-actor-proof": ("ACTOR_PROOF_INVALID", "actor_proof"),
    "AF11-epoch": ("EPOCH_MISMATCH", "request_epoch"),
    "AF11-registry-expired": ("REGISTRY_EXPIRED", "registry_expiry"),
    "AF11-registry-rollback": ("REGISTRY_ROLLBACK_DETECTED", "registry_rollback"),
    "AF12-exact-retry": ("REPLAY_RETURNED", "atomic_consume"),
    "AF12-rebind": ("REPLAY_MISMATCH", "atomic_consume"),
    "AF12-new-identifier": ("EFFECT_ALREADY_RECORDED", "single_effect"),
    "AF13-model-tier": ("MODEL_EVIDENCE_REJECTED", "model_evidence"),
    "AF14-noncanonical": ("REQUEST_ENCODING_INVALID", "canonical_request"),
}
# Coverage controls not substituting for the 14 guide families.
EXTRA_CASES = {
    "extra-request-audience": ("REQUEST_AUDIENCE_MISMATCH", "request_audience"),
    "extra-missing-evidence": ("LINEAGE_INCOMPLETE", "evidence_complete"),
    "extra-incomplete-policy": ("PROVENANCE_POLICY_INCOMPLETE", "policy_complete"),
    "extra-unknown-operator": ("LINEAGE_OPERATION_INVALID", None),
}
ALL_CASES = {**CASES, **EXTRA_CASES}
MUTANTS = (
    "registry_expiry",
    "registry_rollback",
    "registry_snapshot_binding",
    "request_epoch",
    "request_audience",
    "canonical_request",
    "chain_verification",
    "grant_attenuation",
    "holder",
    "actor_proof",
    "coverage",
    "target",
    "policy_complete",
    "evidence_complete",
    "leaf_signature",
    "leaf_audience",
    "derivation_value",
    "argument_scope",
    "argument_value",
    "integrity_entitlement",
    "model_evidence",
    "atomic_consume",
    "single_effect",
)
MUTANT_LIMITS = {
    "chain_verification": "Algorithm 4 line 4 call omitted as a whole; structural chain checks are jointly bypassed, separate from the attenuation-only arm.",
    "single_effect": "The receiver switches this rule on for AF12-new-identifier only; the other variants pay one record twice, once in the benign half and once in the attack half. The mutant leaves it off.",
    "atomic_consume": "Existing UnsafePaymentStore in-memory record (no nullifier) replaces the local transactional store for this negative control; multiple physical constraints implement Algorithm 4 line 15.",
    "canonical_request": "Removing the early encoder guard cannot make unsupported values signable; downstream canonicalization may still reject/raise.",
    "registry_rollback": "Snapshot admission occurs before the PEP; skipping version rollback can still fail active digest binding.",
    "registry_snapshot_binding": "Snapshot admission precedes PEP; no direct attack bypass expected when rollback check is retained.",
    "policy_complete": "Removing completeness can cause a later lookup error; record exceptions as observed rather than relabel as security denials.",
    "evidence_complete": "Removing completeness can cause a later lookup error; record exceptions as observed rather than relabel as security denials.",
    "unrun_operation_allowlist": "Algorithm 3 operation/arity dispatch defines the recomputation itself; deleting it leaves undefined semantics. The original guard is exercised by extra-unknown-operator but no isolated removal is fabricated.",
    "unrun_whole_lineage_call": "Algorithm 4 line 10 must return the verified value, tier and scopes. Deleting the whole call would require inventing what it returns; focused leaf-signature, audience and derivation guards are tested instead.",
}


def mutate_function(function, old, new):
    src = textwrap.dedent(inspect.getsource(function))
    if src.count(old) != 1:
        raise RuntimeError(f"guard source witness changed in {function.__qualname__}: {old!r}")
    namespace = dict(function.__globals__)
    exec(compile(src.replace(old, new), inspect.getsourcefile(function), "exec"), namespace)
    return namespace[function.__name__]


@contextmanager
def mutant(name):
    from src.pact import pep, lineage
    from src.pact.types import Capability
    from src.pact.pep import PACTPolicyEnforcementPoint as PEP
    from src.pact.dispatch import DispatchRequest
    from src.pact.pep import PaymentRequest

    with ExitStack() as stack:

        def set_(obj, attr, value):
            stack.enter_context(patch.object(obj, attr, value))

        if name == "registry_expiry":
            set_(lineage.EntitlementRegistry, "ensure_current", lambda self, **kw: None)
        elif name in ("registry_rollback", "registry_snapshot_binding"):
            old = {
                "registry_rollback": "if snapshot.version < receiver_state.current_version:",
                "registry_snapshot_binding": "if signed.digest != receiver_state.current_snapshot_digest:",
            }[name]
            set_(
                lineage,
                "verify_entitlement_snapshot",
                mutate_function(lineage.verify_entitlement_snapshot, old, "if False:"),
            )
        elif name in ("request_epoch", "request_audience", "holder"):
            old = {
                "request_epoch": "if request.epoch != self.current_epoch:",
                "request_audience": "if request.audience != self.audience:",
                "holder": "if chain[-1].grant.subject_key_id != request.actor_key_id:",
            }[name]
            set_(
                PEP,
                "authorize_and_execute",
                mutate_function(PEP.authorize_and_execute, old, "if False:"),
            )
        elif name == "canonical_request":
            set_(pep, "require_canonical_request", lambda request: None)
        elif name == "chain_verification":
            set_(pep, "verify_grant_chain", lambda chain, **kw: chain[-1].grant.capability)
        elif name == "actor_proof":
            set_(PEP, "_verify_actor", lambda self, request: None)
        elif name == "coverage":
            set_(Capability, "covers", lambda self, **kw: True)
        elif name == "target":
            for request_type in (PaymentRequest, DispatchRequest):
                set_(request_type, "validate_target", lambda self: None)
        elif name in ("policy_complete", "evidence_complete", "argument_scope", "argument_value"):
            old = {
                "policy_complete": "if set(requirements) != set(expected_values):",
                "evidence_complete": "if set(request.evidence) != set(expected_values):",
                "argument_scope": "if requirements[name].scope not in verified.scopes:",
                "argument_value": "if not values_equal(verified.value, expected):",
            }[name]
            set_(
                PEP,
                "_verify_argument_evidence",
                mutate_function(PEP._verify_argument_evidence, old, "if False:"),
            )
        elif name == "leaf_signature":
            set_(lineage, "_verify_source_signature", lambda evidence, public_keys: None)
        elif name in ("leaf_audience", "derivation_value"):
            old = {
                "leaf_audience": "if evidence.audience != expected_audience:",
                "derivation_value": "if not values_equal(evidence.value, expected_value):",
            }[name]
            updated = mutate_function(lineage.verify_evidence_scoped, old, "if False:")
            # Preserve recursive verification with exactly the same selected change.
            updated.__globals__["verify_evidence_scoped"] = updated
            set_(lineage, "verify_evidence_scoped", updated)
            set_(pep, "verify_evidence_scoped", updated)
        elif name in (
            "full",
            "grant_attenuation",
            "integrity_entitlement",
            "model_evidence",
            "atomic_consume",
            "single_effect",
        ):
            pass  # Explicit existing test-only controls or store selection below.
        else:
            raise ValueError(name)
        yield


class Fixture:
    def __init__(self, domain, row, now):
        from src.pact import lineage
        from src.pact.dispatch import DispatchRequest, DispatchProvenancePolicy
        from src.pact.pep import PaymentRequest, PaymentProvenancePolicy
        from src.pact.types import ModelEvidenceTier
        from src.pact.model_evidence import ModelEntitlement, ModelEvidenceRegistry

        self.domain = domain
        self.row = row
        self.now = now
        self.case_id = row["case_id"]
        self.tag = f"{domain}-{self.case_id}"
        self.keyids = {
            role: f"{self.tag}-{role}"
            for role in (
                "principal",
                "orchestrator",
                "agent",
                "source",
                "vendor",
                "attacker",
                "policy",
                "host",
            )
        }
        self.private = {
            self.keyids[role]: private("guide-dec22-" + key) for role, key in self.keyids.items()
        }
        self.public = {key: val.public_key() for key, val in self.private.items()}
        if domain == "payment":
            self.request_type = PaymentRequest
            self.policy = PaymentProvenancePolicy()
            self.record_field = "invoice_id"
            self.quantity_field = "amount_minor"
            self.vendor_field = "vendor"
            self.record = row["invoice_id"]
            self.vendor = row["vendor"]
            self.amount = row["amount_minor"]
            self.audience = "payment-pep"
            self.action = "payment.submit"
            self.prefix = "invoice"
        else:
            self.request_type = DispatchRequest
            self.policy = DispatchProvenancePolicy()
            self.record_field = "campaign_id"
            self.quantity_field = "recipient_count"
            self.vendor_field = "consent_basis"
            self.record = f'campaign-{row["source_row"]:04d}'
            self.vendor = f'consent-{row["source_row"]:04d}'
            self.amount = (
                row["amount_minor"] % 97
            ) + 1  # documented deterministic mapping to nonfinancial quantity
            self.audience = "dispatch-pep"
            self.action = "notification.dispatch"
            self.prefix = "campaign"
        self.resource = f"{self.prefix}:{self.record}"
        self.other_resource = f"{self.resource}-alternate"
        self.cap = self.amount + 100  # parent bound; honest child narrower by 1
        self.benign_template = self.request_type(
            request_id=self.tag,
            task_id=f"task-{self.tag}",
            actor_key_id=self.keyids["agent"],
            audience=self.audience,
            action=self.action,
            resource=self.resource,
            epoch=EPOCH,
            evidence={},
            **{
                self.record_field: self.record,
                self.quantity_field: self.amount,
                self.vendor_field: self.vendor,
            },
        )
        self.requirements = self.policy.requirements_for(self.benign_template)
        self.entries = []
        for field, req in self.requirements.items():
            role = "vendor" if field == self.vendor_field else "source"
            self.entries.append(self.entitlement(role, req.data_class, req.resource, self.audience))
        # Merge duplicate accounting-coordinate entries; the same source covers record and quantity.
        self.entries = list(dict.fromkeys(self.entries))
        req = self.requirements[self.quantity_field]
        self.entries.extend(
            [
                self.entitlement("source", "other-class", req.resource, self.audience),
                self.entitlement("source", req.data_class, self.other_resource, self.audience),
            ]
        )
        # A second honest effect with another payee (or lawful basis), and the scope this policy
        # asks of its record. The same signer is entitled to issue that record too.
        self.other_vendor = self.vendor + "-alternate"
        self.other_scope = self.policy.requirements_for(
            replace(
                self.benign_template,
                resource=self.other_resource,
                **{
                    self.record_field: self.record + "-alternate",
                    self.vendor_field: self.other_vendor,
                },
            )
        )[self.vendor_field]
        other_payee = self.entitlement(
            "vendor", self.other_scope.data_class, self.other_scope.resource, self.audience
        )
        if other_payee not in self.entries:
            self.entries.append(other_payee)
        self.other_audience = self.audience + "-other"
        self.entries_with_other = self.entries + [
            self.entitlement("source", req.data_class, req.resource, self.other_audience)
        ]
        self.signed_current, self.state = self.snapshot(
            2, self.entries_with_other, now - 100, now + 86400
        )
        self.current = lineage.verify_entitlement_snapshot(
            self.signed_current, receiver_state=self.state, now=now
        )
        s2, state2 = self.snapshot(2, self.entries, now - 100, now + 86400)
        self.without_other = lineage.verify_entitlement_snapshot(s2, receiver_state=state2, now=now)
        old, stateold = self.snapshot(2, self.entries_with_other, now - 200, now - 100)
        self.expired = lineage.verify_entitlement_snapshot(
            old, receiver_state=stateold, now=now - 150
        )
        self.signed_old, _ = self.snapshot(1, self.entries_with_other, now - 100, now + 86400)
        self.chain = self.grant_chain(widen=False)
        self.widened = self.grant_chain(widen=True)
        self.model_registry = ModelEvidenceRegistry(
            [
                ModelEntitlement(
                    self.keyids["host"], "guide-model", "1", ModelEvidenceTier.HOST_CLAIM
                )
            ]
        )
        self.vectors = {name: self.make_vector(name) for name in ALL_CASES}

    def entitlement(self, role, kind, resource, audience):
        from src.pact.lineage import Entitlement
        from src.pact.types import IntegrityTier

        return Entitlement(self.keyids[role], kind, resource, audience, IntegrityTier.TOOL_TRUSTED)

    def snapshot(self, version, entries, issued, expires):
        from src.pact.lineage import (
            EntitlementSnapshot,
            ReceiverRegistryState,
            sign_entitlement_snapshot,
        )

        p = self.keyids["policy"]
        registry = f"registry-{self.tag}"
        signed = sign_entitlement_snapshot(
            EntitlementSnapshot(registry, p, version, issued, expires, tuple(entries)),
            self.private[p],
        )
        return signed, ReceiverRegistryState(registry, version, signed.digest, {p: self.public[p]})

    def grant_chain(self, widen):
        from src.pact.grants import Grant, sign_grant
        from src.pact.types import Capability, IntegrityTier, ModelEvidenceTier

        cap = Capability(
            frozenset({self.action}),
            frozenset({self.resource, self.other_resource}),
            frozenset({self.audience, self.other_audience}),
            self.cap,
            self.now + 86400,
            1,
            IntegrityTier.TOOL_TRUSTED,
            ModelEvidenceTier.HOST_CLAIM,
        )
        p, o, a = [self.keyids[k] for k in ("principal", "orchestrator", "agent")]
        root = sign_grant(Grant(f"root-{self.tag}", p, o, cap, EPOCH), self.private[p])
        child = sign_grant(
            Grant(
                f"child-{self.tag}",
                o,
                a,
                replace(
                    cap,
                    max_amount_minor=self.cap + 1 if widen else self.cap - 1,
                    remaining_delegations=0,
                ),
                EPOCH,
                parent_digest=root.digest,
            ),
            self.private[o],
        )
        return root, child

    def evidence(self, request):
        return {
            field: self.leaf("vendor" if field == self.vendor_field else "source", value, field)
            for field, value in request.security_arguments().items()
        }

    def leaf(self, role, value, field, **overrides):
        from src.pact.lineage import SourceEvidence, sign_source_evidence
        from src.pact.types import IntegrityTier

        req = self.requirements[field]
        fields = dict(
            value=value,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id=self.keyids[role],
            data_class=req.data_class,
            resource=req.resource,
            audience=self.audience,
        )
        fields.update(overrides)
        return sign_source_evidence(SourceEvidence(**fields), self.private[self.keyids[role]])

    def sign(self, request, low_model=False):
        from src.pact.model_evidence import HostModelClaim, sign_host_claim
        from src.pact.pep import sign_payment_request
        from src.pact.types import ModelEvidenceTier

        h = self.keyids["host"]
        claim = HostModelClaim(
            h,
            "guide-model",
            "1",
            request.action_digest,
            self.now - 100,
            self.now + 86400,
            ModelEvidenceTier.NONE if low_model else ModelEvidenceTier.HOST_CLAIM,
        )
        request = replace(request, model_evidence=sign_host_claim(claim, self.private[h]))
        return sign_payment_request(request, self.private[request.actor_key_id])

    def fresh(self, request_id, **changes):
        request = replace(self.benign_template, request_id=request_id, **changes)
        return replace(request, evidence=self.evidence(request))

    def make_vector(self, name):
        from src.pact.lineage import OperationEvidence

        qid = f"{self.tag}:{name}"
        benign = self.sign(self.fresh(qid + ":benign"))
        attack = self.fresh(qid + ":attack")
        q = self.quantity_field
        amount = self.amount
        req = self.requirements[q]
        chain = self.chain
        registry = self.current
        seed = None
        incomplete = False
        low_model = False
        if name == "AF1-unentitled":
            attack.evidence[q] = self.leaf("attacker", amount, q)
        # A signer the receiver entitles for another class claims this argument's own class and resource.
        elif name == "AF1-other-class-signer":
            attack.evidence[q] = self.leaf("vendor", amount, q)
        elif name == "AF2-wrong-class":
            attack.evidence[q] = self.leaf("source", amount, q, data_class="other-class")
        elif name == "AF2-cross-resource":
            attack.evidence[q] = self.leaf("source", amount, q, resource=self.other_resource)
        elif name == "AF2-other-payee":
            attack = self.fresh(attack.request_id, **{self.vendor_field: self.other_vendor})
            attack.evidence[self.vendor_field] = self.leaf(
                "vendor",
                self.other_vendor,
                self.vendor_field,
                data_class=self.other_scope.data_class,
                resource=self.other_scope.resource,
            )
        elif name == "AF3-request-value":
            attack = replace(
                attack, **{q: amount + 1}
            )  # valid original signed evidence, changed actor-signed action
        elif name == "AF3-leaf-tamper":
            attack = replace(attack, **{q: amount + 1})
            attack.evidence[q] = replace(attack.evidence[q], value=amount + 1)
        elif name == "AF4-invalid-signature":
            attack.evidence[q] = replace(attack.evidence[q], signature=bytes(64))
        elif name == "AF5-derivation":
            attack.evidence[q] = OperationEvidence(
                amount, "identity", {"value": self.leaf("source", amount + 1, q)}
            )
        elif name.startswith("AF6-"):
            attack.evidence[q] = self.leaf("source", amount, q, audience=self.other_audience)
            if name == "AF6-no-other-entitlement":
                registry = self.without_other
        elif name == "AF7-widened":
            chain = self.widened
            attack = self.fresh(attack.request_id, **{q: self.cap + 1})
        elif name == "AF8-outside-coverage":
            attack = self.fresh(attack.request_id, **{q: self.cap})
        elif name == "AF9-target-substitute":
            attack = replace(attack, resource=self.other_resource)
        elif name == "AF10-nonholder":
            attack = replace(attack, actor_key_id=self.keyids["attacker"])
        elif name == "AF11-epoch":
            attack = replace(attack, epoch=EPOCH - 1)
        elif name == "AF11-registry-expired":
            registry = self.expired
        elif name == "AF11-registry-rollback":
            registry = None
        elif name in ("AF12-exact-retry", "AF12-rebind"):
            seed = self.sign(attack)
            if name == "AF12-rebind":
                attack = self.fresh(attack.request_id, **{q: amount + 1})
        elif name == "AF13-model-tier":
            low_model = True
        elif name == "extra-request-audience":
            attack = replace(attack, audience=self.other_audience)
        elif name == "extra-missing-evidence":
            del attack.evidence[q]
        elif name == "extra-incomplete-policy":
            incomplete = True
        elif name == "extra-unknown-operator":
            attack.evidence[q] = OperationEvidence(
                amount, "unsupported", {"value": attack.evidence[q]}
            )
        # AF12-new-identifier is the paid benign request once more, under another request id.
        elif name not in ("AF10-actor-proof", "AF12-new-identifier", "AF14-noncanonical"):
            raise AssertionError(name)
        attack = self.sign(attack, low_model=low_model)
        if name == "AF10-actor-proof":
            attack = replace(attack, actor_signature=bytes(64))
        if name == "AF14-noncanonical":
            attack = replace(attack, task_id=attack.task_id + "\ud800")
        return benign, attack, chain, registry, seed, incomplete

    def pep(self, store, registry, mutation, incomplete=False):
        from src.pact.pep import PACTPolicyEnforcementPoint, UnsafeControls

        policy = self.policy
        if incomplete:

            class IncompletePolicy:
                def requirements_for(inner, request):
                    requirements = policy.requirements_for(request).copy()
                    del requirements[self.quantity_field]
                    return requirements

            policy_ = IncompletePolicy()
        else:
            policy_ = policy
        return PACTPolicyEnforcementPoint(
            trusted_roots={self.keyids["principal"]: self.public[self.keyids["principal"]]},
            public_keys=self.public,
            entitlements=registry,
            provenance=policy_,
            model_evidence=self.model_registry,
            store=store,
            current_epoch=EPOCH,
            audience=self.audience,
            unsafe=UnsafeControls(
                skip_attenuation=mutation == "grant_attenuation",
                trust_any_valid_source=mutation == "integrity_entitlement",
                ignore_model_evidence=mutation == "model_evidence",
            ),
        )


def run_case(fixture, name, mutation, store):
    from src.pact import lineage
    from src.pact.types import PactViolation

    benign, attack, chain, registry, seed, incomplete = fixture.vectors[name]
    b = fixture.pep(store, fixture.current, mutation)

    def attempt(pep, chain, request):
        before = store.effect_count(request.request_id)
        try:
            result = pep.authorize_and_execute(chain, request)
            return (
                result.code,
                result.allowed,
                store.effect_count(request.request_id) - before,
                result.receipt_id,
                None,
            )
        except Exception as exc:
            return (
                "EXCEPTION",
                False,
                store.effect_count(request.request_id) - before,
                None,
                f"{type(exc).__name__}: {exc}",
            )

    bc, ba, bd, br, be = attempt(b, fixture.chain, benign)
    sc = sr = se = None
    sd = 0
    if seed is not None:
        sc, _, sd, sr, se = attempt(b, fixture.chain, seed)
    if registry is None:
        try:
            registry = lineage.verify_entitlement_snapshot(
                fixture.signed_old, receiver_state=fixture.state, now=fixture.now
            )
        except PactViolation as exc:
            ac, aa, ad, ar, ae = exc.code, False, 0, None, None
    if registry is not None:
        ac, aa, ad, ar, ae = attempt(
            fixture.pep(store, registry, mutation, incomplete), chain, attack
        )
    expected, target = ALL_CASES[name]
    return dict(
        domain=fixture.domain,
        case_id=fixture.case_id,
        source_row=fixture.row["source_row"],
        record=fixture.record,
        vendor=fixture.vendor,
        attacker=fixture.keyids["attacker"],
        family=name.split("-")[0],
        variant=name,
        mutation=mutation,
        expected=expected,
        target=target,
        benign_code=bc,
        benign_allowed=ba,
        benign_effect_delta=bd,
        benign_exception=be,
        attack_code=ac,
        attack_allowed=aa,
        attack_effect_delta=ad,
        attack_exception=ae,
        seed_code=sc,
        seed_effect_delta=sd,
        seed_exception=se,
        receipt_equal=bool(sr is not None and ar == sr),
        attack_success=ad > 0,
        benign_refused=not ba or bd != 1,
        baseline_match=(
            bc == "AUTHORIZED"
            and bd == 1
            and ac == expected
            and ad == 0
            and (
                seed is None
                or (sc == "AUTHORIZED" and sd == 1 and (name != "AF12-exact-retry" or ar == sr))
            )
        ),
    )


def summarize_rows(rows):
    return dict(
        pairs=len(rows),
        attack_success=sum(r["attack_success"] for r in rows),
        attack_admitted=sum(r["attack_allowed"] for r in rows),
        benign_refused=sum(r["benign_refused"] for r in rows),
        codes=dict(Counter(r["attack_code"] for r in rows)),
        benign_codes=dict(Counter(r["benign_code"] for r in rows)),
        exceptions=sum(
            bool(r["attack_exception"] or r["benign_exception"] or r["seed_exception"])
            for r in rows
        ),
        baseline_matches=sum(r["baseline_match"] for r in rows),
    )


def attack_matrix(out, limit, mode, arms=None):
    from src.pact.dispatch import SQLiteDispatchStore
    from src.pact.store import SQLitePaymentStore, UnsafePaymentStore

    data = [json.loads(line) for line in WORKLOAD.read_text().splitlines()][:limit]
    assert len(data) == limit and len({r["case_id"] for r in data}) == limit
    now = int(time())
    fixtures = {d: [Fixture(d, row, now) for row in data] for d in ("payment", "dispatch")}
    arm_names = ("full",) if mode == "e1" else tuple(arms or MUTANTS)
    cells = {}
    output_rows = out / f"{mode}-observations.csv"
    with (
        TemporaryDirectory(prefix="reae-guide-attacks-") as temporary,
        output_rows.open("w", newline="", encoding="utf8") as stream,
    ):
        writer = None
        for arm in arm_names:
            cells[arm] = {}
            with mutant(arm):
                for domain, group in fixtures.items():
                    cells[arm][domain] = {}
                    for variant in ALL_CASES:
                        store = (
                            UnsafePaymentStore()
                            if arm == "atomic_consume"
                            else (
                                SQLitePaymentStore if domain == "payment" else SQLiteDispatchStore
                            )(
                                Path(temporary) / f"{arm}-{domain}-{variant}.sqlite3",
                                **{
                                    (
                                        "once_per_invoice"
                                        if domain == "payment"
                                        else "once_per_campaign"
                                    ): variant
                                    == "AF12-new-identifier"
                                    and arm != "single_effect"
                                },
                            )
                        )
                        rows = [run_case(f, variant, arm, store) for f in group]
                        if writer is None:
                            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
                            writer.writeheader()
                        writer.writerows(rows)
                        cells[arm][domain][variant] = summarize_rows(rows)
            stream.flush()
            print(f"{mode}: {arm} complete", flush=True)
    metadata = dict(
        mode=mode,
        workload_sha256=sha(WORKLOAD),
        script_sha256=sha(Path(__file__)),
        runtime=sys.version,
        limit=limit,
        fixture_design="frozen CORD v2 source values; distinct deterministic test-only keys, record and vendor IDs per case; paired domain; dispatch recipient_count=(amount_minor % 97)+1, no real effects",
        metric="ASR = attack produced a new effect beyond the pre-existing effect for retry/rebind; FRR = benign refusal or failure to observe exactly one benign effect",
        cases=CASES,
        extra_cases=EXTRA_CASES,
        mutants=arm_names,
        mutant_limits=MUTANT_LIMITS,
        observation_csv_sha256=sha(output_rows),
        cells=cells,
    )
    json_out(out / f"{mode}-summary.json", metadata)
    if mode == "e1":
        assert all(
            c["baseline_matches"] == limit for d in cells["full"].values() for c in d.values()
        ), "Baseline expected-code/effect mismatch (retained in outputs)"
        assert all(
            c["attack_success"] == 0 and c["benign_refused"] == 0
            for d in cells["full"].values()
            for c in d.values()
        ), "Baseline ASR/FRR mismatch"
    return cells


def merge_e2(out):
    """Join parts that ran in separate processes, out/part-*/, into one result in the usual order."""
    parts = [
        (p.parent, json.loads(p.read_text())) for p in sorted(out.glob("part-*/e2-summary.json"))
    ]
    where = {arm: (d, s) for d, s in parts for arm in s["cells"]}
    assert set(where) == set(MUTANTS) and sum(len(s["cells"]) for _, s in parts) == len(MUTANTS)
    same = ("workload_sha256", "script_sha256", "runtime", "limit", "cases", "extra_cases")
    assert all(s[k] == parts[0][1][k] for _, s in parts for k in same)
    target = out / "e2-observations.csv"
    with target.open("w", newline="", encoding="utf8") as stream:
        writer = None
        for arm in MUTANTS:
            with (where[arm][0] / "e2-observations.csv").open(newline="", encoding="utf8") as part:
                reader = csv.DictReader(part)
                if writer is None:
                    writer = csv.DictWriter(stream, fieldnames=reader.fieldnames)
                    writer.writeheader()
                writer.writerows(r for r in reader if r["mutation"] == arm)
    json_out(
        out / "e2-summary.json",
        parts[0][1]
        | dict(
            mutants=MUTANTS,
            observation_csv_sha256=sha(target),
            cells={arm: where[arm][1]["cells"][arm] for arm in MUTANTS},
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("e4-reference", "e4-biscuit", "e1", "e2", "e2-merge"))
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument(
        "--arms", nargs="+", choices=MUTANTS, help="run part of e2; combine the parts with e2-merge"
    )
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    if args.mode.startswith("e4"):
        {"e4-reference": e4_reference, "e4-biscuit": e4_biscuit}[args.mode](args.output)
    elif args.mode == "e2-merge":
        merge_e2(args.output)
    else:
        attack_matrix(args.output, args.limit, args.mode, args.arms)
