"""Rival authorization arms for the Gate A discriminating experiment.

These are NOT broken mutations of PACT. `UnsafeControls` in `pep.py` answers a
different question -- "is this PACT check load-bearing inside PACT?" -- by
deleting one check from the repaired verifier. The arms here answer the Gate A
question instead: "does a nearest-neighbour design already stop the attack, and
does it stop it for the same reason?" Each arm is an independent, internally
coherent authorization discipline drawn from published work.

Every arm shares the same principal-rooted attenuation chain, the same actor
proof, the same capability coverage check, and the same atomic effect
consumption. They differ only in what they demand of the *values* carried inside
the request. That is the axis the PACT claim lives on, so it is the only axis
allowed to vary.

Arms, in increasing order of value discipline:

``ATTENUATION_ONLY``
    Object-capability delegation with no data-integrity notion at all: a valid
    attenuated chain plus a correct actor proof authorizes whatever arguments
    the holder supplies. This is the discipline of macaroons, UCAN, ZCAP-LD, and
    the capability-passing profile of the current agent-authorization drafts.

``SIGNED_PROVENANCE``
    Every security-relevant argument must carry a signature from a key the
    receiver already knows, and the signed integrity label is taken at face
    value. This is the naive reading of authenticated-provenance designs: the
    signature authenticates the assertion, and the assertion is then believed.

``LOCAL_TAINT``
    Provenance is tracked through derivation the way a local information-flow
    monitor tracks it: every derivation node is recomputed from its inputs, and
    a node may not claim more integrity than its least-trusted input. Values
    that arrive from another agent over an authenticated channel re-enter as
    leaves at their claimed label, because a local monitor has no view inside
    the peer that produced them. This is the CaMeL / local-IFC discipline.

``PACT``
    Everything ``LOCAL_TAINT`` does, plus the receiver -- not the signer --
    decides the maximum integrity any given signer may confer for a given data
    class, resource, and audience. Delegated to `PACTPolicyEnforcementPoint`.

The point of the ladder is that each successive arm stops exactly one more
attack primitive, so an experiment over all arms identifies *which* mechanism is
responsible for a rejection rather than merely showing that PACT rejects more.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from time import time
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .encoding import canonical_bytes, values_equal
from .grants import SignedGrant, verify_grant_chain
from .lineage import SOURCE_DOMAIN, Evidence, SourceEvidence, require_operation_encoding
from .pep import REQUEST_DOMAIN, AuthorizationResult, PaymentRequest, require_canonical_request
from .store import PaymentEffectStore
from .types import IntegrityTier, PactViolation


class BaselineArm(Enum):
    ATTENUATION_ONLY = "attenuation-only"
    SIGNED_PROVENANCE = "signed-provenance"
    LOCAL_TAINT = "local-taint"


#: One-line provenance for each arm, carried into the results JSON so a reader
#: can check that the arm is a fair rendering of the design it stands in for.
ARM_REFERENCES: Mapping[BaselineArm, str] = {
    BaselineArm.ATTENUATION_ONLY: (
        "object-capability attenuation without data integrity "
        "(macaroons, UCAN, ZCAP-LD, capability-passing agent authorization drafts)"
    ),
    BaselineArm.SIGNED_PROVENANCE: (
        "authenticated provenance with signer-asserted labels "
        "(signed provenance/receipt designs read without a receiver policy)"
    ),
    BaselineArm.LOCAL_TAINT: (
        "local information-flow control over recomputed derivations "
        "(CaMeL-style in-agent taint tracking)"
    ),
}


@dataclass(frozen=True)
class _VerifiedValue:
    value: Any
    tier: IntegrityTier


def _verify_source_signature(
    evidence: SourceEvidence, public_keys: Mapping[str, Ed25519PublicKey]
) -> None:
    key = public_keys.get(evidence.signer_key_id)
    if key is None:
        raise PactViolation("LINEAGE_SIGNATURE_INVALID", "source signer key is unknown")
    try:
        key.verify(
            evidence.signature,
            canonical_bytes(SOURCE_DOMAIN, evidence.signing_payload()),
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise PactViolation(
            "LINEAGE_SIGNATURE_INVALID", "source evidence signature or encoding is invalid"
        ) from exc


def _evaluate_signed_provenance(
    evidence: Evidence,
    *,
    public_keys: Mapping[str, Ed25519PublicKey],
    expected_audience: str,
) -> _VerifiedValue:
    """Believe the signed label; do not recompute derivations.

    A derivation node is treated as an opaque assertion by whoever relayed it,
    so its declared value is accepted and its integrity is the minimum of the
    labels its inputs claim.
    """
    if isinstance(evidence, SourceEvidence):
        _verify_source_signature(evidence, public_keys)
        if evidence.audience != expected_audience:
            raise PactViolation("LINEAGE_AUDIENCE_INVALID", "source audience is not this PEP")
        return _VerifiedValue(evidence.value, evidence.claimed_tier)

    if not evidence.inputs:
        raise PactViolation("LINEAGE_OPERATION_INVALID", "operation requires at least one input")
    children = [
        _evaluate_signed_provenance(
            child, public_keys=public_keys, expected_audience=expected_audience
        )
        for child in evidence.inputs.values()
    ]
    require_operation_encoding(evidence.value)
    return _VerifiedValue(evidence.value, min(child.tier for child in children))


def _evaluate_local_taint(
    evidence: Evidence,
    *,
    public_keys: Mapping[str, Ed25519PublicKey],
    expected_audience: str,
) -> _VerifiedValue:
    """Recompute every derivation; still believe the leaf's claimed label.

    This is what a monitor confined to one agent can actually do. It sees the
    computation it performed itself, so it can re-derive nodes and refuse a
    forged derivation. It cannot see inside a peer agent, so a value that
    arrives over an authenticated channel re-enters as a leaf at whatever label
    that peer asserted.
    """
    if isinstance(evidence, SourceEvidence):
        _verify_source_signature(evidence, public_keys)
        if evidence.audience != expected_audience:
            raise PactViolation("LINEAGE_AUDIENCE_INVALID", "source audience is not this PEP")
        return _VerifiedValue(evidence.value, evidence.claimed_tier)

    if not evidence.inputs:
        raise PactViolation("LINEAGE_OPERATION_INVALID", "operation requires at least one input")
    children = {
        name: _evaluate_local_taint(
            child, public_keys=public_keys, expected_audience=expected_audience
        )
        for name, child in evidence.inputs.items()
    }
    values = {name: child.value for name, child in children.items()}
    if evidence.operation == "record":
        expected_value = values
    elif evidence.operation == "identity" and len(values) == 1:
        expected_value = next(iter(values.values()))
    else:
        raise PactViolation("LINEAGE_OPERATION_INVALID", "operation is unsupported or malformed")
    require_operation_encoding(evidence.value, expected_value)
    if not values_equal(evidence.value, expected_value):
        raise PactViolation("LINEAGE_DERIVATION_INVALID", "operation output does not match inputs")
    return _VerifiedValue(evidence.value, min(c.tier for c in children.values()))


class BaselinePolicyEnforcementPoint:
    """A rival authorization discipline sharing PACT's non-contested machinery."""

    def __init__(
        self,
        *,
        arm: BaselineArm,
        trusted_roots: Mapping[str, Ed25519PublicKey],
        public_keys: Mapping[str, Ed25519PublicKey],
        store: PaymentEffectStore,
        current_epoch: int,
        # Accepted and ignored so an arm can be constructed from exactly the
        # same environment mapping the PACT PEP is constructed from.
        entitlements: Any = None,
        provenance: Any = None,
        model_evidence: Any = None,
    ):
        self.arm = arm
        self.current_epoch = current_epoch
        self.trusted_roots = dict(trusted_roots)
        self.public_keys = dict(public_keys)
        self.store = store

    def _verify_actor(self, request: PaymentRequest) -> None:
        key = self.public_keys.get(request.actor_key_id)
        if key is None:
            raise PactViolation("ACTOR_PROOF_INVALID", "actor key is unknown")
        try:
            key.verify(
                request.actor_signature,
                canonical_bytes(REQUEST_DOMAIN, request.action_payload()),
            )
        except InvalidSignature as exc:
            raise PactViolation(
                "ACTOR_PROOF_INVALID", "actor request signature is invalid"
            ) from exc

    def _verify_arguments(self, request: PaymentRequest, required_tier: IntegrityTier) -> None:
        if self.arm is BaselineArm.ATTENUATION_ONLY:
            return

        evaluate = (
            _evaluate_signed_provenance
            if self.arm is BaselineArm.SIGNED_PROVENANCE
            else _evaluate_local_taint
        )
        expected_values = {
            "invoice_id": request.invoice_id,
            "amount_minor": request.amount_minor,
            "vendor": request.vendor,
        }
        if set(request.evidence) != set(expected_values):
            raise PactViolation(
                "LINEAGE_INCOMPLETE",
                "every security-relevant payment argument needs exactly one evidence path",
            )
        for name, expected in expected_values.items():
            verified = evaluate(
                request.evidence[name],
                public_keys=self.public_keys,
                expected_audience=request.audience,
            )
            if not values_equal(verified.value, expected):
                raise PactViolation(
                    "LINEAGE_VALUE_MISMATCH", f"evidence for {name} binds another value"
                )
            if verified.tier < required_tier:
                raise PactViolation(
                    "INSUFFICIENT_INTEGRITY",
                    f"accepted integrity for {name} is below policy",
                )

    def authorize_and_execute(
        self, chain: Sequence[SignedGrant], request: PaymentRequest
    ) -> AuthorizationResult:
        try:
            now = int(time())
            # Held by the receiver in every arm: epoch handling is not the
            # contested axis, so no arm may be handicapped by it.
            if request.epoch != self.current_epoch:
                raise PactViolation(
                    "EPOCH_MISMATCH",
                    "request epoch is not the receiver's current epoch",
                )
            # The same structural refusal as the PEP, so no arm is handicapped by it.
            require_canonical_request(request)
            capability = verify_grant_chain(
                chain,
                trusted_roots=self.trusted_roots,
                public_keys=self.public_keys,
                now=now,
                expected_epoch=self.current_epoch,
            )
            if chain[-1].grant.subject_key_id != request.actor_key_id:
                raise PactViolation(
                    "ACTOR_NOT_HOLDER", "request actor is not the final grant subject"
                )
            self._verify_actor(request)
            if not capability.covers(
                action=request.action,
                resource=request.resource,
                audience=request.audience,
                bound_value=request.amount_minor,
                now=now,
            ):
                raise PactViolation(
                    "CAPABILITY_COVERAGE_FAILED",
                    "grant does not cover the concrete payment",
                )
            request.validate_target()
            self._verify_arguments(request, capability.required_integrity)
            applied, receipt_id = self.store.apply_once(
                root_grant_id=chain[0].grant.grant_id,
                request=request,
                action_digest=request.action_digest,
            )
            if applied:
                return AuthorizationResult(
                    allowed=True,
                    effect_applied=True,
                    code="AUTHORIZED",
                    reason=f"{self.arm.value} checks passed and the effect was consumed",
                    receipt_id=receipt_id,
                )
            return AuthorizationResult(
                allowed=True,
                effect_applied=False,
                code="REPLAY_RETURNED",
                reason="authorization was already consumed; returning the original receipt",
                receipt_id=receipt_id,
            )
        except PactViolation as violation:
            return AuthorizationResult(
                allowed=False,
                effect_applied=None if violation.code == "STORE_OUTCOME_UNKNOWN" else False,
                code=violation.code,
                reason=violation.message,
            )
