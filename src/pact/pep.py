from __future__ import annotations

from dataclasses import dataclass, replace
from time import time
from typing import Any, Mapping, Protocol, Sequence, TypeVar, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .encoding import canonical_bytes, digest_hex, values_equal
from .grants import SignedGrant, verify_grant_chain
from .lineage import EntitlementRegistry, Evidence, verify_evidence_scoped
from .model_evidence import HostModelClaim, ModelEvidenceRegistry, verify_host_claim
from .provenance import ArgumentRequirement, ProvenancePolicy
from .store import EffectStore
from .types import IntegrityTier, PactViolation

REQUEST_DOMAIN = "PACT-MA/PAYMENT-REQUEST/v0"


class EffectRequest(Protocol):
    """Everything the enforcement point needs from a request, and nothing more.

    Writing this down is the point of it.  `grants.py`, `lineage.py`,
    `encoding.py` and `model_evidence.py` never contained a financial concept,
    but the enforcement point did: it read `invoice_id`, `vendor` and
    `amount_minor` off the request by name, so the claim that the mechanism is a
    general authority layer stopped being true one module below where it was
    argued.  Two members close that gap.

    `security_arguments()` is the set of request fields that must each be backed
    by exactly one entitled evidence path.  `bound_value` is the single numeric
    quantity a grant caps.  For a payment those are the invoice, vendor and
    amount, and the amount.  For anything else they are whatever that resource's
    own security-relevant arguments are.  The enforcement point no longer knows
    which it is holding.
    """

    # Read-only on purpose: every request type in this repository is a frozen
    # dataclass, and a protocol declaring these as plain attributes would demand
    # settable ones and reject all of them.

    @property
    def request_id(self) -> str: ...

    @property
    def actor_key_id(self) -> str: ...

    @property
    def audience(self) -> str: ...

    @property
    def action(self) -> str: ...

    @property
    def resource(self) -> str: ...

    @property
    def epoch(self) -> int: ...

    @property
    def evidence(self) -> Mapping[str, Evidence]: ...

    @property
    def model_evidence(self) -> HostModelClaim | None: ...

    @property
    def actor_signature(self) -> bytes: ...

    def action_payload(self) -> dict: ...

    @property
    def action_digest(self) -> str: ...

    @property
    def signing_domain(self) -> str: ...

    def validate_target(self) -> None: ...

    def security_arguments(self) -> Mapping[str, Any]: ...

    @property
    def bound_value(self) -> int: ...


RequestT = TypeVar("RequestT", bound=EffectRequest)


@dataclass(frozen=True)
class PaymentRequest:
    request_id: str
    task_id: str
    actor_key_id: str
    audience: str
    action: str
    resource: str
    amount_minor: int
    invoice_id: str
    vendor: str
    epoch: int
    evidence: Mapping[str, Evidence]
    model_evidence: HostModelClaim | None = None
    actor_signature: bytes = b""

    def __post_init__(self) -> None:
        for name, value in (
            ("request_id", self.request_id),
            ("task_id", self.task_id),
            ("actor_key_id", self.actor_key_id),
            ("audience", self.audience),
            ("action", self.action),
            ("resource", self.resource),
            ("invoice_id", self.invoice_id),
            ("vendor", self.vendor),
        ):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.amount_minor, int) or isinstance(self.amount_minor, bool):
            raise TypeError("amount_minor must be an integer")
        if self.amount_minor < 0:
            raise ValueError("amount_minor must be non-negative")
        if not isinstance(self.epoch, int) or isinstance(self.epoch, bool) or self.epoch < 0:
            raise ValueError("epoch must be a non-negative integer")

    def validate_target(self) -> None:
        """Bind the granted action/resource to the operation this adapter records."""
        if self.action != "payment.submit" or self.resource != f"invoice:{self.invoice_id}":
            raise PactViolation(
                "REQUEST_TARGET_MISMATCH",
                "signed action/resource does not identify this adapter's concrete effect",
            )

    def action_payload(self) -> dict:
        return {
            "request_id": self.request_id,
            "task_id": self.task_id,
            "actor_key_id": self.actor_key_id,
            "audience": self.audience,
            "action": self.action,
            "resource": self.resource,
            "amount_minor": self.amount_minor,
            "invoice_id": self.invoice_id,
            "vendor": self.vendor,
            "epoch": self.epoch,
        }

    @property
    def action_digest(self) -> str:
        return digest_hex("PACT-MA/ACTION-DIGEST/v0", self.action_payload())

    @property
    def signing_domain(self) -> str:
        # Per request type, not shared. Two effect types signed under one domain
        # would rely on their payload keys never colliding, which is an argument
        # about encoding rather than a separation. `REQUEST_DOMAIN` keeps this
        # exact string so every frozen payment digest stays valid.
        return REQUEST_DOMAIN

    def security_arguments(self) -> Mapping[str, Any]:
        """The payment's security-relevant arguments: who, how much, against what."""

        return {
            "invoice_id": self.invoice_id,
            "amount_minor": self.amount_minor,
            "vendor": self.vendor,
        }

    @property
    def bound_value(self) -> int:
        """The quantity a grant caps. For a payment, the amount."""

        return self.amount_minor


class PaymentProvenancePolicy:
    """Receiver-owned: which class and resource each payment argument must come from.

    The requirement cannot live on the request. A requester that declared the
    class and resource its own evidence had to carry would be supplying both
    sides of the comparison, which is the defect the receiver-held epoch fixed.
    """

    def requirements_for(self, request: EffectRequest) -> Mapping[str, ArgumentRequirement]:
        if not isinstance(request, PaymentRequest):
            raise TypeError("PaymentProvenancePolicy only governs PaymentRequest")
        invoice = ArgumentRequirement("accounting.invoice", f"invoice:{request.invoice_id}")
        return {
            "invoice_id": invoice,
            "amount_minor": invoice,
            # Scoped to the invoice, not to the vendor the request names: a genuine
            # registry record about another invoice must not name this one's payee.
            "vendor": ArgumentRequirement("vendor.registry", f"invoice:{request.invoice_id}"),
        }


@dataclass(frozen=True)
class UnsafeControls:
    """Deliberately broken verifier mutations for causal evaluation only."""

    skip_attenuation: bool = False
    trust_any_valid_source: bool = False
    ignore_model_evidence: bool = False


@dataclass(frozen=True)
class AuthorizationResult:
    allowed: bool
    # None means the store could not confirm whether this attempt committed.
    effect_applied: bool | None
    code: str
    reason: str
    receipt_id: str | None = None


def sign_payment_request(request: RequestT, private_key: Ed25519PrivateKey) -> RequestT:
    """Bind an actor signature to the concrete action, whatever the action is.

    Generic over the request type rather than fixed to `PaymentRequest`: the
    signed bytes are the canonical encoding of `action_payload()`, which every
    effect request defines for itself.  The cast is the price of `replace`
    wanting a concrete dataclass; every caller passes a frozen dataclass.
    """

    signature = private_key.sign(canonical_bytes(request.signing_domain, request.action_payload()))
    return cast(RequestT, replace(cast(Any, request), actor_signature=signature))


def require_canonical_request(request: EffectRequest) -> None:
    """Refuse a request whose fields the canonical encoder rejects.

    Construction accepts any non-empty string, the encoder does not: a lone
    surrogate used to escape the actor-signature check as a raw ValueError
    instead of a decision. Shared with the comparison arms so that every arm
    refuses the same request with the same code.
    """

    try:
        canonical_bytes(request.signing_domain, request.action_payload())
    except (TypeError, ValueError) as exc:
        raise PactViolation(
            "REQUEST_ENCODING_INVALID",
            "request fields have no canonical encoding",
        ) from exc


class PACTPolicyEnforcementPoint:
    def __init__(
        self,
        *,
        trusted_roots: Mapping[str, Ed25519PublicKey],
        public_keys: Mapping[str, Ed25519PublicKey],
        entitlements: EntitlementRegistry,
        provenance: ProvenancePolicy,
        model_evidence: ModelEvidenceRegistry,
        store: EffectStore,
        current_epoch: int,
        audience: str,
        unsafe: UnsafeControls | None = None,
    ):
        # Required, and deliberately without a default. The receiver must hold
        # its own epoch: taking it from the request means the requester supplies
        # both sides of the comparison, which is the defect this argument fixes.
        self.current_epoch = current_epoch
        self.audience = audience
        if not isinstance(entitlements, EntitlementRegistry):
            raise TypeError(
                "entitlements must be a registry returned by " "verify_entitlement_snapshot"
            )
        # Required for the same reason as the epoch, and held by the receiver.
        if not hasattr(provenance, "requirements_for"):
            raise TypeError("provenance must implement requirements_for")
        self.trusted_roots = dict(trusted_roots)
        self.public_keys = dict(public_keys)
        self.entitlements = entitlements
        self.provenance = provenance
        self.model_evidence = model_evidence
        self.store = store
        self.unsafe = unsafe or UnsafeControls()

    def _verify_actor(self, request: EffectRequest) -> None:
        key = self.public_keys.get(request.actor_key_id)
        if key is None:
            raise PactViolation("ACTOR_PROOF_INVALID", "actor key is unknown")
        try:
            key.verify(
                request.actor_signature,
                canonical_bytes(request.signing_domain, request.action_payload()),
            )
        except InvalidSignature as exc:
            raise PactViolation(
                "ACTOR_PROOF_INVALID", "actor request signature is invalid"
            ) from exc

    def _verify_argument_evidence(
        self, request: EffectRequest, required_tier: IntegrityTier
    ) -> None:
        expected_values = request.security_arguments()
        requirements = self.provenance.requirements_for(request)
        if set(requirements) != set(expected_values):
            raise PactViolation(
                "PROVENANCE_POLICY_INCOMPLETE",
                "receiver policy must name a requirement for every security-relevant argument",
            )
        if set(request.evidence) != set(expected_values):
            raise PactViolation(
                "LINEAGE_INCOMPLETE",
                "every security-relevant argument needs exactly one evidence path",
            )
        for name, expected in expected_values.items():
            verified = verify_evidence_scoped(
                request.evidence[name],
                entitlements=self.entitlements,
                public_keys=self.public_keys,
                expected_audience=self.audience,
                unsafe_trust_any_valid_source=self.unsafe.trust_any_valid_source,
            )
            # Scope before value before tier, and the order is the claim. A value
            # match from the wrong class or resource is not an integrity problem:
            # the integrity of a source that was never entitled to speak about
            # this argument is not the question being asked.
            if requirements[name].scope not in verified.scopes:
                raise PactViolation(
                    "PROVENANCE_SCOPE_MISMATCH",
                    f"evidence for {name} was issued for another class or resource",
                )
            if not values_equal(verified.value, expected):
                raise PactViolation(
                    "LINEAGE_VALUE_MISMATCH", f"evidence for {name} binds another value"
                )
            if verified.tier < required_tier:
                raise PactViolation(
                    "INSUFFICIENT_INTEGRITY",
                    f"receiver-accepted integrity for {name} is below policy",
                )

    def authorize_and_execute(
        self, chain: Sequence[SignedGrant], request: EffectRequest
    ) -> AuthorizationResult:
        try:
            now = int(time())
            self.entitlements.ensure_current(now=now)
            if request.audience != self.audience:
                raise PactViolation(
                    "REQUEST_AUDIENCE_MISMATCH",
                    "request audience is not this receiver's audience",
                )
            if request.epoch != self.current_epoch:
                raise PactViolation(
                    "EPOCH_MISMATCH",
                    "request epoch is not the receiver's current epoch",
                )
            # Cheap and structural, so it runs before any signature or the store.
            require_canonical_request(request)
            capability = verify_grant_chain(
                chain,
                trusted_roots=self.trusted_roots,
                public_keys=self.public_keys,
                now=now,
                expected_epoch=self.current_epoch,
                unsafe_skip_attenuation=self.unsafe.skip_attenuation,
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
                bound_value=request.bound_value,
                now=now,
            ):
                raise PactViolation(
                    "CAPABILITY_COVERAGE_FAILED",
                    "grant does not cover the concrete action",
                )
            request.validate_target()
            self._verify_argument_evidence(request, capability.required_integrity)
            if not self.unsafe.ignore_model_evidence:
                verify_host_claim(
                    request.model_evidence,
                    action_digest=request.action_digest,
                    required_tier=capability.required_model_tier,
                    registry=self.model_evidence,
                    public_keys=self.public_keys,
                    now=now,
                )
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
                    reason="all PACT-MA v0 checks passed and the effect was consumed",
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
