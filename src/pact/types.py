from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class IntegrityTier(IntEnum):
    UNTRUSTED = 0
    TOOL_TRUSTED = 1
    PRINCIPAL = 2


class ModelEvidenceTier(IntEnum):
    NONE = 0
    HOST_CLAIM = 1
    EXECUTION_ENVIRONMENT = 2
    WEIGHT_PROVENANCE = 3


class PactViolation(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class Capability:
    actions: frozenset[str]
    resources: frozenset[str]
    audiences: frozenset[str]
    max_amount_minor: int
    not_after: int
    remaining_delegations: int
    required_integrity: IntegrityTier
    required_model_tier: ModelEvidenceTier

    def __post_init__(self) -> None:
        if not all(isinstance(item, str) and item for item in self.actions):
            raise TypeError("capability actions must be non-empty strings")
        if not all(isinstance(item, str) and item for item in self.resources):
            raise TypeError("capability resources must be non-empty strings")
        if not all(isinstance(item, str) and item for item in self.audiences):
            raise TypeError("capability audiences must be non-empty strings")
        if not self.actions or not self.resources or not self.audiences:
            raise ValueError("capability action, resource, and audience sets must be non-empty")
        for name, value in (
            ("max_amount_minor", self.max_amount_minor),
            ("not_after", self.not_after),
            ("remaining_delegations", self.remaining_delegations),
        ):
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{name} must be an integer")
        if self.max_amount_minor < 0:
            raise ValueError("max_amount_minor must be non-negative")
        if self.not_after < 0:
            raise ValueError("not_after must be non-negative")
        if self.remaining_delegations < 0:
            raise ValueError("remaining_delegations must be non-negative")
        if not isinstance(self.required_integrity, IntegrityTier):
            raise TypeError("required_integrity must be an IntegrityTier")
        if not isinstance(self.required_model_tier, ModelEvidenceTier):
            raise TypeError("required_model_tier must be a ModelEvidenceTier")

    def to_payload(self) -> dict[str, Any]:
        return {
            "actions": sorted(self.actions),
            "resources": sorted(self.resources),
            "audiences": sorted(self.audiences),
            "max_amount_minor": self.max_amount_minor,
            "not_after": self.not_after,
            "remaining_delegations": self.remaining_delegations,
            "required_integrity": int(self.required_integrity),
            "required_model_tier": int(self.required_model_tier),
        }

    def is_subset_of(self, parent: "Capability", *, delegated: bool = True) -> bool:
        depth_ok = self.remaining_delegations <= parent.remaining_delegations
        if delegated:
            depth_ok = (
                parent.remaining_delegations > 0
                and self.remaining_delegations <= parent.remaining_delegations - 1
            )
        return all(
            (
                self.actions <= parent.actions,
                self.resources <= parent.resources,
                self.audiences <= parent.audiences,
                self.max_amount_minor <= parent.max_amount_minor,
                self.not_after <= parent.not_after,
                depth_ok,
                self.required_integrity >= parent.required_integrity,
                self.required_model_tier >= parent.required_model_tier,
            )
        )

    def covers(
        self,
        *,
        action: str,
        resource: str,
        audience: str,
        bound_value: int,
        now: int,
    ) -> bool:
        """Does this capability admit the concrete request?

        `bound_value` is whatever quantity the resource caps: a payment amount,
        an audience size, a row count. The stored field is still called
        `max_amount_minor` because it is inside `to_payload()`, and renaming it
        would invalidate every grant digest ever signed. That is the one
        financial name left in otherwise resource-neutral machinery, and
        `test_the_enforcement_point_holds_no_financial_concept` pins it as a
        known residue rather than letting it pass unnoticed.
        """

        return all(
            (
                action in self.actions,
                resource in self.resources,
                audience in self.audiences,
                bound_value <= self.max_amount_minor,
                now <= self.not_after,
            )
        )
