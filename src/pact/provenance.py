"""Receiver-owned provenance requirements for security arguments.

The enforcement point must know, for each security-relevant argument of a
request, which data class and which resource the evidence has to come from.
That knowledge belongs to the receiver, not to the request: a requester that
could declare its own requirement would be supplying both sides of the
comparison, which is the same defect the receiver-held epoch fixed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from .types import IntegrityTier


@dataclass(frozen=True)
class ArgumentRequirement:
    data_class: str
    resource: str

    def __post_init__(self) -> None:
        for name, value in (
            ("data_class", self.data_class),
            ("resource", self.resource),
        ):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")

    @property
    def scope(self) -> tuple[str, str]:
        return (self.data_class, self.resource)


@dataclass(frozen=True)
class VerifiedEvidence:
    value: Any
    tier: IntegrityTier
    scopes: frozenset[tuple[str, str]]


class ProvenancePolicy(Protocol):
    def requirements_for(self, request: Any) -> Mapping[str, ArgumentRequirement]: ...
