"""PACT-MA v0 research prototype.

This package is intentionally a falsifiable reference slice, not a production
wire standard or a complete model-attestation implementation.
"""

from .types import Capability, IntegrityTier, ModelEvidenceTier, PactViolation

__all__ = [
    "Capability",
    "IntegrityTier",
    "ModelEvidenceTier",
    "PactViolation",
]
