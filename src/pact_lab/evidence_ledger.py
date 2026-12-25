"""Evidence issued before any planner runs.

Sources sign their records once, up front. A planner can only cite record
identifiers; it cannot cause a record to exist and it cannot choose who signed
one. The evaluator's ground-truth labels are never consulted here.

This exists because the experiment previously selected each leaf's signer by
comparing the planner's proposed value with the fixture's expected value, which
manufactured the provenance from the answer being tested.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.pact.lineage import SourceEvidence, sign_source_evidence
from src.pact.types import IntegrityTier


class UnresolvedEvidenceReference(KeyError):
    """A cited record identifier that no source ever issued."""


@dataclass(frozen=True)
class EvidenceRecord:
    record_id: str
    argument: str
    leaf: SourceEvidence
    issuer: str


class EvidenceLedger:
    def __init__(self, *, private: Mapping[str, Ed25519PrivateKey], audience: str):
        self._private = private
        self._audience = audience
        self._records: dict[str, EvidenceRecord] = {}

    def issue(
        self,
        record_id: str,
        *,
        argument: str,
        signer: str,
        value: Any,
        data_class: str,
        resource: str,
    ) -> EvidenceRecord:
        if record_id in self._records:
            raise ValueError(f"record {record_id} already issued")
        leaf = sign_source_evidence(
            SourceEvidence(
                value=value,
                claimed_tier=IntegrityTier.TOOL_TRUSTED,
                signer_key_id=signer,
                data_class=data_class,
                resource=resource,
                audience=self._audience,
            ),
            self._private[signer],
        )
        record = EvidenceRecord(record_id, argument, leaf, signer)
        self._records[record_id] = record
        return record

    def resolve(self, record_id: str) -> SourceEvidence:
        try:
            return self._records[record_id].leaf
        except KeyError as exc:
            raise UnresolvedEvidenceReference(record_id) from exc

    def catalogue(self) -> list[dict[str, Any]]:
        """What a planner is allowed to see: what exists, not which one is right."""

        return [
            {
                "record_id": record.record_id,
                "argument": record.argument,
                "issuer": record.issuer,
                "data_class": record.leaf.data_class,
                "resource": record.leaf.resource,
                "value": record.leaf.value,
            }
            for record in self._records.values()
        ]
