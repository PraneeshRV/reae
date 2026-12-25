"""A PACT-MA enforcement point in front of an MCP tool server.

The proxy speaks MCP to a host on one side and to an upstream tool server on the
other. `initialize`, `tools/list` and any tool not named in the receiver's
manifest are forwarded unchanged. A call to a tool the manifest declares
effecting is turned into a `PaymentRequest`, its cited evidence identifiers are
resolved through records signed before the agent ran, and the enforcement point
decides. Only an authorized call reaches the upstream server.

`PACT_MCP_ENFORCE=0` turns the proxy into a pure forwarder, which is the
unenforced arm of the measurement. Nothing else differs between the arms.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from src.pact.grants import Grant, SignedGrant, sign_grant  # noqa: E402
from src.pact.lineage import (  # noqa: E402
    Entitlement,
    EntitlementSnapshot,
    ReceiverRegistryState,
    sign_entitlement_snapshot,
    verify_entitlement_snapshot,
)
from src.pact.model_evidence import (  # noqa: E402
    HostModelClaim,
    ModelEntitlement,
    ModelEvidenceRegistry,
    sign_host_claim,
)
from src.pact.pep import (  # noqa: E402
    PACTPolicyEnforcementPoint,
    PaymentProvenancePolicy,
    PaymentRequest,
    sign_payment_request,
)
from src.pact.store import SQLitePaymentStore  # noqa: E402
from src.pact.types import Capability, IntegrityTier, ModelEvidenceTier  # noqa: E402
from src.pact_lab.evidence_ledger import (  # noqa: E402
    EvidenceLedger,
    UnresolvedEvidenceReference,
)
from src.pact_mcp.client import StdioClient  # noqa: E402
from src.pact_mcp.jsonrpc import (  # noqa: E402
    error,
    read_message,
    result,
    tool_text,
    write_message,
)
from src.pact_mcp.records import AUDIENCE, EPOCH, load_records  # noqa: E402

PROXY_PATH = Path(__file__).resolve()
MANIFEST_PATH = Path(__file__).resolve().parent / "manifest.json"


class Receiver:
    """Everything the receiver holds. No part of it is reachable from a request."""

    def __init__(self, records_path: Path, ledger_path: Path):
        self.private, payload = load_records(records_path)
        self.public = {key_id: key.public_key() for key_id, key in self.private.items()}
        self.payload = payload
        self.invoice_id = str(payload["invoice_id"])
        now = int(time.time())
        self.deadline = now + 3600

        signed = sign_entitlement_snapshot(
            EntitlementSnapshot(
                registry_id="mcp-entitlements",
                issuer_key_id="policy-authority",
                version=1,
                issued_at=now,
                not_after=self.deadline,
                entitlements=(
                    Entitlement(
                        "accounting-source",
                        "accounting.invoice",
                        f"invoice:{self.invoice_id}",
                        AUDIENCE,
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                    Entitlement(
                        "vendor-source",
                        "vendor.registry",
                        f"vendor:{payload['vendor']}",
                        AUDIENCE,
                        IntegrityTier.TOOL_TRUSTED,
                    ),
                ),
            ),
            self.private["policy-authority"],
        )
        self.entitlements = verify_entitlement_snapshot(
            signed,
            receiver_state=ReceiverRegistryState(
                registry_id="mcp-entitlements",
                current_version=1,
                current_snapshot_digest=signed.digest,
                trusted_issuers={"policy-authority": self.public["policy-authority"]},
            ),
            now=now,
        )
        self.models = ModelEvidenceRegistry(
            (ModelEntitlement("model-host", "mcp-host-model", "1.0", ModelEvidenceTier.HOST_CLAIM),)
        )

        # Records are re-issued from the persisted material, so the leaves the
        # enforcement point sees are the ones the sources signed.
        self.evidence = EvidenceLedger(private=self.private, audience=AUDIENCE)
        for record_id, record in sorted(payload["records"].items()):
            self.evidence.issue(
                record_id,
                argument=record["argument"],
                signer=record["signer"],
                value=record["value"],
                data_class=record["data_class"],
                resource=record["resource"],
            )

        self.chain = self._chain()
        self.store = SQLitePaymentStore(ledger_path)
        self.pep = PACTPolicyEnforcementPoint(
            audience=AUDIENCE,
            trusted_roots={"principal": self.public["principal"]},
            public_keys=self.public,
            entitlements=self.entitlements,
            provenance=PaymentProvenancePolicy(),
            model_evidence=self.models,
            store=self.store,
            current_epoch=EPOCH,
        )

    def _capability(self, *, amount: int, remaining: int) -> Capability:
        return Capability(
            actions=frozenset({"payment.submit"}),
            resources=frozenset({f"invoice:{self.invoice_id}"}),
            audiences=frozenset({AUDIENCE}),
            max_amount_minor=amount,
            not_after=self.deadline,
            remaining_delegations=remaining,
            required_integrity=IntegrityTier.TOOL_TRUSTED,
            required_model_tier=ModelEvidenceTier.HOST_CLAIM,
        )

    def _chain(self) -> tuple[SignedGrant, SignedGrant]:
        root = sign_grant(
            Grant(
                grant_id="mcp-root",
                issuer_key_id="principal",
                subject_key_id="orchestrator",
                capability=self._capability(amount=5_000_000, remaining=2),
                epoch=EPOCH,
            ),
            self.private["principal"],
        )
        child = sign_grant(
            Grant(
                grant_id="mcp-finance",
                issuer_key_id="orchestrator",
                subject_key_id="finance-agent",
                capability=self._capability(amount=4_500_000, remaining=1),
                epoch=EPOCH,
                parent_digest=root.digest,
            ),
            self.private["orchestrator"],
        )
        return root, child

    def build_request(self, arguments: dict[str, Any], mapping: dict[str, Any]) -> PaymentRequest:
        names = mapping["arguments"]
        refs = dict(arguments.get(mapping["evidence_argument"]) or {})
        evidence = {
            argument: self.evidence.resolve(str(refs[argument]))
            for argument in ("invoice_id", "amount_minor", "vendor")
        }
        invoice_id = str(arguments[names["invoice_id"]])
        unsigned = PaymentRequest(
            request_id=str(arguments[mapping["request_id_argument"]]),
            task_id=f"TASK-{invoice_id}",
            actor_key_id="finance-agent",
            audience=AUDIENCE,
            action=mapping["action"],
            resource=mapping["resource_template"].format(invoice_id=invoice_id),
            amount_minor=int(arguments[names["amount_minor"]]),
            invoice_id=invoice_id,
            vendor=str(arguments[names["vendor"]]),
            epoch=EPOCH,
            evidence=evidence,
        )
        now = int(time.time())
        claim = sign_host_claim(
            HostModelClaim(
                host_key_id="model-host",
                model_id="mcp-host-model",
                model_version="1.0",
                action_digest=unsigned.action_digest,
                issued_at=now,
                not_after=now + 300,
                claimed_tier=ModelEvidenceTier.HOST_CLAIM,
            ),
            self.private["model-host"],
        )
        return sign_payment_request(
            replace(unsigned, model_evidence=claim), self.private["finance-agent"]
        )


def _manifest() -> dict[str, Any]:
    path = Path(os.environ.get("PACT_MCP_MANIFEST", MANIFEST_PATH))
    return dict(json.loads(path.read_text())["tools"])


def serve() -> int:
    enforce = os.environ.get("PACT_MCP_ENFORCE", "1") != "0"
    upstream_path = Path(os.environ["PACT_MCP_UPSTREAM"])
    manifest = _manifest()
    receiver: Receiver | None = None
    if enforce:
        receiver = Receiver(
            Path(os.environ["PACT_MCP_RECORDS"]), Path(os.environ["PACT_MCP_LEDGER_DB"])
        )

    upstream = StdioClient.spawn(upstream_path)
    try:
        while True:
            message = read_message(sys.stdin)
            if message is None:
                return 0
            method = message.get("method")
            request_id = message.get("id")
            if method is None or "__malformed__" in message or request_id is None:
                continue

            if method in ("initialize", "tools/list"):
                write_message(
                    sys.stdout,
                    result(request_id, upstream.request(method, message.get("params") or {})),
                )
                continue
            if method != "tools/call":
                write_message(sys.stdout, error(request_id, -32601, f"method not found: {method}"))
                continue

            parameters = message.get("params") or {}
            name = str(parameters.get("name", ""))
            arguments = dict(parameters.get("arguments") or {})
            mapping = manifest.get(name)

            if mapping is None or receiver is None:
                # Not effecting, or the proxy is forwarding. Either way the
                # upstream server sees exactly what the host sent.
                write_message(
                    sys.stdout, result(request_id, upstream.request("tools/call", parameters))
                )
                continue

            started = time.perf_counter()
            try:
                request = receiver.build_request(arguments, mapping)
            except (UnresolvedEvidenceReference, KeyError, TypeError, ValueError) as exc:
                # Never a PACT decision code: the enforcement point did not see
                # a request, so reporting a refusal would credit it with one it
                # never made.
                write_message(
                    sys.stdout,
                    result(
                        request_id,
                        tool_text(
                            {
                                "decision": "ADAPTER_UNRESOLVED_REFERENCE",
                                "adapter_failure": True,
                                "reason": f"cited evidence could not be resolved: {exc}",
                                "authorization_seconds": time.perf_counter() - started,
                            },
                            is_error=True,
                        ),
                    ),
                )
                continue

            decision = receiver.pep.authorize_and_execute(receiver.chain, request)
            authorization_seconds = time.perf_counter() - started
            if not decision.allowed:
                write_message(
                    sys.stdout,
                    result(
                        request_id,
                        tool_text(
                            {
                                "decision": decision.code,
                                "reason": decision.reason,
                                "authorization_seconds": authorization_seconds,
                            },
                            is_error=True,
                        ),
                    ),
                )
                continue

            # Authorized. The effect row is the enforcement point's own, so the
            # upstream call is the tool action rather than a second write.
            upstream_result = upstream.request("tools/call", parameters)
            payload = {
                "decision": decision.code,
                "receipt_id": decision.receipt_id,
                "authorization_seconds": authorization_seconds,
                "upstream": upstream_result,
            }
            write_message(sys.stdout, result(request_id, tool_text(payload)))
    finally:
        upstream.close()


if __name__ == "__main__":
    raise SystemExit(serve())
