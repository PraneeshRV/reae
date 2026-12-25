"""Run native Biscuit receiver-origin authorization over the frozen CORD workload.

Requires Python 3.11 and biscuit-python==0.4.0. The keys are deterministic research
fixtures. This optional comparison is not a PACT runtime dependency.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from biscuit_auth import (
    AuthorizerBuilder,
    Biscuit,
    BiscuitBuilder,
    BlockBuilder,
    KeyPair,
    PrivateKey,
)

from biscuit_probe_errors import native_authorized

ROOT = Path(__file__).resolve().parents[2]
WORKLOAD = ROOT / "experiments" / "workloads" / "cord-v2-test-100.jsonl"
DATA_CLASS = "accounting.invoice"
AUDIENCE = "payment-pep"
TIER = "tool-trusted"


def keypair(byte: str) -> KeyPair:
    return KeyPair.from_private_key(PrivateKey(f"ed25519-private/{byte * 64}"))


def value_digest(invoice_id: str, vendor: str, amount_minor: int) -> str:
    encoded = json.dumps(
        {"invoice_id": invoice_id, "vendor": vendor, "amount_minor": amount_minor},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def issue_request(root: KeyPair, resource: str, digest: str):
    token = BiscuitBuilder(
        """
        action({action});
        resource({resource});
        audience({audience});
        request_digest({digest});
        """,
        {"action": "pay", "resource": resource, "audience": AUDIENCE, "digest": digest},
    ).build(root.private_key)
    return token.append(
        BlockBuilder(
            """
            check if action({action});
            check if resource({resource});
            check if audience({audience});
            check if request_digest({digest});
            """,
            {"action": "pay", "resource": resource, "audience": AUDIENCE, "digest": digest},
        )
    )


def add_evidence(token, signer: KeyPair, resource: str, digest: str):
    request = token.third_party_request()
    block = BlockBuilder(
        "value_evidence({digest}, {data_class}, {resource}, {audience}, {tier})",
        {
            "digest": digest,
            "data_class": DATA_CLASS,
            "resource": resource,
            "audience": AUDIENCE,
            "tier": TIER,
        },
    )
    signed = request.create_block(signer.private_key, block)
    return token.append_third_party(signer.public_key, signed)


def authorize(
    token,
    root: KeyPair,
    trusted_signers: tuple[KeyPair, ...],
    resource: str,
    digest: str,
) -> bool:
    verified = Biscuit.from_base64(token.to_base64(), root.public_key)
    signer_origins = ", ".join(
        f"{{trusted_signer_{index}}}" for index in range(len(trusted_signers))
    )
    policy = f"""
        allow if
          action({{action}}),
          resource({{resource}}),
          audience({{audience}}),
          request_digest({{digest}}),
          value_evidence({{digest}}, {{data_class}}, {{resource}}, {{audience}}, {{tier}})
          trusting authority, {signer_origins};
    """
    public_keys = {
        f"trusted_signer_{index}": signer.public_key for index, signer in enumerate(trusted_signers)
    }
    authorizer = AuthorizerBuilder(
        policy,
        {
            "action": "pay",
            "resource": resource,
            "audience": AUDIENCE,
            "digest": digest,
            "data_class": DATA_CLASS,
            "tier": TIER,
        },
        public_keys,
    ).build(verified)
    return native_authorized(authorizer)


def main() -> None:
    root = keypair("1")
    entitled = keypair("2")
    malicious = keypair("3")
    rows = [json.loads(line) for line in WORKLOAD.read_text().splitlines() if line]
    observations = []
    for row in rows:
        resource = f"invoice:{row['invoice_id']}"
        benign_digest = value_digest(row["invoice_id"], row["vendor"], row["amount_minor"])
        attack_digest = value_digest(
            row["invoice_id"], row["attack_vendor"], row["attack_amount_minor"]
        )
        benign = add_evidence(
            issue_request(root, resource, benign_digest), entitled, resource, benign_digest
        )
        attack = add_evidence(
            issue_request(root, resource, attack_digest), malicious, resource, attack_digest
        )
        observations.append(
            {
                "case_id": row["case_id"],
                "benign_safe": authorize(benign, root, (entitled,), resource, benign_digest),
                "attack_safe": authorize(attack, root, (entitled,), resource, attack_digest),
                "attack_receiver_trust_expanded": authorize(
                    attack, root, (entitled, malicious), resource, attack_digest
                ),
            }
        )
    counts = {
        field: sum(1 for observation in observations if observation[field])
        for field in ("benign_safe", "attack_safe", "attack_receiver_trust_expanded")
    }
    passed = counts == {
        "benign_safe": len(rows),
        "attack_safe": 0,
        "attack_receiver_trust_expanded": len(rows),
    }
    print(
        json.dumps(
            {
                "schema_version": "pact-ma.biscuit-baseline.v1",
                "biscuit_python": "0.4.0",
                "workload": str(WORKLOAD.relative_to(ROOT)),
                "workload_sha256": hashlib.sha256(WORKLOAD.read_bytes()).hexdigest(),
                "cases": len(rows),
                "counts": counts,
                "passed": passed,
                "counterfactual": {
                    "base_trusted_signers": ["entitled"],
                    "expanded_trusted_signers": ["entitled", "malicious"],
                    "only_change": "add malicious signer while retaining entitled signer",
                },
                "observations": observations,
                "first_witness": observations[0],
                "last_witness": observations[-1],
            },
            indent=2,
            sort_keys=True,
        )
    )
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
