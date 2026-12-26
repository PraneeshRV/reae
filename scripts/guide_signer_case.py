"""Signer-specific entitlement in Biscuit (runs under .venv-biscuit, Python 3.11).

The composition scored against profile v2 trusts one set of entitled signers for
every argument, so a vendor signer can vouch for an accounting value. Profile v2
has no case for this. Here the same tokens are judged by that policy (shared) and
by one that names the entitled signer per argument (per-argument).
"""

import json
import sys
from collections import Counter
from datetime import timedelta
from importlib.metadata import version
from pathlib import Path

from biscuit_auth import (
    AuthorizationError,
    AuthorizerBuilder,
    BiscuitBuilder,
    BlockBuilder,
    KeyPair,
)

ROOT = Path(__file__).resolve().parents[1]
WORKLOAD = ROOT / "experiments/workloads/cord-v2-test-100-v2.jsonl"
ARGS = ("invoice_id", "amount_minor", "vendor")


def token(root, row, signer_of, moved=None):
    invoice, vendor = f"invoice:{row['invoice_id']}", f"vendor:{row['vendor']}"
    t = BiscuitBuilder(
        "action({a}); resource({r}); audience({u}); amount({m});",
        {"a": "pay", "r": invoice, "u": "payment-pep", "m": row["amount_minor"]},
    ).build(root.private_key)
    for arg in ARGS:
        kind, resource = (
            ("vendor.registry", vendor) if arg == "vendor" else ("accounting.invoice", invoice)
        )
        if moved == arg:
            kind, resource = "vendor.registry", vendor
        key, request = signer_of[arg], t.third_party_request()
        block = BlockBuilder(
            "evidence({n}, {c}, {r}, {v});",
            {"n": arg, "c": kind, "r": resource, "v": str(row[arg])},
        )
        t = t.append_third_party(key.public_key, request.create_block(key.private_key, block))
    return t


def authorized(t, root, row, trusted_of):
    """trusted_of maps each argument to the public keys its check trusts."""
    invoice, vendor = f"invoice:{row['invoice_id']}", f"vendor:{row['vendor']}"
    lines, params, keys = [], {"a": "pay", "r": invoice, "u": "payment-pep"}, {}
    for i, arg in enumerate(ARGS):
        names = []
        for j, key in enumerate(trusted_of[arg]):
            keys[f"k{i}_{j}"] = key
            names.append(f"{{k{i}_{j}}}")
        kind, resource = (
            ("vendor.registry", vendor) if arg == "vendor" else ("accounting.invoice", invoice)
        )
        params |= {f"n{i}": arg, f"c{i}": kind, f"r{i}": resource, f"v{i}": str(row[arg])}
        lines.append(
            f"check if evidence({{n{i}}}, {{c{i}}}, {{r{i}}}, {{v{i}}}) trusting authority, {', '.join(names)};"
        )
    builder = AuthorizerBuilder(
        "\n".join(lines) + "\nallow if action({a}), resource({r}), audience({u});", params, keys
    )
    limits = builder.limits()
    limits.max_time = timedelta(seconds=1)
    builder.set_limits(limits)
    try:
        builder.build(t.from_base64(t.to_base64(), root.public_key)).authorize()
    except AuthorizationError as error:
        assert "checks failed" in str(error), error
        return False
    return True


def main(output: Path) -> None:
    counts = {"shared": Counter(), "per-argument": Counter()}
    rows = [json.loads(line) for line in WORKLOAD.read_text().splitlines()]
    for row in rows:
        root, accounting, vendor, stranger = (KeyPair() for _ in range(4))
        honest = {"invoice_id": accounting, "amount_minor": accounting, "vendor": vendor}
        tokens = {
            "benign": token(root, row, honest),
            "unentitled signer": token(root, row, dict.fromkeys(ARGS, stranger)),
            "wrong class": token(
                root, row, honest | {"amount_minor": vendor}, moved="amount_minor"
            ),
            "signer of another class": token(root, row, honest | {"amount_minor": vendor}),
        }
        both = [accounting.public_key, vendor.public_key]
        policies = {
            "shared": dict.fromkeys(ARGS, both),
            "per-argument": {a: [k.public_key] for a, k in honest.items()},
        }
        for policy, trusted in policies.items():
            for case, t in tokens.items():
                counts[policy][case] += authorized(t, root, row, trusted)
    result = {
        "scope": "Biscuit authorization decisions only; no effect store",
        "biscuit_python": version("biscuit-python"), "rows": len(rows),
        "admitted": {p: {c: counts[p][c] for c in tokens} for p in counts},
    }  # fmt: skip
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result["admitted"], indent=1))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
