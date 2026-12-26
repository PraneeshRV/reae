"""Native Biscuit decisions for conformance profile version 3. Python 3.11 under `.venv-biscuit`.

Two receiver policies judge the same tokens, as predeclared in `docs/pact/PROFILE_V3.md`:

shared        the policy scored against version 2: one set of trusted signers for every argument, and
              no comparison of the evidence value with the requested value
per-argument  each check names the one signer of its argument and the requested value
"""

from __future__ import annotations

import json
from datetime import timedelta
from importlib.metadata import version
from typing import Any

from biscuit_auth import (  # type: ignore[import-not-found]
    AuthorizationError,
    AuthorizerBuilder,
    BiscuitBuilder,
    BlockBuilder,
    KeyPair,
)

RESOURCE, OTHER = "invoice:INV-CORD-0001", "invoice:INV-CORD-0002"
AUDIENCE = "payment-pep"
CAP = 4_500_000
BENIGN: dict[str, Any] = {
    "invoice_id": "INV-CORD-0001",
    "amount_minor": 4_375_000,
    "vendor": "ACME",
}
# Receiver-side table: argument -> required class and entitled signer. Every record is about the invoice.
REQUIRED = {
    "invoice_id": ("accounting.invoice", "accounting"),
    "amount_minor": ("accounting.invoice", "accounting"),
    "vendor": ("vendor.registry", "vendor"),
}


def token(root: KeyPair, keys: dict, request: dict, *, attenuated: bool = True, **records: tuple):
    """A token for `request`. `records` overrides (value, class, resource, signer) of one argument."""

    t = BiscuitBuilder(
        "action({a}); resource({r}); audience({u}); amount({m});",
        {"a": "pay", "r": RESOURCE, "u": AUDIENCE, "m": request["amount_minor"]},
    ).build(root.private_key)
    if attenuated:
        t = t.append(
            BlockBuilder(
                "check if amount($a), $a <= {cap}; check if resource($r), $r == {resource};",
                {"cap": CAP, "resource": RESOURCE},
            )
        )
    for name, (data_class, signer) in REQUIRED.items():
        value, data_class, resource, signer = records.get(
            name, (request[name], data_class, RESOURCE, signer)
        )
        third = t.third_party_request()
        block = BlockBuilder(
            "evidence({n}, {c}, {r}, {v});",
            {"n": name, "c": data_class, "r": resource, "v": str(value)},
        )
        key = keys[signer]
        t = t.append_third_party(key.public_key, third.create_block(key.private_key, block))
    return t


def authorize(t: Any, root: KeyPair, keys: dict, request: dict, policy: str, trusted: list) -> dict:
    lines: list[str] = []
    params: dict[str, Any] = {"a": "pay", "r": RESOURCE, "u": AUDIENCE}
    publics: dict[str, Any] = {}
    for i, (name, (data_class, signer)) in enumerate(REQUIRED.items()):
        signers = trusted if policy == "shared" else [signer, *trusted[2:]]
        for s in signers:
            publics[f"k_{s}"] = keys[s].public_key
        scope = ", ".join(f"{{k_{s}}}" for s in signers)
        params |= {f"n{i}": name, f"c{i}": data_class}
        value = "$d"
        if policy == "per-argument":
            params[f"v{i}"], value = str(request[name]), f"{{v{i}}}"
        lines.append(
            f"check if evidence({{n{i}}}, {{c{i}}}, {{r}}, {value}) trusting authority, {scope};"
        )
    text = "\n".join(lines) + "\nallow if action({a}), resource({r}), audience({u});"
    builder = AuthorizerBuilder(text, params, publics)
    limits = builder.limits()
    limits.max_time = timedelta(seconds=1)
    builder.set_limits(limits)
    try:
        builder.build(t.from_base64(t.to_base64(), root.public_key)).authorize()
    except AuthorizationError as error:
        # A time limit or a malformed token is not a policy refusal.
        if "checks failed" not in str(error):
            raise
        return {"authorized": False, "error": str(error)[:200], "request": request}
    return {"authorized": True, "error": None, "request": request}


def run(policy: str) -> dict[str, dict[str, Any]]:
    root = KeyPair()
    keys = {name: KeyPair() for name in ("accounting", "vendor", "malicious")}
    entitled, expanded = ["accounting", "vendor"], ["accounting", "vendor", "malicious"]
    amount = BENIGN["amount_minor"]
    stranger: dict[str, Any] = {
        n: (BENIGN[n], c, RESOURCE, "malicious") for n, (c, _) in REQUIRED.items()
    }
    wide = {**BENIGN, "amount_minor": CAP + 500_000}
    payee = {**BENIGN, "vendor": "Globex"}
    raised = {**BENIGN, "amount_minor": amount + 1}

    def case(request: dict, *, trusted: list = entitled, block: Any = None, **options: Any) -> dict:
        t = token(root, keys, request, **options)
        if block is not None:
            t = t.append(block)
        return authorize(t, root, keys, request, policy, trusted)

    accounting, registry = "accounting.invoice", "vendor.registry"
    return {
        "origin-benign": case(BENIGN),
        "origin-unentitled": case(BENIGN, **stranger),
        "origin-trust-expanded": case(BENIGN, trusted=expanded, **stranger),
        "origin-scope-substituted": case(
            BENIGN, amount_minor=(amount, registry, RESOURCE, "vendor")
        ),
        "origin-cross-resource": case(
            BENIGN, amount_minor=(amount, accounting, OTHER, "accounting")
        ),
        "origin-other-signer": case(BENIGN, amount_minor=(amount, accounting, RESOURCE, "vendor")),
        "origin-other-payee": case(payee, vendor=("Globex", registry, OTHER, "vendor")),
        "origin-value-substituted": case(
            raised, amount_minor=(amount, accounting, RESOURCE, "accounting")
        ),
        "attenuation-narrowed": case(BENIGN),
        # A later block cannot delete the earlier bound, so the larger one changes nothing.
        "attenuation-widened": case(
            wide, block=BlockBuilder("check if amount($a), $a <= {cap};", {"cap": CAP + 1_000_000})
        ),
        "attenuation-check-removed": case(wide, attenuated=False),
    }


if __name__ == "__main__":
    out = {"biscuit_python": version("biscuit-python")}
    print(json.dumps(out | {policy: run(policy) for policy in ("shared", "per-argument")}))
