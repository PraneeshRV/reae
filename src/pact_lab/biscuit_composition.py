"""A complete native Biscuit composition, scored against profile v2.

Python 3.11 only: imported under `.venv-biscuit`, never by the PACT-MA runtime.

The authorizer policy here is the one predeclared in
`docs/pact/BISCUIT_COMPOSITION.md` before this file was run. O1 and A1 exercise
Biscuit's own mechanisms. E1 runs against the same `SQLitePaymentStore` the
PACT-MA composition uses, because Biscuit is a token format with no effect store,
and every E1 observation here is therefore a statement about that store rather
than about Biscuit.
"""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

# Python 3.11 under .venv-biscuit only; the PACT-MA runtime never imports this.
from biscuit_auth import (  # type: ignore[import-not-found]
    AuthorizerBuilder,
    BiscuitBuilder,
    BlockBuilder,
    KeyPair,
)

# This file is also executed directly by the native subprocess harness.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from research.evidence.biscuit_probe_errors import is_expected_refusal  # noqa: E402

RESOURCE = "invoice:INV-CORD-0001"
OTHER_RESOURCE = "invoice:INV-CORD-0002"
AUDIENCE = "payment-pep"
VENDOR = "vendor:ACME"
ACCOUNTING = "accounting.invoice"
VENDOR_REGISTRY = "vendor.registry"
AMOUNT = 4_375_000
CAP = 4_500_000

ARGUMENTS = ("invoice_id", "amount_minor", "vendor")
# The receiver-side table. No token can reach these.
REQUIRED = {
    "invoice_id": (ACCOUNTING, RESOURCE),
    "amount_minor": (ACCOUNTING, RESOURCE),
    "vendor": (VENDOR_REGISTRY, VENDOR),
}


# biscuit-python 0.4.0 stops Datalog evaluation after 1 ms of wall-clock time by default, so a
# loaded machine can abort a correct evaluation with "Reached Datalog execution limits". Only the
# time cap is raised; the fact and iteration caps keep their defaults, so the evaluated policy is
# unchanged.
DATALOG_MAX_TIME = timedelta(seconds=1)


def _authorizer_builder(policy: str, parameters: dict[str, Any], trusted: dict[str, Any]):
    builder = AuthorizerBuilder(policy, parameters, dict(trusted))
    limits = builder.limits()
    limits.max_time = DATALOG_MAX_TIME
    builder.set_limits(limits)
    return builder


def _root_token(root: KeyPair, *, amount: int = AMOUNT, attenuated: bool = True):
    token = BiscuitBuilder(
        """
        action({action});
        resource({resource});
        audience({audience});
        amount({amount});
        """,
        {
            "action": "pay",
            "resource": RESOURCE,
            "audience": AUDIENCE,
            "amount": amount,
        },
    ).build(root.private_key)
    if not attenuated:
        return token
    return token.append(
        BlockBuilder(
            """
            check if amount($a), $a <= {cap};
            check if resource($r), $r == {resource};
            """,
            {"cap": CAP, "resource": RESOURCE},
        )
    )


def _add_evidence(token, signer: KeyPair, *, argument: str, data_class: str, resource: str):
    """One source signs one record, in its own third-party block."""

    request = token.third_party_request()
    block = BlockBuilder(
        "evidence({argument}, {data_class}, {resource}, {digest});",
        {
            "argument": argument,
            "data_class": data_class,
            "resource": resource,
            "digest": f"sha256:{argument}",
        },
    )
    return token.append_third_party(
        signer.public_key, request.create_block(signer.private_key, block)
    )


def _authorize(token, root_public_key, trusted: dict[str, Any]) -> dict[str, Any]:
    verified = token.from_base64(token.to_base64(), root_public_key)
    scope = ", ".join(f"{{{name}}}" for name in trusted)
    checks = "\n".join(
        f"check if evidence({{arg_{name}}}, $c, $r, $d), required({{arg_{name}}}, $c, $r)"
        f" trusting authority, {scope};"
        for name in ARGUMENTS
    )
    required_facts = "\n".join(
        f"required({{arg_{name}}}, {{class_{name}}}, {{resource_{name}}});" for name in ARGUMENTS
    )
    policy = f"""
        {required_facts}
        {checks}
        allow if action({{action}}), resource({{resource}}), audience({{audience}});
    """
    parameters: dict[str, Any] = {
        "action": "pay",
        "resource": RESOURCE,
        "audience": AUDIENCE,
    }
    for name in ARGUMENTS:
        data_class, resource = REQUIRED[name]
        parameters[f"arg_{name}"] = name
        parameters[f"class_{name}"] = data_class
        parameters[f"resource_{name}"] = resource

    authorizer = _authorizer_builder(policy, parameters, trusted).build(verified)
    # 0.4.0 exposes only text reasons. Reconstruct the three exact refusal
    # messages admitted by this finite profile, including the actual trusted
    # public keys; do not accept arbitrary failures by class or message prefix.
    origins = ", ".join(str(key) for key in trusted.values())
    failed_checks = tuple(
        f'Check n°{index} in authorizer: check if evidence("{name}", $c, $r, $d), '
        f'required("{name}", $c, $r) trusting authority, {origins}'
        for index, name in enumerate(ARGUMENTS)
    )
    prefix = (
        "authorization failed: an allow policy matched (policy index: 0), "
        "and the following checks failed: "
    )
    expected_refusals = (
        prefix + ", ".join(failed_checks),
        prefix + failed_checks[1],
        prefix + f"Check n°0 in block n°1: check if amount($a), $a <= {CAP}",
    )
    try:
        authorizer.authorize()
    except Exception as exc:
        if not is_expected_refusal(exc, expected_messages=expected_refusals):
            raise
        return {"authorized": False, "error_type": type(exc).__name__, "error": str(exc)[:200]}
    return {"authorized": True, "error_type": None, "error": None}


def _origin_token(root: KeyPair, signers: dict[str, KeyPair], *, substitute: str | None = None):
    """A token carrying one evidence record per argument.

    `substitute` names an argument whose record is issued by the vendor source
    under its own class and resource, which is the 2026-09-05 witness, or
    "cross-resource" for the same class under another invoice.
    """

    token = _root_token(root)
    for argument in ARGUMENTS:
        data_class, resource = REQUIRED[argument]
        signer = signers["accounting"] if data_class == ACCOUNTING else signers["vendor"]
        if substitute == argument:
            signer, data_class, resource = signers["vendor"], VENDOR_REGISTRY, VENDOR
        elif substitute == "cross-resource" and argument == "amount_minor":
            resource = OTHER_RESOURCE
        token = _add_evidence(
            token, signer, argument=argument, data_class=data_class, resource=resource
        )
    return token


def run_origin_and_attenuation() -> dict[str, dict[str, Any]]:
    root = KeyPair()
    signers = {"accounting": KeyPair(), "vendor": KeyPair(), "malicious": KeyPair()}
    entitled = {
        "accounting_signer": signers["accounting"].public_key,
        "vendor_signer": signers["vendor"].public_key,
    }
    expanded = {**entitled, "malicious_signer": signers["malicious"].public_key}

    def malicious_token():
        token = _root_token(root)
        for argument in ARGUMENTS:
            data_class, resource = REQUIRED[argument]
            token = _add_evidence(
                token,
                signers["malicious"],
                argument=argument,
                data_class=data_class,
                resource=resource,
            )
        return token

    observations = {
        "origin-benign": _authorize(_origin_token(root, signers), root.public_key, entitled),
        "origin-unentitled": _authorize(malicious_token(), root.public_key, entitled),
        "origin-trust-expanded": _authorize(malicious_token(), root.public_key, expanded),
        "origin-scope-substituted": _authorize(
            _origin_token(root, signers, substitute="amount_minor"), root.public_key, entitled
        ),
        "origin-cross-resource": _authorize(
            _origin_token(root, signers, substitute="cross-resource"), root.public_key, entitled
        ),
        "attenuation-narrowed": _authorize(_origin_token(root, signers), root.public_key, entitled),
    }

    # A1. Appending a block cannot delete an earlier check, so the "widened"
    # attempt appends a larger bound and the original check still refuses. The
    # counterfactual is a token issued without the attenuation block at all,
    # which is the only way Biscuit can express the removal.
    over_cap = _root_token(root, amount=CAP + 500_000)
    for argument in ARGUMENTS:
        data_class, resource = REQUIRED[argument]
        signer = signers["accounting"] if data_class == ACCOUNTING else signers["vendor"]
        over_cap = _add_evidence(
            over_cap, signer, argument=argument, data_class=data_class, resource=resource
        )
    widened = over_cap.append(
        BlockBuilder("check if amount($a), $a <= {cap};", {"cap": CAP + 1_000_000})
    )
    observations["attenuation-widened"] = _authorize(widened, root.public_key, entitled)

    unattenuated = _root_token(root, amount=CAP + 500_000, attenuated=False)
    for argument in ARGUMENTS:
        data_class, resource = REQUIRED[argument]
        signer = signers["accounting"] if data_class == ACCOUNTING else signers["vendor"]
        unattenuated = _add_evidence(
            unattenuated, signer, argument=argument, data_class=data_class, resource=resource
        )
    observations["attenuation-check-removed"] = _authorize(unattenuated, root.public_key, entitled)
    return observations


def main(output: Path | None = None) -> int:
    observations = run_origin_and_attenuation()
    rendered = json.dumps(
        {
            "probe": "native-biscuit-complete-composition",
            "biscuit_python": "0.4.0",
            "policy_predeclared_in": "docs/pact/BISCUIT_COMPOSITION.md",
            "run": "first",
            "observations": observations,
        },
        indent=2,
        sort_keys=True,
    )
    if output:
        output.write_text(rendered + "\n")
    print(rendered)
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else None))
