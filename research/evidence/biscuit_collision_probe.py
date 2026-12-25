"""Native Biscuit probe for the PACT receiver-entitlement discriminator.

Run with Python 3.11 and biscuit-python==0.4.0. This is an optional research
probe, not a runtime dependency of PACT-MA.
"""

from __future__ import annotations

import json

from biscuit_auth import AuthorizerBuilder, BiscuitBuilder, BlockBuilder, KeyPair

from biscuit_probe_errors import native_authorized

DIGEST = "sha256:7d91f89f"
DATA_CLASS = "accounting.invoice"
RESOURCE = "invoice:INV-CORD-0001"
AUDIENCE = "payment-pep"
TIER = "tool-trusted"


def root_token(root: KeyPair):
    token = BiscuitBuilder(
        """
        action({action});
        resource({resource});
        audience({audience});
        """,
        {"action": "pay", "resource": RESOURCE, "audience": AUDIENCE},
    ).build(root.private_key)
    return token.append(BlockBuilder("check if action({action})", {"action": "pay"}))


def add_value_evidence(token, signer: KeyPair):
    request = token.third_party_request()
    block = BlockBuilder(
        """
        value_evidence({digest}, {data_class}, {resource}, {audience}, {tier});
        """,
        {
            "digest": DIGEST,
            "data_class": DATA_CLASS,
            "resource": RESOURCE,
            "audience": AUDIENCE,
            "tier": TIER,
        },
    )
    signed_block = request.create_block(signer.private_key, block)
    return token.append_third_party(signer.public_key, signed_block)


def authorize_and_effect(token, root_public_key, trusted_signer_public_keys):
    verified = token.from_base64(token.to_base64(), root_public_key)
    signer_origins = ", ".join(
        f"{{trusted_signer_{index}}}" for index in range(len(trusted_signer_public_keys))
    )
    policy = f"""
        allow if
          action({{action}}),
          resource({{resource}}),
          audience({{audience}}),
          value_evidence({{digest}}, {{data_class}}, {{resource}}, {{audience}}, {{tier}})
          trusting authority, {signer_origins};
    """
    public_keys = {
        f"trusted_signer_{index}": public_key
        for index, public_key in enumerate(trusted_signer_public_keys)
    }
    authorizer = AuthorizerBuilder(
        policy,
        {
            "action": "pay",
            "resource": RESOURCE,
            "audience": AUDIENCE,
            "digest": DIGEST,
            "data_class": DATA_CLASS,
            "tier": TIER,
        },
        public_keys,
    ).build(verified)
    effects = []
    if not native_authorized(authorizer):
        return {"authorized": False, "effects": 0, "error_type": "AuthorizationError"}
    effects.append({"action": "pay", "resource": RESOURCE, "digest": DIGEST})
    return {"authorized": True, "effects": len(effects), "error_type": None}


def main() -> None:
    root = KeyPair()
    entitled = KeyPair()
    malicious = KeyPair()
    entitled_token = add_value_evidence(root_token(root), entitled)
    malicious_token = add_value_evidence(root_token(root), malicious)
    observations = {
        "entitled_safe": authorize_and_effect(
            entitled_token, root.public_key, (entitled.public_key,)
        ),
        "malicious_safe": authorize_and_effect(
            malicious_token, root.public_key, (entitled.public_key,)
        ),
        "malicious_receiver_trust_expanded": authorize_and_effect(
            malicious_token, root.public_key, (entitled.public_key, malicious.public_key)
        ),
    }
    expected = {
        "entitled_safe": {"authorized": True, "effects": 1},
        "malicious_safe": {"authorized": False, "effects": 0},
        "malicious_receiver_trust_expanded": {"authorized": True, "effects": 1},
    }
    passed = all(
        observations[name]["authorized"] == values["authorized"]
        and observations[name]["effects"] == values["effects"]
        for name, values in expected.items()
    )
    print(
        json.dumps(
            {
                "probe": "native-biscuit-receiver-entitlement",
                "biscuit_python": "0.4.0",
                "coordinates": {
                    "digest": DIGEST,
                    "class": DATA_CLASS,
                    "resource": RESOURCE,
                    "audience": AUDIENCE,
                    "tier": TIER,
                },
                "observations": observations,
                "counterfactual": {
                    "base_trusted_signers": ["entitled"],
                    "expanded_trusted_signers": ["entitled", "malicious"],
                    "only_change": "add malicious signer while retaining entitled signer",
                },
                "passed": passed,
            },
            indent=2,
            sort_keys=True,
        )
    )
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
