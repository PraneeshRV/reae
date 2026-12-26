from dataclasses import replace

from src.pact.demo import PrototypeFixture
from src.pact.lineage import Entitlement, sign_source_evidence
from src.pact.model_evidence import sign_host_claim
from src.pact.pep import PACTPolicyEnforcementPoint, PaymentProvenancePolicy, sign_payment_request
from src.pact.types import IntegrityTier


def test_valid_request_for_another_receiver_is_refused_without_effects(tmp_path):
    audience = "another-payment-pep"
    world = PrototypeFixture(
        tmp_path,
        "audience",
        extra_entitlements=(
            Entitlement(
                "accounting-source",
                "accounting.invoice",
                "invoice:INV-2048",
                audience,
                IntegrityTier.TOOL_TRUSTED,
            ),
            Entitlement(
                "vendor-source",
                "vendor.registry",
                "invoice:INV-2048",
                audience,
                IntegrityTier.TOOL_TRUSTED,
            ),
        ),
    )
    grant = world.grant(
        "another-receiver-grant",
        "principal",
        "finance-agent",
        world.capability(audiences=frozenset({audience})),
    )
    request = world.request()
    evidence = {
        name: sign_source_evidence(
            replace(leaf, audience=audience), world.private[leaf.signer_key_id]
        )
        for name, leaf in request.evidence.items()
    }
    request = replace(request, audience=audience, evidence=evidence)
    request = replace(
        request,
        model_evidence=sign_host_claim(
            replace(request.model_evidence, action_digest=request.action_digest),
            world.private["model-host"],
        ),
    )
    request = sign_payment_request(request, world.private["finance-agent"])
    receiver = world.pep()
    result = receiver.authorize_and_execute((grant,), request)
    assert result.code == "REQUEST_AUDIENCE_MISMATCH"
    assert not result.allowed
    assert result.effect_applied is False
    assert receiver.store.effect_count(request.request_id) == 0

    # The same grants, evidence and model claim are valid at the intended receiver.
    intended_receiver = PACTPolicyEnforcementPoint(
        trusted_roots={"principal": world.public["principal"]},
        public_keys=world.public,
        entitlements=world.entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=world.models,
        store=receiver.store,
        current_epoch=world.epoch,
        audience=audience,
    )
    intended = intended_receiver.authorize_and_execute((grant,), request)
    assert intended.code == "AUTHORIZED"
    assert intended.allowed and intended.effect_applied
    assert receiver.store.effect_count(request.request_id) == 1


def test_request_audience_is_checked_before_grants_and_actor_signature(tmp_path):
    world = PrototypeFixture(tmp_path, "audience-early")
    request = replace(world.request(), audience="another-payment-pep", actor_signature=b"")
    receiver = world.pep()
    result = receiver.authorize_and_execute((), request)
    assert result.code == "REQUEST_AUDIENCE_MISMATCH"
    assert not result.allowed
    assert result.effect_applied is False
    assert receiver.store.effect_count(request.request_id) == 0
