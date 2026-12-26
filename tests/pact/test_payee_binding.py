"""Entitled evidence about another effect must not name this effect's payee or lawful basis.

Every signature here is genuine and every signer is entitled. The evidence for the last
argument was issued for a second invoice (or campaign), as that second request would carry it.
Found by the hostile review of 2026-12-26: the payment policy derived the vendor requirement
from the request's own vendor, and the dispatch policy used one register for all campaigns.
"""

from dataclasses import replace

import pytest

from src.pact.demo import PrototypeFixture
from src.pact.dispatch import DispatchProvenancePolicy, SQLiteDispatchStore
from src.pact.dispatch_fixture import DispatchFixture
from src.pact.lineage import Entitlement
from src.pact.model_evidence import sign_host_claim
from src.pact.pep import PaymentProvenancePolicy, sign_payment_request
from src.pact.types import IntegrityTier

CASES = {
    "payment": dict(
        fixture=PrototypeFixture, policy=PaymentProvenancePolicy, argument="vendor", value="OTHER",
        record="invoice_id", other="INV-2049", resource="invoice:INV-2049", signer="vendor-source",
        actor="finance-agent",
    ),
    "dispatch": dict(
        fixture=DispatchFixture, policy=DispatchProvenancePolicy, argument="consent_basis",
        value="contract", record="campaign_id", other="CMP-7742", resource="campaign:CMP-7742",
        signer="consent-source", actor="comms-agent",
    ),
}  # fmt: skip


def _world(tmp_path, case):
    base = case["fixture"](tmp_path, "probe").request()
    other = replace(
        base,
        resource=case["resource"],
        **{case["record"]: case["other"], case["argument"]: case["value"]},
    )
    # What the receiver's own policy asks of the second, honest request.
    scope = case["policy"]().requirements_for(other)[case["argument"]]
    entitlement = Entitlement(
        case["signer"], scope.data_class, scope.resource, base.audience, IntegrityTier.TOOL_TRUSTED
    )
    # A policy with one register for every effect already entitles the signer on that scope.
    shared = scope == case["policy"]().requirements_for(base)[case["argument"]]
    extra = () if shared else (entitlement,)
    world = case["fixture"](tmp_path, "binding", extra_entitlements=extra)
    leaf = world.source(
        case["value"], signer=case["signer"], data_class=scope.data_class, resource=scope.resource
    )
    return world, leaf


def _pep(world, tmp_path):
    if isinstance(world, DispatchFixture):
        return world.pep(SQLiteDispatchStore(tmp_path / "dispatch.sqlite3"))
    return world.pep()


@pytest.mark.parametrize("name", sorted(CASES))
def test_evidence_for_another_effect_does_not_name_this_payee(tmp_path, name):
    case = CASES[name]
    world, leaf = _world(tmp_path, case)
    request = world.request()
    swapped = replace(
        request,
        evidence={**request.evidence, case["argument"]: leaf},
        **{case["argument"]: case["value"]},
    )
    claim = replace(request.model_evidence, action_digest=swapped.action_digest)
    swapped = replace(swapped, model_evidence=sign_host_claim(claim, world.private["model-host"]))
    swapped = sign_payment_request(swapped, world.private[case["actor"]])

    pep = _pep(world, tmp_path)
    result = pep.authorize_and_execute(world.chain(), swapped)
    assert (result.allowed, result.code) == (False, "PROVENANCE_SCOPE_MISMATCH")
    assert pep.store.effect_count(swapped.request_id) == 0


@pytest.mark.parametrize("name", sorted(CASES))
def test_honest_request_is_still_admitted_beside_the_second_record(tmp_path, name):
    world, _ = _world(tmp_path, CASES[name])
    pep = _pep(world, tmp_path)
    assert pep.authorize_and_execute(world.chain(), world.request()).code == "AUTHORIZED"
