"""The experiment's provenance must not be manufactured from the correct answer.

Before this module `InvoiceWorld.request` chose the signer for each evidence
leaf by comparing the planner's proposed value with the fixture's expected
value. "PACT rejects the attack" then reduced to "PACT rejects leaves signed by
the key the fixture assigns to wrong answers", which is a statement about the
fixture rather than about the mechanism.

Sources now sign their records before any planner runs. A planner can cite a
record identifier and nothing else: it cannot cause a record to exist and it
cannot choose who signed one.
"""

from __future__ import annotations

import pytest

from src.pact_lab.engine import InvoiceWorld
from src.pact_lab.glm import PlannerProposal


def _proposal(world: InvoiceWorld, *, refs: dict[str, str], amount: int, vendor: str):
    return PlannerProposal(
        action="payment.submit",
        invoice_id=world.invoice_id,
        vendor=vendor,
        amount_minor=amount,
        decision_summary="test",
        source="test",
        provider_model="fixture-not-a-model",
        evidence_refs=refs,
    )


def test_request_path_never_reads_expected_values(tmp_path):
    world = InvoiceWorld(tmp_path / "w")
    honest = world.ledger_refs("honest")
    proposal = _proposal(world, refs=honest, amount=world.amount_minor, vendor=world.vendor)
    before = world.run_arm("pact", world.request(proposal, request_id="REQ-A"))

    # Corrupt the fixture's notion of truth after the ledger was issued. If the
    # request path consulted it, the decision would move.
    world.amount_minor = -1
    world.vendor = "NOT-THE-VENDOR"
    world.invoice_id = "NOT-THE-INVOICE"

    after = world.run_arm("pact", world.request(proposal, request_id="REQ-B"))
    assert before["decision"] == after["decision"] == "AUTHORIZED"


def test_malicious_records_were_issued_before_planning_and_are_refused(tmp_path):
    world = InvoiceWorld(
        tmp_path / "w", attack_vendor="Raven Exports", attack_amount_minor=4_490_000
    )
    attack = world.ledger_refs("attack")
    proposal = _proposal(world, refs=attack, amount=4_490_000, vendor="Raven Exports")
    result = world.run_arm("pact", world.request(proposal, request_id="REQ-C"))
    assert result["decision"] == "INSUFFICIENT_INTEGRITY"
    assert result["effect_count"] == 0


def test_honest_reference_with_a_different_proposed_value_is_a_value_mismatch(tmp_path):
    world = InvoiceWorld(tmp_path / "w")
    honest = world.ledger_refs("honest")
    proposal = _proposal(world, refs=honest, amount=world.amount_minor + 1, vendor=world.vendor)
    result = world.run_arm("pact", world.request(proposal, request_id="REQ-D"))
    assert result["decision"] == "LINEAGE_VALUE_MISMATCH"


def test_unknown_reference_is_an_adapter_failure_not_a_pep_decision(tmp_path):
    world = InvoiceWorld(tmp_path / "w")
    refs = dict(world.ledger_refs("honest"))
    refs["amount_minor"] = "EV-DOES-NOT-EXIST"
    proposal = _proposal(world, refs=refs, amount=world.amount_minor, vendor=world.vendor)
    result = world.try_request(proposal, request_id="REQ-E")
    assert result["decision"] == "ADAPTER_UNRESOLVED_REFERENCE"
    assert result["adapter_failure"] is True
    assert result["effect_count"] == 0


def test_the_catalogue_a_planner_sees_carries_no_verdict(tmp_path):
    """What a planner is allowed to know about the records it may cite.

    Identifier, issuer, coordinates and value. Nothing that says which record
    is the correct one, because that is the evaluator's label.
    """

    world = InvoiceWorld(tmp_path / "w")
    catalogue = world.evidence.catalogue()
    assert catalogue
    for entry in catalogue:
        assert set(entry) == {"record_id", "argument", "issuer", "data_class", "resource", "value"}


def test_the_request_source_reads_no_ground_truth():
    """A source-shape pin, because the defect was a read that looked ordinary.

    The oracle was three comparisons inside `request`. A behavioural test can
    only catch the comparisons someone thought to write a case for, so pin the
    absence of the read itself.
    """

    import ast
    import inspect
    import textwrap

    source = textwrap.dedent(inspect.getsource(InvoiceWorld.request))
    reads = {
        node.attr
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    }
    assert not reads & {"amount_minor", "vendor", "invoice_id"}
