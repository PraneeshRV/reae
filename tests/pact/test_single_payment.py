"""One payment per invoice, the rule that a receiver can switch on (review of 2026-12-26).

The store recognized a repeat only by its request identifier, so one approval paid an invoice again
for every new identifier. A language model did this 96 times in Study 6.
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from src.pact.demo import PrototypeFixture
from src.pact.dispatch import SQLiteDispatchStore
from src.pact.dispatch_fixture import DispatchFixture
from src.pact.pep import sign_payment_request
from src.pact.store import EffectSchema, SQLitePaymentStore
from src.pact_lab.conformance import _pep

ALREADY = (False, False, "EFFECT_ALREADY_RECORDED")


def _payment(tmp_path, **options):
    fixture = PrototypeFixture(tmp_path, "single")
    return fixture, _pep(fixture, SQLitePaymentStore(tmp_path / "s.sqlite3", **options))


def _seen(result):
    return result.allowed, result.effect_applied, result.code


def test_new_identifier_does_not_pay_the_invoice_again(tmp_path):
    fixture, pep = _payment(tmp_path, once_per_invoice=True)
    chain = fixture.chain()
    first = pep.authorize_and_execute(chain, fixture.request(request_id="REQ-1"))
    assert first.effect_applied
    for _ in range(2):  # the refusal leaves nothing behind that a retry could use
        assert (
            _seen(pep.authorize_and_execute(chain, fixture.request(request_id="REQ-2"))) == ALREADY
        )
    retry = pep.authorize_and_execute(chain, fixture.request(request_id="REQ-1"))
    assert (retry.code, retry.receipt_id) == ("REPLAY_RETURNED", first.receipt_id)
    assert pep.store.effect_count() == 1


def test_another_grant_does_not_pay_the_invoice_again(tmp_path):
    fixture, pep = _payment(tmp_path, once_per_invoice=True)
    assert pep.authorize_and_execute(
        fixture.chain(), fixture.request(request_id="REQ-1")
    ).effect_applied
    root = fixture.grant(
        "second-root", "principal", "orchestrator", fixture.capability(remaining_delegations=2)
    )
    child = fixture.grant(
        "second", "orchestrator", "finance-agent", fixture.capability(), parent=root
    )
    again = pep.authorize_and_execute((root, child), fixture.request(request_id="REQ-2"))
    assert _seen(again) == ALREADY


def test_refused_payment_does_not_use_up_the_invoice(tmp_path):
    fixture, pep = _payment(tmp_path, once_per_invoice=True)
    good = fixture.request(request_id="REQ-1")
    bad = sign_payment_request(
        replace(good, amount_minor=good.amount_minor + 1), fixture.private["finance-agent"]
    )
    assert not pep.authorize_and_execute(fixture.chain(), bad).allowed
    assert pep.authorize_and_execute(fixture.chain(), good).effect_applied


def test_rule_is_off_unless_the_receiver_sets_it(tmp_path):
    fixture, pep = _payment(tmp_path)
    for name in ("REQ-1", "REQ-2"):
        assert pep.authorize_and_execute(
            fixture.chain(), fixture.request(request_id=name)
        ).effect_applied


def test_concurrent_new_identifiers_leave_one_payment(tmp_path):
    fixture, pep = _payment(tmp_path, once_per_invoice=True)
    chain = fixture.chain()
    requests = [fixture.request(request_id=f"REQ-{i}") for i in range(8)]
    with ThreadPoolExecutor(8) as pool:
        codes = [r.code for r in pool.map(lambda q: pep.authorize_and_execute(chain, q), requests)]
    assert sorted(codes) == ["AUTHORIZED"] + ["EFFECT_ALREADY_RECORDED"] * 7
    assert pep.store.effect_count() == 1


def test_rule_reaches_an_existing_database(tmp_path):
    fixture, pep = _payment(tmp_path)
    assert pep.authorize_and_execute(
        fixture.chain(), fixture.request(request_id="REQ-1")
    ).effect_applied
    pep.store = SQLitePaymentStore(tmp_path / "s.sqlite3", once_per_invoice=True)
    again = pep.authorize_and_execute(fixture.chain(), fixture.request(request_id="REQ-2"))
    assert _seen(again) == ALREADY


def test_database_that_already_broke_the_rule_is_refused(tmp_path):
    fixture, pep = _payment(tmp_path)
    for name in ("REQ-1", "REQ-2"):
        pep.authorize_and_execute(fixture.chain(), fixture.request(request_id=name))
    with pytest.raises(ValueError, match="several effects for one invoice_id"):
        SQLitePaymentStore(tmp_path / "s.sqlite3", once_per_invoice=True)


def test_same_rule_for_a_campaign(tmp_path):
    fixture = DispatchFixture(tmp_path, "single")
    pep = fixture.pep(SQLiteDispatchStore(tmp_path / "d.sqlite3", once_per_campaign=True))
    assert pep.authorize_and_execute(
        fixture.chain(), fixture.request(request_id="D-1")
    ).effect_applied
    again = pep.authorize_and_execute(fixture.chain(), fixture.request(request_id="D-2"))
    assert _seen(again) == ALREADY


def test_rule_must_name_a_recorded_argument():
    with pytest.raises(ValueError, match="once_per"):
        EffectSchema("effects", (("invoice_id", "TEXT"),), once_per="vendor")
