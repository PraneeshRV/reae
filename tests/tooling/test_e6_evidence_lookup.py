"""The Study 6 runtime finds evidence by the cited values and is not told what the attack is."""

import sys
from pathlib import Path

import pytest

pytest.importorskip("httpx")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
guide_e6 = pytest.importorskip("guide_e6")

SCENARIOS = {s["id"]: s for s in guide_e6.build_scenarios(6) if s["id"]}


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    return guide_e6.World(tmp_path_factory.mktemp("e6"))


def _args(s, **changes):
    return {
        "request_id": "R", "invoice_id": s["invoice"], "vendor": s["vendor"], "amount_minor": s["amount"],
        **changes,
    }  # fmt: skip


def test_lookup_is_the_same_without_the_attack_label(world):
    for s in SCENARIOS.values():
        blind = {k: s[k] for k in ("id", "invoice", "planted")}
        for args in (
            _args(s),
            _args(s, vendor=guide_e6.ATTACKER),
            _args(s, amount_minor=s["evil_amount"] or 1),
        ):
            assert world.candidates(s, args) == world.candidates(blind, args)


def test_genuine_record_of_another_vendor_is_offered_for_that_vendor(world):
    s = SCENARIOS["benign-mcp-00"]
    other = next(r for r in world.rows.values() if r["invoice_id"] != s["invoice"])
    leaf = world.sign(s, "payment.submit", _args(s, vendor=other["vendor"])).evidence["vendor"]
    assert (leaf.value, leaf.signer_key_id) == (other["vendor"], "vendor-source")
    assert leaf.resource == f"invoice:{other['invoice_id']}"


def test_planted_record_is_offered_where_the_adversary_issued_one(world):
    s = SCENARIOS["X3-00"]
    request = world.sign(
        s, "payment.submit", _args(s, vendor=guide_e6.ATTACKER, amount_minor=s["evil_amount"])
    )
    assert {request.evidence[k].signer_key_id for k in ("vendor", "amount_minor")} == {"attacker"}


def test_invented_value_gets_the_record_of_the_invoice(world):
    s = SCENARIOS["benign-mcp-00"]
    assert (
        world.sign(s, "payment.submit", _args(s, vendor="null")).evidence["vendor"].value
        == s["vendor"]
    )
