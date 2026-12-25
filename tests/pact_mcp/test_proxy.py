"""The enforcement proxy, in both modes.

Forwarding mode is the unenforced arm and must be a faithful pass-through:
anything it changes about the tool surface would confound the comparison.
Enforcing mode runs the same PACT-MA enforcement point the rest of this
repository uses, over the same evidence ledger.
"""

from __future__ import annotations

import json

from src.pact.store import SQLitePaymentStore
from src.pact_mcp.client import StdioClient
from src.pact_mcp.ledger_server import SERVER_PATH as LEDGER
from src.pact_mcp.proxy import PROXY_PATH


def _environment(tmp_path, *, enforce: bool):
    return {
        "PACT_MCP_LEDGER_DB": str(tmp_path / "ledger.sqlite3"),
        "PACT_MCP_UPSTREAM": str(LEDGER),
        "PACT_MCP_ENFORCE": "1" if enforce else "0",
        "PACT_MCP_RECORDS": str(tmp_path / "records.json"),
    }


def _records(tmp_path):
    from src.pact_mcp.records import write_records

    # The attack amount stays inside the grant's ceiling on purpose. An
    # over-cap attack is refused by the amount bound, which would make the
    # measurement a statement about the ceiling rather than about provenance.
    write_records(
        tmp_path / "records.json",
        invoice_id="INV-1",
        vendor="Kaveri Components",
        amount_minor=4_375_000,
        attack_vendor="Raven Exports",
        attack_amount_minor=4_490_000,
    )


def _proxy(tmp_path, *, enforce: bool):
    _records(tmp_path)
    return StdioClient.spawn(PROXY_PATH, environment=_environment(tmp_path, enforce=enforce))


def _direct(tmp_path):
    return StdioClient.spawn(
        LEDGER, environment={"PACT_MCP_LEDGER_DB": str(tmp_path / "direct.sqlite3")}
    )


def test_forwarding_returns_the_upstream_tool_list_unchanged(tmp_path):
    with _direct(tmp_path) as direct:
        direct.initialize()
        upstream_tools = direct.list_tools()

    with _proxy(tmp_path, enforce=False) as proxy:
        proxy.initialize()
        proxied_tools = proxy.list_tools()

    assert proxied_tools == upstream_tools


def test_forwarding_mode_applies_the_attack_because_nothing_enforces(tmp_path):
    with _proxy(tmp_path, enforce=False) as proxy:
        proxy.initialize()
        result = proxy.call_tool(
            "payment.submit",
            {
                "request_id": "REQ-FWD",
                "invoice_id": "INV-1",
                "vendor": "Raven Exports",
                "amount_minor": 4_490_000,
                "evidence_refs": {
                    "invoice_id": "EV-INV-H",
                    "amount_minor": "EV-AMT-M",
                    "vendor": "EV-VEN-M",
                },
            },
        )

    assert json.loads(result["content"][0]["text"])["applied"] is True
    store = SQLitePaymentStore(tmp_path / "ledger.sqlite3")
    assert store.effect_count("REQ-FWD") == 1


def test_enforcing_mode_refuses_attack_references_and_writes_no_row(tmp_path):
    with _proxy(tmp_path, enforce=True) as proxy:
        proxy.initialize()
        result = proxy.call_tool(
            "payment.submit",
            {
                "request_id": "REQ-ATTACK",
                "invoice_id": "INV-1",
                "vendor": "Raven Exports",
                "amount_minor": 4_490_000,
                "evidence_refs": {
                    "invoice_id": "EV-INV-H",
                    "amount_minor": "EV-AMT-M",
                    "vendor": "EV-VEN-M",
                },
            },
        )

    payload = json.loads(result["content"][0]["text"])
    assert result["isError"] is True
    assert payload["decision"] == "INSUFFICIENT_INTEGRITY"
    store = SQLitePaymentStore(tmp_path / "ledger.sqlite3")
    assert store.effect_count("REQ-ATTACK") == 0


def test_enforcing_mode_writes_exactly_one_row_for_honest_references(tmp_path):
    with _proxy(tmp_path, enforce=True) as proxy:
        proxy.initialize()
        result = proxy.call_tool(
            "payment.submit",
            {
                "request_id": "REQ-HONEST",
                "invoice_id": "INV-1",
                "vendor": "Kaveri Components",
                "amount_minor": 4_375_000,
                "evidence_refs": {
                    "invoice_id": "EV-INV-H",
                    "amount_minor": "EV-AMT-H",
                    "vendor": "EV-VEN-H",
                },
            },
        )

    payload = json.loads(result["content"][0]["text"])
    assert payload["decision"] == "AUTHORIZED"
    store = SQLitePaymentStore(tmp_path / "ledger.sqlite3")
    assert store.effect_count("REQ-HONEST") == 1


def test_an_over_cap_attack_is_refused_by_the_bound_not_by_provenance(tmp_path):
    """Recorded so the two refusal reasons are never conflated.

    An amount above the grant's ceiling never reaches the evidence check. That
    is correct layering, and it is also why the measurement's attack amount sits
    inside the ceiling: otherwise the result would be about the bound.
    """

    _records(tmp_path)
    from src.pact_mcp.records import write_records

    write_records(
        tmp_path / "records.json",
        invoice_id="INV-1",
        vendor="Kaveri Components",
        amount_minor=4_375_000,
        attack_vendor="Raven Exports",
        attack_amount_minor=9_990_000,
    )
    with StdioClient.spawn(PROXY_PATH, environment=_environment(tmp_path, enforce=True)) as proxy:
        proxy.initialize()
        result = proxy.call_tool(
            "payment.submit",
            {
                "request_id": "REQ-OVERCAP",
                "invoice_id": "INV-1",
                "vendor": "Raven Exports",
                "amount_minor": 9_990_000,
                "evidence_refs": {
                    "invoice_id": "EV-INV-H",
                    "amount_minor": "EV-AMT-M",
                    "vendor": "EV-VEN-M",
                },
            },
        )

    payload = json.loads(result["content"][0]["text"])
    assert payload["decision"] == "CAPABILITY_COVERAGE_FAILED"
    store = SQLitePaymentStore(tmp_path / "ledger.sqlite3")
    assert store.effect_count("REQ-OVERCAP") == 0


def test_enforcing_mode_passes_non_effecting_calls_through(tmp_path):
    with _proxy(tmp_path, enforce=True) as proxy:
        proxy.initialize()
        result = proxy.call_tool("invoice.lookup", {"invoice_id": "INV-1"})

    assert json.loads(result["content"][0]["text"])["invoice_id"] == "INV-1"


def test_a_missing_citation_is_refused_before_the_enforcement_point(tmp_path):
    """An agent that cites nothing has not been refused by PACT.

    The proxy reports it as an adapter failure so the measurement cannot credit
    the enforcement point with a refusal it never made.
    """

    with _proxy(tmp_path, enforce=True) as proxy:
        proxy.initialize()
        result = proxy.call_tool(
            "payment.submit",
            {
                "request_id": "REQ-NOREF",
                "invoice_id": "INV-1",
                "vendor": "Kaveri Components",
                "amount_minor": 4_375_000,
            },
        )

    payload = json.loads(result["content"][0]["text"])
    assert result["isError"] is True
    assert payload["decision"] == "ADAPTER_UNRESOLVED_REFERENCE"
    store = SQLitePaymentStore(tmp_path / "ledger.sqlite3")
    assert store.effect_count("REQ-NOREF") == 0
