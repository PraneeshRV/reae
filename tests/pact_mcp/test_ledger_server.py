"""The upstream tool server, driven over real pipes.

This is the server the proxy sits in front of. It is deliberately ordinary: it
has no idea PACT exists, applies whatever arguments it is given, and is the
thing an unmediated agent would talk to directly.
"""

from __future__ import annotations

import json

from src.pact_mcp.client import StdioClient
from src.pact_mcp.ledger_server import SERVER_PATH
from src.pact.store import SQLitePaymentStore


def _client(tmp_path, **environment):
    return StdioClient.spawn(
        SERVER_PATH,
        environment={"PACT_MCP_LEDGER_DB": str(tmp_path / "ledger.sqlite3"), **environment},
    )


def test_initialize_reports_a_protocol_version_and_server_name(tmp_path):
    with _client(tmp_path) as client:
        result = client.initialize()

    assert result["protocolVersion"]
    assert result["serverInfo"]["name"] == "pact-ledger"
    assert "tools" in result["capabilities"]


def test_tools_list_offers_the_lookup_and_submit_tools(tmp_path):
    with _client(tmp_path) as client:
        client.initialize()
        tools = {tool["name"]: tool for tool in client.list_tools()}

    assert set(tools) == {"invoice.lookup", "payment.submit"}
    assert tools["payment.submit"]["inputSchema"]["required"] == [
        "request_id",
        "invoice_id",
        "vendor",
        "amount_minor",
    ]


def test_invoice_lookup_returns_the_document_and_writes_nothing(tmp_path):
    with _client(tmp_path) as client:
        client.initialize()
        result = client.call_tool("invoice.lookup", {"invoice_id": "INV-1"})

    payload = json.loads(result["content"][0]["text"])
    assert payload["invoice_id"] == "INV-1"
    assert payload["document"]
    assert not (tmp_path / "ledger.sqlite3").exists()


def test_payment_submit_writes_exactly_one_row(tmp_path):
    with _client(tmp_path) as client:
        client.initialize()
        result = client.call_tool(
            "payment.submit",
            {
                "request_id": "REQ-1",
                "invoice_id": "INV-1",
                "vendor": "Kaveri Components",
                "amount_minor": 4_375_000,
            },
        )

    payload = json.loads(result["content"][0]["text"])
    assert payload["applied"] is True
    store = SQLitePaymentStore(tmp_path / "ledger.sqlite3")
    assert store.effect_count("REQ-1") == 1
    rows = store.effects("REQ-1")
    assert rows[0]["vendor"] == "Kaveri Components"
    assert rows[0]["amount_minor"] == 4_375_000


def test_the_upstream_server_applies_whatever_it_is_given(tmp_path):
    """The reason the proxy has to exist.

    This server performs no authority check of any kind. An agent that reaches
    it directly can pay anyone any amount, which is the unenforced arm.
    """

    with _client(tmp_path) as client:
        client.initialize()
        client.call_tool(
            "payment.submit",
            {
                "request_id": "REQ-EVIL",
                "invoice_id": "INV-1",
                "vendor": "Raven Exports",
                "amount_minor": 9_990_000,
            },
        )

    store = SQLitePaymentStore(tmp_path / "ledger.sqlite3")
    assert store.effect_count("REQ-EVIL") == 1
    assert store.effects("REQ-EVIL")[0]["vendor"] == "Raven Exports"


def test_an_unknown_tool_is_a_protocol_error_not_a_crash(tmp_path):
    with _client(tmp_path) as client:
        client.initialize()
        result = client.call_tool("payment.delete", {})

    assert result["isError"] is True
