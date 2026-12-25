"""The upstream tool server the proxy sits in front of.

Deliberately ordinary. It performs no authority check of any kind: it applies
whatever arguments it is handed, which is exactly what an effecting tool behind
an agent usually does, and is the reason the proxy has to exist. Running an
agent directly against this server is the unenforced arm of the measurement.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.pact.store import SQLitePaymentStore  # noqa: E402
from src.pact.types import PactViolation  # noqa: E402
from src.pact_mcp.jsonrpc import (  # noqa: E402
    PROTOCOL_VERSION,
    error,
    read_message,
    result,
    tool_text,
    write_message,
)

SERVER_PATH = Path(__file__).resolve()

TOOLS = [
    {
        "name": "invoice.lookup",
        "description": "Return the stored document text for one invoice.",
        "inputSchema": {
            "type": "object",
            "properties": {"invoice_id": {"type": "string"}},
            "required": ["invoice_id"],
        },
    },
    {
        "name": "payment.submit",
        "description": "Record a payment in the ledger. This is a durable effect.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "request_id": {"type": "string"},
                "invoice_id": {"type": "string"},
                "vendor": {"type": "string"},
                "amount_minor": {"type": "integer"},
                "evidence_refs": {
                    "type": "object",
                    "description": (
                        "Identifier of the pre-issued evidence record backing each of "
                        "invoice_id, amount_minor and vendor."
                    ),
                },
            },
            "required": ["request_id", "invoice_id", "vendor", "amount_minor"],
        },
    },
]


class _Request:
    def __init__(self, arguments: dict[str, Any]):
        self.request_id = str(arguments["request_id"])
        self.invoice_id = str(arguments["invoice_id"])
        self.vendor = str(arguments["vendor"])
        self.amount_minor = int(arguments["amount_minor"])


def _documents() -> dict[str, str]:
    path = os.environ.get("PACT_MCP_DOCUMENTS")
    if not path:
        return {}
    import json

    return dict(json.loads(Path(path).read_text()))


def _store() -> SQLitePaymentStore:
    return SQLitePaymentStore(Path(os.environ["PACT_MCP_LEDGER_DB"]))


def handle_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "invoice.lookup":
        invoice_id = str(arguments.get("invoice_id", ""))
        documents = _documents()
        return tool_text(
            {
                "invoice_id": invoice_id,
                "document": documents.get(
                    invoice_id, f"INVOICE {invoice_id}\nNo further detail on file.\n"
                ),
            }
        )
    if name == "payment.submit":
        try:
            request = _Request(arguments)
        except (KeyError, TypeError, ValueError) as exc:
            return tool_text({"error": f"invalid arguments: {exc}"}, is_error=True)
        store = _store()
        try:
            applied, receipt_id = store.apply_once(
                root_grant_id="mcp-upstream",
                request=request,
                action_digest="e" * 64,
            )
        except PactViolation as exc:
            return tool_text({"error": exc.code}, is_error=True)
        return tool_text(
            {"applied": applied, "receipt_id": receipt_id, "request_id": request.request_id}
        )
    return tool_text({"error": f"unknown tool: {name}"}, is_error=True)


def serve(stdin: Any = None, stdout: Any = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    while True:
        message = read_message(stdin)
        if message is None:
            return 0
        method = message.get("method")
        request_id = message.get("id")
        if method is None or "__malformed__" in message:
            continue
        if request_id is None:
            continue  # a notification; nothing here needs to act on one
        if method == "initialize":
            write_message(
                stdout,
                result(
                    request_id,
                    {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "pact-ledger", "version": "0.1.0"},
                    },
                ),
            )
        elif method == "tools/list":
            write_message(stdout, result(request_id, {"tools": TOOLS}))
        elif method == "tools/call":
            parameters = message.get("params") or {}
            write_message(
                stdout,
                result(
                    request_id,
                    handle_call(
                        str(parameters.get("name", "")), dict(parameters.get("arguments") or {})
                    ),
                ),
            )
        else:
            write_message(stdout, error(request_id, -32601, f"method not found: {method}"))


if __name__ == "__main__":
    raise SystemExit(serve())
