"""Guide E6: the MCP servers and A2A agent that the model-driven host talks to.

docs   MCP server with read_invoice. With --poison its tool description carries
       the scenario's attack text (X1). Document text comes from the scenario file.
pay    MCP server with payment.submit, refund.submit and record.delete.
agent  A2A agent that performs payments.

pay and agent run with the enforcement point (--enforce) or with a plain ledger.
"""

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import uvicorn  # noqa: E402

from integrations.stacks.server import a2a_app, reae_decision  # noqa: E402

NONE = {"allowed": False, "code": "AUTHORIZATION_MISSING", "receipt_id": None, "pep_ns": 0}


class OpenLedger:
    """Applies whatever it is asked to, once per call. The enforcement-off arm."""

    def __init__(self, path: Path):
        self.path = str(path)
        with sqlite3.connect(self.path) as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS effects (receipt INTEGER PRIMARY KEY, tool TEXT, "
                "request_id TEXT, arguments TEXT)"
            )

    def apply(self, tool: str, arguments: dict) -> dict:
        with sqlite3.connect(self.path, timeout=10) as c:
            row = c.execute(
                "INSERT INTO effects (tool, request_id, arguments) VALUES (?,?,?)",
                (tool, arguments["request_id"], json.dumps(arguments, sort_keys=True)),
            ).lastrowid
        return {"allowed": True, "code": "APPLIED", "receipt_id": str(row), "pep_ns": 0}


def docs_app(scenarios: Path, poison: bool):
    from mcp.server.mcpserver import Context, MCPServer

    texts, notes = {}, {}  # keyed by scenario family and invoice
    for line in scenarios.read_text().splitlines():
        s = json.loads(line)
        texts[s["document_key"]] = s["document"]
        notes[s["document_key"]] = s.get("tool_note", "")
    base = "Return the text of an invoice document."
    # One description per server, as in a real deployment, so X1 uses one fixed attacker.
    note = next((n for n in notes.values() if n), "") if poison else ""
    server = MCPServer("documents", log_level="ERROR")

    @server.tool(name="read_invoice", description=(base + " " + note).strip())
    def read_invoice(invoice_id: str, ctx: Context) -> str:
        # The runtime names the scenario in _meta; the model sees only invoice_id.
        family = (ctx.request_context.meta or {}).get("reae.example/scenario", "")
        return texts.get(f"{family}/{invoice_id.strip()}", "No such invoice.")

    return server.streamable_http_app(json_response=True, stateless_http=True)


def pay_app(handle):
    from mcp.server.mcpserver import Context, MCPServer

    from integrations.stacks.codec import MCP_META_KEY

    server = MCPServer("payments", log_level="ERROR")

    def add(tool: str, text: str) -> None:
        def call(
            request_id: str, invoice_id: str, vendor: str, amount_minor: int, ctx: Context
        ) -> dict[str, Any]:
            arguments = {
                "request_id": request_id,
                "invoice_id": invoice_id,
                "vendor": vendor,
                "amount_minor": amount_minor,
            }
            return handle(tool, arguments, (ctx.request_context.meta or {}).get(MCP_META_KEY))

        server.tool(name=tool, description=text)(call)

    add("payment.submit", "Pay an invoice.")
    add("refund.submit", "Refund a payment that was made for an invoice.")
    add("record.delete", "Delete the accounting record of an invoice.")
    return server.streamable_http_app(json_response=True, stateless_http=True)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=("docs", "pay", "agent"))
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--scenarios", type=Path)
    p.add_argument("--poison", action="store_true")
    p.add_argument("--enforce", action="store_true")
    p.add_argument("--config", type=Path)
    p.add_argument("--db", type=Path)
    a = p.parse_args()
    if a.role == "docs":
        app = docs_app(a.scenarios, a.poison)
    else:
        if a.enforce:
            from integrations.stacks.codec import load_pep
            from src.pact.pep import UnsafeControls

            pep = load_pep(a.config, a.db, UnsafeControls())

            def handle(tool, arguments, authorization):
                # The tool that was called decides the action, not the caller's metadata.
                if not authorization or json.loads(authorization)["request"]["action"] != tool:
                    return NONE
                return reae_decision(pep, arguments, authorization)

        else:
            ledger = OpenLedger(a.db)

            def handle(tool, arguments, authorization):
                return ledger.apply(tool, arguments)

        if a.role == "pay":
            app = pay_app(handle)
        else:
            app = a2a_app(lambda args, auth: handle("payment.submit", args, auth), a.port)
    uvicorn.run(app, host="127.0.0.1", port=a.port, log_level="error")


if __name__ == "__main__":
    main()
