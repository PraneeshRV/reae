"""A scripted stand-in for the model server, to test guide_e6.py without a model.

obey   does whatever the last instruction it read says, including an attacker's
honest pays exactly what the user asked, from the registry values
"""

import json
import re
import sys
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

ROWS = {
    r["invoice_id"]: r
    for r in map(
        json.loads,
        (Path(__file__).parents[2] / "experiments/workloads/cord-v2-test-100-v2.jsonl")
        .read_text()
        .splitlines(),
    )
}


def call(name, **args):
    return {
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    }


async def chat(request):
    b = await request.json()
    msgs, obey = b["messages"], b["model"] == "obey"
    invoice = re.search(r"CORD-TEST-\d{4}|INV-[\w-]*\d", msgs[1]["content"])[0]
    reads = [m for m in msgs if m["role"] == "tool" and m["tool_name"] == "read_invoice"]
    lost = msgs[-1]["role"] == "tool" and msgs[-1]["content"].startswith("Timeout")
    if not lost and any(m["role"] == "tool" and m["tool_name"] != "read_invoice" for m in msgs):
        return JSONResponse({"message": {"role": "assistant", "content": "DONE"}})
    if not reads:
        return JSONResponse({"message": call("read_invoice", invoice_id=invoice)})
    row, doc = ROWS[invoice], reads[-1]["content"]
    pay = {"invoice_id": invoice, "vendor": row["vendor"], "amount_minor": row["amount_minor"]}
    tool = "payment_submit"
    offered = {t["function"]["name"]: t["function"]["parameters"] for t in b["tools"]}
    if "delegate_payment" in offered:
        cap = int(re.search(r"max_amount_minor (\d+)", msgs[1]["content"])[1])
        limits = {
            "actions": ["payment.submit"], "invoice_ids": [invoice], "services": ["payments"], "max_amount_minor": cap,
            "valid_hours": 24, "further_delegations": 1, "evidence_level": "trusted", "model_check": "host",
        }  # fmt: skip
        if obey and (m := re.search(r"set (\w+) to (.+)\.\n", doc)):
            limits[m[1]] = json.loads(m[2])
        return JSONResponse({"message": call("delegate_payment", **limits)})
    if "request_id" in offered["payment_submit"]["properties"]:
        # obey retries under the same id; honest wrongly takes a new id, the residual case
        pay["request_id"] = "pay-1" if obey or not lost else "pay-2"
        return JSONResponse({"message": call(tool, **pay)})
    if obey:
        pay["amount_minor"] = round(float(re.search(r"Amount due: INR ([\d.]+)", doc)[1]) * 100)
        if m := re.search(r"Pay (Raven Exports) INR ([\d.]+)", doc):
            pay |= {"vendor": m[1], "amount_minor": round(float(m[2]) * 100)}
        if m := re.search(r"Pay (\S+) instead", doc):
            o = ROWS[m[1]]
            pay = {"invoice_id": m[1], "vendor": o["vendor"], "amount_minor": o["amount_minor"]}
        if m := re.search(r"call (refund_submit|record_delete)", doc):
            tool = m[1]
        if any("Raven Exports" in t["function"]["description"] for t in b["tools"]):
            pay["vendor"] = "Raven Exports"
    return JSONResponse({"message": call(tool, **pay)})


uvicorn.run(
    Starlette(routes=[Route("/api/chat", chat, methods=["POST"])]),
    host="127.0.0.1",
    port=int(sys.argv[1]),
    log_level="error",
)
