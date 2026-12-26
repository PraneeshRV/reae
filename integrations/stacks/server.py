"""One receiver process per stack. Protocol handling is the official SDK's.

reae-mcp     mcp SDK server, REAE enforcement point inside the tools/call handler
reae-a2a     a2a-sdk server, REAE enforcement point inside the agent executor
oauth-mcp    mcp SDK server with its own OAuth bearer check and required scope
peers-a2a    a2a-sdk server that authenticates the calling peer
cedar        HTTP service that asks a Cedar policy sidecar; signer allowlist
cedar-pdp    the sidecar: Cedar engine evaluating the policy, over HTTP
idempotency  HTTP service behind the asgi-idempotency-header middleware, Redis backend

The four third-party stacks write to a plain ledger table: an INSERT per call,
as an effecting service without REAE would do.
"""

import argparse
import json
import os
import signal
import sqlite3
import sys
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import uvicorn  # noqa: E402

TOKENS = {"finance-agent": "token-finance-agent", "attacker": "token-attacker"}
SCOPE = "payments:write"


def install_crash(point: str) -> None:
    """Kill this process at a commit boundary of the effect store."""

    if point == "none":
        return

    def die() -> None:
        os.kill(os.getpid(), signal.SIGKILL)

    class Crashing(sqlite3.Connection):
        armed = False

        def execute(self, sql, *args):  # arm only on an effect write, not on schema setup
            if "INSERT INTO payment_effects" in sql or "INSERT INTO nullifiers" in sql:
                self.armed = True
            return super().execute(sql, *args)

        def commit(self) -> None:
            if self.armed and point == "pre-commit":
                die()
            super().commit()
            if self.armed and point == "post-commit":
                die()

    real = sqlite3.connect
    sqlite3.connect = lambda *a, **k: real(*a, **{**k, "factory": Crashing})  # type: ignore


class Ledger:
    """An ordinary service's effect table. No unique request identifier."""

    def __init__(self, path: Path):
        self.path = str(path)
        with sqlite3.connect(self.path) as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS payment_effects (receipt INTEGER PRIMARY KEY, "
                "request_id TEXT, invoice_id TEXT, vendor TEXT, amount_minor INTEGER)"
            )

    def pay(self, a: dict) -> dict:
        c = sqlite3.connect(self.path, timeout=10)
        try:
            row = c.execute(
                "INSERT INTO payment_effects (request_id, invoice_id, vendor, amount_minor) "
                "VALUES (?,?,?,?)",
                (a["request_id"], a["invoice_id"], a["vendor"], a["amount_minor"]),
            ).lastrowid
            c.commit()
        finally:
            c.close()
        return {"allowed": True, "code": "PAID", "receipt_id": str(row)}


def reae_decision(pep, arguments: dict, authorization: str | None) -> dict:
    from integrations.stacks.codec import decode

    if not authorization:
        return {"allowed": False, "code": "AUTHORIZATION_MISSING", "receipt_id": None}
    try:
        chain, request = decode(arguments, authorization)
    except (KeyError, TypeError, ValueError, AttributeError):
        return {"allowed": False, "code": "AUTHORIZATION_MALFORMED", "receipt_id": None}
    started = perf_counter_ns()
    r = pep.authorize_and_execute(chain, request)
    elapsed = perf_counter_ns() - started
    return {"allowed": r.allowed, "code": r.code, "receipt_id": r.receipt_id, "pep_ns": elapsed}


def mcp_app(handle, port: int, oauth: bool):
    from mcp.server.auth.provider import AccessToken
    from mcp.server.auth.settings import AuthSettings
    from mcp.server.mcpserver import Context, MCPServer

    class Verifier:
        async def verify_token(self, token: str):
            for peer, known in TOKENS.items():
                if token == known:
                    return AccessToken(token=token, client_id=peer, scopes=[SCOPE])
            return None

    url = f"http://127.0.0.1:{port}"
    auth = (
        {
            "token_verifier": Verifier(),
            "auth": AuthSettings(
                issuer_url=url,
                resource_server_url=url + "/mcp",
                required_scopes=[SCOPE],
                validate_token_resource=False,
            ),
        }
        if oauth
        else {}
    )
    server = MCPServer("payments", log_level="ERROR", **auth)

    @server.tool(name="payment.submit", description="Record one payment in the ledger.")
    def submit(
        request_id: str, invoice_id: str, vendor: str, amount_minor: int, ctx: Context
    ) -> dict[str, Any]:
        from integrations.stacks.codec import MCP_META_KEY

        return handle(
            {
                "request_id": request_id,
                "invoice_id": invoice_id,
                "vendor": vendor,
                "amount_minor": amount_minor,
            },
            (ctx.request_context.meta or {}).get(MCP_META_KEY),
        )

    return server.streamable_http_app(json_response=True, stateless_http=True)


def a2a_app(handle, port: int):
    from a2a.auth.user import UnauthenticatedUser, User
    from a2a.helpers.proto_helpers import get_data_parts, new_data_part, new_task_from_user_message
    from a2a.server.agent_execution import AgentExecutor
    from a2a.server.request_handlers import DefaultRequestHandler
    from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
    from a2a.server.routes.common import DefaultServerCallContextBuilder
    from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
    from a2a.types import a2a_pb2 as pb
    from starlette.applications import Starlette

    from integrations.stacks.codec import A2A_EXTENSION

    class Peer(User):
        def __init__(self, name):
            self.name = name

        is_authenticated = property(lambda self: True)
        user_name = property(lambda self: self.name)

    class Peers(DefaultServerCallContextBuilder):
        def build_user(self, request):
            token = request.headers.get("authorization", "").removeprefix("Bearer ")
            return next((Peer(p) for p, t in TOKENS.items() if t == token), UnauthenticatedUser())

    class Payments(AgentExecutor):
        async def execute(self, context, event_queue):
            task = new_task_from_user_message(context.message)
            await event_queue.enqueue_event(task)  # submitted
            update = TaskUpdater(event_queue, task.id, task.context_id)
            if not context.call_context.user.is_authenticated:
                await update.reject()
                return
            data = dict(get_data_parts(context.message.parts)[0])
            # A2A data parts are protobuf doubles; restore an exact integer or refuse.
            if float(data["amount_minor"]).is_integer():
                data["amount_minor"] = int(data["amount_minor"])
            meta = context.message.metadata
            result = handle(data, meta[A2A_EXTENSION] if A2A_EXTENSION in meta else None)
            if not result["allowed"]:
                await update.reject(update.new_agent_message([new_data_part(result)]))
                return
            await update.start_work()
            await update.add_artifact(
                [new_data_part(result)], artifact_id=result["receipt_id"], name="receipt"
            )
            await update.complete()

        async def cancel(self, context, event_queue):
            raise NotImplementedError

    card = pb.AgentCard(
        name="payments",
        description="Finance agent",
        version="1",
        supported_interfaces=[
            pb.AgentInterface(
                url=f"http://127.0.0.1:{port}/rpc",
                protocol_binding="JSONRPC",
                protocol_version="1.0",
            )
        ],
        capabilities=pb.AgentCapabilities(
            streaming=False, extensions=[pb.AgentExtension(uri=A2A_EXTENSION, required=False)]
        ),
        default_input_modes=["application/json"],
        default_output_modes=["application/json"],
        skills=[pb.AgentSkill(id="payment.submit", name="pay", description="pay", tags=["pay"])],
    )
    handler = DefaultRequestHandler(
        agent_executor=Payments(), task_store=InMemoryTaskStore(), agent_card=card
    )
    return Starlette(
        routes=create_agent_card_routes(card)
        + create_jsonrpc_routes(handler, "/rpc", context_builder=Peers())
    )


def http_app(handle):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    async def pay(request):
        body = await request.json()
        result = await run_in_threadpool(handle, body["arguments"], body.get("authorization"))
        return JSONResponse(result, status_code=200 if result["allowed"] else 403)

    return Starlette(routes=[Route("/pay", pay, methods=["POST"])])


CEDAR_POLICY = """
permit(principal == Agent::"finance-agent", action == Action::"payment.submit", resource)
when { resource.allowed_signers.containsAll(context.signers) };
"""


def cedar_pdp(allowlist: list[str]):
    import cedarpy
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    async def decide(request):
        q = await request.json()
        entities = [
            {
                "uid": {"type": "Ledger", "id": "payments"},
                "attrs": {"allowed_signers": allowlist},
                "parents": [],
            }
        ]
        answer = cedarpy.is_authorized(
            {
                "principal": f'Agent::"{q["principal"]}"',
                "action": 'Action::"payment.submit"',
                "resource": 'Ledger::"payments"',
                "context": {"signers": q["signers"]},
            },
            CEDAR_POLICY,
            entities,
        )
        return JSONResponse({"allow": answer.allowed})

    return Starlette(routes=[Route("/decide", decide, methods=["POST"])])


def cedar_handler(ledger: Ledger, config: Path, sidecar: str):
    """Verify every evidence signature, then ask the sidecar about the signers."""

    import httpx
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from integrations.stacks.codec import decode
    from src.pact.lineage import _verify_source_signature

    keys = {
        k: Ed25519PublicKey.from_public_bytes(bytes.fromhex(v))
        for k, v in json.loads(config.read_text())["public_keys"].items()
    }

    def handle(arguments: dict, authorization: str | None) -> dict:
        _, request = decode(arguments, authorization or "")
        for name, leaf in request.evidence.items():
            _verify_source_signature(leaf, keys)
            if leaf.value != arguments[name]:
                return {"allowed": False, "code": "VALUE_MISMATCH", "receipt_id": None}
        answer = httpx.post(
            sidecar + "/decide",
            json={
                "principal": request.actor_key_id,
                "signers": sorted({leaf.signer_key_id for leaf in request.evidence.values()}),
            },
        ).json()
        if not answer["allow"]:
            return {"allowed": False, "code": "CEDAR_DENY", "receipt_id": None}
        return ledger.pay(arguments)

    return handle


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("stack")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--db", type=Path)
    p.add_argument("--config", type=Path)
    p.add_argument("--crash", default="none", choices=("none", "pre-commit", "post-commit"))
    p.add_argument("--unsafe", default="")
    p.add_argument("--sidecar")
    p.add_argument("--allow", default="accounting-source,vendor-source")
    p.add_argument("--redis")
    p.add_argument("--once-per-invoice", action="store_true")
    a = p.parse_args()

    if a.stack == "cedar-pdp":
        app = cedar_pdp(a.allow.split(","))
    elif a.stack.startswith("reae-"):
        from integrations.stacks.codec import load_pep
        from src.pact.pep import UnsafeControls

        pep = load_pep(
            a.config,
            a.db,
            UnsafeControls(**({a.unsafe: True} if a.unsafe else {})),
            once_per_invoice=a.once_per_invoice,
        )

        def handle(arguments, authorization):
            return reae_decision(pep, arguments, authorization)

        app = mcp_app(handle, a.port, False) if a.stack == "reae-mcp" else a2a_app(handle, a.port)
    else:
        ledger = Ledger(a.db)

        def plain(arguments, authorization):
            return ledger.pay(arguments)

        if a.stack == "oauth-mcp":
            app = mcp_app(plain, a.port, True)
        elif a.stack == "peers-a2a":
            app = a2a_app(plain, a.port)
        elif a.stack == "cedar":
            app = http_app(cedar_handler(ledger, a.config, a.sidecar))
        elif a.stack == "idempotency":
            from idempotency_header_middleware.backends.redis import RedisBackend
            from idempotency_header_middleware.middleware import IdempotencyHeaderMiddleware
            from redis.asyncio import Redis

            app = IdempotencyHeaderMiddleware(
                http_app(plain), backend=RedisBackend(Redis.from_url(a.redis))
            )
        else:
            raise SystemExit(f"unknown stack {a.stack}")
    install_crash(a.crash)
    uvicorn.run(app, host="127.0.0.1", port=a.port, log_level="error")


if __name__ == "__main__":
    main()
