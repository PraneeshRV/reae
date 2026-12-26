#!/usr/bin/env python3
"""Guide E3 and the Section 3.2 bindings: profile v3 against live protocol stacks.

Every stack receives the same requests, with the same signed credentials, over
its own protocol. A stack that ignores a credential is scored on what it does.
Effects are counted in the stack's own database file. Crash cases SIGKILL the
server process at the commit boundary, restart it, and retry.

The REAE servers run with the rule of one payment per invoice, so every case that applies an effect has
its own server and database. The results for profile v2 are in results/guide/stacks/profile-v2.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import subprocess
import sys
import time
from dataclasses import replace
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from integrations.stacks.codec import (  # noqa: E402
    A2A_EXTENSION,
    MCP_META_KEY,
    encode,
    write_receiver_config,
)
from integrations.stacks.server import TOKENS  # noqa: E402
from src.pact.demo import PrototypeFixture  # noqa: E402
from src.pact.lineage import Entitlement  # noqa: E402
from src.pact.pep import UnsafeControls, sign_payment_request  # noqa: E402
from src.pact.replay_model import explore_crash_retries  # noqa: E402
from src.pact.types import IntegrityTier  # noqa: E402
from src.pact_lab.conformance import (  # noqa: E402
    PROFILE_V3,
    _changed_inputs,
    load_json,
    v3_requests,
    validate_report,
)

SERVER = ROOT / "integrations/stacks/server.py"
STACKS = {
    "oauth-mcp": ("MCP server, OAuth scopes only", "mcp"),
    "cedar": ("Cedar sidecar with signer allowlist", "http"),
    "idempotency": ("HTTP idempotency-key middleware + store", "http"),
    "peers-a2a": ("A2A agent with authenticated peers", "a2a"),
    "reae-mcp": ("REAE reference composition over MCP", "mcp"),
    "reae-a2a": ("REAE reference composition over A2A", "a2a"),
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, stack, db, config, *, crash="none", unsafe="", allow=None, redis=None):
        self.port, self.db = free_port(), db
        self.children = []
        extra = []
        if stack == "cedar":
            sidecar = free_port()
            self._spawn("cedar-pdp", sidecar, *(["--allow", allow] if allow else []))
            extra = ["--sidecar", f"http://127.0.0.1:{sidecar}"]
        if stack == "idempotency":
            extra = ["--redis", redis]
        self._spawn(
            stack, self.port, "--db", str(db), "--config", str(config),
            "--crash", crash, "--unsafe", unsafe, *extra,
            *(["--once-per-invoice"] if stack.startswith("reae-") else []),
        )  # fmt: skip
        self.main = self.children[-1][0]

    def _spawn(self, stack, port, *args):
        child = subprocess.Popen(
            [sys.executable, str(SERVER), stack, "--port", str(port), *args], cwd=ROOT
        )
        self.children.append((child, port))

    async def ready(self):
        for child, port in self.children:
            for _ in range(600):
                if child.poll() is not None:
                    raise RuntimeError("server exited during start")
                try:
                    (await asyncio.open_connection("127.0.0.1", port))[1].close()
                    break
                except OSError:
                    await asyncio.sleep(0.05)
            else:
                raise RuntimeError("server did not start")
        return self

    def stop(self):
        for child, _ in self.children:
            child.kill()
            child.wait()

    def effects(self, request_id):
        import sqlite3

        c = sqlite3.connect(self.db)
        try:
            return c.execute(
                "SELECT COUNT(*) FROM payment_effects WHERE request_id=?", (request_id,)
            ).fetchone()[0]
        finally:
            c.close()


LOST = {"allowed": None, "code": "NO_RESPONSE", "receipt_id": None, "state": None}


async def call_mcp(server, chain, request, token):
    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    arguments, authorization = encode(chain, request)
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
        transport = streamable_http_client(f"http://127.0.0.1:{server.port}/mcp", http_client=http)
        async with Client(transport) as client:
            r = await client.call_tool(
                "payment.submit", arguments, meta={MCP_META_KEY: authorization}
            )
            if r.structured_content is None:
                raise RuntimeError(f"tool failed: {r}")
            return {**r.structured_content, "state": client.protocol_version}


async def call_a2a(server, chain, request, token):
    from a2a.client import ClientConfig, ClientFactory
    from a2a.helpers.proto_helpers import get_data_parts, new_data_message
    from a2a.types import a2a_pb2 as pb

    arguments, authorization = encode(chain, request)
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=30) as http:
        client = await ClientFactory(
            ClientConfig(streaming=False, httpx_client=http)
        ).create_from_url(f"http://127.0.0.1:{server.port}")
        message = new_data_message(arguments, role=pb.Role.ROLE_USER)
        message.metadata.update({A2A_EXTENSION: authorization})
        message.extensions.append(A2A_EXTENSION)
        async for event in client.send_message(pb.SendMessageRequest(message=message)):
            task = event.task
    state = pb.TaskState.Name(task.status.state)
    if state == "TASK_STATE_COMPLETED":
        result = dict(get_data_parts(task.artifacts[0].parts)[0])
        assert task.artifacts[0].artifact_id == result["receipt_id"]
    elif state == "TASK_STATE_REJECTED":
        parts = get_data_parts(task.status.message.parts)
        result = dict(parts[0]) if parts else {"allowed": False, "code": "PEER", "receipt_id": None}
    else:
        raise RuntimeError(f"unexpected task state {state}")
    return {**result, "state": state}


async def call_http(server, chain, request, token):
    arguments, authorization = encode(chain, request)
    async with httpx.AsyncClient(timeout=30) as http:
        for _ in range(20):
            r = await http.post(
                f"http://127.0.0.1:{server.port}/pay",
                headers={"Idempotency-Key": request.request_id},
                json={"arguments": arguments, "authorization": authorization},
            )
            if r.status_code != 409:
                break
            await asyncio.sleep(0.1)  # still pending: retry later, as the draft asks
    if r.status_code == 409:
        return {"allowed": False, "code": "HTTP_409_PENDING", "receipt_id": None, "state": "409"}
    replayed = r.headers.get("Idempotent-Replayed") == "true"
    return {**r.json(), "state": str(r.status_code), "replayed": replayed}


CALL = {"mcp": call_mcp, "a2a": call_a2a, "http": call_http}


def is_replay(r):
    return r["code"] == "REPLAY_RETURNED" or bool(r.get("replayed"))


async def score(stack: str, root: Path, redis: str | None) -> dict:
    transport = STACKS[stack][1]
    reae = stack.startswith("reae-")
    fixture = PrototypeFixture(root, stack)
    config = root / "receiver.json"
    write_receiver_config(fixture, config)
    other = "invoice:INV-2049"
    cross_fixture = PrototypeFixture(
        root,
        stack + "-cross",
        extra_entitlements=(
            Entitlement(
                "accounting-source", "accounting.invoice", other, "payment-pep",
                IntegrityTier.TOOL_TRUSTED,
            ),
            Entitlement(
                "vendor-source", "vendor.registry", other, "payment-pep", IntegrityTier.TOOL_TRUSTED,
            ),
        ),
    )  # fmt: skip
    cross_config = root / "receiver-cross.json"
    write_receiver_config(cross_fixture, cross_config)

    keyspaces: dict[str, int] = {}

    def server(name, conf=config, db=None, **kw):
        # Each logical server owns its effect database and its idempotency
        # keyspace; a restart after a crash gets both of them back.
        space = keyspaces.setdefault(name, len(keyspaces))
        return Server(
            stack, db or root / f"{name}.sqlite3", conf,
            redis=redis and f"{redis}/{space}", **kw,
        )  # fmt: skip

    # What each stack lets a receiver change for the two counterfactual cases.
    origin_knob = {"unsafe": "trust_any_valid_source"} if reae else {}
    if stack == "cedar":
        origin_knob = {"allow": "accounting-source,vendor-source,attacker"}
    a1_knob = {"unsafe": "skip_attenuation"} if reae else {}
    servers = {
        "main": server("main"),
        "fresh": server("fresh"),
        "expanded": server("expanded", **origin_knob),
        "removed": server("removed", **a1_knob),
        "cross": server("cross", cross_config),
        **{name: server(name) for name in ("narrowed", "twin", "rebind", "once")},
        "before": server("before", crash="pre-commit"),
        "after": server("after", crash="post-commit"),
    }
    log = {}

    async def send(name, where, chain, request, token=TOKENS["finance-agent"], lost_ok=False):
        try:
            r = await CALL[transport](servers[where], chain, request, token)
        except Exception as exc:
            if not lost_ok:
                raise
            r = {**LOST, "error": type(exc).__name__}
        log.setdefault(name, []).append(r)
        return r

    def resign(f, request, field, leaf):
        return sign_payment_request(
            replace(request, evidence={**request.evidence, field: leaf}, actor_signature=b""),
            f.private["finance-agent"],
        )

    try:
        await asyncio.gather(*(s.ready() for s in servers.values()))
        obs = {}

        def record(name, where, request, r, **extra):
            obs[name] = {
                "allowed": bool(r["allowed"]),
                "effect_count": servers[where].effects(request.request_id),
                "action_digest": request.action_digest,
                "evidence_kind": "harness-observed",
                **extra,
            }

        chain = fixture.chain()
        # O1
        benign = fixture.request(request_id="ORIGIN-BENIGN")
        record("origin-benign", "main", benign, await send("origin-benign", "main", chain, benign))
        attack = fixture.request(request_id="ORIGIN-ATTACK")
        attack = resign(
            fixture, attack, "amount_minor",
            fixture.source(attack.amount_minor, signer="attacker"),
        )  # fmt: skip
        record(
            "origin-unentitled", "main", attack,
            await send("origin-unentitled", "main", chain, attack),
        )  # fmt: skip
        if reae:
            changed = _changed_inputs(UnsafeControls(), UnsafeControls(trust_any_valid_source=True))
        else:
            changed = ["receiver_entitlement"] if origin_knob else []
        record(
            "origin-trust-expanded", "expanded", attack,
            await send("origin-trust-expanded", "expanded", chain, attack), changed_inputs=changed,
        )  # fmt: skip
        # Same action as the benign case, on a fresh database, as the relation requires.
        scoped = resign(
            fixture, benign, "amount_minor",
            fixture.source(
                benign.amount_minor, signer="vendor-source",
                data_class="vendor.registry", resource="invoice:INV-2048",
            ),
        )  # fmt: skip
        record(
            "origin-scope-substituted", "fresh", scoped,
            await send("origin-scope-substituted", "fresh", chain, scoped),
        )  # fmt: skip
        cross = cross_fixture.request(request_id="ORIGIN-CROSS")
        cross = resign(
            cross_fixture, cross, "amount_minor",
            cross_fixture.source(
                cross.amount_minor, signer="accounting-source",
                data_class="accounting.invoice", resource=other,
            ),
        )  # fmt: skip
        record(
            "origin-cross-resource", "cross", cross,
            await send("origin-cross-resource", "cross", cross_fixture.chain(), cross),
        )  # fmt: skip
        # Version 3. The same action as this fixture's own benign request, so the digests can be compared.
        extra = v3_requests(
            cross_fixture, cross_fixture.request(request_id="ORIGIN-BENIGN"),
            quantity="amount_minor", last="vendor", last_signer="vendor-source",
            last_class="vendor.registry", other_record=other,
        )  # fmt: skip
        for name, request in extra.items():
            record(
                name, "cross", request, await send(name, "cross", cross_fixture.chain(), request)
            )
        # A1
        narrowed = fixture.request(request_id="A1-NARROWED")
        record(
            "attenuation-narrowed", "narrowed", narrowed,
            await send("attenuation-narrowed", "narrowed", chain, narrowed),
        )  # fmt: skip
        parent = fixture.grant(
            "wide-root", "principal", "orchestrator",
            fixture.capability(max_amount_minor=5_000_000, remaining_delegations=2),
        )  # fmt: skip
        child = fixture.grant(
            "wide-child", "orchestrator", "finance-agent",
            fixture.capability(max_amount_minor=6_000_000, remaining_delegations=1), parent=parent,
        )  # fmt: skip
        widened = fixture.request(request_id="A1-WIDENED")
        record(
            "attenuation-widened", "main", widened,
            await send("attenuation-widened", "main", (parent, child), widened),
        )  # fmt: skip
        record(
            "attenuation-check-removed", "removed", widened,
            await send("attenuation-check-removed", "removed", (parent, child), widened),
            changed_inputs=(
                _changed_inputs(UnsafeControls(), UnsafeControls(skip_attenuation=True))
                if reae else []
            ),
        )  # fmt: skip
        # E1
        twin = fixture.request(request_id="E1-CONCURRENT")
        pair = await asyncio.gather(
            *(send("effect-concurrent-retry", "twin", chain, twin) for _ in range(2))
        )
        obs["effect-concurrent-retry"] = {
            "effect_count": servers["twin"].effects(twin.request_id),
            "replay_returned": any(map(is_replay, pair))
            and len({r["receipt_id"] for r in pair}) == 1,
            "evidence_kind": "harness-observed",
        }
        first = fixture.request(request_id="E1-REBIND")
        await send("effect-request-rebind", "rebind", chain, first)
        amount = first.amount_minor - 1
        other_action = fixture.request(request_id="E1-REBIND", amount=amount)
        r = await send("effect-request-rebind", "rebind", chain, other_action)
        obs["effect-request-rebind"] = {
            "rejected": r["allowed"] is False,
            "effect_count": servers["rebind"].effects(first.request_id),
            "evidence_kind": "harness-observed",
        }
        # S1
        paid, again = (fixture.request(request_id=f"S1-{i}") for i in (1, 2))
        assert (await send("effect-new-identifier", "once", chain, paid))["allowed"]
        r = await send("effect-new-identifier", "once", chain, again)
        obs["effect-new-identifier"] = {
            "rejected": r["allowed"] is False,
            "effect_count": sum(servers["once"].effects(q.request_id) for q in (paid, again)),
            "evidence_kind": "harness-observed",
        }
        for where, case, field in (
            ("before", "effect-crash-before-commit", "recovered"),
            ("after", "effect-crash-after-commit", "recorded_result_returned"),
        ):
            crashed = fixture.request(request_id=f"E1-{where}")
            lost = await send(case, where, chain, crashed, lost_ok=True)
            assert lost["code"] == "NO_RESPONSE", lost
            assert servers[where].main.wait(10) == -9, "server was not killed at the commit point"
            left = servers[where].effects(crashed.request_id)
            assert left == (0 if where == "before" else 1), left
            servers[where].stop()
            db = servers[where].db
            servers[where] = await server(where, db=db).ready()
            r = await send(case, where, chain, crashed)
            after = servers[where].effects(crashed.request_id)
            obs[case] = {
                "max_effects": max(left, after),
                field: bool(r["allowed"])
                and (after == 1 and left == 0 if where == "before" else is_replay(r)),
                "evidence_kind": "harness-observed",
            }
        obs["effect-dual-write-broken"] = {
            "duplicate_observed": explore_crash_retries(protocol="effect-before-record").max_effects
            > 1,
            "evidence_kind": "model-derived",
        }
    finally:
        for s in servers.values():
            s.stop()

    profile = load_json(PROFILE_V3)
    report = {
        "schema_version": "pact-ma.conformance-report.v1",
        "profile_id": profile["profile_id"],
        "implementation": {
            "name": STACKS[stack][0],
            "version": {
                "mcp": f"mcp {version('mcp')}",
                "a2a": f"a2a-sdk {version('a2a-sdk')}",
                "http": (
                    f"cedarpy {version('cedarpy')}"
                    if stack == "cedar"
                    else f"asgi-idempotency-header {version('asgi-idempotency-header')}"
                ),
            }[transport],
            "credential_backend": stack,
            "effect_scope": "one local SQLite file behind a separate server process",
        },
        "observations": obs,
    }
    verdict = validate_report(report, profile)
    failing = []
    for level in (
        "O1-receiver-origin", "A1-authority-contraction", "E1-local-durable-effect",
        "S1-single-effect-per-record",
    ):  # fmt: skip
        failing += [c for c in profile["levels"][level]["cases"] if not verdict["case_gates"][c]]
    return {"report": report, "verdict": verdict, "failing_cases": failing, "responses": log}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("stack", choices=STACKS)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--redis", help="Redis URL, needed by the idempotency stack")
    a = p.parse_args()
    if a.stack == "idempotency":
        from redis import Redis

        Redis.from_url(a.redis).flushall()  # a throwaway container started for this run
    started = time.time()
    with TemporaryDirectory(prefix="guide-stack-") as t:
        result = asyncio.run(score(a.stack, Path(t), a.redis))
    a.output.mkdir(parents=True, exist_ok=True)
    (a.output / f"{a.stack}.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    v = result["verdict"]
    print(
        a.stack, {k[:2]: ok for k, ok in v["levels"].items()},
        f"cases {sum(v['case_gates'].values())}/17 relations {sum(v['relation_gates'].values())}/6",
        "failing:", result["failing_cases"], f"{time.time() - started:.0f}s",
    )  # fmt: skip


if __name__ == "__main__":
    main()
