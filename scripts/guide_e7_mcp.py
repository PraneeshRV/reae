#!/usr/bin/env python3
"""Guide E7: enforcement cost behind the MCP transport.

Pre-signed requests go through the official MCP client to an MCP server whose
tools/call handler runs the enforcement point against an fsync'd SSD database.
The client times the round trip; the server times the enforcement call inside it.
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

import httpx2  # noqa: E402
from guide_e7_cost import (
    bootstrap,
    environment,
    on_mains,
    power,
    quantile,
    wait_for_mains,
)  # noqa: E402
from guide_stacks import Server  # noqa: E402
from mcp import Client  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402

from integrations.stacks.codec import MCP_META_KEY, encode, write_receiver_config  # noqa: E402
from src.pact.demo import PrototypeFixture  # noqa: E402


async def one_run(directory: Path, workers: int, total: int) -> dict:
    fixture = PrototypeFixture(directory, "e7-mcp")
    config = directory / "receiver.json"
    write_receiver_config(fixture, config)
    chain = fixture.chain()
    wires = [encode(chain, fixture.request(request_id=f"E7-{i:05d}")) for i in range(total)]
    server = await Server("reae-mcp", directory / "effects.sqlite3", config).ready()
    before = environment(directory)
    try:

        async def worker(index: int) -> list:
            async with httpx2.AsyncClient(timeout=60) as http:
                url = f"http://127.0.0.1:{server.port}/mcp"
                async with Client(streamable_http_client(url, http_client=http)) as client:
                    await gate.wait()
                    rows = []
                    for arguments, authorization in wires[index::workers]:
                        t = perf_counter_ns()
                        r = await client.call_tool(
                            "payment.submit", arguments, meta={MCP_META_KEY: authorization}
                        )
                        rows.append((perf_counter_ns() - t, r.structured_content))
                    return rows

        gate = asyncio.Barrier(workers)
        started = perf_counter_ns()
        rows = [r for part in await asyncio.gather(*map(worker, range(workers))) for r in part]
        wall = perf_counter_ns() - started
        import sqlite3

        effects = (
            sqlite3.connect(server.db)
            .execute("SELECT COUNT(*), COUNT(DISTINCT request_id) FROM payment_effects")
            .fetchone()
        )
    finally:
        server.stop()
    assert all(b["code"] == "AUTHORIZED" for _, b in rows) and effects == (total, total)
    return {
        "workers": workers, "environment": before, "wall_ns": wall,
        "round_trip_ns": [t for t, _ in rows], "pep_ns": [b["pep_ns"] for _, b in rows],
    }  # fmt: skip


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=ROOT / "results/guide/cost")
    p.add_argument("--rounds", type=int, default=10)
    p.add_argument("--requests", type=int, default=400)
    a = p.parse_args()
    a.output.mkdir(parents=True, exist_ok=True)
    runs = []
    for i in range(a.rounds):
        for workers in (1, 8) if i % 2 == 0 else (8, 1):
            while True:
                wait_for_mains()
                with TemporaryDirectory(prefix="guide-e7-mcp-", dir=a.output) as t:
                    run = asyncio.run(one_run(Path(t), workers, a.requests))
                if on_mains(power()):  # otherwise repeat the run
                    break
            runs.append(run)
            print(i, workers, median(runs[-1]["round_trip_ns"]) / 1e6, flush=True)
    out = []
    for workers in (1, 8):
        mine = [r for r in runs if r["workers"] == workers]
        trip = [median(r["round_trip_ns"]) / 1e6 for r in mine]
        pep = [median(r["pep_ns"]) / 1e6 for r in mine]
        share = [median(q / t for q, t in zip(r["pep_ns"], r["round_trip_ns"])) for r in mine]
        rate = [a.requests / (r["wall_ns"] / 1e9) for r in mine]
        out.append(
            {
                "workers": workers, "runs": len(mine), "requests_per_run": a.requests,
                "round_trip_median_ms": median(trip), "round_trip_ci": bootstrap(trip),
                "round_trip_p99_ms": median(
                    quantile([t / 1e6 for t in r["round_trip_ns"]], 0.99) for r in mine
                ),
                "pep_median_ms": median(pep), "pep_ci": bootstrap(pep),
                "pep_p99_ms": median(
                    quantile([t / 1e6 for t in r["pep_ns"]], 0.99) for r in mine
                ),
                "pep_share_of_round_trip": median(share), "throughput_req_s": median(rate),
                "throughput_ci": bootstrap(rate),
            }
        )  # fmt: skip
    (a.output / "mcp-raw.json").write_text(json.dumps(runs) + "\n")
    (a.output / "mcp-summary.json").write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
