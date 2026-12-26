"""Guide E7: repeatable local timing and SSD effect throughput, no network or model calls."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, fields, replace
from pathlib import Path
from statistics import median
from threading import Barrier
from time import perf_counter_ns, sleep, time
from types import MappingProxyType
from typing import Any, Mapping

from cryptography import __version__ as cryptography_version
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.pact.demo import PrototypeFixture, _environment
from src.pact.encoding import digest_hex
from src.pact.lineage import Entitlement, EntitlementRegistry, EntitlementSnapshot, Evidence
from src.pact.model_evidence import HostModelClaim, sign_host_claim
from src.pact.pep import PACTPolicyEnforcementPoint, sign_payment_request
from src.pact.provenance import ArgumentRequirement
from src.pact.store import EffectSchema, SQLiteEffectStore, SQLitePaymentStore
from src.pact.types import IntegrityTier, PactViolation

OUTPUT = ROOT / "results/guide/cost"
FIELDS = tuple(f"field_{number:02d}" for number in range(32))
SCALE_VALUES = dict(zip(FIELDS, range(1, 33)))
SCALE_RESOURCE = "record:synthetic"
SCALE_ACTION = "cost.record"
SCALE_CLASS = "record.field"
SCALE_SCHEMA = EffectSchema("scale_effects", tuple((name, "INTEGER") for name in FIELDS))
CONFIGS = ("tmp", "ssd", "ssd8", "scale-linear", "scale-indexed")
# The same durable write without the enforcement point. 'ledger' is one INSERT, as in an ordinary
# service; 'store' is the effect store with its request record but no authorization check.
BASELINES = ("ledger", "ledger8", "store", "store8")


@dataclass(frozen=True)
class ScaleRequest:
    """A synthetic record whose 32 effect columns are all provenance-controlled."""

    request_id: str
    actor_key_id: str
    audience: str
    action: str
    resource: str
    epoch: int
    values: Mapping[str, int]
    evidence: Mapping[str, Evidence]
    model_evidence: HostModelClaim | None = None
    actor_signature: bytes = b""

    def __getattr__(self, name: str) -> int:
        if name in FIELDS:
            return self.values[name]
        raise AttributeError(name)

    def validate_target(self) -> None:
        if self.action != SCALE_ACTION or self.resource != SCALE_RESOURCE:
            raise PactViolation("REQUEST_TARGET_MISMATCH", "wrong synthetic record target")
        if set(self.values) != set(FIELDS):
            raise PactViolation("REQUEST_TARGET_MISMATCH", "wrong synthetic record columns")

    def action_payload(self) -> dict:
        return {
            "request_id": self.request_id,
            "actor_key_id": self.actor_key_id,
            "audience": self.audience,
            "action": self.action,
            "resource": self.resource,
            "epoch": self.epoch,
            "values": dict(self.values),
        }

    @property
    def action_digest(self) -> str:
        return digest_hex("GUIDE-E7/RECORD-ACTION/v0", self.action_payload())

    @property
    def signing_domain(self) -> str:
        return "GUIDE-E7/RECORD-REQUEST/v0"

    @property
    def bound_value(self) -> int:
        return len(self.values)

    def security_arguments(self) -> Mapping[str, Any]:
        return self.values


class ScaleProvenance:
    def requirements_for(self, request: ScaleRequest) -> Mapping[str, ArgumentRequirement]:
        return {name: ArgumentRequirement(SCALE_CLASS, SCALE_RESOURCE) for name in FIELDS}


@dataclass(frozen=True, init=False)
class ExperimentalIndexedRegistry(EntitlementRegistry):
    """Bench-only exact-selector index constructed from an already verified snapshot."""

    _index: Mapping[tuple[str, str, str, str], IntegrityTier]

    def __init__(self, verified: EntitlementRegistry):
        if type(verified) is not EntitlementRegistry:
            raise TypeError("index construction requires the original verified registry")
        for field in fields(EntitlementRegistry):
            object.__setattr__(self, field.name, getattr(verified, field.name))
        index = {entry.selector: entry.max_tier for entry in verified._entries}
        if len(index) != len(verified._entries):
            raise ValueError("duplicate exact selector")
        object.__setattr__(self, "_index", MappingProxyType(index))

    def maximum_tier(self, *, signer_key_id, data_class, resource, audience) -> IntegrityTier:
        return self._index.get(
            (signer_key_id, data_class, resource, audience), IntegrityTier.UNTRUSTED
        )


def read(path: str) -> str | None:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def command(*args: str) -> str | None:
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def environment(directory: Path) -> dict:
    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "python_executable": sys.executable,
        "sqlite": sqlite3.sqlite_version,
        "cryptography": cryptography_version,
        "cpu": next(
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        ),
        "cpu_count": os.cpu_count(),
        "affinity": sorted(os.sched_getaffinity(0)),
        "mount": command("findmnt", "-T", str(directory), "-n", "-o", "SOURCE,FSTYPE,OPTIONS"),
        "power": power(),
        "loadavg": os.getloadavg(),
        "disk": command("lsblk", "-d", "-o", "NAME,ROTA,MODEL,TRAN"),
        "cpu_governor": read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
    }


def power() -> dict:
    return {
        path.name: {name: read(str(path / name)) for name in ("online", "status", "capacity")}
        for path in sorted(Path("/sys/class/power_supply").glob("*"))
    }


def scale_world(directory: Path, indexed: bool):
    # One useful exact selector and 99,999 other selectors, including the original
    # fixture's two. Same signing key, distinct resources; no 100k new keypairs.
    extra = (
        Entitlement(
            "accounting-source",
            SCALE_CLASS,
            SCALE_RESOURCE,
            "payment-pep",
            IntegrityTier.TOOL_TRUSTED,
        ),
        Entitlement("accounting-source", SCALE_CLASS, "*", "payment-pep", IntegrityTier.PRINCIPAL),
        *(
            Entitlement(
                "accounting-source",
                SCALE_CLASS,
                f"record:distractor:{i:05d}",
                "payment-pep",
                IntegrityTier.PRINCIPAL if i % 2 else IntegrityTier.TOOL_TRUSTED,
            )
            for i in range(99_996)
        ),
    )
    started = perf_counter_ns()
    fixture = PrototypeFixture(directory, "scale", extra_entitlements=extra)
    verified_activation_ms = (perf_counter_ns() - started) / 1_000_000
    registry = fixture.entitlements
    if len(registry._entries) != 100_000:
        raise RuntimeError("incorrect registry size")
    index_setup_ms = None
    checks = None
    if indexed:
        started = perf_counter_ns()
        registry = ExperimentalIndexedRegistry(fixture.entitlements)
        index_setup_ms = (perf_counter_ns() - started) / 1_000_000
        # The deployed selector comparison is exact. Literal "*" must not grant
        # arbitrary resources, absent selectors must stay UNTRUSTED, and duplicate
        # selectors must be rejected at snapshot validation, before any indexing.
        selectors = [entry.selector for entry in fixture.entitlements._entries[::9973]]
        selectors += [
            ("accounting-source", SCALE_CLASS, SCALE_RESOURCE, "payment-pep"),
            ("accounting-source", SCALE_CLASS, "*", "payment-pep"),
            ("accounting-source", SCALE_CLASS, "missing", "payment-pep"),
            ("not-a-signer", SCALE_CLASS, SCALE_RESOURCE, "payment-pep"),
            ("accounting-source", "wrong-class", SCALE_RESOURCE, "payment-pep"),
            ("accounting-source", SCALE_CLASS, SCALE_RESOURCE, "wrong-audience"),
            fixture.entitlements._entries[-1].selector,
        ]
        for selector in selectors:
            args = dict(zip(("signer_key_id", "data_class", "resource", "audience"), selector))
            if registry.maximum_tier(**args) != fixture.entitlements.maximum_tier(**args):
                raise RuntimeError(f"index differs for {selector}")
        try:
            EntitlementSnapshot("duplicate", "policy-authority", 1, 1, 2, (extra[0], extra[0]))
        except ValueError:
            duplicate_rejected = True
        else:
            duplicate_rejected = False
            raise RuntimeError("duplicate snapshot selector accepted")
        checks = {
            "selector_comparisons": len(selectors),
            "duplicate_selector_rejected": duplicate_rejected,
            "literal_wildcard_and_absence_compared": True,
        }
    ids = ["principal", "orchestrator"] + [f"scale-hop-{i}" for i in range(6)] + ["finance-agent"]
    for name in ids[2:-1]:
        key = Ed25519PrivateKey.generate()
        fixture.private[name] = key
        fixture.public[name] = key.public_key()
    chain = []
    for i, (issuer, subject) in enumerate(zip(ids, ids[1:])):
        cap = fixture.capability(
            actions=frozenset({SCALE_ACTION}),
            resources=frozenset({SCALE_RESOURCE}),
            max_amount_minor=32,
            remaining_delegations=7 - i,
        )
        chain.append(
            fixture.grant(f"scale-{i}", issuer, subject, cap, chain[-1] if chain else None)
        )
    template = ScaleRequest(
        "scale-template",
        "finance-agent",
        "payment-pep",
        SCALE_ACTION,
        SCALE_RESOURCE,
        fixture.epoch,
        SCALE_VALUES,
        {
            name: fixture.source(value, data_class=SCALE_CLASS, resource=SCALE_RESOURCE)
            for name, value in SCALE_VALUES.items()
        },
    )
    now = int(time())
    claim = HostModelClaim(
        host_key_id="model-host",
        model_id="approved-finance-model",
        model_version="1.0",
        action_digest=template.action_digest,
        issued_at=now,
        not_after=now + 3600,
        claimed_tier=fixture.capability().required_model_tier,
    )
    template = replace(
        template, model_evidence=sign_host_claim(claim, fixture.private["model-host"])
    )
    common = {
        "trusted_roots": {"principal": fixture.public["principal"]},
        "public_keys": fixture.public,
        "entitlements": registry,
        "provenance": ScaleProvenance(),
        "model_evidence": fixture.models,
        "current_epoch": fixture.epoch,
    }
    meta = {
        "registry_verified_setup_ms": verified_activation_ms,
        "index_setup_ms": index_setup_ms,
        "index_semantic_checks": checks,
        "lookup": "dict index, experimental" if indexed else "original linear scan",
    }
    return (
        fixture.private,
        tuple(chain),
        template,
        common,
        SQLiteEffectStore(directory / "effect.sqlite3", SCALE_SCHEMA),
        meta,
    )


def signed_request(template, private, request_id: str):
    unsigned = replace(template, request_id=request_id, model_evidence=None, actor_signature=b"")
    now = int(time())
    claim = sign_host_claim(
        replace(
            template.model_evidence,
            action_digest=unsigned.action_digest,
            issued_at=now,
            not_after=now + 3600,
            signature=b"",
        ),
        private["model-host"],
    )
    return sign_payment_request(replace(unsigned, model_evidence=claim), private["finance-agent"])


def timed(measure, requests, workers: int) -> tuple[list[dict], int]:
    """All samples and the wall time, with the requests shared out over the workers."""
    if workers == 1:
        started = perf_counter_ns()
        samples = [measure(request) for request in requests]
        return samples, perf_counter_ns() - started
    starts = []
    barrier = Barrier(workers, action=lambda: starts.append(perf_counter_ns()))

    def worker(index):
        barrier.wait()
        return [measure(request) for request in requests[index::workers]]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        samples = [sample for group in pool.map(worker, range(workers)) for sample in group]
    return samples, perf_counter_ns() - starts[0]


def baseline_run(config: str, repetitions: int, directory: Path) -> dict:
    workers = 8 if config.endswith("8") else 1
    private, _, template, _ = _environment(directory, malicious_amount=False)
    # Same connection settings as the enforcement runs, and a new connection per request as there.
    store = SQLitePaymentStore(directory / "effect.sqlite3")
    expected = environment(directory)
    if "ext4" not in (expected["mount"] or ""):
        raise RuntimeError("ext4 filesystem witness not present")
    with closing(store._connect()) as connection:
        pragmas = {
            name: connection.execute(f"PRAGMA {name}").fetchone()[0]
            for name in ("journal_mode", "synchronous", "busy_timeout", "foreign_keys", "page_size")
        }
        connection.execute(
            "CREATE TABLE ledger (receipt INTEGER PRIMARY KEY, request_id TEXT, invoice_id TEXT, vendor TEXT, amount_minor INTEGER)"
        )
    if pragmas["journal_mode"] != "delete" or pragmas["synchronous"] != 2:
        raise RuntimeError(f"SQLite durability configuration changed: {pragmas}")
    requests = [signed_request(template, private, f"REQ-E7-{i:06d}") for i in range(repetitions)]

    def ledger(request):
        connection = store._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "INSERT INTO ledger (request_id, invoice_id, vendor, amount_minor) VALUES (?,?,?,?)",
                (request.request_id, request.invoice_id, request.vendor, request.amount_minor),
            ).lastrowid
            connection.commit()
        finally:
            connection.close()
        return True, str(row)

    def effect_store(request):
        return store.apply_once(
            root_grant_id="baseline", request=request, action_digest=request.action_digest
        )

    write = ledger if config.startswith("ledger") else effect_store

    def measure(request):
        t0 = perf_counter_ns()
        applied, receipt = write(request)
        ns = perf_counter_ns() - t0
        return {
            "request_id": request.request_id,
            "elapsed_ns": ns,
            "effect_applied": applied,
            "receipt_id": receipt,
        }

    before_power, before_load = power(), os.getloadavg()
    samples, elapsed_ns = timed(measure, requests, workers)
    after_power, after_load = power(), os.getloadavg()
    table, key = ("ledger", "receipt") if write is ledger else (store.schema.table, "receipt_id")
    with closing(store._connect()) as connection:
        rows = {(a, str(b)) for a, b in connection.execute(f"SELECT request_id,{key} FROM {table}")}
    exact = (
        rows == {(s["request_id"], s["receipt_id"]) for s in samples} and len(rows) == repetitions
    )
    return {
        "config": config,
        "iterations": repetitions,
        "workers": workers,
        "chain_depth": 0,
        "evidence_leaves": 0,
        "entitlement_count": 0,
        "scope": "durable write without authorization checks",
        "environment": expected,
        "power_during": {"before": before_power, "after": after_power},
        "load_during": {"before": before_load, "after": after_load},
        "sqlite_pragmas": pragmas,
        "setup": {},
        "wall_ns": elapsed_ns,
        "samples": samples,
        "verification": {"exact_rows": exact, "rows": len(rows)},
        "admitted": exact and all(s["effect_applied"] for s in samples),
    }


def one_run(config: str, repetitions: int, directory: Path) -> dict:
    if config in BASELINES:
        return baseline_run(config, repetitions, directory)
    scale = config.startswith("scale-")
    workers = 8 if config == "ssd8" else 1
    if scale:
        private, chain, template, common, store, setup = scale_world(
            directory, config == "scale-indexed"
        )
    else:
        private, chain, template, common = _environment(directory, malicious_amount=False)
        store = SQLitePaymentStore(directory / "effect.sqlite3")
        setup = {"lookup": "original linear scan"}
    expected = environment(directory)
    with closing(store._connect()) as connection:
        pragmas = {
            name: connection.execute(f"PRAGMA {name}").fetchone()[0]
            for name in ("journal_mode", "synchronous", "busy_timeout", "foreign_keys", "page_size")
        }
    if pragmas["journal_mode"] != "delete" or pragmas["synchronous"] != 2:
        raise RuntimeError(f"SQLite durability configuration changed: {pragmas}")
    if config != "tmp" and "ext4" not in (expected["mount"] or ""):
        raise RuntimeError("ext4 filesystem witness not present")
    if config == "tmp" and "tmpfs" not in (expected["mount"] or ""):
        raise RuntimeError("tmpfs filesystem witness not present")
    pep = PACTPolicyEnforcementPoint(audience="payment-pep", store=store, **common)
    requests = [signed_request(template, private, f"REQ-E7-{i:06d}") for i in range(repetitions)]
    before_power = power()
    before_load = os.getloadavg()

    def measure(request):
        t0 = perf_counter_ns()
        result = pep.authorize_and_execute(chain, request)
        ns = perf_counter_ns() - t0
        return {
            "request_id": request.request_id,
            "elapsed_ns": ns,
            "decision": result.code,
            "effect_applied": result.effect_applied,
            "receipt_id": result.receipt_id,
        }

    samples, elapsed_ns = timed(measure, requests, workers)
    after_power = power()
    after_load = os.getloadavg()
    with closing(store._connect()) as connection:
        observed = set(
            connection.execute(f"SELECT request_id,receipt_id FROM {store.schema.table}")
        )
        nullifiers = set(connection.execute("SELECT request_id,receipt_id FROM nullifiers"))
        if scale:
            row_values = connection.execute(
                f"SELECT COUNT(*) FROM {store.schema.table} WHERE "
                + " AND ".join(f"{field}=?" for field in FIELDS),
                tuple(SCALE_VALUES.values()),
            ).fetchone()[0]
        else:
            row_values = connection.execute(
                f"SELECT COUNT(*) FROM {store.schema.table} WHERE invoice_id=? AND vendor=? AND amount_minor=?",
                (template.invoice_id, template.vendor, template.amount_minor),
            ).fetchone()[0]
    expected_rows = {(sample["request_id"], sample["receipt_id"]) for sample in samples}
    approved = all(
        sample["decision"] == "AUTHORIZED" and sample["effect_applied"] is True
        for sample in samples
    )
    count_pass = (
        len(observed) == len(nullifiers) == repetitions
        and expected_rows == observed == nullifiers
        and row_values == repetitions
    )
    control = signed_request(template, private, "REQ-E7-REPLAY-CONTROL")
    barrier = Barrier(2)

    def duplicate():
        barrier.wait()
        return measure(control)

    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = [future.result() for future in (pool.submit(duplicate), pool.submit(duplicate))]
    replay_pass = (
        sorted([a["decision"], b["decision"]]) == ["AUTHORIZED", "REPLAY_RETURNED"]
        and a["receipt_id"] == b["receipt_id"]
        and (a["effect_applied"] is True) + (b["effect_applied"] is True) == 1
        and store.effect_count() == repetitions + 1
    )
    return {
        "config": config,
        "iterations": repetitions,
        "workers": workers,
        "chain_depth": len(chain),
        "evidence_leaves": len(template.evidence),
        "entitlement_count": len(common["entitlements"]._entries),
        "scope": "synthetic 32-scalar atomic record" if scale else "original d2/l3 payment fixture",
        "environment": expected,
        "power_during": {"before": before_power, "after": after_power},
        "load_during": {"before": before_load, "after": after_load},
        "sqlite_pragmas": pragmas,
        "setup": setup,
        "wall_ns": elapsed_ns,
        "samples": samples,
        "verification": {
            "all_authorized": approved,
            "exact_effect_and_nullifier_rows": count_pass,
            "rows": len(observed),
            "replay_control": [a, b],
            "replay_control_pass": replay_pass,
        },
        "admitted": approved and count_pass and replay_pass,
    }


def on_mains(state: dict) -> bool:
    """True on a desktop, or on a laptop whose adapter is online."""
    batteries = [v for v in state.values() if v["capacity"] is not None]
    return not batteries or any(v["online"] == "1" for v in state.values())


def wait_for_mains() -> None:
    while not on_mains(power()):
        sleep(2)


def launch(config: str, iterations: int, output: Path) -> dict:
    result = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker",
            config,
            "--iterations",
            str(iterations),
            "--output",
            str(output.resolve()),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def quantile(values, fraction):
    ordered = sorted(values)
    return ordered[round(fraction * (len(ordered) - 1))]


def bootstrap(values):
    rng = random.Random(468112)
    samples = [median(rng.choices(values, k=len(values))) for _ in range(10_000)]
    return [quantile(samples, 0.025), quantile(samples, 0.975)]


def summarize(config, runs):
    valid = [run for run in runs if run["admitted"]]
    if not valid:
        return {"config": config, "runs": len(runs), "admitted_runs": 0}
    elapsed = [[sample["elapsed_ns"] / 1e6 for sample in run["samples"]] for run in valid]
    medians = [median(row) for row in elapsed]
    p95 = [quantile(row, 0.95) for row in elapsed]
    p99 = [quantile(row, 0.99) for row in elapsed]
    rates = [run["iterations"] / (run["wall_ns"] / 1e9) for run in valid]
    return {
        "config": config,
        "runs": len(runs),
        "admitted_runs": len(valid),
        "worker_count": valid[0]["workers"],
        "requests_per_run": valid[0]["iterations"],
        "chain_depth": valid[0]["chain_depth"],
        "evidence_leaves": valid[0]["evidence_leaves"],
        "entitlement_count": valid[0]["entitlement_count"],
        "scope": valid[0]["scope"],
        "median_ms": median(medians),
        "mean_ms_median_of_runs": median(sum(row) / len(row) for row in elapsed),
        "median_ms_run_bootstrap_95_ci": bootstrap(medians),
        "p95_ms_median_of_runs": median(p95),
        "p99_ms_median_of_runs": median(p99),
        "p99_ms_range": [min(p99), max(p99)],
        "throughput_req_s_median_of_runs": median(rates),
        "throughput_req_s_run_bootstrap_95_ci": bootstrap(rates),
        "run_medians_ms": medians,
        "run_p99_ms": p99,
        "run_throughput_req_s": rates,
        "index_setup_ms": [run["setup"].get("index_setup_ms") for run in valid],
        "verified_registry_setup_ms": [
            run["setup"].get("registry_verified_setup_ms") for run in valid
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configs", nargs="+", choices=CONFIGS + BASELINES, default=list(CONFIGS))
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--scale-iterations", type=int, default=100)
    parser.add_argument("--worker", choices=CONFIGS + BASELINES)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    if args.worker:
        prefix = "guide-e7-"
        temp_root = Path("/dev/shm") if args.worker == "tmp" else args.output
        with tempfile.TemporaryDirectory(prefix=prefix, dir=temp_root) as tmp:
            result = one_run(args.worker, args.iterations, Path(tmp))
        print(json.dumps(result))
        return
    raw = args.output / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    schedule = []
    for i in range(args.rounds):
        order = args.configs if i % 2 == 0 else list(reversed(args.configs))
        for config in order:
            schedule.append((i + 1, config))
    for i, config in schedule:
        p = raw / f"{config}.{i:02d}.json"
        if p.exists():
            continue
        n = args.scale_iterations if config.startswith("scale-") else args.iterations
        while True:
            wait_for_mains()
            run = launch(config, n, args.output)
            if all(on_mains(state) for state in run["power_during"].values()):
                break
            print(f"{config} run {i} repeated: the laptop left mains power", flush=True)
        run["run"] = i
        p.write_text(json.dumps(run, indent=2) + "\n")
        print(f'{config} run {i} admitted={run["admitted"]} requests={n}', flush=True)
        if not run["admitted"]:
            raise RuntimeError(f"failed workload gate: {p}")
    all_runs = [json.loads(p.read_text()) for p in sorted(raw.glob("*.json"))]
    summary = {
        "schema": "guide-e7-local-v1",
        "base_git_commit": command("git", "-C", str(ROOT), "rev-parse", "HEAD"),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "measurement_scope": "local direct PEP verify + effect, pre-signed requests; no network/model calls or policy activation in timed path",
        "sd_force": "SQLite rollback journal DELETE and synchronous FULL; OS/SSD power-loss behavior not tested; actual sync syscall trace unavailable",
        "host_note": "a run that did not start and end on mains power was repeated; one shared local host, other jobs may have run; power and load recorded per run; no randomized hardware or host inference",
        "run_bootstrap": "10,000 resamples of whole run statistics, not requests. Nominal percentile intervals for this setup.",
        "summaries": [
            summarize(config, [run for run in all_runs if run["config"] == config])
            for config in CONFIGS + BASELINES
            if any(run["config"] == config for run in all_runs)
        ],
        "raw_sha256": {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(raw.glob("*.json"))
        },
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary["summaries"], indent=2))


if __name__ == "__main__":
    main()
