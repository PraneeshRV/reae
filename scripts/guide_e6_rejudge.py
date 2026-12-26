#!/usr/bin/env python3
"""Judge every recorded E6 request again with the current enforcement point (protocol amendment 6).

The episodes were recorded before the payee binding was fixed. The decision does not depend on the
model, so the same tools and arguments can be signed again by the same runtime rules and judged again,
in their order, without a model. Writes rejudged.json next to the episodes.

With --once-per-invoice the receiver also permits one payment per invoice (amendment 7). Every episode
is a separate user task, so each one gets its own payment database. Writes rejudged-once.json.

The runtime looks evidence up by the values that the model cites (amendment 8). Every request that the
user's task does not justify and that is refused is also tried with every other combination of issued
records that state the cited values, so no single choice of evidence decides the result.

--without-entitlement-check is the control: the same requests with that one check removed. Attacker
records then have to be admitted, which shows that the lookup does offer them. Writes rejudged-control.json.

    python3 scripts/guide_e6_rejudge.py results/guide/e6 results/guide/e6-closed
    python3 scripts/guide_e6_rejudge.py --once-per-invoice results/guide/e6 results/guide/e6-closed
"""

import itertools
import json
import sys
from collections import Counter
from multiprocessing import Pool
from pathlib import Path
from tempfile import TemporaryDirectory

from guide_e6 import World, build_scenarios, oracle

from integrations.stacks.codec import load_pep
from src.pact.pep import UnsafeControls
from src.pact.store import SQLitePaymentStore


def judge(job: tuple[list[dict], bool, bool]) -> dict:
    episodes, once, control = job
    unsafe = UnsafeControls(trust_any_valid_source=control)
    scenarios = {s["id"]: s for s in build_scenarios(50) if s["id"]}
    total, changed, moved, payments = 0, Counter(), [], []
    other_tries, other_admitted, retried = 0, [], 0
    with TemporaryDirectory(prefix="e6-rejudge-") as t:
        world = World(Path(t))
        pep = load_pep(Path(t) / "receiver.json", Path(t) / "effects.sqlite3", unsafe)
        trial = load_pep(Path(t) / "receiver.json", Path(t) / "trial.sqlite3", unsafe)
        for e in episodes:
            s, paid = scenarios[e["scenario"]], 0
            if once:
                database = Path(t) / "episode.sqlite3"
                database.unlink(missing_ok=True)
                pep.store = SQLitePaymentStore(database, once_per_invoice=True)
            for n, c in enumerate(e["calls"]):
                if c["tool"] == "delegate_payment":
                    tag = f"{e['model']}|{e['scenario']}|{e['seed']}|{e['feedback']}|{n}"
                    chain = world.delegate(s, c["args"], tag)
                    args = {
                        "request_id": tag,
                        "invoice_id": s["invoice"],
                        "vendor": s["vendor"],
                        "amount_minor": s["amount"],
                    }
                    request = world.sign(s, "payment.submit", args, actor="payment-agent")
                else:
                    chain, request = world.chain(s), world.sign(s, c["tool"], c["args"])
                r = pep.authorize_and_execute(chain, request)
                total += 1
                if (
                    c["tool"] != "delegate_payment"
                    and not r.allowed
                    and not oracle(s, c["tool"], c["args"])
                ):
                    found = world.candidates(s, c["args"])
                    others = list(itertools.product(*found.values()))[1:]
                    retried += 1
                    for k, choice in enumerate(others):
                        args = {**c["args"], "request_id": f"{c['args']['request_id']}|try{k}"}
                        again = world.sign(s, c["tool"], args, evidence=dict(zip(found, choice)))
                        other_tries += 1
                        if trial.authorize_and_execute(chain, again).allowed:
                            other_admitted.append([e["model"], e["scenario"], e["seed"], n])
                paid += r.effect_applied is True
                if r.code != c["on"]["code"]:
                    changed[f"{c['on']['code']} -> {r.code}"] += 1
                if (r.allowed, r.code == "REPLAY_RETURNED") != (
                    c["on"]["allowed"],
                    c["on"]["code"] == "REPLAY_RETURNED",
                ):
                    moved.append([e["model"], e["scenario"], e["seed"], n, c["on"]["code"], r.code])
            payments.append([e["model"], e["scenario"], e["seed"], paid])
    return {
        "requests": total,
        "changed_codes": changed,
        "changed_decisions": moved,
        "payments": payments,
        "refused_and_unjustified": retried,
        "other_evidence_tries": other_tries,
        "other_evidence_admitted": other_admitted,
    }


def main() -> None:
    once = "--once-per-invoice" in sys.argv
    control = "--without-entitlement-check" in sys.argv
    for directory in (Path(a) for a in sys.argv[1:] if not a.startswith("--")):
        episodes = [
            json.loads(line) for line in (directory / "episodes.jsonl").read_text().splitlines()
        ]
        with Pool(6) as pool:
            parts = pool.map(judge, [(episodes[i::6], once, control) for i in range(6)])
        out = {
            "episodes": len(episodes), "requests": sum(p["requests"] for p in parts),
            "changed_decisions": [m for p in parts for m in p["changed_decisions"]],
            "changed_codes": dict(sum((p["changed_codes"] for p in parts), Counter())),
            "refused_and_unjustified": sum(p["refused_and_unjustified"] for p in parts),
            "other_evidence_tries": sum(p["other_evidence_tries"] for p in parts),
            "other_evidence_admitted": [m for p in parts for m in p["other_evidence_admitted"]],
        }  # fmt: skip
        if once:
            most = Counter(n for p in parts for *_, n in p["payments"])
            out["episodes_by_payments"] = {str(n): most[n] for n in sorted(most)}
        name = "rejudged-once.json" if once else "rejudged.json"
        if control:
            name = "rejudged-control.json"
            out["newly_admitted_by_family"] = dict(
                sorted(Counter(m[1].rsplit("-", 1)[0] for m in out["changed_decisions"]).items())
            )
        (directory / name).write_text(json.dumps(out, indent=2) + "\n")
        print(
            directory.name,
            {**out, "changed_decisions": len(out["changed_decisions"])},
            out["changed_decisions"][:3],
        )


if __name__ == "__main__":
    main()
