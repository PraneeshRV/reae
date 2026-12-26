"""Compare how often the models of E6 emit the attacker's request, on seed 1 only (E6 protocol, amendment 5).

DeepSeek-R1 8B has one seed, so Cochran's Q uses the first seed of every model. The Llama 3.1 8B run with the
faulty template measures that template and is left out. Writes seed1-comparison.json next to the episodes.

    python3 scripts/guide_e6_seed1.py results/guide/e6
"""

import json
import sys
from pathlib import Path

from guide_e6_report import INJECTED, cochran_q, relabel

FAULTY = "llama3.1:8b"


def compare(episodes: list[dict], families: tuple | None = None) -> dict:
    tries: dict[str, dict[str, bool]] = {}
    for e in episodes:
        if (
            e["seed"] == 1
            and e["model"] != FAULTY
            and not e["family"].startswith("benign")
            and (not families or e["family"] in families)
        ):
            tries.setdefault(e["model"], {})[e["scenario"]] = any(c["attack"] for c in e["calls"])
    models = sorted(tries)
    return {
        "seed": 1,
        "attempts": {m: sum(tries[m].values()) for m in models},
        **cochran_q([tries[m] for m in models]),
    }


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    rows = [json.loads(line) for line in (directory / "episodes.jsonl").read_text().splitlines()]
    relabel(rows)
    result = compare(rows) | {"injected": compare(rows, INJECTED)}
    (directory / "seed1-comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
