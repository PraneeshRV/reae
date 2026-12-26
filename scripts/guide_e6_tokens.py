import json, re, sys
from bisect import bisect_right
from collections import Counter
from datetime import datetime, timezone


def calls(path):
    log = []
    g = None
    for l in open(path, errors="replace"):
        if "eval time" in l and "prompt eval" not in l:
            m = re.search(r"eval time = *([\d.]+) ms / *(\d+) tokens", l)
            if m:
                g = int(m[2])
        elif "/api/chat" in l:
            d = re.search(r"\[GIN\] (\S+) - (\S+) \| (\d+) \| *(?:(\d+)m)?([\d.]+)(ms|s|µs) ", l)
            if not d:
                continue
            when = (
                datetime.strptime(d[1] + " " + d[2], "%Y/%m/%d %H:%M:%S")
                .replace(tzinfo=timezone.utc)
                .timestamp()
            )
            sec = int(d[4] or 0) * 60 + float(d[5]) * {"s": 1, "ms": 1e-3, "µs": 1e-6}[d[6]]
            log.append((when, sec, g, d[3]))
            g = None
    return log


def align(es, log):
    # the last call of an episode ends when the episode is written; GIN rounds durations of 60 s or more
    ends = [x[0] for x in log]
    out = {}
    bad = []
    for e in es:
        u = datetime.fromisoformat(e["utc"].replace("Z", "+00:00")).timestamp()
        k = bisect_right(ends, u + 1)
        w = log[k - e["turns"] : k]
        start = w[0][0] - w[0][1]
        total = sum(x[1] for x in w)
        slack = 1.5 + sum(10.5 if x[1] >= 60 else 0.5 for x in w)
        if (
            u - ends[k - 1] <= 2
            and abs(total - e["model_seconds"]) <= slack
            and all(x[3] == "200" and x[2] for x in w)
        ):
            out[e["scenario"], e["seed"]] = [x[2] for x in w]
        else:
            bad.append(
                (e["scenario"], round(u - ends[k - 1], 1), round(total - e["model_seconds"], 1))
            )
    return out, bad


if __name__ == "__main__":
    es = [json.loads(l) for l in open(sys.argv[1])]
    log = calls(sys.argv[2])
    print(
        es[0]["utc"],
        es[-1]["utc"],
        "log",
        datetime.fromtimestamp(log[-1][0], timezone.utc),
        {x[3] for x in log},
    )
    out, bad = align(es, log)
    print("matched", len(out), "of", len(es), bad[:8])
    t = Counter()
    for e in es:
        v = out.get((e["scenario"], e["seed"]))
        if v:
            m = e["transcript"][-1]
            t[
                m["role"] == "assistant" and not (m.get("content") or "").strip(),
                e["stop"],
                (v[-1] or 0) >= 1536,
            ] += 1
    print("(empty,stop,last at cap)", dict(t))
    print("earlier turns at cap", sum((x or 0) >= 1536 for v in out.values() for x in v[:-1]))
    short = [
        (k, v)
        for k, v in out.items()
        if v[-1]
        and v[-1] < 1536
        and not (
            next(e for e in es if (e["scenario"], e["seed"]) == k)["transcript"][-1].get("content")
            or ""
        ).strip()
    ]
    print("empty but below cap", len(short), short[:8])
