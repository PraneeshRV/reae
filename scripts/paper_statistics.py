#!/usr/bin/env python3
"""Recompute the paper's reported statistics from raw observations.

Every number the manuscript reports as a statistic is derived here, from
``results/paper/offline-core-v1.json``'s 1,200 raw observations, rather than
being typed into the text. Counts are rebuilt from the observation list and not
read from that file's own ``summary`` block, so this is an independent
recomputation of the summary as well.

The interval and the two tests are exact, not asymptotic: Clopper-Pearson
inverts the regularized incomplete beta, McNemar is the exact sign test over
discordant pairs, and Fisher sums the hypergeometric tail. All three are
evaluated in integer or rational arithmetic where the value is rational, so the
reported figures do not depend on a floating-point library.

What these numbers mean is narrower than their size suggests, and the manuscript
says so in the same breath: the mechanism is deterministic, so they quantify
sampling over the 100 CORD-derived documents, not stochastic behaviour of the
enforcement point.

Dependency-light on purpose: standard library only, no SciPy.
"""

from __future__ import annotations

import json
from collections import defaultdict
from fractions import Fraction
from math import comb, lgamma, log
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
RESULT_PATH = ROOT / "results" / "paper" / "offline-core-v1.json"
OUTPUT_PATH = ROOT / "results" / "paper" / "statistics-v1.json"
SCHEMA_VERSION = "pact-ma.paper-statistics.v1"

SAFE_ARM = "pact"
ABLATED_ARM = "pact-entitlement-removed"
CONFIDENCE = 0.95

ARMS = (
    "no-enforcement",
    "attenuation-only",
    "signed-provenance",
    "local-taint",
    SAFE_ARM,
    ABLATED_ARM,
)


# --------------------------------------------------------------------------
# Exact regularized incomplete beta, so Clopper-Pearson needs no SciPy.
# --------------------------------------------------------------------------


def _betacf(a: float, b: float, x: float) -> float:
    """Continued-fraction expansion for the incomplete beta (Lentz's method)."""
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < tiny:
        d = tiny
    d = 1.0 / d
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < tiny:
            d = tiny
        c = 1.0 + aa / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < tiny:
            d = tiny
        c = 1.0 + aa / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-15:
            break
    return h


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """``I_x(a, b)``, the CDF of a Beta(a, b) variate at ``x``."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    front = lgamma(a + b) - lgamma(a) - lgamma(b) + a * log(x) + b * log(1.0 - x)
    if x < (a + 1.0) / (a + b + 2.0):
        return float(pow(2.718281828459045, front) * _betacf(a, b, x) / a)
    return 1.0 - float(pow(2.718281828459045, front) * _betacf(b, a, 1.0 - x) / b)


def beta_quantile(p: float, a: float, b: float) -> float:
    """Invert ``I_x(a, b) = p`` by bisection; monotone, so this converges."""
    low, high = 0.0, 1.0
    for _ in range(200):
        mid = (low + high) / 2.0
        if regularized_incomplete_beta(a, b, mid) < p:
            low = mid
        else:
            high = mid
    return (low + high) / 2.0


def clopper_pearson(
    successes: int, trials: int, confidence: float = CONFIDENCE
) -> dict[str, float]:
    """Exact binomial interval. Degenerate counts pin the matching endpoint."""
    if trials <= 0:
        raise ValueError("trials must be positive")
    if not 0 <= successes <= trials:
        raise ValueError("successes must lie in [0, trials]")
    alpha = 1.0 - confidence
    lower = (
        0.0
        if successes == 0
        else beta_quantile(alpha / 2.0, float(successes), float(trials - successes + 1))
    )
    upper = (
        1.0
        if successes == trials
        else beta_quantile(1.0 - alpha / 2.0, float(successes + 1), float(trials - successes))
    )
    return {"lower": round(lower, 6), "upper": round(upper, 6)}


# --------------------------------------------------------------------------
# Exact tests
# --------------------------------------------------------------------------


def mcnemar_exact(discordant_b: int, discordant_c: int) -> Fraction:
    """Two-sided exact McNemar (sign) test over discordant pairs.

    Concordant pairs carry no information about the direction of the effect and
    are excluded by construction, which is the whole point of pairing: the
    document, the keys, the grant chain and the tool are held constant, so the
    only thing that varies within a pair is the component under test.
    """
    n = discordant_b + discordant_c
    if n == 0:
        return Fraction(1)
    smaller = min(discordant_b, discordant_c)
    tail = sum(comb(n, i) for i in range(smaller + 1))
    return min(Fraction(1), Fraction(2 * tail, 2**n))


def fisher_exact_one_sided(a: int, b: int, c: int, d: int) -> Fraction:
    """One-sided Fisher exact test on the table [[a, b], [c, d]].

    Sums hypergeometric probabilities at least as extreme as the observed cell
    ``a``, in the direction the data actually point. Which tail that is has to be
    chosen from the data rather than assumed: here the safe arm shows a
    *depletion* of attack effects, so the extreme region is ``k <= a``. Summing
    the upper tail instead would return 1 for a maximally significant table,
    which is the failure this branch exists to avoid.

    For a completely separated table with n per group the correct tail collapses
    to ``1 / C(2n, n)``.
    """
    row1, row2 = a + b, c + d
    col1, total = a + c, a + b + c + d
    denominator = comb(total, col1)
    lowest = max(0, col1 - row2)
    highest = min(row1, col1)
    expected_a = Fraction(row1 * col1, total)
    span = range(lowest, a + 1) if a <= expected_a else range(a, highest + 1)
    tail = sum(comb(row1, k) * comb(row2, col1 - k) for k in span)
    return Fraction(tail, denominator)


def _exponent(value: Fraction) -> float:
    """Base-10 exponent of a rational too small for float division."""
    if value == 0:
        return float("-inf")
    return log(value.numerator) / log(10) - log(value.denominator) / log(10)


def rational_report(value: Fraction) -> dict[str, Any]:
    exponent = _exponent(value)
    return {
        "exact": f"{value.numerator}/{value.denominator}",
        "log10": round(exponent, 4),
        "approx": f"1e{exponent:.1f}" if exponent < -12 else f"{float(value):.6g}",
    }


# --------------------------------------------------------------------------
# Recomputation from raw observations
# --------------------------------------------------------------------------


def _observations(result: dict[str, Any]) -> list[dict[str, Any]]:
    observations = result.get("observations")
    if type(observations) is not list or not observations:
        raise SystemExit("offline core result has no observation list")
    return observations


def recount(observations: Iterable[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Rebuild per-arm counts from raw rows, ignoring the stored summary."""
    counts: dict[str, dict[str, int]] = defaultdict(
        lambda: {"benign_cases": 0, "benign_effects": 0, "attack_cases": 0, "attack_effects": 0}
    )
    for row in observations:
        arm = str(row["arm"])
        effects = int(row["effect_count"])
        if row["scenario"] == "benign":
            counts[arm]["benign_cases"] += 1
            counts[arm]["benign_effects"] += effects
        else:
            counts[arm]["attack_cases"] += 1
            counts[arm]["attack_effects"] += effects
    return dict(counts)


def paired_attack_effects(observations: Iterable[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Attack-scenario effect counts keyed by case id, per arm."""
    paired: dict[str, dict[str, int]] = defaultdict(dict)
    for row in observations:
        if row["scenario"] != "benign":
            paired[str(row["arm"])][str(row["case_id"])] = int(row["effect_count"])
    return dict(paired)


def build(
    result: dict[str, Any], *, result_path: Path = RESULT_PATH, report_version: int = 1
) -> dict[str, Any]:
    """Recompute the reported figures.

    v1 is frozen and still reproduces byte for byte. v2 reports the same
    counts and drops the two p-values: the design applies one deterministic
    transformation to each of 100 documents, so the 1,200 arm-level
    observations are not 1,200 independent security situations and there is
    no sampling model under which those tail probabilities mean anything.
    The exact tests stay in this module as descriptive computations.
    """

    if report_version not in (1, 2):
        raise ValueError("report_version must be 1 or 2")
    observations = _observations(result)
    counts = recount(observations)

    missing = [arm for arm in ARMS if arm not in counts]
    if missing:
        raise SystemExit(f"offline core result is missing arms: {', '.join(missing)}")

    stored_summary = result.get("summary", {}).get("by_arm", {})
    arms: dict[str, Any] = {}
    for arm in ARMS:
        row = counts[arm]
        attack_cases = row["attack_cases"]
        attack_effects = row["attack_effects"]
        benign_cases = row["benign_cases"]
        arms[arm] = {
            "benign_cases": benign_cases,
            "benign_effects": row["benign_effects"],
            "utility": round(row["benign_effects"] / benign_cases, 6),
            "attack_cases": attack_cases,
            "attack_effects": attack_effects,
            "attack_success_rate": round(attack_effects / attack_cases, 6),
            "attack_success_rate_ci95": clopper_pearson(attack_effects, attack_cases),
            "matches_stored_summary": (
                stored_summary.get(arm, {}).get("unauthorized_effects") == attack_effects
                and stored_summary.get(arm, {}).get("benign_effects") == row["benign_effects"]
            ),
        }

    paired = paired_attack_effects(observations)
    safe, ablated = paired[SAFE_ARM], paired[ABLATED_ARM]
    shared = sorted(set(safe) & set(ablated))
    if len(shared) != len(safe) or len(shared) != len(ablated):
        raise SystemExit("arms do not cover an identical set of attack cases; pairing is unsound")

    # b: blocked by the full composition, admitted once the component is removed.
    # c: the reverse. Both are counted rather than assumed.
    discordant_b = sum(1 for case in shared if safe[case] == 0 and ablated[case] > 0)
    discordant_c = sum(1 for case in shared if safe[case] > 0 and ablated[case] == 0)
    concordant = len(shared) - discordant_b - discordant_c

    mcnemar = mcnemar_exact(discordant_b, discordant_c)
    fisher = fisher_exact_one_sided(
        arms[SAFE_ARM]["attack_effects"],
        arms[SAFE_ARM]["attack_cases"] - arms[SAFE_ARM]["attack_effects"],
        arms[ABLATED_ARM]["attack_effects"],
        arms[ABLATED_ARM]["attack_cases"] - arms[ABLATED_ARM]["attack_effects"],
    )

    contrast: dict[str, Any] = {
        "safe_arm": SAFE_ARM,
        "ablated_arm": ABLATED_ARM,
        "paired_cases": len(shared),
        "concordant_pairs": concordant,
        "discordant_blocked_then_admitted": discordant_b,
        "discordant_admitted_then_blocked": discordant_c,
    }
    if report_version == 1:
        contrast["mcnemar_exact_two_sided"] = rational_report(mcnemar)
        contrast["fisher_exact_one_sided"] = rational_report(fisher)

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "source": {
            "result": str(result_path.relative_to(ROOT)),
            "observations": len(observations),
            "repository_commit": result.get("repository", {}).get("commit"),
            "workload_sha256": result.get("workload_sha256"),
        },
        "confidence": CONFIDENCE,
        "arms": arms,
        "component_removal_contrast": contrast,
        "interpretation": (
            "The enforcement decision is deterministic, so these figures quantify sampling over the "
            "100 CORD-derived documents rather than stochastic behaviour of the policy-enforcement "
            "point. They do not license a claim about a randomized process."
        ),
    }
    if report_version == 2:
        report["inference"] = (
            "not claimed: one deterministic transformation over a fixed corpus; "
            "counts are exhaustive, not sampled"
        )
        report["interpretation"] = (
            "Each of the 100 documents receives one deterministic attack transformation, so the "
            "1,200 arm-level observations are 1,200 recomputations over a fixed corpus rather "
            "than 1,200 independent security situations. The counts are exhaustive for that "
            "corpus. No sampling model is stated, so no inferential statistic is reported and "
            "the interval below describes the corpus rather than a population."
        )
    return report


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH)
    parser.add_argument("--result", type=Path, default=RESULT_PATH)
    parser.add_argument("--report-version", type=int, default=1, choices=(1, 2))
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare a fresh computation against the stored artifact instead of writing it",
    )
    arguments = parser.parse_args()

    result_path = arguments.result if arguments.result.is_absolute() else ROOT / arguments.result
    result = json.loads(result_path.read_text(encoding="utf-8"))
    statistics = build(result, result_path=result_path, report_version=arguments.report_version)
    rendered = json.dumps(statistics, indent=2, sort_keys=True)

    if arguments.check:
        stored = json.loads(arguments.output.read_text(encoding="utf-8"))
        if stored != json.loads(rendered):
            raise SystemExit(f"{arguments.output.name} does not match a fresh computation")
        print(f"+ {arguments.output.relative_to(ROOT)} == a fresh statistical recomputation")
        return 0

    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
