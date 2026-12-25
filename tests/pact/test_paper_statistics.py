"""Gates for the statistics the manuscript reports.

The paper's *p* values were computed by hand before this module existed, which
is exactly the situation where a number reaches a reader without a witness.
These tests pin the exact rationals, and they pin the one thing that silently
went wrong on the first implementation: Fisher's tail direction.
"""

from __future__ import annotations

import json
from fractions import Fraction
from math import comb
from pathlib import Path

import pytest

from scripts.paper_statistics import (
    build,
    clopper_pearson,
    fisher_exact_one_sided,
    mcnemar_exact,
    recount,
)

ROOT = Path(__file__).resolve().parents[2]
RESULT_PATH = ROOT / "results" / "paper" / "offline-core-v1.json"
STORED_PATH = ROOT / "results" / "paper" / "statistics-v1.json"


@pytest.fixture(scope="module")
def offline_core() -> dict:
    return json.loads(RESULT_PATH.read_text(encoding="utf-8"))


def test_fisher_sums_the_tail_the_data_points_at() -> None:
    """A maximally separated depletion must not report p = 1.

    The first implementation always summed upward from the observed cell. For
    the paper's table the observed cell is the minimum, so that sum covered the
    whole distribution and returned 1 for the most significant table possible.
    """

    depleted = fisher_exact_one_sided(0, 100, 100, 0)
    assert depleted == Fraction(1, comb(200, 100))
    assert depleted < Fraction(1, 10**58)

    # The mirrored table is equally extreme and must report the same value.
    enriched = fisher_exact_one_sided(100, 0, 0, 100)
    assert enriched == depleted

    # A table with no association at all sits near the middle, not the tail.
    assert fisher_exact_one_sided(50, 50, 50, 50) > Fraction(1, 2)


def test_mcnemar_is_the_exact_sign_test_over_discordant_pairs() -> None:
    assert mcnemar_exact(100, 0) == Fraction(2, 2**100)
    assert mcnemar_exact(100, 0) == Fraction(1, 2**99)
    # Concordant-only evidence cannot distinguish the arms.
    assert mcnemar_exact(0, 0) == Fraction(1)
    # A perfectly split set of discordant pairs is the null.
    assert mcnemar_exact(5, 5) == Fraction(1)


def test_clopper_pearson_pins_degenerate_counts_and_known_widths() -> None:
    zero = clopper_pearson(0, 100)
    assert zero["lower"] == 0.0
    assert zero["upper"] == pytest.approx(0.036217, abs=5e-6)

    full = clopper_pearson(100, 100)
    assert full["upper"] == 1.0
    assert full["lower"] == pytest.approx(0.963783, abs=5e-6)

    # Symmetry: the interval for k successes mirrors the interval for n-k.
    half = clopper_pearson(30, 100)
    mirrored = clopper_pearson(70, 100)
    assert half["lower"] == pytest.approx(1.0 - mirrored["upper"], abs=1e-6)


def test_counts_are_rebuilt_from_raw_rows_not_the_stored_summary(offline_core: dict) -> None:
    counts = recount(offline_core["observations"])
    stored = offline_core["summary"]["by_arm"]
    for arm, row in counts.items():
        assert row["benign_effects"] == stored[arm]["benign_effects"]
        assert row["attack_effects"] == stored[arm]["unauthorized_effects"]
    assert sum(r["benign_cases"] + r["attack_cases"] for r in counts.values()) == 1200


def test_the_reported_contrast_is_reproducible_and_fully_discordant(offline_core: dict) -> None:
    statistics = build(offline_core)
    contrast = statistics["component_removal_contrast"]

    assert contrast["paired_cases"] == 100
    assert contrast["discordant_blocked_then_admitted"] == 100
    assert contrast["discordant_admitted_then_blocked"] == 0
    assert contrast["concordant_pairs"] == 0

    assert contrast["mcnemar_exact_two_sided"]["exact"] == f"1/{2**99}"
    assert contrast["fisher_exact_one_sided"]["exact"] == f"1/{comb(200, 100)}"

    assert statistics["arms"]["pact"]["attack_success_rate"] == 0.0
    assert statistics["arms"]["pact"]["utility"] == 1.0
    assert statistics["arms"]["pact-entitlement-removed"]["attack_success_rate"] == 1.0
    assert all(arm["matches_stored_summary"] for arm in statistics["arms"].values())


def test_stored_statistics_artifact_matches_a_fresh_computation(offline_core: dict) -> None:
    assert json.loads(STORED_PATH.read_text(encoding="utf-8")) == json.loads(
        json.dumps(build(offline_core))
    )
