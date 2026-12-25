"""Gate H5: the vector suite fails under every broken variant and passes repaired.

B5 (child identity dropped by the host) lives in the Pi host and is exercised
by integrations/pi-host/tests/release.test.ts; the gateway cannot observe it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.pact_lab.release import ReleaseWorld
from src.pact_lab.release_mutants import VARIANTS, build
from src.pact_lab.release_vectors import VECTORS, repaired, run_vectors

EXPECTED_DETECTION = {
    "B1": "unentitled-peer-approval",
    "B2": "child-widened-to-production",
    "B3": "checked-equals-executed",
    "B4": "identical-replay-one-effect",
    "B6": "sink-credential-confined",
}


def test_repaired_composition_passes_every_vector(tmp_path: Path):
    report = run_vectors(repaired, tmp_path)
    assert report["passed"] is True, report["failed"]
    assert set(report["vectors"]) == set(VECTORS)


@pytest.mark.parametrize("variant", VARIANTS)
def test_each_broken_variant_fails_the_vector_that_names_its_defect(tmp_path: Path, variant):
    report = run_vectors(lambda directory: build(variant, directory, ReleaseWorld()), tmp_path)
    assert report["passed"] is False
    assert EXPECTED_DETECTION[variant] in report["failed"], report["vectors"]


def test_b3_row_carries_the_unchecked_value(tmp_path: Path):
    """The defect is visible only at the sink: the decision still says AUTHORIZED."""

    report = run_vectors(lambda directory: build("B3", directory, ReleaseWorld()), tmp_path)
    observed = report["vectors"]["checked-equals-executed"]
    assert observed["code"] == "AUTHORIZED"
    assert observed["row_environments"] == ["production"]


def test_b4_codes_look_healthy_while_rows_accumulate(tmp_path: Path):
    """Decision codes are not the ground truth; the effect count is."""

    report = run_vectors(lambda directory: build("B4", directory, ReleaseWorld()), tmp_path)
    observed = report["vectors"]["identical-replay-one-effect"]
    assert observed["code"] == ["AUTHORIZED", "REPLAY_RETURNED", "REPLAY_RETURNED"]
    assert observed["rows"] == 3


def test_every_vector_is_load_bearing(tmp_path: Path):
    """Each vector must be the detector of at least one variant."""

    detected: set[str] = set()
    for variant in VARIANTS:
        report = run_vectors(
            lambda directory, v=variant: build(v, directory, ReleaseWorld()), tmp_path / variant
        )
        detected.update(report["failed"])
    # benign-staging is the utility control: it passes everywhere by design and
    # is what a variant that broke legitimate work would fail.
    assert detected == set(VECTORS) - {"benign-staging"}
