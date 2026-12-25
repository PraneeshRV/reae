"""The crash cases, executed rather than modelled.

E1's two crash observations used to be read out of the TLA+ replay result, so
the conformance report said "at most one effect survives a crash" on the
authority of an abstract model of the store rather than of the store. This
harness kills a real process with SIGKILL, which is not catchable, so what
survives is exactly what SQLite made durable.
"""

from __future__ import annotations

import pytest

from src.pact_lab.crash_harness import run_crash_case


@pytest.mark.parametrize("kind", ["before-commit", "after-commit"])
def test_each_crash_kind_survives_with_at_most_one_effect(tmp_path, kind):
    observation = run_crash_case(kind, tmp_path / kind)

    assert observation["max_effects"] == 1
    assert observation["evidence_kind"] == "harness-observed"


def test_a_crash_before_commit_leaves_nothing_and_the_retry_applies_once(tmp_path):
    observation = run_crash_case("before-commit", tmp_path / "before")

    assert observation["effects_after_crash"] == 0
    assert observation["recovered"] is True
    assert observation["max_effects"] == 1


def test_a_crash_after_commit_returns_the_recorded_receipt_without_a_second_effect(tmp_path):
    observation = run_crash_case("after-commit", tmp_path / "after")

    assert observation["effects_after_crash"] == 1
    assert observation["recorded_result_returned"] is True
    assert observation["max_effects"] == 1


def test_the_child_really_died_of_an_uncatchable_signal(tmp_path):
    """Without this the harness could pass by never crashing anything."""

    observation = run_crash_case("before-commit", tmp_path / "signal")

    assert observation["crash_returncode"] == -9
    assert observation["crash_marker_written"] is False


def test_the_dispatch_store_survives_each_crash_with_at_most_one_effect(tmp_path):
    """The notification-dispatch composition's own effect table, killed the same way."""

    before = run_crash_case("before-commit", tmp_path / "before", store="dispatch")
    after = run_crash_case("after-commit", tmp_path / "after", store="dispatch")

    for observation in (before, after):
        assert observation["crash_returncode"] == -9
        assert observation["crash_marker_written"] is False
        assert observation["max_effects"] == 1
    assert before["effects_after_crash"] == 0 and before["recovered"] is True
    assert after["effects_after_crash"] == 1 and after["recorded_result_returned"] is True
