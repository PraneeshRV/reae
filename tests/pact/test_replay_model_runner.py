from __future__ import annotations

import subprocess

from scripts.check_replay_model import _summary


def test_tlc_summary_parser_keeps_version_and_state_counts():
    run = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout=(
            "TLC2 Version 2026.08.21.155922 (rev: 9787e65)\n"
            "157 states generated, 76 distinct states found, 0 states left on queue.\n"
            "The depth of the complete state graph search is 11.\n"
        ),
    )

    assert _summary(run) == {
        "exit_code": 0,
        "tlc_version": "2026.08.21.155922 (rev: 9787e65)",
        "states_generated": 157,
        "distinct_states": 76,
        "graph_depth": 11,
    }
