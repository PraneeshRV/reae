"""Cross-boundary gate for the Pi host spike (HARNESS_BUILD_PLAN.md, Gates H0/H1).

The Node tests under ``integrations/pi-host/tests`` inspect the marker sink
directly. This module runs them from the repository gate and re-reads the
structured trace so the Python side asserts the seam facts independently of the
Node assertions. It skips, loudly, when the pinned Pi package is not installed
so a clean checkout without Node still passes ``scripts/verify.py``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
HOST_DIR = ROOT / "integrations" / "pi-host"
PINNED_PI_VERSION = "0.85.1"


def _installed_pi_version() -> str | None:
    manifest = HOST_DIR / "node_modules" / "@earendil-works" / "pi-coding-agent" / "package.json"
    if not manifest.exists():
        return None
    return str(json.loads(manifest.read_text())["version"])


def _require_host() -> None:
    if shutil.which("node") is None:
        pytest.skip("node is not installed; run `npm install` in integrations/pi-host")
    installed = _installed_pi_version()
    if installed is None:
        pytest.skip("pinned Pi package not installed; run `npm install` in integrations/pi-host")
    if installed != PINNED_PI_VERSION:
        raise AssertionError(f"installed Pi {installed} does not match pin {PINNED_PI_VERSION}")


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    # The release gateway is spawned by the Node tests as a Python subprocess;
    # point it at the interpreter running this gate rather than whatever
    # `python3` resolves to on PATH.
    return subprocess.run(
        ("node", *args),
        cwd=HOST_DIR,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
        env={**os.environ, "PACT_PYTHON": sys.executable},
    )


def test_pi_host_negative_controls_pass() -> None:
    _require_host()
    completed = _run("--test", "tests/**/*.test.ts")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "fail 0" in completed.stdout, completed.stdout


def test_pi_host_trace_binds_parent_and_child_calls() -> None:
    _require_host()
    completed = _run("src/run-trace.ts")
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["pi"]["version"] == PINNED_PI_VERSION

    denied, allowed = report["scenarios"]

    # Denied run: the sink shows no effect for either the parent or the child.
    assert denied["markers"] == {"parent-marker": False, "child-marker": False}
    assert denied["redemptions"] == []
    probe_records = [t for t in denied["trace"] if t["toolName"] == "pact_probe"]
    assert [t["verdict"] for t in probe_records] == ["deny", "deny"]
    parent_call, child_call = probe_records
    assert parent_call["hostSessionId"] == denied["parentSessionId"]
    assert parent_call["lineage"] == {"kind": "parent"}
    assert child_call["hostSessionId"].startswith("child-")
    assert child_call["headerParentSession"] == denied["parentSessionId"]
    assert child_call["lineage"]["parentSessionId"] == denied["parentSessionId"]
    delegate = next(t for t in denied["trace"] if t["toolName"] == "pact_delegate")
    assert child_call["lineage"]["delegateToolCallId"] == delegate["toolCallId"]
    assert child_call["executedArgs"] == {
        "marker": "child-marker",
        "note": "fixture probe for child-marker",
    }
    assert all(t["rawMatchesExecuted"] is True for t in denied["trace"])

    # Allowed run: exactly one effect per admitted call, each redeemed once.
    assert allowed["markers"] == {"parent-marker": True, "child-marker": True}
    assert [r["outcome"] for r in allowed["redemptions"]] == ["redeemed", "redeemed"]
    admitted = {t["argsDigest"] for t in allowed["trace"] if t["toolName"] == "pact_probe"}
    assert {r["expectedDigest"] for r in allowed["redemptions"]} == admitted
