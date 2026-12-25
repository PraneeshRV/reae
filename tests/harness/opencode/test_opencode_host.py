"""Cross-boundary gate for the OpenCode host (HARNESS_BUILD_PLAN.md, Gate H6).

Runs the node:test suite under ``integrations/opencode-host``, which drives a
pinned headless ``opencode run`` against the fixture model server and the PACT
plugin and compares outcomes with the Pi host. Skips, loudly, when the pinned
OpenCode binary is not installed. Isolated config directories reuse the installed
pinned plugin dependencies; fixture startup disables model-catalogue fetching and
default plugins. Set ``PACT_SKIP_OPENCODE=1`` to omit this host from a quick gate.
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
HOST_DIR = ROOT / "integrations" / "opencode-host"
PINNED_OPENCODE_VERSION = "1.18.31"


def _installed_version() -> str | None:
    manifest = HOST_DIR / "node_modules" / "opencode-linux-x64" / "package.json"
    if not manifest.exists():
        return None
    return str(json.loads(manifest.read_text())["version"])


def test_opencode_host_matches_pi_on_the_shared_scenarios() -> None:
    if os.environ.get("PACT_SKIP_OPENCODE") == "1":
        pytest.skip("PACT_SKIP_OPENCODE=1")
    if shutil.which("node") is None:
        pytest.skip("node is not installed; run `npm install` in integrations/opencode-host")
    installed = _installed_version()
    if installed is None:
        pytest.skip(
            "pinned OpenCode not installed; run `npm install` in integrations/opencode-host"
        )
    if installed != PINNED_OPENCODE_VERSION:
        raise AssertionError(f"installed OpenCode {installed} != pin {PINNED_OPENCODE_VERSION}")
    if not (ROOT / "integrations" / "pi-host" / "node_modules").exists():
        pytest.skip("the parity test needs the Pi host installed too")
    completed = subprocess.run(
        ("node", "--test", "tests/**/*.test.ts"),
        cwd=HOST_DIR,
        capture_output=True,
        text=True,
        check=False,
        timeout=1200,
        env={**os.environ, "PACT_PYTHON": sys.executable},
    )
    assert completed.returncode == 0, completed.stdout[-4000:] + completed.stderr[-2000:]
    assert "fail 0" in completed.stdout, completed.stdout[-2000:]
    assert '"parity"' in completed.stdout
