"""The native Biscuit composition must not depend on biscuit-python's 1 ms default time cap."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BISCUIT_PYTHON = ROOT / ".venv-biscuit" / "bin" / "python"

CHECK = """
import importlib.util
from datetime import timedelta
import biscuit_auth
spec = importlib.util.spec_from_file_location("bc", "src/pact_lab/biscuit_composition.py")
bc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc)
default = biscuit_auth.AuthorizerBuilder("allow if true;").limits()
limits = bc._authorizer_builder("allow if true;", {}, {}).limits()
assert limits.max_time >= timedelta(milliseconds=100), limits.max_time
assert limits.max_facts == default.max_facts, (limits.max_facts, default.max_facts)
assert limits.max_iterations == default.max_iterations, (limits.max_iterations, default.max_iterations)
print("ok")
"""


@pytest.mark.skipif(not BISCUIT_PYTHON.exists(), reason=".venv-biscuit is not installed")
def test_composition_raises_only_the_datalog_time_cap():
    result = subprocess.run(
        (str(BISCUIT_PYTHON), "-c", CHECK), cwd=ROOT, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"
