"""Saved mutation evidence must agree with its declared pass flags."""

import importlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def checker(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    return importlib.import_module("verify")


def test_pristine_g1_history_and_current_evidence_pass(checker):
    checker.verify_stored_g1_review()


@pytest.mark.parametrize(
    "version,corruption",
    [
        (4, "missed-mutation"),
        (4, "wrong-count"),
        (4, "missed-tlc"),
        (7, "missed-tlc"),
        (7, "missing-tlc-verdict"),
        (7, "skipped-tlc"),
        (4, "skipped-with-verdict"),
        (7, "wrong-tlc-mutation"),
    ],
)
def test_g1_rejects_inconsistent_pass_metadata(monkeypatch, checker, version, corruption):
    target = ROOT / f"results/paper/g1-review-v{version}.json"
    original_read = Path.read_text
    result = json.loads(target.read_text())
    if corruption == "missed-mutation":
        result["mutations"][0]["detected"] = False
    elif corruption == "wrong-count":
        result["detected"] -= 1
    elif corruption == "missed-tlc":
        result["tlc_mutation"]["detected"] = False
    elif corruption == "missing-tlc-verdict":
        del result["tlc_mutation"]["detected"]
    elif corruption == "skipped-with-verdict":
        result["tlc_mutation"]["run"] = False
    elif corruption == "wrong-tlc-mutation":
        result["tlc_mutation"]["mutation"] = "not-the-seeded-tlc-mutation"
    elif corruption == "skipped-tlc":
        result["tlc_mutation"] = {"run": False, "reason": "validator-only negative control"}

    def injected(path, *args, **kwargs):
        if path == target:
            return json.dumps(result)
        return original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", injected)
    with pytest.raises(SystemExit, match="G1"):
        checker.verify_stored_g1_review()
