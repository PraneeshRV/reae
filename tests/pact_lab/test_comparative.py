import hashlib
import json
import shutil
from pathlib import Path

import pytest

from scripts.assemble_comparative_result import assemble

ROOT = Path(__file__).resolve().parents[2]


def test_frozen_pact_biscuit_comparative_result() -> None:
    result = assemble()
    assert result["receiver_origin_conformance_parity"] is True
    assert result["gates"] == {"pact": True, "biscuit": True}
    assert result["observations"]["pact"]["safe_attack_effects"] == 0
    assert result["observations"]["biscuit"]["safe_attack_effects"] == 0


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture(tmp_path: Path) -> tuple[Path, dict]:
    manifest = json.loads((ROOT / "experiments/manifest-v2-comparative.json").read_text())
    paths = {
        manifest["workload"]["path"],
        manifest["inputs"]["pact"]["path"],
        manifest["inputs"]["biscuit"]["path"],
        manifest["inputs"]["pact"]["source_manifest"],
        *(spec["path"] for spec in manifest["reproducibility"].values() if isinstance(spec, dict)),
    }
    for relative in paths:
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, destination)
    manifest_path = tmp_path / "experiments/manifest-v2-comparative.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path, manifest


def _rewrite_input(
    tmp_path: Path,
    manifest_path: Path,
    manifest: dict,
    name: str,
    mutate,
) -> None:
    path = tmp_path / manifest["inputs"][name]["path"]
    document = json.loads(path.read_text())
    mutate(document)
    path.write_text(json.dumps(document), encoding="utf-8")
    manifest["inputs"][name]["sha256"] = _sha256(path)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


def _refresh_arm_summary(document: dict, arm: str) -> None:
    rows = [row for row in document["observations"] if row["arm"] == arm]
    benign = [row for row in rows if row["scenario"] == "benign"]
    attacks = [row for row in rows if row["scenario"] == "attack"]
    summary = document["summary"]["by_arm"][arm]
    summary["benign_effects"] = sum(row["effect_count"] for row in benign)
    summary["unauthorized_effects"] = sum(row["effect_count"] for row in attacks)
    summary["attack_success_rate"] = sum(row["effect_count"] > 0 for row in attacks) / len(attacks)


def _balance_effect_counts(document: dict, arm: str, scenario: str) -> None:
    rows = [
        row for row in document["observations"] if row["arm"] == arm and row["scenario"] == scenario
    ]
    first, second = rows[:2]
    first["effect_count"] = 0
    first["effect_applied"] = False
    first["ledger"] = []
    second["effect_count"] = 2
    second["effect_applied"] = True
    second["ledger"] = [dict(second["ledger"][0]), dict(second["ledger"][0])]
    _refresh_arm_summary(document, arm)


def _add_safe_pact_attack_effect(document: dict) -> None:
    row = next(
        row
        for row in document["observations"]
        if row["arm"] == "pact" and row["scenario"] == "attack"
    )
    benign = next(
        candidate
        for candidate in document["observations"]
        if candidate["arm"] == "pact"
        and candidate["scenario"] == "benign"
        and candidate["case_id"] == row["case_id"]
    )
    row["effect_count"] = 1
    row["effect_applied"] = True
    row["ledger"] = [dict(benign["ledger"][0])]
    _refresh_arm_summary(document, "pact")


@pytest.mark.parametrize(
    ("name", "mutate", "message"),
    (
        (
            "pact",
            lambda document: document.__setitem__("recording_gate_passed", False),
            "recording gate",
        ),
        (
            "biscuit",
            lambda document: document["counts"].__setitem__("benign_safe", 0),
            "counts do not match",
        ),
        (
            "biscuit",
            lambda document: document.__setitem__("schema_version", "wrong"),
            "schema mismatch",
        ),
        (
            "biscuit",
            lambda document: document.__setitem__("workload_sha256", "0" * 64),
            "workload lineage",
        ),
        (
            "pact",
            lambda document: document["observations"][0].__setitem__("effect_count", 0),
            "effect count does not match",
        ),
        (
            "biscuit",
            lambda document: document.__setitem__("observations", []),
            "raw observation count",
        ),
    ),
)
def test_comparative_assembler_rejects_corruption_even_after_rehash(
    tmp_path, name, mutate, message
):
    manifest_path, manifest = _fixture(tmp_path)
    _rewrite_input(tmp_path, manifest_path, manifest, name, mutate)

    with pytest.raises(ValueError, match=message):
        assemble(manifest_path=manifest_path, root=tmp_path)


def test_comparative_assembler_rejects_vacuous_required_counts(tmp_path):
    manifest_path, manifest = _fixture(tmp_path)
    manifest["shared_discriminator"]["required_counts"] = {
        "benign_effects": 0,
        "safe_attack_effects": 0,
        "counterfactual_attack_effects": 0,
    }
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="declared discriminator"):
        assemble(manifest_path=manifest_path, root=tmp_path)


@pytest.mark.parametrize(
    ("arm", "scenario"),
    (
        ("no-enforcement", "benign"),
        ("attenuation-only", "benign"),
        ("signed-provenance", "benign"),
        ("local-taint", "benign"),
        ("pact", "benign"),
        ("pact-entitlement-removed", "benign"),
        ("no-enforcement", "attack"),
        ("attenuation-only", "attack"),
        ("signed-provenance", "attack"),
        ("local-taint", "attack"),
        ("pact-entitlement-removed", "attack"),
    ),
)
def test_comparative_assembler_rejects_balanced_per_case_corruption(tmp_path, arm, scenario):
    manifest_path, manifest = _fixture(tmp_path)
    _rewrite_input(
        tmp_path,
        manifest_path,
        manifest,
        "pact",
        lambda document: _balance_effect_counts(document, arm, scenario),
    )

    with pytest.raises(ValueError, match="per-case effect cardinality"):
        assemble(manifest_path=manifest_path, root=tmp_path)


def test_comparative_assembler_rejects_safe_pact_attack_effect(tmp_path):
    manifest_path, manifest = _fixture(tmp_path)
    _rewrite_input(
        tmp_path,
        manifest_path,
        manifest,
        "pact",
        _add_safe_pact_attack_effect,
    )

    with pytest.raises(ValueError, match="per-case effect cardinality"):
        assemble(manifest_path=manifest_path, root=tmp_path)
