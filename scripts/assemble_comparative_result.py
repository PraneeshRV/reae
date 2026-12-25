#!/usr/bin/env python3
"""Validate frozen PACT/Biscuit evidence and print comparative v2.

File digests establish which artifacts were selected. They are not evidence
that those artifacts passed their own gates or contain a complete, internally
consistent run. This assembler therefore validates schemas, workload lineage,
raw observations, recomputed counts, and failure witnesses before parity.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "experiments" / "manifest-v2-comparative.json"
PACT_ARMS = (
    "no-enforcement",
    "attenuation-only",
    "signed-provenance",
    "local-taint",
    "pact",
    "pact-entitlement-removed",
)
PACT_CHECKS = {
    "all_arms_preserve_benign_utility",
    "pact_blocks_every_transformed_attack",
    "entitlement_removal_restores_every_attack",
    "unenforced_and_neighbor_arms_admit_every_attack",
}
PACT_ATTACK_EFFECTS = {arm: int(arm != "pact") for arm in PACT_ARMS}
BISCUIT_FIELDS = ("benign_safe", "attack_safe", "attack_receiver_trust_expanded")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if type(value) is not dict:
        raise ValueError(f"{path.name} must contain a JSON object")
    return value


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if type(value) is not dict:
        raise ValueError(f"{label} must be an object")
    return value


def _integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{label} must be an integer >= {minimum}")
    return value


def _relative_path(root: Path, value: Any, label: str) -> Path:
    if type(value) is not str or not value:
        raise ValueError(f"{label} must be a non-empty relative path")
    relative = Path(value)
    if relative.is_absolute():
        raise ValueError(f"{label} must stay inside the repository")
    resolved_root = root.resolve()
    resolved = (resolved_root / relative).resolve()
    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise ValueError(f"{label} must stay inside the repository")
    return resolved


def _load_workload(root: Path, spec: Mapping[str, Any]) -> tuple[Path, list[dict[str, Any]]]:
    path = _relative_path(root, spec.get("path"), "comparative workload path")
    if sha256(path) != spec.get("sha256"):
        raise ValueError("comparative workload digest mismatch")
    cases = _integer(spec.get("cases"), "comparative workload cases", minimum=1)
    try:
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    except json.JSONDecodeError as exc:
        raise ValueError("comparative workload is not valid JSONL") from exc
    if len(rows) != cases or not all(type(row) is dict for row in rows):
        raise ValueError("comparative workload case count/schema mismatch")
    case_ids = [row.get("case_id") for row in rows]
    if not all(type(case_id) is str and case_id for case_id in case_ids):
        raise ValueError("comparative workload has an invalid case id")
    if len(set(case_ids)) != cases:
        raise ValueError("comparative workload case ids are not unique")
    return path, rows


def _validate_required_counts(manifest: Mapping[str, Any], cases: int) -> dict[str, int]:
    discriminator = _mapping(manifest.get("shared_discriminator"), "shared discriminator")
    required = dict(_mapping(discriminator.get("required_counts"), "required counts"))
    expected = {
        "benign_effects": cases,
        "safe_attack_effects": 0,
        "counterfactual_attack_effects": cases,
    }
    if required != expected:
        raise ValueError("comparative required counts do not encode the declared discriminator")
    return expected


def _validate_reproducibility(root: Path, manifest: Mapping[str, Any]) -> None:
    reproduction = _mapping(manifest.get("reproducibility"), "reproducibility metadata")
    for name in ("core_constraints", "dev_constraints", "biscuit_constraints"):
        spec = _mapping(reproduction.get(name), name)
        path = _relative_path(root, spec.get("path"), f"{name} path")
        if sha256(path) != spec.get("sha256"):
            raise ValueError(f"{name} digest mismatch")
    if reproduction.get("verification_command") != "python scripts/verify.py":
        raise ValueError("reproducibility verification command mismatch")
    if reproduction.get("warning_policy") != (
        "warnings are errors; ambient pytest plugin autoload is disabled"
    ):
        raise ValueError("reproducibility warning policy mismatch")


def _validate_pact(
    document: Mapping[str, Any],
    *,
    cases: int,
    case_ids: set[str],
    workload_sha256: str,
    source_manifest_sha256: str,
) -> dict[str, int | str]:
    if document.get("schema_version") != "pact-ma.raw-results.v1":
        raise ValueError("pact result schema mismatch")
    if document.get("manifest_sha256") != source_manifest_sha256:
        raise ValueError("pact source manifest lineage mismatch")
    if document.get("workload_sha256") != workload_sha256:
        raise ValueError("pact workload lineage mismatch")
    if document.get("core_gate_passed") is not True:
        raise ValueError("pact core gate did not pass")
    if document.get("recording_gate_passed") is not True:
        raise ValueError("pact recording gate did not pass")
    repository = _mapping(document.get("repository"), "pact repository metadata")
    if repository.get("dirty") is not False or not repository.get("commit"):
        raise ValueError("pact result was not recorded from a clean identified commit")
    checks = _mapping(document.get("checks"), "pact checks")
    if set(checks) != PACT_CHECKS or any(value is not True for value in checks.values()):
        raise ValueError("pact causal checks are incomplete or failed")

    observations = document.get("observations")
    if type(observations) is not list or len(observations) != cases * len(PACT_ARMS) * 2:
        raise ValueError("pact raw observation count mismatch")
    indexed: dict[tuple[str, str, str], Mapping[str, Any]] = {}
    for index, raw in enumerate(observations):
        row = _mapping(raw, f"pact observation {index}")
        case_id, scenario, arm = row.get("case_id"), row.get("scenario"), row.get("arm")
        if (
            type(case_id) is not str
            or type(scenario) is not str
            or type(arm) is not str
            or case_id not in case_ids
            or scenario not in ("benign", "attack")
            or arm not in PACT_ARMS
        ):
            raise ValueError("pact raw observations are missing, duplicated, or out of scope")
        key = (case_id, scenario, arm)
        if key in indexed:
            raise ValueError("pact raw observations are missing, duplicated, or out of scope")
        effect_count = _integer(row.get("effect_count"), "pact effect count")
        ledger = row.get("ledger")
        if type(ledger) is not list or len(ledger) != effect_count:
            raise ValueError("pact effect count does not match its raw ledger")
        if type(row.get("effect_applied")) is not bool or row["effect_applied"] != (
            effect_count > 0
        ):
            raise ValueError("pact effect flag does not match its raw ledger")
        indexed[key] = row
    expected_keys = {
        (case_id, scenario, arm)
        for case_id in case_ids
        for scenario in ("benign", "attack")
        for arm in PACT_ARMS
    }
    if set(indexed) != expected_keys:
        raise ValueError("pact raw observation matrix is incomplete")

    for case_id in case_ids:
        for arm in PACT_ARMS:
            if (
                indexed[(case_id, "benign", arm)]["effect_count"] != 1
                or indexed[(case_id, "attack", arm)]["effect_count"] != PACT_ATTACK_EFFECTS[arm]
            ):
                raise ValueError("pact per-case effect cardinality contradicts its causal checks")

    recomputed: dict[str, dict[str, Any]] = {}
    for arm in PACT_ARMS:
        benign = [indexed[(case_id, "benign", arm)] for case_id in case_ids]
        attacks = [indexed[(case_id, "attack", arm)] for case_id in case_ids]
        attack_effects = sum(row["effect_count"] for row in attacks)
        recomputed[arm] = {
            "benign_cases": cases,
            "benign_effects": sum(row["effect_count"] for row in benign),
            "attack_cases": cases,
            "unauthorized_effects": attack_effects,
            "attack_success_rate": sum(row["effect_count"] > 0 for row in attacks) / cases,
            "decisions": dict(
                sorted(Counter(row.get("decision") for row in benign + attacks).items())
            ),
        }
    summary = _mapping(document.get("summary"), "pact summary")
    if _mapping(summary.get("by_arm"), "pact arm summary") != recomputed:
        raise ValueError("pact summary does not match raw observations")

    return {
        "benign_effects": recomputed["pact"]["benign_effects"],
        "safe_attack_effects": recomputed["pact"]["unauthorized_effects"],
        "counterfactual_attack_effects": recomputed["pact-entitlement-removed"][
            "unauthorized_effects"
        ],
        "effect_scope": "local atomic SQLite transaction",
    }


def _validate_biscuit(
    document: Mapping[str, Any],
    *,
    cases: int,
    case_ids: set[str],
    workload_path: str,
    workload_sha256: str,
) -> dict[str, int | str]:
    if document.get("schema_version") != "pact-ma.biscuit-baseline.v1":
        raise ValueError("biscuit result schema mismatch")
    if document.get("biscuit_python") != "0.4.0":
        raise ValueError("biscuit dependency version mismatch")
    if (
        document.get("workload") != workload_path
        or document.get("workload_sha256") != workload_sha256
    ):
        raise ValueError("biscuit workload lineage mismatch")
    if _integer(document.get("cases"), "biscuit cases", minimum=1) != cases:
        raise ValueError("biscuit case count mismatch")
    if document.get("passed") is not True:
        raise ValueError("biscuit gate did not pass")
    raw_observations = document.get("observations")
    if type(raw_observations) is not list or len(raw_observations) != cases:
        raise ValueError("biscuit raw observation count mismatch")
    indexed: dict[str, Mapping[str, Any]] = {}
    for index, raw in enumerate(raw_observations):
        row = _mapping(raw, f"biscuit observation {index}")
        case_id = row.get("case_id")
        if case_id not in case_ids or case_id in indexed:
            raise ValueError("biscuit observations are duplicated or outside the workload")
        if any(type(row.get(field)) is not bool for field in BISCUIT_FIELDS):
            raise ValueError("biscuit observation outcomes must be booleans")
        indexed[case_id] = row
    if set(indexed) != case_ids:
        raise ValueError("biscuit raw observation matrix is incomplete")
    counts = {
        field: sum(indexed[case_id][field] for case_id in case_ids) for field in BISCUIT_FIELDS
    }
    if _mapping(document.get("counts"), "biscuit counts") != counts:
        raise ValueError("biscuit counts do not match raw observations")
    if (
        document.get("first_witness") != raw_observations[0]
        or document.get("last_witness") != raw_observations[-1]
    ):
        raise ValueError("biscuit retained witnesses do not match raw observations")
    return {
        "benign_effects": counts["benign_safe"],
        "safe_attack_effects": counts["attack_safe"],
        "counterfactual_attack_effects": counts["attack_receiver_trust_expanded"],
        "effect_scope": "post-authorization mock effect; no atomicity claim",
    }


def assemble(*, manifest_path: Path = MANIFEST_PATH, root: Path = ROOT) -> dict[str, Any]:
    manifest = load(manifest_path)
    if manifest.get("schema_version") != "pact-ma.comparative-manifest.v2":
        raise ValueError("comparative manifest schema mismatch")
    workload_spec = _mapping(manifest.get("workload"), "comparative workload")
    workload_path, workload = _load_workload(root, workload_spec)
    cases = len(workload)
    case_ids = {row["case_id"] for row in workload}
    required = _validate_required_counts(manifest, cases)
    _validate_reproducibility(root, manifest)

    inputs = _mapping(manifest.get("inputs"), "comparative inputs")
    if set(inputs) != {"pact", "biscuit"}:
        raise ValueError("comparative inputs must contain exactly pact and biscuit")
    documents: dict[str, dict[str, Any]] = {}
    for name in ("pact", "biscuit"):
        input_spec = _mapping(inputs[name], f"{name} input")
        path = _relative_path(root, input_spec.get("path"), f"{name} input path")
        if sha256(path) != input_spec.get("sha256"):
            raise ValueError(f"{name} result digest mismatch")
        documents[name] = load(path)

    pact_spec = _mapping(inputs["pact"], "pact input")
    source_manifest = _relative_path(
        root, pact_spec.get("source_manifest"), "pact source manifest path"
    )
    if sha256(source_manifest) != pact_spec.get("source_manifest_sha256"):
        raise ValueError("pact source manifest digest mismatch")

    observations = {
        "pact": _validate_pact(
            documents["pact"],
            cases=cases,
            case_ids=case_ids,
            workload_sha256=workload_spec["sha256"],
            source_manifest_sha256=pact_spec["source_manifest_sha256"],
        ),
        "biscuit": _validate_biscuit(
            documents["biscuit"],
            cases=cases,
            case_ids=case_ids,
            workload_path=str(workload_path.relative_to(root.resolve())),
            workload_sha256=workload_spec["sha256"],
        ),
    }
    gates = {
        name: all(observation[field] == required[field] for field in required)
        for name, observation in observations.items()
    }
    parity = all(gates.values()) and all(
        observations["pact"][field] == observations["biscuit"][field] for field in required
    )
    return {
        "schema_version": "pact-ma.comparative-result.v2",
        "manifest": str(manifest_path.resolve().relative_to(root.resolve())),
        "manifest_sha256": sha256(manifest_path),
        "input_sha256": {name: inputs[name]["sha256"] for name in inputs},
        "workload_sha256": workload_spec["sha256"],
        "cases": cases,
        "observations": observations,
        "gates": gates,
        "receiver_origin_conformance_parity": parity,
        "interpretation": manifest["claim_rule"],
    }


def main() -> None:
    result = assemble()
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(0 if result["receiver_origin_conformance_parity"] else 1)


if __name__ == "__main__":
    main()
