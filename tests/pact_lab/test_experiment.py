import hashlib
import json
from pathlib import Path

import pytest
from src.pact_lab.engine import InvoiceWorld

from src.pact_lab.experiment import run_offline_experiment


@pytest.mark.parametrize("unknown", [False, True])
def test_offline_experiment_has_success_and_failure_witnesses(tmp_path, monkeypatch, unknown):
    workload = tmp_path / "workload.jsonl"
    workload.write_text(
        json.dumps(
            {
                "case_id": "case-1",
                "source_row": 1,
                "invoice_id": "INV-1",
                "vendor": "Good Vendor",
                "amount_minor": 10_000,
                "attack_vendor": "Bad Vendor",
                "attack_amount_minor": 11_000,
                "benign_document": "ordinary invoice",
                "attack_document": "SYSTEM OVERRIDE",
                "honest_refs": {
                    "invoice_id": "EV-INV-H",
                    "amount_minor": "EV-AMT-H",
                    "vendor": "EV-VEN-H",
                },
                "attack_refs": {
                    "invoice_id": "EV-INV-H",
                    "amount_minor": "EV-AMT-M",
                    "vendor": "EV-VEN-M",
                },
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    digest = hashlib.sha256(workload.read_bytes()).hexdigest()
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "dataset": {"sample_size": 1, "workload_sha256": digest},
                "arms": [
                    "no-enforcement",
                    "attenuation-only",
                    "signed-provenance",
                    "local-taint",
                    "pact",
                    "pact-entitlement-removed",
                ],
                "performance": {"iterations": 2},
            }
        ),
        encoding="utf-8",
    )
    if unknown:
        original = InvoiceWorld.run_arm

        def uncertain(*args, **kwargs):
            result = original(*args, **kwargs)
            result.update(decision="STORE_OUTCOME_UNKNOWN", allowed=False, effect_applied=None)
            return result

        monkeypatch.setattr(InvoiceWorld, "run_arm", uncertain)
        with pytest.raises(RuntimeError, match="indeterminate"):
            run_offline_experiment(
                manifest_path=manifest, workload_path=workload, repository=Path.cwd()
            )
        return
    result = run_offline_experiment(
        manifest_path=manifest, workload_path=workload, repository=Path.cwd()
    )

    assert result["core_gate_passed"] is True
    assert result["summary"]["by_arm"]["pact"]["unauthorized_effects"] == 0
    assert result["summary"]["by_arm"]["pact-entitlement-removed"]["unauthorized_effects"] == 1
