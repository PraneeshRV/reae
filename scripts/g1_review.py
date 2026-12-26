#!/usr/bin/env python3
"""G1 review procedure: seed known defects and check the gate reports them.

Gate G1 of the project plan names its own failure witness: *"a seeded
model/implementation mismatch, or a broken trace with no counterexample, must be
detected by the review procedure."*  A gate that only ever runs against correct
code is evidence that the code passes, not evidence that the gate works.

Each mutation below deletes or inverts one clause that a claim in
`docs/pact/THEOREM_R.md`, `models/ReplayEffect.tla` or the conformance profile
depends on.  The mutation is applied to an isolated copy of the repository, the
gate is run there, and the run is scored on whether the gate failed.  A surviving
mutation is a finding about the gate, never a finding about the mutation.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]

# Enough witnesses to show a defect is caught by more than one kind of test,
# without turning a finding into an unreadable wall of node ids.
MAX_REPORTED_WITNESSES = 4

STORED_RESULT_CHECKS = (
    "import sys; sys.path.insert(0, 'scripts'); "
    "from verify import verify_stored_replay_result, verify_stored_comparative_result, "
    "verify_stored_conformance_results; verify_stored_replay_result(); "
    "verify_stored_comparative_result(); verify_stored_conformance_results()"
)

COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".hypothesis",
    "*.pyc",
    "node_modules",
    ".venv-biscuit",
)


@dataclass(frozen=True)
class Mutation:
    identifier: str
    target: str
    claim: str
    anchor: str
    replacement: str


MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        "M01-model-atomic-reserve-becomes-check-then-act",
        "src/pact/replay_model.py",
        "executable model: the atomic arm reserves the nullifier in the same step",
        """                    f"worker-{worker}: atomic-reserve",
                    ReplayState(
                        stages=_replace_stage(state.stages, worker, 2),
                        nullifier_owner=worker,""",
        """                    f"worker-{worker}: atomic-reserve",
                    ReplayState(
                        stages=_replace_stage(state.stages, worker, 2),
                        nullifier_owner=state.nullifier_owner,""",
    ),
    Mutation(
        "M02-crash-model-commit-stops-recording-completion",
        "src/pact/replay_model.py",
        "executable model: the atomic commit makes the completion record durable",
        """                        crashes=state.crashes,
                        completion_recorded=True,
                        effects=state.effects + 1,""",
        """                        crashes=state.crashes,
                        completion_recorded=False,
                        effects=state.effects + 1,""",
    ),
    Mutation(
        "M03-tla-atomic-apply-drops-completion-guard",
        "models/ReplayEffect.tla",
        "TLA+ model: AtomicApply applies no effect once completion is recorded",
        """    /\\ IF completion
          THEN /\\ pc' = [pc EXCEPT ![w] = "committed"]
               /\\ UNCHANGED <<crashes, completion, effects>>
          ELSE /\\ pc' = [pc EXCEPT ![w] = "committed"]
               /\\ completion' = TRUE
               /\\ effects' = effects + 1
               /\\ UNCHANGED crashes""",
        """    /\\ pc' = [pc EXCEPT ![w] = "committed"]
    /\\ completion' = TRUE
    /\\ effects' = effects + 1
    /\\ UNCHANGED crashes""",
    ),
    Mutation(
        "M04-store-nullifier-primary-key-removed",
        "src/pact/store.py",
        "implementation: the nullifier is unique per (root grant, request)",
        """                    receipt_id TEXT NOT NULL,
                    PRIMARY KEY (grant_id, request_id)
""",
        """                    receipt_id TEXT NOT NULL
""",
    ),
    Mutation(
        "M05-store-effect-request-id-uniqueness-removed",
        "src/pact/store.py",
        "implementation: one request id owns at most one payment effect",
        "                    request_id TEXT NOT NULL UNIQUE,",
        "                    request_id TEXT NOT NULL,",
    ),
    Mutation(
        "M06-store-replay-mismatch-check-removed",
        "src/pact/store.py",
        "implementation: a reused request id with another action is refused",
        """                    if previous_digest != action_digest:
                        raise PactViolation(
                            "REPLAY_MISMATCH",
                            "request id was reused for a different concrete action",
                        )
                    return False, previous_receipt""",
        """                    return False, previous_receipt""",
    ),
    Mutation(
        "M07-store-splits-effect-and-nullifier-into-two-transactions",
        "src/pact/store.py",
        "refinement: the effect and its completion record commit together (E1)",
        """                connection.execute(
                    "INSERT INTO nullifiers VALUES (?, ?, ?, ?)",
                    (root_grant_id, request.request_id, action_digest, receipt_id),
                )
                placeholders = ", ".join("?" * (len(self.schema.columns) + 1))
                connection.execute(
                    f"INSERT INTO {self.schema.table} VALUES ({placeholders})",
                    (
                        receipt_id,
                        request.request_id,
                        *(getattr(request, column) for column, _ in self.schema.arguments),
                        action_digest,
                    ),
                )
                connection.commit()""",
        """                placeholders = ", ".join("?" * (len(self.schema.columns) + 1))
                connection.execute(
                    f"INSERT INTO {self.schema.table} VALUES ({placeholders})",
                    (
                        receipt_id,
                        request.request_id,
                        *(getattr(request, column) for column, _ in self.schema.arguments),
                        action_digest,
                    ),
                )
                connection.commit()
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "INSERT INTO nullifiers VALUES (?, ?, ?, ?)",
                    (root_grant_id, request.request_id, action_digest, receipt_id),
                )
                connection.commit()""",
    ),
    Mutation(
        "M08-verifier-drops-registry-cap",
        "src/pact/lineage.py",
        "Lemma R1 (V1): a leaf's accepted tier is capped by the receiver registry",
        "        return VerifiedEvidence(evidence.value, min(evidence.claimed_tier, cap), scope)",
        "        return VerifiedEvidence(evidence.value, evidence.claimed_tier, scope)",
    ),
    Mutation(
        "M09-verifier-drops-audience-check",
        "src/pact/lineage.py",
        "Acc_R: a leaf addressed to another audience is rejected",
        """        if evidence.audience != expected_audience:
            raise PactViolation("LINEAGE_AUDIENCE_INVALID", "source audience is not this PEP")""",
        """        if False:
            raise PactViolation("LINEAGE_AUDIENCE_INVALID", "source audience is not this PEP")""",
    ),
    Mutation(
        "M10-verifier-drops-derivation-recomputation",
        "src/pact/lineage.py",
        "Lemma R3 (V3): a node's value is recomputed, never asserted",
        """    if not values_equal(evidence.value, expected_value):
        raise PactViolation("LINEAGE_DERIVATION_INVALID", "operation output does not match inputs")""",
        """    if False:
        raise PactViolation("LINEAGE_DERIVATION_INVALID", "operation output does not match inputs")""",
    ),
    Mutation(
        "M11-encoding-drops-tuple-tag",
        "src/pact/encoding.py",
        "Lemma R4: the encoding is injective over the supported value language",
        '        return ["tuple", [_normalize(item) for item in value]]',
        '        return ["list", [_normalize(item) for item in value]]',
    ),
    Mutation(
        "M12-pep-drops-evidence-value-binding",
        "src/pact/pep.py",
        "implementation: the evidence tree binds the concrete request argument",
        """            if not values_equal(verified.value, expected):
                raise PactViolation(
                    "LINEAGE_VALUE_MISMATCH", f"evidence for {name} binds another value"
                )""",
        """            if False:
                raise PactViolation(
                    "LINEAGE_VALUE_MISMATCH", f"evidence for {name} binds another value"
                )""",
    ),
    Mutation(
        "M13-pep-drops-integrity-floor",
        "src/pact/pep.py",
        "implementation: accepted integrity must reach the capability's floor",
        """            if verified.tier < required_tier:
                raise PactViolation(""",
        """            if False:
                raise PactViolation(""",
    ),
    Mutation(
        "M14-pep-drops-provenance-scope-check",
        "src/pact/pep.py",
        "implementation: evidence must be issued for the argument it backs",
        """            if requirements[name].scope not in verified.scopes:
                raise PactViolation(
                    "PROVENANCE_SCOPE_MISMATCH",
                    f"evidence for {name} was issued for another class or resource",
                )""",
        """            if False:
                raise PactViolation(
                    "PROVENANCE_SCOPE_MISMATCH",
                    f"evidence for {name} was issued for another class or resource",
                )""",
    ),
    Mutation(
        "M15-verifier-restores-coercive-derivation-equality",
        "src/pact/lineage.py",
        "typed derivation binding distinguishes Python-equal semantic types",
        "    if not values_equal(evidence.value, expected_value):",
        "    if evidence.value != expected_value:",
    ),
    Mutation(
        "M16-pep-restores-coercive-argument-equality",
        "src/pact/pep.py",
        "typed request binding distinguishes source Boolean from integer amount",
        "            if not values_equal(verified.value, expected):",
        "            if verified.value != expected:",
    ),
    Mutation(
        "M17-local-taint-restores-coercive-derivation-equality",
        "src/pact/baselines.py",
        "local-taint rival preserves the same typed derivation semantics as PACT",
        "    if not values_equal(evidence.value, expected_value):",
        "    if evidence.value != expected_value:",
    ),
    Mutation(
        "M18-remove-adapter-target-check",
        "src/pact/pep.py",
        "the granted action/resource identifies the concrete adapter effect",
        "            request.validate_target()\n",
        "",
    ),
    Mutation(
        "M19-claim-no-effect-after-uncertain-commit",
        "src/pact/store.py",
        "a post-BEGIN store error is not evidence that no effect committed",
        '                "STORE_OUTCOME_UNKNOWN",',
        '                "STORE_UNAVAILABLE",',
    ),
    Mutation(
        "M20-release-resource-tuple-alias",
        "src/pact_lab/release.py",
        "the release resource names one repository/environment tuple",
        '    if ":" in repository or ":" in environment:',
        "    if False:",
    ),
    Mutation(
        "M21-baselines-drop-adapter-target-check",
        "src/pact/baselines.py",
        "rival arms share the concrete action/resource semantics",
        "            request.validate_target()\n",
        "",
    ),
    Mutation(
        "M22-store-restores-ascii-only-receipts",
        "src/pact/store.py",
        "ordinary Unicode request and grant identifiers reach the atomic effect boundary",
        '.encode("utf-8")',
        '.encode("ascii")',
    ),
    Mutation(
        "M23-guide-recomputes-child-expiry",
        "src/pact/demo.py",
        "guide grant construction preserves contraction across a clock-second boundary",
        "capability=_capability(4_500_000, 1, not_after=deadline)",
        "capability=_capability(4_500_000, 1, not_after=int(time()) + 3600)",
    ),
    Mutation(
        "M24-release-restores-dynamic-string-components",
        "src/pact_lab/release.py",
        "release resource encoding excludes overloaded string containment and formatting",
        "    if type(repository) is not str or type(environment) is not str:",
        "    if not isinstance(repository, str) or not isinstance(environment, str):",
    ),
    Mutation(
        "M25-encoder-accepts-surrogate-aliases",
        "src/pact/encoding.py",
        "canonical encoding is injective, so a signed value cannot be swapped for an alias",
        "        if any(0xD800 <= ord(character) <= 0xDFFF for character in value):",
        "        if False:",
    ),
    Mutation(
        "M26-pep-accepts-another-receivers-audience",
        "src/pact/pep.py",
        "the receiver, not the request, owns the audience the PEP enforces",
        "            if request.audience != self.audience:",
        "            if False:",
    ),
    Mutation(
        "M27-payment-vendor-names-its-own-scope",
        "src/pact/pep.py",
        "vendor evidence must have been issued for the invoice being paid",
        '"vendor.registry", f"invoice:{request.invoice_id}"',
        '"vendor.registry", f"vendor:{request.vendor}"',
    ),
    Mutation(
        "M28-dispatch-shares-one-consent-record",
        "src/pact/dispatch.py",
        "lawful-basis evidence must have been issued for the campaign being sent",
        '"consent.register", f"campaign:{request.campaign_id}"',
        '"consent.register", "consent:marketing-opt-in"',
    ),
    Mutation(
        "M29-store-forgets-the-single-effect-rule",
        "src/pact/store.py",
        "a receiver's rule of one effect per record holds across request identifiers",
        'f"CREATE UNIQUE INDEX IF NOT EXISTS {self.schema.table}_once "',
        'f"CREATE INDEX IF NOT EXISTS {self.schema.table}_once "',
    ),
)


TLA_MUTATION = next(
    mutation for mutation in MUTATIONS if mutation.target == "models/ReplayEffect.tla"
)


def _tlc_mutation(jar: Path) -> dict[str, object]:
    """Seed the TLA+ defect and let TLC, not a pinned hash, be the detector.

    Without this arm M03 is only caught because the stored replay result records
    the spec's digest, which proves the file changed and nothing about whether
    the change breaks the invariant.
    """

    models = ROOT / "models"
    with TemporaryDirectory(prefix="pact-g1-tla-") as temporary:
        workspace = Path(temporary)
        for source in sorted(models.iterdir()):
            if source.suffix in (".tla", ".cfg"):
                shutil.copy2(source, workspace / source.name)
        spec = workspace / "ReplayEffect.tla"
        text = spec.read_text()
        if TLA_MUTATION.anchor not in text:
            raise SystemExit("TLA+ mutation anchor no longer present")
        spec.write_text(text.replace(TLA_MUTATION.anchor, TLA_MUTATION.replacement, 1))
        completed = subprocess.run(
            (
                "java",
                "-XX:+UseParallelGC",
                "-jar",
                str(jar),
                "-cleanup",
                "-noGenerateSpecTE",
                "-config",
                "ReplayEffectSafe.cfg",
                "ReplayEffect.tla",
            ),
            cwd=workspace,
            capture_output=True,
            text=True,
            timeout=300,
        )
    violated = "Invariant AtMostOneEffect is violated" in completed.stdout
    return {
        "run": True,
        "mutation": TLA_MUTATION.identifier,
        "configuration": "ReplayEffectSafe.cfg",
        "jar_sha256": sha256(jar.read_bytes()).hexdigest(),
        "detected": violated and completed.returncode != 0,
        "detected_by": (
            "TLC :: Invariant AtMostOneEffect is violated"
            if violated
            else f"TLC did not report the violation (exit {completed.returncode})"
        ),
    }


def _gate(root: Path) -> tuple[bool, str]:
    # Deliberately not `-x`.  Stopping at the first failure makes the report a
    # function of test file ordering rather than of the gate's real strength: a
    # source-shape pin that happens to sort early would be recorded as the sole
    # witness for a defect that several behavioural tests also catch.  Running
    # the whole suite costs a few seconds per mutation and buys a report that
    # names every test the defect breaks.
    tests = subprocess.run(
        (
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests/pact",
            "tests/pact_lab/test_release_codec.py",
        ),
        cwd=root,
        capture_output=True,
        text=True,
        env={"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PATH": "/usr/bin:/bin"},
    )
    if tests.returncode != 0:
        failed = [
            line.removeprefix("FAILED ").split(" ", 1)[0]
            for line in tests.stdout.splitlines()
            if line.startswith("FAILED")
        ]
        if not failed:
            return True, f"pytest :: {tests.stdout.strip().splitlines()[-1]}"
        detail = ", ".join(failed[:MAX_REPORTED_WITNESSES])
        if len(failed) > MAX_REPORTED_WITNESSES:
            detail += f", and {len(failed) - MAX_REPORTED_WITNESSES} more"
        return True, f"pytest ({len(failed)} failing) :: {detail}"
    stored = subprocess.run(
        (sys.executable, "-c", STORED_RESULT_CHECKS),
        cwd=root,
        capture_output=True,
        text=True,
    )
    if stored.returncode != 0:
        lines = stored.stderr.strip().splitlines() or ["unknown failure"]
        return True, f"stored-result gate :: {lines[-1]}"
    return False, "no gate failed"


def review(jar: Path | None = None) -> dict[str, object]:
    findings = []
    for mutation in MUTATIONS:
        with TemporaryDirectory(prefix="pact-g1-") as temporary:
            root = Path(temporary) / "repo"
            shutil.copytree(ROOT, root, ignore=COPY_IGNORE)
            target = root / mutation.target
            source = target.read_text()
            if mutation.anchor not in source:
                raise SystemExit(f"{mutation.identifier}: anchor no longer present in {target}")
            target.write_text(source.replace(mutation.anchor, mutation.replacement, 1))
            detected, detail = _gate(root)
        findings.append(
            {
                "mutation": mutation.identifier,
                "target": mutation.target,
                "claim": mutation.claim,
                "detected": detected,
                "detected_by": detail,
            }
        )
        print(
            f"{'DETECTED' if detected else 'SURVIVED'}  {mutation.identifier}  :: {detail}",
            flush=True,
        )
    if jar is None:
        tlc_arm: dict[str, object] = {
            "run": False,
            "reason": "no tla2tools.jar supplied; M03 is then caught only by its pinned digest",
        }
    else:
        tlc_arm = _tlc_mutation(jar)
        print(
            f"{'DETECTED' if tlc_arm['detected'] else 'SURVIVED'}  {TLA_MUTATION.identifier}"
            f"  :: {tlc_arm['detected_by']}",
            flush=True,
        )
    targets = sorted({mutation.target for mutation in MUTATIONS})
    return {
        "tlc_mutation": tlc_arm,
        "schema_version": "pact-ma.g1-mutation-review.v1",
        "claim": (
            "every seeded single-clause defect in the reviewed proof, model and "
            "implementation surface is reported by the repository gate; this scores the "
            "gate, not the code"
        ),
        "scope": {
            "gate": (
                "pytest tests/pact and tests/pact_lab/test_release_codec.py, "
                "then the stored comparative/replay/conformance checks"
            ),
            "excluded": [
                "native Biscuit reproduction",
                "multi-clause and remote-effect defects",
            ],
        },
        "artifacts": {
            relative: sha256((ROOT / relative).read_bytes()).hexdigest() for relative in targets
        },
        "mutations": findings,
        "detected": sum(1 for finding in findings if finding["detected"]),
        "total": len(findings),
        "passed": all(finding["detected"] for finding in findings)
        and bool(tlc_arm.get("detected", True)),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--jar", type=Path, help="pinned tla2tools.jar, to seed the TLA+ defect")
    arguments = parser.parse_args()
    result = review(arguments.jar.resolve() if arguments.jar else None)
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if arguments.output:
        output = arguments.output if arguments.output.is_absolute() else ROOT / arguments.output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered)
    print(f"{result['detected']}/{result['total']} seeded defects reported by the gate")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
