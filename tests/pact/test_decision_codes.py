"""The decision-code surface is a claim, so pin it instead of asserting it.

The implementation-review deck and the paper both quote a count of stable
decision codes.  Nothing derived that count, so it drifted: the deck said 35
while the source carried 34, and a reviewer who counted the slide would have
found the mismatch before we did.  This module reads the codes out of the source
and pins the exact set, so adding or renaming one fails here and the number in
the deck can cite a test rather than a memory.

The set is deliberately spelled out rather than counted.  A test that only
checked the length would pass on a rename, which is the change most likely to
break a caller matching on a code string.
"""

from __future__ import annotations

import ast
from pathlib import Path

from src.pact.pep import AuthorizationResult

SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"

# Refusals. Every one is raised as a PactViolation and reaches the caller as an
# AuthorizationResult with allowed=False.
REFUSAL_CODES = frozenset(
    {
        "ACTOR_NOT_HOLDER",
        "ACTOR_PROOF_INVALID",
        "CAPABILITY_COVERAGE_FAILED",
        "CAPABILITY_WIDENING",
        "CHAIN_CONTINUITY_INVALID",
        # The receiver's optional rule of one effect per record.
        "EFFECT_ALREADY_RECORDED",
        "EPOCH_MISMATCH",
        "GRANT_CHAIN_EMPTY",
        "GRANT_EXPIRED",
        "GRANT_SIGNATURE_INVALID",
        "INSUFFICIENT_INTEGRITY",
        "ISSUER_UNKNOWN",
        "LINEAGE_AUDIENCE_INVALID",
        "LINEAGE_DERIVATION_INVALID",
        "LINEAGE_INCOMPLETE",
        "LINEAGE_OPERATION_INVALID",
        "LINEAGE_SIGNATURE_INVALID",
        "LINEAGE_VALUE_MISMATCH",
        "MODEL_EVIDENCE_REJECTED",
        "PARENT_DIGEST_INVALID",
        # External finding X1 (2026-09-05). Evidence was accepted for an
        # argument it was never issued for, and a receiver policy that failed
        # to name every security argument left arguments unrequired.
        "PROVENANCE_POLICY_INCOMPLETE",
        "PROVENANCE_SCOPE_MISMATCH",
        "REGISTRY_EXPIRED",
        "REGISTRY_ID_MISMATCH",
        "REGISTRY_ISSUER_UNTRUSTED",
        "REGISTRY_NOT_YET_VALID",
        "REGISTRY_ROLLBACK_DETECTED",
        "REGISTRY_SIGNATURE_INVALID",
        "REGISTRY_SNAPSHOT_MISMATCH",
        "REGISTRY_VERSION_NOT_ACTIVE",
        "REPLAY_MISMATCH",
        "REQUEST_ID_COLLISION",
        "REQUEST_AUDIENCE_MISMATCH",
        # A request field the canonical encoder
        # rejects used to escape the enforcement point as a raw ValueError.
        "REQUEST_ENCODING_INVALID",
        "REQUEST_TARGET_MISMATCH",
        "ROOT_PARENT_INVALID",
        "ROOT_UNTRUSTED",
        "STORE_CONFLICT",
        # G1 finding R3. A store lock timeout used to escape the enforcement
        # point as a raw sqlite3.OperationalError instead of a decision.
        "STORE_UNAVAILABLE",
        # allowed=False is no successful acknowledgement, not proof of rollback.
        "STORE_OUTCOME_UNKNOWN",
    }
)

# Outcomes. Both carry allowed=True; only the first applies an effect.
OUTCOME_CODES = frozenset({"AUTHORIZED", "REPLAY_RETURNED"})

DECISION_CODES = REFUSAL_CODES | OUTCOME_CODES


def _violation_codes_in_source() -> set[str]:
    codes: set[str] = set()
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.Call):
                continue
            if not (isinstance(node.func, ast.Name) and node.func.id == "PactViolation"):
                continue
            if node.args and isinstance(node.args[0], ast.Constant):
                codes.add(node.args[0].value)
    return codes


def test_the_refusal_codes_in_the_source_are_exactly_the_pinned_set() -> None:
    assert _violation_codes_in_source() == set(REFUSAL_CODES)


def test_the_quoted_decision_code_count_is_derived_from_the_pinned_set() -> None:
    """The number the deck and the paper are allowed to quote."""

    assert len(DECISION_CODES) == 42
    assert len(REFUSAL_CODES) == 40
    assert not REFUSAL_CODES & OUTCOME_CODES


def test_every_code_is_screaming_snake_case() -> None:
    """Callers match on these strings, so the shape is part of the contract."""

    for code in DECISION_CODES:
        assert code == code.upper()
        assert code.replace("_", "").isalpha()


def test_the_outcome_codes_are_the_ones_the_enforcement_point_emits() -> None:
    """Guards against an outcome code being added without reaching this pin."""

    source = (SOURCE_ROOT / "pact" / "pep.py").read_text()
    emitted = {
        node.value.value
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.keyword)
        and node.arg == "code"
        and isinstance(node.value, ast.Constant)
    }
    assert emitted == set(OUTCOME_CODES)
    assert (
        AuthorizationResult(allowed=True, effect_applied=True, code="AUTHORIZED", reason="").code
        in OUTCOME_CODES
    )
