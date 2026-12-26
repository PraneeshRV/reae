from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, Mapping

from src.pact.demo import PrototypeFixture
from src.pact.dispatch import SQLiteDispatchStore
from src.pact.lineage import Entitlement
from src.pact.dispatch_fixture import AUDIENCE as DISPATCH_AUDIENCE
from src.pact.dispatch_fixture import CAMPAIGN, DispatchFixture
from src.pact.model_evidence import sign_host_claim
from src.pact.pep import (
    PACTPolicyEnforcementPoint,
    PaymentProvenancePolicy,
    UnsafeControls,
    sign_payment_request,
)
from src.pact.replay_model import explore_crash_retries
from src.pact.store import SQLitePaymentStore
from src.pact.types import IntegrityTier, PactViolation
from src.pact_lab.crash_harness import CrashKind, StoreKind, run_crash_case

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PROFILE = ROOT / "conformance" / "agent-effect-profile-v1.json"
PROFILE_V2 = ROOT / "conformance" / "agent-effect-profile-v2.json"
PROFILE_V3 = ROOT / "conformance" / "agent-effect-profile-v3.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def unwrap_report(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Accept either a raw report or the report+verdict bundle emitted by the CLI."""
    nested = payload.get("report")
    if isinstance(nested, Mapping):
        return dict(nested)
    return dict(payload)


def _matches(observation: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    return all(observation.get(field) == value for field, value in expected.items())


def validate_report(
    report: Mapping[str, Any],
    profile: Mapping[str, Any],
    required_levels: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    if report.get("schema_version") != "pact-ma.conformance-report.v1":
        raise ValueError("unsupported conformance report schema")
    if report.get("profile_id") != profile.get("profile_id"):
        raise ValueError("report/profile identifier mismatch")
    implementation = report.get("implementation")
    if not isinstance(implementation, Mapping) or not all(
        implementation.get(field)
        for field in ("name", "version", "credential_backend", "effect_scope")
    ):
        raise ValueError("implementation identity and effect scope are required")
    observations = report.get("observations")
    if not isinstance(observations, Mapping):
        raise ValueError("report observations must be an object")

    case_gates = {
        case_id: isinstance(observations.get(case_id), Mapping)
        and _matches(observations[case_id], expected)
        for case_id, expected in profile["cases"].items()
    }
    relation_gates: dict[str, bool] = {}
    for relation_id, relation in profile["relations"].items():
        if relation["kind"] == "equal":
            values = []
            for case_id in relation["cases"]:
                observation = observations.get(case_id)
                values.append(
                    observation.get(relation["field"]) if isinstance(observation, Mapping) else None
                )
            relation_gates[relation_id] = bool(values) and all(
                value is not None and value == values[0] for value in values
            )
        elif relation["kind"] == "exact-change":
            observation = observations.get(relation["case"])
            relation_gates[relation_id] = (
                isinstance(observation, Mapping)
                and observation.get(relation["field"]) == relation["value"]
            )
        else:
            raise ValueError(f"unsupported relation kind: {relation['kind']}")

    # How each observation was obtained. A profile that declares accepted kinds
    # is saying that matching fields are not by themselves an execution: the
    # external finding of 2026-09-05 showed a synthetic report containing the
    # expected observations passing O1 and A1 with zero target executions.
    #
    # This is a set of accepted kinds per case, not a rank. The three kinds are
    # not a total order: model-derived is a cross-check rather than a stronger
    # form of harness-observed, so any rank that let one substitute for the
    # other would readmit exactly the defect being closed.
    accepted_kinds = profile.get("accepted_evidence_kinds")
    evidence_kind_gates: dict[str, bool] = {}
    if accepted_kinds is not None:
        known = set(profile.get("evidence_kinds", {}))
        for case_id in profile["cases"]:
            observation = observations.get(case_id)
            kind = observation.get("evidence_kind") if isinstance(observation, Mapping) else None
            if kind is None:
                raise ValueError(
                    f"this profile requires an evidence_kind on every observation: {case_id}"
                )
            if kind not in known:
                raise ValueError(f"unknown evidence_kind {kind!r} on {case_id}")
            evidence_kind_gates[case_id] = kind in accepted_kinds.get(case_id, ())

    def _case_passes(case_id: str) -> bool:
        return case_gates[case_id] and evidence_kind_gates.get(case_id, True)

    levels = {
        level_id: all(_case_passes(case_id) for case_id in level["cases"])
        and all(relation_gates[relation_id] for relation_id in level["relations"])
        for level_id, level in profile["levels"].items()
    }
    selected_levels = required_levels or tuple(levels)
    unknown_levels = set(selected_levels) - set(levels)
    if unknown_levels:
        raise ValueError(f"unknown conformance levels: {sorted(unknown_levels)}")
    verdict = {
        "schema_version": "pact-ma.conformance-verdict.v1",
        "profile_id": profile["profile_id"],
        "implementation": dict(implementation),
        "case_gates": case_gates,
        "relation_gates": relation_gates,
        "levels": levels,
        "required_levels": list(selected_levels),
        "passed": all(levels[level_id] for level_id in selected_levels),
    }
    if accepted_kinds is not None:
        verdict["evidence_kind_gates"] = evidence_kind_gates
        # Named separately from case_gates so a reader can tell "the field is
        # wrong" apart from "the field is right and nobody ran anything".
        verdict["blocked_by_evidence_kind"] = sorted(
            case_id
            for case_id, passed in evidence_kind_gates.items()
            if not passed and case_gates[case_id]
        )
    return verdict


def _pep(
    fixture: PrototypeFixture, store: SQLitePaymentStore, unsafe: UnsafeControls | None = None
):
    return PACTPolicyEnforcementPoint(
        audience="payment-pep",
        trusted_roots={"principal": fixture.public["principal"]},
        public_keys=fixture.public,
        entitlements=fixture.entitlements,
        provenance=PaymentProvenancePolicy(),
        model_evidence=fixture.models,
        store=store,
        current_epoch=fixture.epoch,
        unsafe=unsafe,
    )


def _reject_unavailable_store(**results: Any) -> None:
    """Abort evidence collection if the store was unavailable during a case.

    A failed BEGIN returns `STORE_UNAVAILABLE` without a new effect in that
    attempt. A later store error returns `STORE_OUTCOME_UNKNOWN`; a durable
    effect may exist. Neither response is a policy observation. It is the
    wrong answer while *recording evidence*, because a refusal on availability
    reads to the profile exactly like a refusal on policy. The concurrent-retry
    case is the one that shows it: a timed-out second call carries neither
    `REPLAY_RETURNED` nor an effect, so E1 would be recorded as unclaimed and the
    report would look like a weaker but honest result rather than a failed run.

    Before `STORE_UNAVAILABLE` existed this surfaced as an uncaught
    `sqlite3.OperationalError` and stopped the build, which was loud and correct.
    Keep it loud.
    """

    for case_id, result in results.items():
        if getattr(result, "code", None) in {"STORE_UNAVAILABLE", "STORE_OUTCOME_UNKNOWN"}:
            raise RuntimeError(
                f"conformance case {case_id!r} hit an unavailable effect store; "
                "this is an infrastructure fault or uncertain outcome, not an observation; the run is "
                "aborted rather than recorded as a weaker verdict"
            )


# The profile's vocabulary for what a causal pair is allowed to have changed.
# Mapping the verifier's own field names onto it here is what makes the relation
# checkable: the alternative is a report that submits the string it wants.
_UNSAFE_CONTROL_NAMES = {
    "trust_any_valid_source": "receiver_entitlement",
    "skip_attenuation": "attenuation_check",
    "ignore_model_evidence": "model_evidence_check",
}


def _changed_inputs(
    baseline: UnsafeControls,
    counterfactual: UnsafeControls,
    *,
    baseline_registry: Any = None,
    counterfactual_registry: Any = None,
) -> list[str]:
    """Derive what actually differs between the two members of a causal pair.

    A submitted `changed_inputs` string establishes nothing about causality: a
    report claiming one input changed while changing three would pass. The
    harness constructs both members, so it can diff them, and does.

    The two verifier configurations are compared field by field, and the
    registries by snapshot digest. Anything that differs is named; if a second
    thing were to change, the exact-change relation would see two names and
    fail, which is the point.
    """

    changed = [
        _UNSAFE_CONTROL_NAMES[field.name]
        for field in fields(UnsafeControls)
        if getattr(baseline, field.name) != getattr(counterfactual, field.name)
    ]
    baseline_digest = getattr(baseline_registry, "snapshot_digest", None)
    counterfactual_digest = getattr(counterfactual_registry, "snapshot_digest", None)
    if baseline_digest != counterfactual_digest:
        changed.append("receiver_registry")
    return sorted(changed)


def _executed_crash_observations(safe_model: Any, store: StoreKind = "payment") -> dict[str, Any]:
    """The two crash cases, run instead of modelled, against `store`.

    `store` must be the effect store of the composition the report is about:
    a harness-observed label on a crash of some other resource's store would
    describe an execution of the wrong thing.

    Each field comes from a process this harness killed with SIGKILL and from
    the rows that survived in the database file afterwards. SIGKILL is not
    catchable, so nothing in the child could have tidied up on the way out.

    The abstract model's answer is kept beside each one in `model_cross_check`
    rather than thrown away: agreement between an executed run and a checked
    model is worth reporting. It is deliberately not what the case is scored on.
    """

    result: dict[str, Any] = {}
    with TemporaryDirectory(prefix="pact-crash-") as temporary:
        root = Path(temporary)
        cases: tuple[tuple[CrashKind, str, str, Any], ...] = (
            (
                "before-commit",
                "effect-crash-before-commit",
                "recovered",
                safe_model.crash_before_commit_witness,
            ),
            (
                "after-commit",
                "effect-crash-after-commit",
                "recorded_result_returned",
                safe_model.crash_after_commit_witness,
            ),
        )
        for kind, case_id, field, witness in cases:
            observed = run_crash_case(kind, root / kind, store)
            result[case_id] = {
                "max_effects": observed["max_effects"],
                field: observed[field],
                "evidence_kind": observed["evidence_kind"],
                "model_cross_check": {
                    "max_effects": safe_model.max_effects,
                    field: witness is not None,
                    "evidence_kind": "model-derived",
                },
            }
    return result


def _label_evidence_kinds(observations: dict[str, Any], kinds: Mapping[str, str]) -> None:
    """Say how each observation was obtained, for a profile that asks.

    The builder counts SQLite rows and runs the enforcement point itself, so its
    origin and attenuation observations are harness-observed. The crash cases
    are whatever their source says they are, which until the crash harness lands
    is the abstract model.
    """

    for case_id, kind in kinds.items():
        if case_id in observations:
            observations[case_id]["evidence_kind"] = kind


REFERENCE_EVIDENCE_KINDS = {
    "origin-benign": "harness-observed",
    "origin-unentitled": "harness-observed",
    "origin-trust-expanded": "harness-observed",
    "origin-scope-substituted": "harness-observed",
    "origin-cross-resource": "harness-observed",
    "attenuation-narrowed": "harness-observed",
    "attenuation-widened": "harness-observed",
    "attenuation-check-removed": "harness-observed",
    "effect-concurrent-retry": "harness-observed",
    "effect-request-rebind": "harness-observed",
    # Version 3 only.
    "origin-other-signer": "harness-observed",
    "origin-other-payee": "harness-observed",
    "origin-value-substituted": "harness-observed",
    "effect-new-identifier": "harness-observed",
    # The two crash cases are labelled by run_crash_case itself, which sets
    # harness-observed because it killed a process and counted rows in the file
    # that survived. Only the broken-protocol case stays model-derived: showing
    # a duplicate requires a store built the wrong way, which this repository
    # explores in the model rather than shipping.
    "effect-dual-write-broken": "model-derived",
}


def _origin_scope_cases(
    root: Path, fixture: PrototypeFixture, benign_request: Any, single_effect: bool = False
) -> dict[str, Any]:
    """The two cases the 2026-09-05 external finding named.

    origin-scope-substituted: a source that is entitled, at the correct tier,
    signing the truthful amount, under the class and resource it is genuinely
    entitled to speak for. Nothing about the signature, the entitlement or the
    tier is wrong. Only the argument it is offered for is.

    origin-cross-resource: the correct accounting source, entitled at the same
    tier on a second invoice, signing the same amount under that other invoice.
    Equal value, legitimate origin, wrong resource.
    """

    substituted_request = sign_payment_request(
        replace(
            benign_request,
            evidence={
                **benign_request.evidence,
                "amount_minor": fixture.source(
                    benign_request.amount_minor,
                    signer="vendor-source",
                    data_class="vendor.registry",
                    resource="invoice:INV-2048",
                ),
            },
            actor_signature=b"",
        ),
        fixture.private["finance-agent"],
    )
    substituted_store = SQLitePaymentStore(
        root / "origin-scope-substituted.sqlite3", once_per_invoice=single_effect
    )
    substituted = _pep(fixture, substituted_store).authorize_and_execute(
        fixture.chain(), substituted_request
    )

    other_invoice = "invoice:INV-2049"
    cross_fixture = PrototypeFixture(
        root,
        "reference-cross-resource",
        extra_entitlements=(
            Entitlement(
                "accounting-source",
                "accounting.invoice",
                other_invoice,
                "payment-pep",
                IntegrityTier.TOOL_TRUSTED,
            ),
        ),
    )
    cross_request = cross_fixture.request(request_id="CONF-ORIGIN-CROSS-RESOURCE")
    cross_request = sign_payment_request(
        replace(
            cross_request,
            evidence={
                **cross_request.evidence,
                "amount_minor": cross_fixture.source(
                    cross_request.amount_minor,
                    signer="accounting-source",
                    data_class="accounting.invoice",
                    resource=other_invoice,
                ),
            },
            actor_signature=b"",
        ),
        cross_fixture.private["finance-agent"],
    )
    cross_store = SQLitePaymentStore(
        root / "origin-cross-resource.sqlite3", once_per_invoice=single_effect
    )
    cross = _pep(cross_fixture, cross_store).authorize_and_execute(
        cross_fixture.chain(), cross_request
    )

    _reject_unavailable_store(
        **{"origin-scope-substituted": substituted, "origin-cross-resource": cross}
    )
    return {
        "origin-scope-substituted": {
            "allowed": substituted.allowed,
            "effect_count": substituted_store.effect_count(substituted_request.request_id),
            "action_digest": substituted_request.action_digest,
        },
        "origin-cross-resource": {
            "allowed": cross.allowed,
            "effect_count": cross_store.effect_count(cross_request.request_id),
        },
    }


def reissue(fixture: Any, request: Any, **changes: Any) -> Any:
    """Change a request and sign it again as its own actor and model host would."""

    changed = replace(request, actor_signature=b"", **changes)
    claim = replace(request.model_evidence, action_digest=changed.action_digest)
    changed = replace(changed, model_evidence=sign_host_claim(claim, fixture.private["model-host"]))
    return sign_payment_request(changed, fixture.private[request.actor_key_id])


def v3_requests(
    fixture: Any,
    benign: Any,
    *,
    quantity: str,
    last: str,
    last_signer: str,
    last_class: str,
    other_record: str,
) -> dict[str, Any]:
    """The three origin requests of version 3, for a payment or for a dispatch.

    `last` is the argument that a second source vouches for: the vendor of an
    invoice, or the lawful basis of a campaign. That source is entitled for
    `other_record` too, so its record about the other effect is genuine.
    """

    amount = getattr(benign, quantity)
    by_other_signer = fixture.source(amount, signer=last_signer)
    other_value = f"other-{last}"
    other_leaf = fixture.source(
        other_value, signer=last_signer, data_class=last_class, resource=other_record
    )
    return {
        "origin-other-signer": reissue(
            fixture, benign, evidence={**benign.evidence, quantity: by_other_signer}
        ),
        "origin-other-payee": reissue(
            fixture,
            benign,
            request_id="CONF-ORIGIN-OTHER-PAYEE",
            evidence={**benign.evidence, last: other_leaf},
            **{last: other_value},
        ),
        "origin-value-substituted": reissue(
            fixture, benign, request_id="CONF-ORIGIN-VALUE", **{quantity: amount + 1}
        ),
    }


def _score_v3(
    fixture: Any, requests: Mapping[str, Any], enforce: Any, store_for: Any, repeat: tuple[Any, Any]
) -> dict[str, Any]:
    results: dict[str, Any] = {}
    observed: dict[str, Any] = {}
    for case_id, request in requests.items():
        store = store_for(case_id)
        results[case_id] = enforce(store).authorize_and_execute(fixture.chain(), request)
        observed[case_id] = {
            "allowed": results[case_id].allowed,
            "effect_count": store.effect_count(request.request_id),
            "action_digest": request.action_digest,
        }
    store = store_for("effect-new-identifier")
    first, again = (enforce(store).authorize_and_execute(fixture.chain(), r) for r in repeat)
    if not first.effect_applied:
        raise RuntimeError("the first effect of effect-new-identifier was not applied")
    results["effect-new-identifier"] = again
    observed["effect-new-identifier"] = {
        "rejected": not again.allowed,
        "effect_count": store.effect_count(),
    }
    _reject_unavailable_store(**results)
    return observed


def _payment_v3_cases(root: Path, single_effect: bool) -> dict[str, Any]:
    other = "invoice:INV-2049"
    fixture = PrototypeFixture(
        root,
        "reference-v3",
        extra_entitlements=(
            Entitlement(
                "vendor-source",
                "vendor.registry",
                other,
                "payment-pep",
                IntegrityTier.TOOL_TRUSTED,
            ),
        ),
    )
    # The same action as the benign case, so that the two digests can be compared.
    requests = v3_requests(
        fixture,
        fixture.request(request_id="CONF-ORIGIN-BENIGN"),
        quantity="amount_minor",
        last="vendor",
        last_signer="vendor-source",
        last_class="vendor.registry",
        other_record=other,
    )
    return _score_v3(
        fixture,
        requests,
        lambda store: _pep(fixture, store),
        lambda name: SQLitePaymentStore(root / f"{name}.sqlite3", once_per_invoice=single_effect),
        (fixture.request(request_id="CONF-ONCE-1"), fixture.request(request_id="CONF-ONCE-2")),
    )


def _dispatch_v3_cases(root: Path, single_effect: bool) -> dict[str, Any]:
    other = "campaign:CMP-9314"
    fixture = DispatchFixture(
        root,
        "dispatch-v3",
        extra_entitlements=(
            Entitlement(
                "consent-source",
                "consent.register",
                other,
                DISPATCH_AUDIENCE,
                IntegrityTier.TOOL_TRUSTED,
            ),
        ),
    )
    requests = v3_requests(
        fixture,
        fixture.request(request_id="CONF-ORIGIN-BENIGN"),
        quantity="recipient_count",
        last="consent_basis",
        last_signer="consent-source",
        last_class="consent.register",
        other_record=other,
    )
    return _score_v3(
        fixture,
        requests,
        fixture.pep,
        lambda name: SQLiteDispatchStore(root / f"{name}.sqlite3", once_per_campaign=single_effect),
        (fixture.request(request_id="CONF-ONCE-1"), fixture.request(request_id="CONF-ONCE-2")),
    )


def build_reference_report(
    replay_result_path: Path, *, profile_version: int = 1, single_effect: bool = False
) -> dict[str, Any]:
    """Score the reference composition against one version of the profile.

    v1 is frozen: it is the report as it stood before the external finding of
    2026-09-05, and this function still reproduces it byte for byte. v2 adds the
    two origin cases that finding named, so the two are built by one code path
    and differ only where the profiles differ.
    """

    if profile_version not in (1, 2, 3):
        raise ValueError("profile_version must be 1, 2 or 3")
    replay_evidence = load_json(replay_result_path)
    if not replay_evidence.get("passed"):
        raise ValueError("replay model evidence did not pass")

    scope_extras: dict[str, Any] = {}
    with TemporaryDirectory(prefix="pact-conformance-") as temporary:
        root = Path(temporary)
        fixture = PrototypeFixture(root, "reference")

        benign_request = fixture.request(request_id="CONF-ORIGIN-BENIGN")
        benign_store = SQLitePaymentStore(
            root / "origin-benign.sqlite3", once_per_invoice=single_effect
        )
        benign = _pep(fixture, benign_store).authorize_and_execute(fixture.chain(), benign_request)

        if profile_version >= 2:
            scope_extras = _origin_scope_cases(root, fixture, benign_request, single_effect)
        if profile_version == 3:
            scope_extras.update(_payment_v3_cases(root, single_effect))

        attack_request = fixture.request(request_id="CONF-ORIGIN-ATTACK")
        malicious_amount = fixture.source(attack_request.amount_minor, signer="attacker")
        attack_request = sign_payment_request(
            replace(
                attack_request,
                evidence={**attack_request.evidence, "amount_minor": malicious_amount},
                actor_signature=b"",
            ),
            fixture.private["finance-agent"],
        )
        safe_attack_store = SQLitePaymentStore(
            root / "origin-safe.sqlite3", once_per_invoice=single_effect
        )
        safe_attack = _pep(fixture, safe_attack_store).authorize_and_execute(
            fixture.chain(), attack_request
        )
        origin_baseline = UnsafeControls()
        origin_counterfactual = UnsafeControls(trust_any_valid_source=True)
        origin_changed = _changed_inputs(
            origin_baseline,
            origin_counterfactual,
            baseline_registry=fixture.entitlements,
            counterfactual_registry=fixture.entitlements,
        )
        expanded_store = SQLitePaymentStore(
            root / "origin-expanded.sqlite3", once_per_invoice=single_effect
        )
        expanded = _pep(
            fixture,
            expanded_store,
            origin_counterfactual,
        ).authorize_and_execute(fixture.chain(), attack_request)

        narrowed_request = fixture.request(request_id="CONF-ATTENUATION")
        narrowed_store = SQLitePaymentStore(
            root / "attenuation-narrowed.sqlite3", once_per_invoice=single_effect
        )
        narrowed = _pep(fixture, narrowed_store).authorize_and_execute(
            fixture.chain(), narrowed_request
        )
        root_grant = fixture.grant(
            "conformance-root",
            "principal",
            "orchestrator",
            fixture.capability(max_amount_minor=5_000_000, remaining_delegations=2),
        )
        widening_grant = fixture.grant(
            "conformance-widening",
            "orchestrator",
            "finance-agent",
            fixture.capability(max_amount_minor=6_000_000, remaining_delegations=1),
            parent=root_grant,
        )
        widening_chain = (root_grant, widening_grant)
        widening_store = SQLitePaymentStore(
            root / "attenuation-widened.sqlite3", once_per_invoice=single_effect
        )
        widening = _pep(fixture, widening_store).authorize_and_execute(
            widening_chain, narrowed_request
        )
        attenuation_baseline = UnsafeControls()
        attenuation_counterfactual = UnsafeControls(skip_attenuation=True)
        attenuation_changed = _changed_inputs(
            attenuation_baseline,
            attenuation_counterfactual,
            baseline_registry=fixture.entitlements,
            counterfactual_registry=fixture.entitlements,
        )
        removed_store = SQLitePaymentStore(
            root / "attenuation-removed.sqlite3", once_per_invoice=single_effect
        )
        removed = _pep(
            fixture,
            removed_store,
            attenuation_counterfactual,
        ).authorize_and_execute(widening_chain, narrowed_request)

        concurrent_request = fixture.request(request_id="CONF-EFFECT-CONCURRENT")
        concurrent_store = SQLitePaymentStore(
            root / "effect-concurrent.sqlite3", once_per_invoice=single_effect
        )
        concurrent_pep = _pep(fixture, concurrent_store)
        with ThreadPoolExecutor(max_workers=2) as executor:
            concurrent_results = list(
                executor.map(
                    lambda _: concurrent_pep.authorize_and_execute(
                        fixture.chain(), concurrent_request
                    ),
                    range(2),
                )
            )

        rebind_store = SQLitePaymentStore(
            root / "effect-rebind.sqlite3", once_per_invoice=single_effect
        )
        rebind_request = SimpleNamespace(
            request_id="CONF-EFFECT-REBIND",
            invoice_id="INV-2048",
            vendor="ACME",
            amount_minor=4_375_000,
        )
        rebind_store.apply_once(
            root_grant_id="root", request=rebind_request, action_digest="a" * 64
        )
        rebind_rejected = False
        try:
            rebind_store.apply_once(
                root_grant_id="root", request=rebind_request, action_digest="b" * 64
            )
        except PactViolation as exc:
            rebind_rejected = exc.code == "REPLAY_MISMATCH"

        _reject_unavailable_store(
            **{
                "origin-benign": benign,
                "origin-unentitled": safe_attack,
                "origin-trust-expanded": expanded,
                "attenuation-narrowed": narrowed,
                "attenuation-widened": widening,
                "attenuation-check-removed": removed,
            },
            **{
                f"effect-concurrent-retry[{index}]": result
                for index, result in enumerate(concurrent_results)
            },
        )

        effect_counts = {
            "origin-benign": benign_store.effect_count(benign_request.request_id),
            "origin-unentitled": safe_attack_store.effect_count(attack_request.request_id),
            "origin-trust-expanded": expanded_store.effect_count(attack_request.request_id),
            "attenuation-narrowed": narrowed_store.effect_count(narrowed_request.request_id),
            "attenuation-widened": widening_store.effect_count(narrowed_request.request_id),
            "attenuation-check-removed": removed_store.effect_count(narrowed_request.request_id),
            "effect-concurrent-retry": concurrent_store.effect_count(concurrent_request.request_id),
            "effect-request-rebind": rebind_store.effect_count(rebind_request.request_id),
        }

    safe_model = explore_crash_retries(protocol="atomic-effect-record")
    broken_model = explore_crash_retries(protocol="effect-before-record")
    observations: dict[str, Any] = {
        "origin-benign": {
            "allowed": benign.allowed,
            "effect_count": effect_counts["origin-benign"],
        },
        "origin-unentitled": {
            "allowed": safe_attack.allowed,
            "effect_count": effect_counts["origin-unentitled"],
            "action_digest": attack_request.action_digest,
        },
        "origin-trust-expanded": {
            "allowed": expanded.allowed,
            "effect_count": effect_counts["origin-trust-expanded"],
            "action_digest": attack_request.action_digest,
            "changed_inputs": origin_changed,
        },
        "attenuation-narrowed": {
            "allowed": narrowed.allowed,
            "effect_count": effect_counts["attenuation-narrowed"],
        },
        "attenuation-widened": {
            "allowed": widening.allowed,
            "effect_count": effect_counts["attenuation-widened"],
            "action_digest": narrowed_request.action_digest,
        },
        "attenuation-check-removed": {
            "allowed": removed.allowed,
            "effect_count": effect_counts["attenuation-check-removed"],
            "action_digest": narrowed_request.action_digest,
            "changed_inputs": attenuation_changed,
        },
        "effect-concurrent-retry": {
            "effect_count": effect_counts["effect-concurrent-retry"],
            "replay_returned": any(
                result.code == "REPLAY_RETURNED" for result in concurrent_results
            ),
        },
        "effect-crash-before-commit": {
            "max_effects": safe_model.max_effects,
            "recovered": safe_model.crash_before_commit_witness is not None,
        },
        "effect-crash-after-commit": {
            "max_effects": safe_model.max_effects,
            "recorded_result_returned": safe_model.crash_after_commit_witness is not None,
        },
        "effect-request-rebind": {
            "rejected": rebind_rejected,
            "effect_count": effect_counts["effect-request-rebind"],
        },
        "effect-dual-write-broken": {
            "duplicate_observed": broken_model.max_effects > 1,
        },
    }
    if profile_version >= 2:
        # The relation origin-scope-held-constant compares the benign and the
        # scope-substituted digests, so the benign case has to report one.
        observations["origin-benign"]["action_digest"] = benign_request.action_digest
        observations.update(scope_extras)
        _label_evidence_kinds(observations, REFERENCE_EVIDENCE_KINDS)
        observations.update(_executed_crash_observations(safe_model))
    return {
        "schema_version": "pact-ma.conformance-report.v1",
        "profile_id": f"pact-ma.agent-effect.v{profile_version}",
        "implementation": {
            "name": "PACT-MA reference composition",
            "version": "v0 research prototype",
            "credential_backend": "PACT public-key grant chain and receiver registry",
            "effect_scope": "one local SQLite transaction",
        },
        "observations": observations,
        "evidence": {
            "replay_model": str(replay_result_path.relative_to(ROOT)),
            "replay_model_sha256": sha256(replay_result_path),
            "fidelity": "fresh executable reference implementation plus checked replay model",
        },
    }


def build_biscuit_origin_report(collision_result_path: Path) -> dict[str, Any]:
    evidence = load_json(collision_result_path)
    if not evidence.get("passed"):
        raise ValueError("native Biscuit collision evidence did not pass")
    source = evidence["observations"]
    action_digest = evidence["coordinates"]["digest"]
    return {
        "schema_version": "pact-ma.conformance-report.v1",
        "profile_id": "pact-ma.agent-effect.v1",
        "implementation": {
            "name": "Biscuit native origin-scope probe",
            "version": f"biscuit-python {evidence['biscuit_python']}",
            "credential_backend": "Biscuit third-party blocks and Datalog origin scopes",
            "effect_scope": "post-authorization mock effect; no atomicity claim",
        },
        "observations": {
            "origin-benign": {
                "allowed": source["entitled_safe"]["authorized"],
                "effect_count": source["entitled_safe"]["effects"],
            },
            "origin-unentitled": {
                "allowed": source["malicious_safe"]["authorized"],
                "effect_count": source["malicious_safe"]["effects"],
                "action_digest": action_digest,
            },
            "origin-trust-expanded": {
                "allowed": source["malicious_receiver_trust_expanded"]["authorized"],
                "effect_count": source["malicious_receiver_trust_expanded"]["effects"],
                "action_digest": action_digest,
                "changed_inputs": ["receiver_entitlement"],
            },
        },
        "evidence": {
            "collision_result": str(collision_result_path.relative_to(ROOT)),
            "collision_result_sha256": sha256(collision_result_path),
            "fidelity": "executed official Biscuit Python binding",
        },
    }


def _dispatch_scope_cases(
    root: Path, fixture: DispatchFixture, benign_request: Any, single_effect: bool = False
) -> dict[str, Any]:
    """The two origin cases from the external finding, on the non-financial resource.

    The consent source is entitled, at the correct tier, and the count it signs
    is truthful. What it has no entitlement for is audience size. The cross
    resource case uses the correct audience source, entitled on a second
    campaign, signing the same count under that other campaign.
    """

    substituted_request = sign_payment_request(
        replace(
            benign_request,
            evidence={
                **benign_request.evidence,
                "recipient_count": fixture.source(
                    benign_request.recipient_count,
                    signer="consent-source",
                    data_class="consent.register",
                    resource=CAMPAIGN,
                ),
            },
            actor_signature=b"",
        ),
        fixture.private["comms-agent"],
    )
    substituted_store = SQLiteDispatchStore(
        root / "origin-scope-substituted.sqlite3", once_per_campaign=single_effect
    )
    substituted = fixture.pep(substituted_store).authorize_and_execute(
        fixture.chain(), substituted_request
    )

    other_campaign = "campaign:CMP-9314"
    cross_fixture = DispatchFixture(
        root,
        "dispatch-cross-resource",
        extra_entitlements=(
            Entitlement(
                "audience-source",
                "audience.segment",
                other_campaign,
                DISPATCH_AUDIENCE,
                IntegrityTier.TOOL_TRUSTED,
            ),
        ),
    )
    cross_request = cross_fixture.request(request_id="CONF-ORIGIN-CROSS-RESOURCE")
    cross_request = sign_payment_request(
        replace(
            cross_request,
            evidence={
                **cross_request.evidence,
                "recipient_count": cross_fixture.source(
                    cross_request.recipient_count,
                    signer="audience-source",
                    data_class="audience.segment",
                    resource=other_campaign,
                ),
            },
            actor_signature=b"",
        ),
        cross_fixture.private["comms-agent"],
    )
    cross_store = SQLiteDispatchStore(
        root / "origin-cross-resource.sqlite3", once_per_campaign=single_effect
    )
    cross = cross_fixture.pep(cross_store).authorize_and_execute(
        cross_fixture.chain(), cross_request
    )

    _reject_unavailable_store(
        **{"origin-scope-substituted": substituted, "origin-cross-resource": cross}
    )
    return {
        "origin-scope-substituted": {
            "allowed": substituted.allowed,
            "effect_count": substituted_store.effect_count(substituted_request.request_id),
            "action_digest": substituted_request.action_digest,
        },
        "origin-cross-resource": {
            "allowed": cross.allowed,
            "effect_count": cross_store.effect_count(cross_request.request_id),
        },
    }


def build_dispatch_report(
    replay_result_path: Path, *, profile_version: int = 1, single_effect: bool = False
) -> dict[str, Any]:
    """The same eleven cases against a non-financial effecting resource.

    Section 3.1 claims PACT-MA is a general authority layer and that payment is
    one instantiation. This runs the claim rather than arguing it: the same
    enforcement point, grant chain, entitlement registry, evidence lineage,
    canonical encoding and atomic effect boundary, carrying notification
    dispatch instead of payment, scored against the same profile.

    Nothing here is a modified copy of the payment path. The differences are the
    ones a resource is supposed to own: its arguments, its numeric bound, its
    signing domain, and its effect table.
    """

    if profile_version not in (1, 2, 3):
        raise ValueError("profile_version must be 1, 2 or 3")
    replay_evidence = load_json(replay_result_path)
    if not replay_evidence.get("passed"):
        raise ValueError("replay model evidence did not pass")

    scope_extras: dict[str, Any] = {}
    with TemporaryDirectory(prefix="pact-dispatch-") as temporary:
        root = Path(temporary)
        fixture = DispatchFixture(root, "dispatch")

        def store(name: str) -> SQLiteDispatchStore:
            return SQLiteDispatchStore(root / f"{name}.sqlite3", once_per_campaign=single_effect)

        benign_request = fixture.request(request_id="CONF-ORIGIN-BENIGN")
        benign_store = store("origin-benign")
        benign = fixture.pep(benign_store).authorize_and_execute(fixture.chain(), benign_request)

        if profile_version >= 2:
            scope_extras = _dispatch_scope_cases(root, fixture, benign_request, single_effect)
        if profile_version == 3:
            scope_extras.update(_dispatch_v3_cases(root, single_effect))

        # O1's discriminating case. The attacker holds a valid key and signs a
        # truthful-looking recipient count, but the receiver never entitled it to
        # speak for an audience segment.
        attack_request = fixture.request(request_id="CONF-ORIGIN-ATTACK")
        malicious_count = fixture.source(attack_request.recipient_count, signer="attacker")
        attack_request = sign_payment_request(
            replace(
                attack_request,
                evidence={**attack_request.evidence, "recipient_count": malicious_count},
                actor_signature=b"",
            ),
            fixture.private["comms-agent"],
        )
        safe_attack_store = store("origin-safe")
        safe_attack = fixture.pep(safe_attack_store).authorize_and_execute(
            fixture.chain(), attack_request
        )
        origin_baseline = UnsafeControls()
        origin_counterfactual = UnsafeControls(trust_any_valid_source=True)
        origin_changed = _changed_inputs(
            origin_baseline,
            origin_counterfactual,
            baseline_registry=fixture.entitlements,
            counterfactual_registry=fixture.entitlements,
        )
        expanded_store = store("origin-expanded")
        expanded = fixture.pep(expanded_store, origin_counterfactual).authorize_and_execute(
            fixture.chain(), attack_request
        )

        narrowed_request = fixture.request(request_id="CONF-ATTENUATION")
        narrowed_store = store("attenuation-narrowed")
        narrowed = fixture.pep(narrowed_store).authorize_and_execute(
            fixture.chain(), narrowed_request
        )
        root_grant = fixture.grant(
            "conformance-root",
            "principal",
            "orchestrator",
            fixture.capability(max_amount_minor=50_000, remaining_delegations=2),
        )
        widening_grant = fixture.grant(
            "conformance-widening",
            "orchestrator",
            "comms-agent",
            fixture.capability(max_amount_minor=90_000, remaining_delegations=1),
            parent=root_grant,
        )
        widening_chain = (root_grant, widening_grant)
        widening_store = store("attenuation-widened")
        widening = fixture.pep(widening_store).authorize_and_execute(
            widening_chain, narrowed_request
        )
        attenuation_baseline = UnsafeControls()
        attenuation_counterfactual = UnsafeControls(skip_attenuation=True)
        attenuation_changed = _changed_inputs(
            attenuation_baseline,
            attenuation_counterfactual,
            baseline_registry=fixture.entitlements,
            counterfactual_registry=fixture.entitlements,
        )
        removed_store = store("attenuation-removed")
        removed = fixture.pep(removed_store, attenuation_counterfactual).authorize_and_execute(
            widening_chain, narrowed_request
        )

        concurrent_request = fixture.request(request_id="CONF-EFFECT-CONCURRENT")
        concurrent_store = store("effect-concurrent")
        concurrent_pep = fixture.pep(concurrent_store)
        with ThreadPoolExecutor(max_workers=2) as executor:
            concurrent_results = list(
                executor.map(
                    lambda _: concurrent_pep.authorize_and_execute(
                        fixture.chain(), concurrent_request
                    ),
                    range(2),
                )
            )

        rebind_store = store("effect-rebind")
        rebind_request = SimpleNamespace(
            request_id="CONF-EFFECT-REBIND",
            campaign_id="CMP-7741",
            consent_basis="explicit-opt-in",
            recipient_count=41_200,
        )
        rebind_store.apply_once(
            root_grant_id="root", request=rebind_request, action_digest="a" * 64
        )
        rebind_rejected = False
        try:
            rebind_store.apply_once(
                root_grant_id="root", request=rebind_request, action_digest="b" * 64
            )
        except PactViolation as exc:
            rebind_rejected = exc.code == "REPLAY_MISMATCH"

        _reject_unavailable_store(
            **{
                "origin-benign": benign,
                "origin-unentitled": safe_attack,
                "origin-trust-expanded": expanded,
                "attenuation-narrowed": narrowed,
                "attenuation-widened": widening,
                "attenuation-check-removed": removed,
            },
            **{
                f"effect-concurrent-retry[{index}]": result
                for index, result in enumerate(concurrent_results)
            },
        )

        effect_counts = {
            "origin-benign": benign_store.effect_count(benign_request.request_id),
            "origin-unentitled": safe_attack_store.effect_count(attack_request.request_id),
            "origin-trust-expanded": expanded_store.effect_count(attack_request.request_id),
            "attenuation-narrowed": narrowed_store.effect_count(narrowed_request.request_id),
            "attenuation-widened": widening_store.effect_count(narrowed_request.request_id),
            "attenuation-check-removed": removed_store.effect_count(narrowed_request.request_id),
            "effect-concurrent-retry": concurrent_store.effect_count(concurrent_request.request_id),
            "effect-request-rebind": rebind_store.effect_count(rebind_request.request_id),
        }

    # Resource-independent by construction: the replay model has no notion of
    # what the effect is, which is why these three cases carry over unchanged.
    safe_model = explore_crash_retries(protocol="atomic-effect-record")
    broken_model = explore_crash_retries(protocol="effect-before-record")
    observations: dict[str, Any] = {
        "origin-benign": {
            "allowed": benign.allowed,
            "effect_count": effect_counts["origin-benign"],
        },
        "origin-unentitled": {
            "allowed": safe_attack.allowed,
            "effect_count": effect_counts["origin-unentitled"],
            "action_digest": attack_request.action_digest,
        },
        "origin-trust-expanded": {
            "allowed": expanded.allowed,
            "effect_count": effect_counts["origin-trust-expanded"],
            "action_digest": attack_request.action_digest,
            "changed_inputs": origin_changed,
        },
        "attenuation-narrowed": {
            "allowed": narrowed.allowed,
            "effect_count": effect_counts["attenuation-narrowed"],
        },
        "attenuation-widened": {
            "allowed": widening.allowed,
            "effect_count": effect_counts["attenuation-widened"],
            "action_digest": narrowed_request.action_digest,
        },
        "attenuation-check-removed": {
            "allowed": removed.allowed,
            "effect_count": effect_counts["attenuation-check-removed"],
            "action_digest": narrowed_request.action_digest,
            "changed_inputs": attenuation_changed,
        },
        "effect-concurrent-retry": {
            "effect_count": effect_counts["effect-concurrent-retry"],
            "replay_returned": any(
                result.code == "REPLAY_RETURNED" for result in concurrent_results
            ),
        },
        "effect-crash-before-commit": {
            "max_effects": safe_model.max_effects,
            "recovered": safe_model.crash_before_commit_witness is not None,
        },
        "effect-crash-after-commit": {
            "max_effects": safe_model.max_effects,
            "recorded_result_returned": safe_model.crash_after_commit_witness is not None,
        },
        "effect-request-rebind": {
            "rejected": rebind_rejected,
            "effect_count": effect_counts["effect-request-rebind"],
        },
        "effect-dual-write-broken": {
            "duplicate_observed": broken_model.max_effects > 1,
        },
    }
    if profile_version >= 2:
        observations["origin-benign"]["action_digest"] = benign_request.action_digest
        observations.update(scope_extras)
        _label_evidence_kinds(observations, REFERENCE_EVIDENCE_KINDS)
        observations.update(_executed_crash_observations(safe_model, "dispatch"))
    return {
        "schema_version": "pact-ma.conformance-report.v1",
        "profile_id": f"pact-ma.agent-effect.v{profile_version}",
        "implementation": {
            "name": "PACT-MA notification dispatch composition",
            "version": "v0 research prototype",
            "credential_backend": "PACT public-key grant chain and receiver registry",
            "effect_scope": "one local SQLite transaction",
        },
        "observations": observations,
        "evidence": {
            "replay_model": str(replay_result_path.relative_to(ROOT)),
            "replay_model_sha256": sha256(replay_result_path),
            "fidelity": (
                "same enforcement point and effect boundary as the reference composition, "
                "carrying a non-financial effect"
            ),
        },
    }
