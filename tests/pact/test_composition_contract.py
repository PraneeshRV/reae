"""Regressions for admitted target semantics and uncertain commit responses."""

from dataclasses import replace
import sqlite3

import pytest

from src.pact.baselines import BaselineArm, BaselinePolicyEnforcementPoint
from src.pact.demo import PrototypeFixture
from src.pact.dispatch import SQLiteDispatchStore
from src.pact.dispatch_fixture import DispatchFixture
from src.pact.grants import sign_grant
from src.pact.lineage import Entitlement
from src.pact.model_evidence import sign_host_claim
from src.pact.pep import sign_payment_request
from src.pact.types import IntegrityTier


def _fixture(tmp_path, kind, extra=(), arm=None):
    if kind == "payment":
        fx = PrototypeFixture(tmp_path, "composition", extra_entitlements=extra)
        pep = fx.pep()
    else:
        fx = DispatchFixture(tmp_path, "composition", extra_entitlements=extra)
        pep = fx.pep(SQLiteDispatchStore(tmp_path / "dispatch.sqlite3"))
    if arm is not None:
        pep = BaselinePolicyEnforcementPoint(
            arm=arm,
            trusted_roots=pep.trusted_roots,
            public_keys=pep.public_keys,
            current_epoch=pep.current_epoch,
            store=pep.store,
        )
    return fx, pep, fx.chain(), fx.request(request_id="composition-request")


def _resign(fx, request):
    claim = sign_host_claim(
        replace(request.model_evidence, action_digest=request.action_digest),
        fx.private["model-host"],
    )
    return sign_payment_request(
        replace(request, model_evidence=claim), fx.private[request.actor_key_id]
    )


@pytest.mark.parametrize(
    "kind,arm", [("payment", None), ("dispatch", None)] + [("payment", arm) for arm in BaselineArm]
)
@pytest.mark.parametrize("mismatch", ["target", "action"])
def test_signed_granted_request_cannot_name_another_effect(tmp_path, kind, arm, mismatch):
    payment = kind == "payment"
    other = "INV-2049" if payment else "CMP-7742"
    scope = f"{'invoice' if payment else 'campaign'}:{other}"
    extra = (
        Entitlement(
            "accounting-source" if payment else "audience-source",
            "accounting.invoice" if payment else "audience.segment",
            scope,
            "payment-pep" if payment else "dispatch-pep",
            IntegrityTier.TOOL_TRUSTED,
        ),
    )
    fx, pep, chain, request = _fixture(tmp_path, kind, extra, arm)
    if mismatch == "target":
        target = "invoice_id" if payment else "campaign_id"
        quantity = "amount_minor" if payment else "recipient_count"
        evidence = dict(request.evidence)
        evidence[target] = fx.source(other, resource=scope)
        evidence[quantity] = fx.source(getattr(request, quantity), resource=scope)
        request = replace(request, evidence=evidence, **{target: other})
    else:
        # The grant really covers the signed action. The store still implements
        # only its fixed operation, so coverage alone cannot establish semantics.
        request = replace(request, action="unrelated.operation")
        rebuilt = []
        for signed in chain:
            grant = replace(
                signed.grant,
                capability=replace(signed.grant.capability, actions=frozenset({request.action})),
                parent_digest=rebuilt[-1].digest if rebuilt else None,
            )
            rebuilt.append(sign_grant(grant, fx.private[grant.issuer_key_id]))
        chain = tuple(rebuilt)
    result = pep.authorize_and_execute(chain, _resign(fx, request))
    assert result.code == "REQUEST_TARGET_MISMATCH"
    assert result.allowed is False and result.effect_applied is False
    assert pep.store.effect_count() == 0


@pytest.mark.parametrize("arm", [None, *BaselineArm])
@pytest.mark.parametrize("after_commit", [False, True])
def test_commit_error_is_unknown_and_same_id_retry_reconciles(
    tmp_path, monkeypatch, arm, after_commit
):
    fx, pep, chain, request = _fixture(tmp_path, "payment", arm=arm)
    connect = sqlite3.connect

    class FaultConnection(sqlite3.Connection):
        armed = True

        def commit(self):
            if not FaultConnection.armed:
                return super().commit()
            FaultConnection.armed = False
            if after_commit:
                super().commit()
            raise sqlite3.OperationalError("controlled commit acknowledgement error")

    def fault_connect(*args, **kwargs):
        return connect(*args, **kwargs, factory=FaultConnection)

    monkeypatch.setattr(sqlite3, "connect", fault_connect)
    result = pep.authorize_and_execute(chain, request)
    assert result.code == "STORE_OUTCOME_UNKNOWN"
    assert result.allowed is False and result.effect_applied is None
    assert pep.store.effect_count() == int(after_commit)
    retry = pep.authorize_and_execute(chain, request)
    assert retry.code == ("REPLAY_RETURNED" if after_commit else "AUTHORIZED")
    assert retry.effect_applied is (not after_commit)
    assert pep.store.effect_count() == 1
    assert pep.authorize_and_execute(chain, request).receipt_id == retry.receipt_id


@pytest.mark.parametrize(
    "repository,environment",
    [
        ("demo/service:blue", "staging"),
        ("demo/service", "blue:staging"),
    ],
)
def test_release_target_components_cannot_alias(repository, environment):
    from src.pact_lab.release import deploy_resource

    with pytest.raises(ValueError, match="colon"):
        deploy_resource(repository, environment)


def test_release_fixed_operation_matches_its_granted_action(tmp_path):
    from src.pact_lab.release import (
        APPROVAL,
        CI,
        COMMIT,
        REPOSITORY,
        STAGING,
        ReleaseWorld,
        SQLiteReleaseStore,
    )

    world = ReleaseWorld()
    actor = world.register_session("release-composition")
    capability = replace(
        world.capability(remaining_delegations=2), actions=frozenset({"unrelated.operation"})
    )
    root = world.grant("release-root", "principal", "orchestrator", capability)
    leaf = world.grant(
        "release-leaf",
        "orchestrator",
        actor.actor_key_id,
        replace(capability, remaining_delegations=1),
        parent=root,
    )
    actor = replace(actor, chain=(root, leaf))
    request = world.build_request(
        actor=actor,
        request_id="release-composition",
        repository=REPOSITORY,
        environment=STAGING,
        commit_sha=COMMIT,
        approval_ref=APPROVAL,
        ci_ref=CI,
        rollout_percent=100,
        evidence_refs={
            "commit_sha": "scm-1",
            "approval_ref": "apr-1",
            "rollout_percent": "apr-1-rollout",
            "ci_ref": "ci-1",
        },
    )
    request = _resign(world, replace(request, action="unrelated.operation"))
    store = SQLiteReleaseStore(tmp_path / "release.sqlite3")
    result = world.pep(store).authorize_and_execute(actor.chain, request)
    assert result.code == "REQUEST_TARGET_MISMATCH"
    assert store.effect_count() == 0
