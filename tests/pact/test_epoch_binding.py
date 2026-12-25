"""Regression tests for the epoch-binding defect found on 2026-08-06.

The v0 PEP passed `expected_epoch=request.epoch` into `verify_grant_chain`, so
the only thing the epoch check enforced was that the grant chain and the request
agreed with each other -- and both are supplied by the requester. An attacker
holding a grant from a retired epoch could simply set the request's epoch to the
retired value and pass. `verify_grant_chain` raised "root grant epoch is not
current", a claim the caller never gave it the means to check.

That made the epoch field useless for the thing it was there for: revocation and
rotation. `not_after` expiry was the only remaining bound.

The fix gives the receiver its own `current_epoch` and compares the request
against that. These tests fail against the pre-fix verifier.
"""

from __future__ import annotations

import pytest

from src.pact.demo import PrototypeFixture
from src.pact.types import IntegrityTier


@pytest.fixture
def world(tmp_path):
    return PrototypeFixture(tmp_path, "epoch")


def test_benign_request_at_the_current_epoch_still_authorizes(world):
    result = world.pep().authorize_and_execute(world.chain(), world.request())
    assert result.code == "AUTHORIZED"
    assert result.effect_applied is True


def test_grant_from_a_retired_epoch_is_refused(world):
    """The defect: attacker sets both sides of the comparison and passes."""
    stale_root = world.grant(
        "stale-root",
        "principal",
        "finance-agent",
        world.capability(remaining_delegations=1),
        epoch=world.epoch - 1,
    )
    result = world.pep().authorize_and_execute((stale_root,), world.request(epoch=world.epoch - 1))
    assert result.code == "EPOCH_MISMATCH"
    assert result.effect_applied is False


def test_future_epoch_is_refused(world):
    """Rotation must not be anticipated either, or pre-minting works."""
    ahead = world.grant(
        "ahead-root",
        "principal",
        "finance-agent",
        world.capability(remaining_delegations=1),
        epoch=world.epoch + 1,
    )
    result = world.pep().authorize_and_execute((ahead,), world.request(epoch=world.epoch + 1))
    assert result.code == "EPOCH_MISMATCH"
    assert result.effect_applied is False


def test_request_epoch_disagreeing_with_a_current_chain_is_refused(world):
    """The original internal-consistency check must still hold."""
    result = world.pep().authorize_and_execute(world.chain(), world.request(epoch=world.epoch - 1))
    assert result.code == "EPOCH_MISMATCH"
    assert result.effect_applied is False


def test_receiver_advancing_its_epoch_revokes_outstanding_grants(world, tmp_path):
    """What the epoch field is actually for: rotation as revocation."""
    chain, request = world.chain(), world.request()
    assert world.pep("-before").authorize_and_execute(chain, request).code == "AUTHORIZED"

    rotated = PrototypeFixture(tmp_path, "rotated")
    rotated.private, rotated.public = world.private, world.public
    rotated.entitlements, rotated.models = world.entitlements, world.models
    rotated.epoch = world.epoch + 1

    result = rotated.pep().authorize_and_execute(chain, request)
    assert result.code == "EPOCH_MISMATCH"
    assert result.effect_applied is False
