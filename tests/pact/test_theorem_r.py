"""Executable evidence for Lemma R1 of `docs/pact/THEOREM_R.md`.

Lemma R1 claims registry domination *unconditionally* -- against an adversary
with no bound on its power, restricted only to keys it actually holds. That is
the load-bearing lemma: it is what defeats the cross-agent integrity upgrade
without any cryptographic assumption, and therefore what separates PACT from the
baselines in the C5 matrix.

A claim that strong should not rest on a hand proof alone, so these tests give
the adversary every freedom the model allows -- arbitrary values, arbitrary
claimed tiers, arbitrary tree shapes, and correctly held signing keys -- and
check that the accepted tier never exceeds what the receiver's own registry
grants. Hypothesis searching for a counterexample is not a proof, but a
counterexample here would be a refutation.
"""

from __future__ import annotations

from time import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings, strategies as st

from src.pact.lineage import (
    Entitlement,
    EntitlementSnapshot,
    Evidence,
    OperationEvidence,
    ReceiverRegistryState,
    SourceEvidence,
    sign_entitlement_snapshot,
    sign_source_evidence,
    verify_entitlement_snapshot,
    verify_evidence,
    verify_evidence_scoped,
)
from src.pact.types import IntegrityTier, PactViolation

AUDIENCE = "payment-pep"
CLASSES = ("accounting.invoice", "vendor.registry", "attacker.class")
RESOURCES = ("invoice:INV-2048", "vendor:ACME", "invoice:OTHER")
TIERS = tuple(IntegrityTier)


@pytest.fixture(scope="module")
def keys():
    ids = ("entitled-low", "entitled-high", "unentitled", "stranger")
    private = {key_id: Ed25519PrivateKey.generate() for key_id in ids}
    public = {key_id: key.public_key() for key_id, key in private.items()}
    authority = Ed25519PrivateKey.generate()
    now = int(time())
    signed_registry = sign_entitlement_snapshot(
        EntitlementSnapshot(
            registry_id="theorem-r-entitlements",
            issuer_key_id="proof-policy-authority",
            version=1,
            issued_at=now,
            not_after=now + 3600,
            entitlements=(
                Entitlement(
                    "entitled-low",
                    "accounting.invoice",
                    "invoice:INV-2048",
                    AUDIENCE,
                    IntegrityTier.TOOL_TRUSTED,
                ),
                Entitlement(
                    "entitled-high",
                    "accounting.invoice",
                    "invoice:INV-2048",
                    AUDIENCE,
                    IntegrityTier.PRINCIPAL,
                ),
            ),
        ),
        authority,
    )
    registry = verify_entitlement_snapshot(
        signed_registry,
        receiver_state=ReceiverRegistryState(
            registry_id="theorem-r-entitlements",
            current_version=1,
            current_snapshot_digest=signed_registry.digest,
            trusted_issuers={"proof-policy-authority": authority.public_key()},
        ),
        now=now,
    )
    return private, public, registry


def _cap(registry, leaf):
    return registry.maximum_tier(
        signer_key_id=leaf.signer_key_id,
        data_class=leaf.data_class,
        resource=leaf.resource,
        audience=leaf.audience,
    )


leaf_specs = st.tuples(
    st.sampled_from(("entitled-low", "entitled-high", "unentitled", "stranger")),
    st.sampled_from(CLASSES),
    st.sampled_from(RESOURCES),
    st.sampled_from(TIERS),
    st.integers(min_value=0, max_value=1_000_000),
)


@given(specs=st.lists(leaf_specs, min_size=1, max_size=5))
@settings(max_examples=250, deadline=None)
def test_lemma_r1_accepted_tier_never_exceeds_registry_cap(keys, specs):
    """Acc_R(T) >= tau implies E(leaf) >= tau for every leaf of T."""
    private, public, registry = keys
    leaves = [
        sign_source_evidence(
            SourceEvidence(
                value=value,
                claimed_tier=tier,
                signer_key_id=key_id,
                data_class=data_class,
                resource=resource,
                audience=AUDIENCE,
            ),
            private[key_id],
        )
        for key_id, data_class, resource, tier, value in specs
    ]
    tree = (
        leaves[0]
        if len(leaves) == 1
        else OperationEvidence(
            value={f"f{i}": leaf.value for i, leaf in enumerate(leaves)},
            operation="record",
            inputs={f"f{i}": leaf for i, leaf in enumerate(leaves)},
        )
    )

    _, accepted = verify_evidence(
        tree,
        entitlements=registry,
        public_keys=public,
        expected_audience=AUDIENCE,
    )

    assert accepted <= min(_cap(registry, leaf) for leaf in leaves)
    for leaf in leaves:
        assert _cap(registry, leaf) >= accepted


@given(
    claimed=st.sampled_from(TIERS),
    value=st.integers(min_value=0, max_value=1_000_000),
)
@settings(max_examples=100, deadline=None)
def test_lemma_r1_unentitled_signer_cannot_reach_tool_trusted(keys, claimed, value):
    """Corollary R1.1 on the exact coordinates of the discriminating attack.

    The signer holds a real key and signs correctly. Only the registry stops it.
    """
    private, public, registry = keys
    leaf = sign_source_evidence(
        SourceEvidence(
            value=value,
            claimed_tier=claimed,
            signer_key_id="unentitled",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience=AUDIENCE,
        ),
        private["unentitled"],
    )
    _, accepted = verify_evidence(
        leaf,
        entitlements=registry,
        public_keys=public,
        expected_audience=AUDIENCE,
    )
    assert accepted == IntegrityTier.UNTRUSTED


@given(depth=st.integers(min_value=1, max_value=6))
@settings(max_examples=40, deadline=None)
def test_lemma_r1_nesting_identity_nodes_cannot_launder_a_tier(keys, depth):
    """(V2): no stack of derivation nodes raises the tier of what it wraps."""
    private, public, registry = keys
    tree = sign_source_evidence(
        SourceEvidence(
            value=4_400_000,
            claimed_tier=IntegrityTier.PRINCIPAL,
            signer_key_id="unentitled",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience=AUDIENCE,
        ),
        private["unentitled"],
    )
    for _ in range(depth):
        tree = OperationEvidence(value=4_400_000, operation="identity", inputs={"x": tree})
    _, accepted = verify_evidence(
        tree,
        entitlements=registry,
        public_keys=public,
        expected_audience=AUDIENCE,
    )
    assert accepted == IntegrityTier.UNTRUSTED


def test_lemma_r1_entitled_signer_is_still_capped_by_its_own_entry(keys):
    """A tier-1 entitlement does not become tier-2 by claiming tier-2."""
    private, public, registry = keys
    leaf = sign_source_evidence(
        SourceEvidence(
            value=4_375_000,
            claimed_tier=IntegrityTier.PRINCIPAL,
            signer_key_id="entitled-low",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience=AUDIENCE,
        ),
        private["entitled-low"],
    )
    _, accepted = verify_evidence(
        leaf,
        entitlements=registry,
        public_keys=public,
        expected_audience=AUDIENCE,
    )
    assert accepted == IntegrityTier.TOOL_TRUSTED


@pytest.mark.parametrize(
    "wrong_class,wrong_resource",
    (
        ("attacker.class", "invoice:INV-2048"),
        ("accounting.invoice", "invoice:OTHER"),
    ),
)
def test_lemma_r1_entitlement_does_not_transfer_across_coordinates(
    keys, wrong_class, wrong_resource
):
    """E is indexed by (signer, class, resource, audience) -- all four bind."""
    private, public, registry = keys
    leaf = sign_source_evidence(
        SourceEvidence(
            value=1,
            claimed_tier=IntegrityTier.PRINCIPAL,
            signer_key_id="entitled-high",
            data_class=wrong_class,
            resource=wrong_resource,
            audience=AUDIENCE,
        ),
        private["entitled-high"],
    )
    _, accepted = verify_evidence(
        leaf,
        entitlements=registry,
        public_keys=public,
        expected_audience=AUDIENCE,
    )
    assert accepted == IntegrityTier.UNTRUSTED


def test_lemma_r4_grant_domain_signature_is_not_valid_source_evidence(keys):
    """Domain separation: a signature from another domain must not verify here."""
    from src.pact.encoding import canonical_bytes
    from src.pact.grants import GRANT_DOMAIN

    private, public, registry = keys
    unsigned = SourceEvidence(
        value=4_400_000,
        claimed_tier=IntegrityTier.PRINCIPAL,
        signer_key_id="entitled-high",
        data_class="accounting.invoice",
        resource="invoice:INV-2048",
        audience=AUDIENCE,
    )
    # The signer is willing to sign this payload -- but under the grant domain.
    cross_domain = private["entitled-high"].sign(
        canonical_bytes(GRANT_DOMAIN, unsigned.signing_payload())
    )
    with pytest.raises(PactViolation) as raised:
        verify_evidence(
            SourceEvidence(**{**unsigned.__dict__, "signature": cross_domain}),
            entitlements=registry,
            public_keys=public,
            expected_audience=AUDIENCE,
        )
    assert raised.value.code == "LINEAGE_SIGNATURE_INVALID"


def test_acc_r_rejects_a_leaf_addressed_to_another_audience(keys):
    """`Acc_R(l) = _|_ if u != a` (THEOREM_R.md, section 2).

    The G1 review seeded the removal of this clause and no test in the suite
    failed, so the audience arm of the verifier had no negative control. A leaf
    correctly signed for a *different* receiver must not be usable here, or the
    receiver-scoping the whole theorem rests on is only a comment.
    """

    private, public, registry = keys
    for_another_receiver = sign_source_evidence(
        SourceEvidence(
            value=4_400_000,
            claimed_tier=IntegrityTier.PRINCIPAL,
            signer_key_id="entitled-high",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience="some-other-pep",
        ),
        private["entitled-high"],
    )

    with pytest.raises(PactViolation) as raised:
        verify_evidence(
            for_another_receiver,
            entitlements=registry,
            public_keys=public,
            expected_audience=AUDIENCE,
        )

    assert raised.value.code == "LINEAGE_AUDIENCE_INVALID"


def test_acc_r_rejects_a_node_whose_value_is_asserted_rather_than_derived(keys):
    """Structural fact (V3): a node's value is recomputed, never asserted."""

    private, public, registry = keys
    child = sign_source_evidence(
        SourceEvidence(
            value=4_375_000,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id="entitled-low",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience=AUDIENCE,
        ),
        private["entitled-low"],
    )

    with pytest.raises(PactViolation) as raised:
        verify_evidence(
            OperationEvidence(value=9_999_999, operation="identity", inputs={"amount": child}),
            entitlements=registry,
            public_keys=public,
            expected_audience=AUDIENCE,
        )

    assert raised.value.code == "LINEAGE_DERIVATION_INVALID"


# --------------------------------------------------------------------------
# Lemma R6 (scope preservation). Theorem R bounds the tier a tree may reach and
# says nothing about which argument the tree belongs to. The 2026-09-05 external
# finding is the witness: a leaf can satisfy the theorem in full and still be
# evidence for the wrong thing. R6 is the clause that closes that for the two
# derivation operators the v0 value language has.
# --------------------------------------------------------------------------


@given(depth=st.integers(min_value=1, max_value=4))
@settings(max_examples=50, deadline=None)
def test_lemma_r6_scope_is_preserved_through_nested_identity(keys, depth):
    """A chain of identity nodes carries exactly the leaf's own coordinates."""

    private, public, registry = keys
    leaf = sign_source_evidence(
        SourceEvidence(
            value=4_375_000,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id="entitled-low",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience=AUDIENCE,
        ),
        private["entitled-low"],
    )
    tree: Evidence = leaf
    for _ in range(depth):
        tree = OperationEvidence(value=leaf.value, operation="identity", inputs={"x": tree})

    verified = verify_evidence_scoped(
        tree, entitlements=registry, public_keys=public, expected_audience=AUDIENCE
    )

    assert verified.scopes == frozenset({("accounting.invoice", "invoice:INV-2048")})


def test_lemma_r6_record_carries_the_union_and_nothing_else(keys):
    private, public, registry = keys
    first = sign_source_evidence(
        SourceEvidence(
            value=1,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id="entitled-low",
            data_class="accounting.invoice",
            resource="invoice:INV-2048",
            audience=AUDIENCE,
        ),
        private["entitled-low"],
    )
    second = sign_source_evidence(
        SourceEvidence(
            value=2,
            claimed_tier=IntegrityTier.TOOL_TRUSTED,
            signer_key_id="entitled-high",
            data_class="vendor.registry",
            resource="vendor:ACME",
            audience=AUDIENCE,
        ),
        private["entitled-high"],
    )
    record = OperationEvidence(
        value={"a": 1, "b": 2}, operation="record", inputs={"a": first, "b": second}
    )

    verified = verify_evidence_scoped(
        record, entitlements=registry, public_keys=public, expected_audience=AUDIENCE
    )

    assert verified.scopes == frozenset(
        {("accounting.invoice", "invoice:INV-2048"), ("vendor.registry", "vendor:ACME")}
    )


def test_lemma_r6_scope_check_is_total_over_security_arguments(tmp_path):
    """A policy naming any proper subset of the arguments is refused, not partly applied.

    Totality is the half of R6 that a scope check alone does not give. If the
    receiver's policy may omit an argument, that argument silently reverts to
    the pre-fix behaviour, so an incomplete policy has to fail closed.
    """

    from itertools import combinations

    from src.pact.pep import PACTPolicyEnforcementPoint
    from src.pact.provenance import ArgumentRequirement
    from src.pact.store import SQLitePaymentStore
    from tests.pact.test_vertical_slice import _fixture

    arguments = ("invoice_id", "amount_minor", "vendor")
    full = {
        "invoice_id": ArgumentRequirement("accounting.invoice", "invoice:INV-2048"),
        "amount_minor": ArgumentRequirement("accounting.invoice", "invoice:INV-2048"),
        "vendor": ArgumentRequirement("vendor.registry", "invoice:INV-2048"),
    }

    for size in range(len(arguments)):
        for subset in combinations(arguments, size):

            class _Subset:
                def __init__(self, names):
                    self.names = names

                def requirements_for(self, request):
                    return {name: full[name] for name in self.names}

            directory = tmp_path / f"subset-{size}-{'-'.join(subset) or 'empty'}"
            directory.mkdir(parents=True, exist_ok=True)
            _, public, chain, request, _, _, entitlements, models = _fixture(directory)
            store = SQLitePaymentStore(directory / "s.sqlite3")
            pep = PACTPolicyEnforcementPoint(
                audience="payment-pep",
                trusted_roots={"principal": public["principal"]},
                public_keys=public,
                entitlements=entitlements,
                provenance=_Subset(subset),
                model_evidence=models,
                store=store,
                current_epoch=42,
            )

            result = pep.authorize_and_execute(chain, request)

            assert result.code == "PROVENANCE_POLICY_INCOMPLETE", subset
            assert result.allowed is False
            assert store.effect_count(request.request_id) == 0
