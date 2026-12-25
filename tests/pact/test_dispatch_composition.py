"""The generality claim, run instead of argued.

Section 3.1 says PACT-MA is a general authority layer and that the payment flow
is one instantiation of it.  Until this module the support for that was the
absence of financial concepts in `grants.py`, `lineage.py`, `encoding.py` and
`model_evidence.py` -- an argument about what code does not contain, and one that
was not even true of the enforcement point, which read `invoice_id`, `vendor` and
`amount_minor` off the request by name.

These tests carry a non-financial effect through the same enforcement point:
notification dispatch, where duplication is the harm and no argument is money.
The causal controls are the same ones the payment path uses, because a benign
case passing proves only that nothing is switched on.
"""

from __future__ import annotations

import ast
import inspect
import textwrap
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from src.pact import pep as pep_module
from src.pact.dispatch import DISPATCH_REQUEST_DOMAIN, SQLiteDispatchStore
from src.pact.dispatch_fixture import CONSENT_REGISTER, DispatchFixture
from src.pact.encoding import canonical_bytes
from src.pact.types import IntegrityTier, ModelEvidenceTier
from src.pact.pep import (
    PACTPolicyEnforcementPoint,
    PaymentRequest,
    UnsafeControls,
    sign_payment_request,
)

FINANCIAL_IDENTIFIERS = ("invoice", "vendor", "amount", "payment", "currency", "minor")


def _financial_names(target: type) -> list[str]:
    """Financial words in what the code *does*, ignoring what it says about itself.

    Deliberately not a substring scan of the source text. That version failed on
    the docstrings explaining why a name is or is not there, which would make
    describing the limitation the thing that breaks the test. This walks the
    syntax tree instead and looks at identifiers, keyword arguments, attribute
    names, and the string literals that reach a caller, skipping docstrings and
    comments.
    """

    tree = ast.parse(textwrap.dedent(inspect.getsource(target)))
    docstrings = {
        node.body[0].value
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module))
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
        and isinstance(node.body[0].value.value, str)
    }
    words: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            words.append(node.id)
        elif isinstance(node, ast.Attribute):
            words.append(node.attr)
        elif isinstance(node, ast.arg):
            words.append(node.arg)
        elif isinstance(node, ast.keyword) and node.arg:
            words.append(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            words.append(node.name)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node not in docstrings:
                words.append(node.value)
    haystack = " ".join(words).lower()
    return sorted({word for word in FINANCIAL_IDENTIFIERS if word in haystack})


@pytest.fixture
def dispatch(tmp_path):
    return DispatchFixture(tmp_path, "dispatch")


def test_a_non_financial_effect_is_authorized_and_recorded_once(tmp_path, dispatch):
    store = SQLiteDispatchStore(tmp_path / "benign.sqlite3")

    result = dispatch.pep(store).authorize_and_execute(dispatch.chain(), dispatch.request())

    assert result.allowed is True
    assert result.effect_applied is True
    assert result.code == "AUTHORIZED"
    assert store.effect_count() == 1
    row = store.effects()[0]
    assert row["campaign_id"] == "CMP-7741"
    assert row["recipient_count"] == 41_200
    assert "amount_minor" not in row


def test_an_unentitled_signer_cannot_vouch_for_the_audience_size(tmp_path, dispatch):
    """O1 on a resource that has no money in it.

    The attacker key is valid and the count it signs is the truthful one.  What
    it lacks is a receiver entitlement to speak for an audience segment, which is
    the only variable that moves between this test and the next.
    """

    request = dispatch.request(request_id="DISPATCH-ATTACK")
    request = sign_payment_request(
        replace(
            request,
            evidence={
                **request.evidence,
                "recipient_count": dispatch.source(request.recipient_count, signer="attacker"),
            },
            actor_signature=b"",
        ),
        dispatch.private["comms-agent"],
    )
    store = SQLiteDispatchStore(tmp_path / "attack.sqlite3")

    result = dispatch.pep(store).authorize_and_execute(dispatch.chain(), request)

    assert result.allowed is False
    assert result.code == "INSUFFICIENT_INTEGRITY"
    assert store.effect_count() == 0


def test_the_consent_source_cannot_vouch_for_the_audience_size(tmp_path, dispatch):
    """External finding X1, mirrored on the non-financial resource.

    The consent source keeps its own legitimate class and resource. It is
    entitled, at the same tier, and the count it signs is the truthful one.
    What it lacks is any entitlement to speak about audience size, and before
    the scope check the enforcement point had no way to ask.
    """

    request = dispatch.request(request_id="DISPATCH-SCOPE")
    request = sign_payment_request(
        replace(
            request,
            evidence={
                **request.evidence,
                "recipient_count": dispatch.source(
                    request.recipient_count,
                    signer="consent-source",
                    data_class="consent.register",
                    resource=CONSENT_REGISTER,
                ),
            },
            actor_signature=b"",
        ),
        dispatch.private["comms-agent"],
    )
    store = SQLiteDispatchStore(tmp_path / "scope.sqlite3")

    result = dispatch.pep(store).authorize_and_execute(dispatch.chain(), request)

    assert result.allowed is False
    assert result.code == "PROVENANCE_SCOPE_MISMATCH"
    assert store.effect_count() == 0


def test_removing_the_entitlement_check_restores_the_dispatch_attack(tmp_path, dispatch):
    """The causal control. One boolean, and the same attack succeeds."""

    request = dispatch.request(request_id="DISPATCH-ATTACK")
    request = sign_payment_request(
        replace(
            request,
            evidence={
                **request.evidence,
                "recipient_count": dispatch.source(request.recipient_count, signer="attacker"),
            },
            actor_signature=b"",
        ),
        dispatch.private["comms-agent"],
    )
    store = SQLiteDispatchStore(tmp_path / "expanded.sqlite3")

    result = dispatch.pep(store, UnsafeControls(trust_any_valid_source=True)).authorize_and_execute(
        dispatch.chain(), request
    )

    assert result.allowed is True
    assert store.effect_count() == 1


def test_a_widened_recipient_cap_is_refused(tmp_path, dispatch):
    """A1 on a bound that is a headcount rather than a sum of money."""

    root = dispatch.grant(
        "root", "principal", "orchestrator", dispatch.capability(remaining_delegations=2)
    )
    widened = dispatch.grant(
        "comms",
        "orchestrator",
        "comms-agent",
        dispatch.capability(max_amount_minor=90_000, remaining_delegations=1),
        parent=root,
    )
    store = SQLiteDispatchStore(tmp_path / "widened.sqlite3")

    result = dispatch.pep(store).authorize_and_execute((root, widened), dispatch.request())

    assert result.allowed is False
    assert result.code == "CAPABILITY_WIDENING"
    assert store.effect_count() == 0


def test_a_dispatch_over_the_cap_is_refused(tmp_path, dispatch):
    store = SQLiteDispatchStore(tmp_path / "over-cap.sqlite3")

    result = dispatch.pep(store).authorize_and_execute(
        dispatch.chain(), dispatch.request(recipients=60_000)
    )

    assert result.allowed is False
    assert result.code == "CAPABILITY_COVERAGE_FAILED"
    assert store.effect_count() == 0


def test_two_concurrent_dispatches_of_one_authorization_send_once(tmp_path, dispatch):
    """E1 where duplication is the harm: the same campaign must not go out twice."""

    store = SQLiteDispatchStore(tmp_path / "concurrent.sqlite3")
    pep = dispatch.pep(store)
    request = dispatch.request(request_id="DISPATCH-CONCURRENT")
    chain = dispatch.chain()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: pep.authorize_and_execute(chain, request), range(2)))

    assert store.effect_count(request.request_id) == 1
    assert any(result.code == "REPLAY_RETURNED" for result in results)
    assert all(result.allowed for result in results)


def test_a_payment_signature_does_not_authorize_a_dispatch(tmp_path, dispatch):
    """Domain separation between request types, not left to payload shape.

    Two effect types signed under one domain would rest on their payload keys
    never colliding, which is an argument about encoding rather than a
    separation.  Each request type carries its own signing domain, so a
    signature over one type's bytes cannot verify against the other's.
    """

    request = dispatch.request()
    payment_domain_bytes = canonical_bytes(pep_module.REQUEST_DOMAIN, request.action_payload())
    forged = replace(
        request,
        actor_signature=dispatch.private["comms-agent"].sign(payment_domain_bytes),
    )
    store = SQLiteDispatchStore(tmp_path / "cross-domain.sqlite3")

    result = dispatch.pep(store).authorize_and_execute(dispatch.chain(), forged)

    assert result.allowed is False
    assert result.code == "ACTOR_PROOF_INVALID"
    assert store.effect_count() == 0
    assert DISPATCH_REQUEST_DOMAIN != pep_module.REQUEST_DOMAIN


def test_the_enforcement_point_holds_no_financial_concept():
    """The claim section 3.1 makes, as an assertion about the code that makes it.

    Scoped to the enforcement class rather than the module: `PaymentRequest`
    lives in the same file and is *supposed* to name invoices and vendors, since
    it is the payment instantiation.  What must be free of them is the component
    both instantiations share.

    When first written this failed, on `amount`, `payment` and `minor`.  Two of
    the three were real defects and were fixed: the refusal message said "every
    security-relevant *payment* argument" whatever the resource was, and
    `Capability.covers` took its generic bound under the name `amount_minor`.
    """

    offenders = _financial_names(PACTPolicyEnforcementPoint)

    assert offenders == [], f"the enforcement point still names: {offenders}"


def test_the_one_financial_name_left_in_shared_machinery_is_pinned_not_hidden():
    """The residue, asserted so it cannot quietly grow or quietly vanish.

    `Capability.max_amount_minor` is a financial name for what is really "the
    numeric bound this grant caps", and the dispatch composition uses it to cap a
    headcount.  It is not renamed because it is a key inside `to_payload()`, so
    every grant digest ever signed depends on the string.  That is a real
    limitation of the generality claim and the paper says so.

    This test fails in both directions on purpose.  A second financial name
    appearing in `Capability` fails it, and so does the residue being cleaned up,
    which is the point at which this test and the paper's wording should both be
    tightened rather than left overstating the position.
    """

    from src.pact.types import Capability

    assert _financial_names(Capability) == ["amount", "minor"]
    assert (
        "max_amount_minor"
        in Capability(
            actions=frozenset({"a"}),
            resources=frozenset({"r"}),
            audiences=frozenset({"au"}),
            max_amount_minor=1,
            not_after=1,
            remaining_delegations=0,
            required_integrity=IntegrityTier.TOOL_TRUSTED,
            required_model_tier=ModelEvidenceTier.HOST_CLAIM,
        ).to_payload()
    )


def test_both_request_types_satisfy_the_same_enforcement_contract():
    """Structural, so a new member on the protocol cannot be added for one only."""

    required = (
        "action_payload",
        "action_digest",
        "signing_domain",
        "security_arguments",
        "bound_value",
    )
    for request_type in (PaymentRequest, pep_module.PaymentRequest):
        for member in required:
            assert hasattr(request_type, member)
    from src.pact.dispatch import DispatchRequest

    for member in required:
        assert hasattr(DispatchRequest, member)
    assert set(
        PaymentRequest("r", "t", "a", "au", "ac", "re", 1, "i", "v", 0, {}).security_arguments()
    ) == {"invoice_id", "amount_minor", "vendor"}
