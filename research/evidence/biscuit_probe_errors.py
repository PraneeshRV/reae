"""Recognize only exact, caller-declared pinned native refusal messages.

biscuit-python 0.4.0 exposes Datalog limits and policy refusals through the
same exception class without a structured discriminator. A changed/unknown
message or package version invalidates measurement instead of scoring denial.
"""

from importlib.metadata import version
from typing import Any

from biscuit_auth import AuthorizationError

if version("biscuit-python") != "0.4.0":
    raise RuntimeError("native probe classification requires biscuit-python==0.4.0")

NO_MATCHING_POLICY = (
    "authorization failed: no matching policy was found, and the following checks failed: "
)


def is_expected_refusal(
    error: Exception, *, expected_messages: tuple[str, ...] = (NO_MATCHING_POLICY,)
) -> bool:
    return type(error) is AuthorizationError and error.args in (
        (message,) for message in expected_messages
    )


def native_authorized(authorizer: Any) -> bool:
    try:
        authorizer.authorize()
    except AuthorizationError as exc:
        if not is_expected_refusal(exc):
            raise
        return False
    return True
