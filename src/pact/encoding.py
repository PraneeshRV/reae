"""Deterministic, type-preserving prototype encodings for signed objects.

Every supported Python semantic type has an explicit tag.  This prevents a
signature over one value from authenticating a different value that JSON would
otherwise collapse onto the same bytes (for example tuple/list, set/list, or an
Enum and its raw value).  Floats and non-string map keys remain deliberately
unsupported; this is still a prototype encoding, not a cross-language standard.
"""

from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Any


def _sort_key(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _normalize(value: Any) -> Any:
    if isinstance(value, Enum):
        enum_type = type(value)
        return [
            "enum",
            f"{enum_type.__module__}.{enum_type.__qualname__}",
            _normalize(value.value),
        ]
    if value is None:
        return ["null"]
    if type(value) is str:
        if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
            raise ValueError("surrogate code points are not permitted in PACT prototype strings")
        return ["str", value]
    if type(value) is bool:
        return ["bool", value]
    if type(value) is int:
        return ["int", str(value)]
    if isinstance(value, float):
        raise TypeError("floats are not permitted in PACT prototype encodings")
    if type(value) is list:
        return ["list", [_normalize(item) for item in value]]
    if type(value) is tuple:
        return ["tuple", [_normalize(item) for item in value]]
    if type(value) in (set, frozenset):
        items = sorted((_normalize(item) for item in value), key=_sort_key)
        return ["set" if type(value) is set else "frozenset", items]
    if type(value) is dict:
        if not all(type(key) is str for key in value):
            raise TypeError("PACT prototype map keys must be strings")
        for key in value:
            _normalize(key)
        return ["dict", [[key, _normalize(value[key])] for key in sorted(value)]]
    raise TypeError(f"unsupported PACT prototype value: {type(value).__name__}")


def canonical_bytes(domain: str, payload: dict[str, Any]) -> bytes:
    normalized = _normalize(payload)
    encoded = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    domain_bytes = domain.encode("ascii")
    return len(domain_bytes).to_bytes(2, "big") + domain_bytes + encoded


def digest_hex(domain: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(domain, payload)).hexdigest()


def value_digest(value: Any) -> str:
    return digest_hex("PACT-MA/VALUE/v0", {"value": value})


def values_equal(left: Any, right: Any) -> bool:
    """Compare supported typed values without Python's bool/int or Enum coercion."""
    return canonical_bytes("PACT-MA/VALUE/v0", {"value": left}) == canonical_bytes(
        "PACT-MA/VALUE/v0", {"value": right}
    )
