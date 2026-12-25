"""Host profiles under conformance/hosts follow the receiver-owned schema."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

HOSTS = Path(__file__).resolve().parents[2] / "conformance" / "hosts"
SCHEMA = json.loads((HOSTS / "host-profile-schema-v1.json").read_text())


@pytest.mark.parametrize("name", ["pi-v1.json", "opencode-v1.json"])
def test_profile_has_every_required_section(name: str) -> None:
    profile = json.loads((HOSTS / name).read_text())
    assert set(SCHEMA["required"]) <= set(profile)
    assert set(profile["pin"]) == {"package", "version", "commit"}
    assert set(profile["seam"]) == set(SCHEMA["properties"]["seam"])
    assert set(profile["identity"]) == set(SCHEMA["properties"]["identity"])
    assert profile["seam"]["blocks_before_execution"] is True
    assert profile["identity"]["model_can_name_session"] is False
    assert profile["closed_routes"] and profile["open_routes"]


def test_both_profiles_share_the_parity_scenarios() -> None:
    pi = json.loads((HOSTS / "pi-v1.json").read_text())
    opencode = json.loads((HOSTS / "opencode-v1.json").read_text())
    assert pi["shared_scenarios"] == opencode["shared_scenarios"]
    assert pi["evidence"]["parity_with"] == "opencode"
    assert opencode["evidence"]["parity_with"] == "pi"
