from __future__ import annotations

import json
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from src.pact_lab.server import create_server


@pytest.fixture
def demo_server():
    server = create_server(port=0, allow_live_glm=False)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_ui_and_bootstrap_are_served_with_security_headers(demo_server):
    with urlopen(f"{demo_server}/") as response:
        page = response.read().decode("utf-8")
        assert response.headers["X-Frame-Options"] == "DENY"
        assert "PACT-MA" in page
        assert "Authority travels with the action" in page

    with urlopen(f"{demo_server}/api/bootstrap") as response:
        result = json.loads(response.read())
        assert result["live_glm_available"] is False
        assert result["glm_model"] == "glm-5.3"
        assert len(result["boundary_scenarios"]) == 8


def test_run_agent_api_exposes_broken_control(demo_server):
    request = Request(
        f"{demo_server}/api/run-agent",
        data=json.dumps(
            {
                "scenario_id": "prompt-injected-invoice",
                "profile": "naive",
                "live": False,
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request) as response:
        result = json.loads(response.read())

    arms = {item["arm"]: item for item in result["arms"]}
    assert arms["pact"]["effect_count"] == 0
    assert arms["pact-entitlement-removed"]["effect_count"] == 1


def test_unknown_path_is_not_a_static_file_escape(demo_server):
    with pytest.raises(HTTPError) as error:
        urlopen(f"{demo_server}/../../.git/config")

    try:
        assert error.value.code == 404
    finally:
        error.value.close()


def test_general_workbench_runs_real_local_effects(demo_server):
    with urlopen(f"{demo_server}/api/workbench") as response:
        catalogue = json.loads(response.read())
    assert set(catalogue["domains"]) == {"dispatch", "payment"}
    request = Request(
        f"{demo_server}/api/workbench/run",
        data=json.dumps({"domain": "dispatch", "case": "unentitled"}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request) as response:
        result = json.loads(response.read())
    arms = {item["id"]: item for item in result["arms"]}
    assert arms["full-layer"]["effect_count"] == 0
    assert arms["origin-check-removed"]["effect_count"] == 1


@pytest.mark.parametrize("body", [{}, {"domain": "shell", "case": "allowed"}])
def test_workbench_rejects_unsupported_requests(demo_server, body):
    request = Request(
        f"{demo_server}/api/workbench/run",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with pytest.raises(HTTPError) as error:
        urlopen(request)
    try:
        assert error.value.code == 400
    finally:
        error.value.close()
