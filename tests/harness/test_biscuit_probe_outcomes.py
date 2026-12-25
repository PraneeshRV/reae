"""Native policy refusals are observations; evaluator failures invalidate a run."""

from __future__ import annotations

import ast
import json
import subprocess
import importlib.metadata
import importlib.util
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
PROBES = ("collision_probe", "workload_baseline", "composition")
ATTENUATION = (
    "authorization failed: an allow policy matched (policy index: 0), "
    "and the following checks failed: "
    "Check n°0 in block n°1: check if amount($a), $a <= 4500000"
)
NO_POLICY = "authorization failed: no matching policy was found, and the following checks failed: "


class AuthorizationError(Exception):
    pass


class OtherAuthorizationError(AuthorizationError):
    pass


class Token:
    def to_base64(self):
        return "fixture"

    @classmethod
    def from_base64(cls, encoded, public_key):
        return cls()


def invoke(monkeypatch, probe, error, package_version="0.4.0"):
    def authorize():
        if error is not None:
            raise error
        return 0

    class Builder:
        def __init__(self, *args, **kwargs):
            pass

        def build(self, token):
            return SimpleNamespace(authorize=authorize)

        # biscuit-python 0.4.0 AuthorizerBuilder: the composition raises only the time cap.
        def limits(self):
            return SimpleNamespace(max_time=None, max_facts=1000, max_iterations=100)

        def set_limits(self, limits):
            pass

    module = ModuleType("biscuit_auth")
    for name in (
        "AuthorizerBuilder",
        "BiscuitBuilder",
        "BlockBuilder",
        "KeyPair",
        "PrivateKey",
    ):
        setattr(module, name, Builder)
    module.Biscuit = Token
    module.AuthorizationError = AuthorizationError
    monkeypatch.setitem(sys.modules, "biscuit_auth", module)
    monkeypatch.setattr(importlib.metadata, "version", lambda _: package_version)
    monkeypatch.syspath_prepend(str(ROOT))
    monkeypatch.syspath_prepend(str(ROOT / "research/evidence"))
    # Load a helper against this fixture exception class, without leaking it to
    # other tests or importing the optional native extension in the core suite.
    helper_names = ("biscuit_probe_errors", "research.evidence.biscuit_probe_errors")
    for name in helper_names:
        monkeypatch.delitem(sys.modules, name, raising=False)
    path = (
        ROOT / "src/pact_lab/biscuit_composition.py"
        if probe == "composition"
        else ROOT / "research/evidence" / f"biscuit_{probe}.py"
    )
    spec = importlib.util.spec_from_file_location("probe_under_test", path)
    loaded = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(loaded)
    finally:
        for name in helper_names:
            sys.modules.pop(name, None)
    root = SimpleNamespace(public_key="root")
    signer = SimpleNamespace(public_key="signer")
    if probe == "composition":
        return loaded._authorize(
            Token(),
            root.public_key,
            {"accounting_signer": "signer", "vendor_signer": "vendor"},
        )
    if probe == "collision_probe":
        return loaded.authorize_and_effect(Token(), root.public_key, (signer.public_key,))
    return loaded.authorize(Token(), root, (signer,), "invoice:test", "sha256:test")


@pytest.mark.parametrize("probe", PROBES)
@pytest.mark.parametrize("denied", [False, True])
def test_native_probe_preserves_known_policy_outcomes(monkeypatch, probe, denied):
    message = ATTENUATION if probe == "composition" else NO_POLICY
    result = invoke(monkeypatch, probe, AuthorizationError(message) if denied else None)
    if probe == "composition":
        assert result == {
            "authorized": not denied,
            "error_type": "AuthorizationError" if denied else None,
            "error": message[:200] if denied else None,
        }
    elif probe == "collision_probe":
        assert result == {
            "authorized": not denied,
            "effects": 0 if denied else 1,
            "error_type": "AuthorizationError" if denied else None,
        }
    else:
        assert result is (not denied)


@pytest.mark.parametrize("probe", PROBES)
@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("sentinel evaluator failure"),
        AuthorizationError("Reached Datalog execution limits"),
        AuthorizationError("unknown authorization error"),
        AuthorizationError(NO_POLICY + "unexpected detail"),
        OtherAuthorizationError(NO_POLICY),
        ValueError(NO_POLICY),
    ],
)
def test_native_probe_does_not_score_errors_as_refusals(monkeypatch, probe, error):
    with pytest.raises(type(error)) as raised:
        invoke(monkeypatch, probe, error)
    assert raised.value is error


@pytest.mark.parametrize("probe", PROBES)
@pytest.mark.parametrize("package_version", ["0.3.2", "0.5.0"])
def test_native_probe_rejects_unreviewed_package_version(monkeypatch, probe, package_version):
    with pytest.raises(RuntimeError, match="requires biscuit-python==0.4.0"):
        invoke(monkeypatch, probe, None, package_version)


PROFILE_PREFIX = (
    "authorization failed: an allow policy matched (policy index: 0), "
    "and the following checks failed: "
)
PROFILE_CHECKS = tuple(
    f'Check n°{index} in authorizer: check if evidence("{name}", $c, $r, $d), '
    f'required("{name}", $c, $r) trusting authority, signer, vendor'
    for index, name in enumerate(("invoice_id", "amount_minor", "vendor"))
)


@pytest.mark.parametrize(
    "message",
    [PROFILE_PREFIX + ", ".join(PROFILE_CHECKS), PROFILE_PREFIX + PROFILE_CHECKS[1]],
)
def test_native_composition_preserves_known_provenance_refusals(monkeypatch, message):
    assert invoke(monkeypatch, "composition", AuthorizationError(message)) == {
        "authorized": False,
        "error_type": "AuthorizationError",
        "error": message[:200],
    }


@pytest.mark.parametrize(
    "message",
    [
        ATTENUATION + " unexpected detail",
        (PROFILE_PREFIX + PROFILE_CHECKS[1]).replace("signer, vendor", "other, vendor"),
    ],
)
def test_native_composition_rejects_nearby_unrecognized_errors(monkeypatch, message):
    error = AuthorizationError(message)
    with pytest.raises(AuthorizationError) as raised:
        invoke(monkeypatch, "composition", error)
    assert raised.value is error


def wrapper_function(result=None, error=None, runner=None):
    path = ROOT / "scripts/biscuit_composition_probe.py"
    parsed = ast.parse(path.read_text())
    function = next(
        item
        for item in parsed.body
        if isinstance(item, ast.FunctionDef) and item.name == "_run_authorizer"
    )

    def run(*args, **kwargs):
        assert kwargs["capture_output"] is True and kwargs.get("text", False) is False
        if error is not None:
            raise error
        return result

    namespace = {
        "Any": object,
        "ROOT": ROOT,
        "BISCUIT_PYTHON": ROOT / ".venv-biscuit/bin/python",
        "COMPOSITION": ROOT / "src/pact_lab/biscuit_composition.py",
        "subprocess": SimpleNamespace(run=runner or run, TimeoutExpired=subprocess.TimeoutExpired),
        "json": json,
        "sys": sys,
    }
    exec(
        compile(ast.Module(body=[function], type_ignores=[]), str(path), "exec"),
        namespace,
    )
    return namespace["_run_authorizer"]


@pytest.mark.parametrize("stdout,stderr", [("stdout sentinel", "stderr sentinel"), ("", "")])
def test_native_composition_child_failure_retains_both_streams(stdout, stderr):
    function = wrapper_function(SimpleNamespace(returncode=1, stdout=stdout, stderr=stderr))
    with pytest.raises(SystemExit) as raised:
        function()
    message = str(raised.value)
    assert "stdout:\n" in message and "stderr:\n" in message
    assert stdout in message and stderr in message


@pytest.mark.parametrize("stdout,stderr", [(b"stdout sentinel", b"stderr sentinel"), (None, None)])
def test_native_composition_timeout_retains_both_streams(stdout, stderr, capsys):
    error = subprocess.TimeoutExpired("fixture", 300, output=stdout, stderr=stderr)
    function = wrapper_function(error=error)
    with pytest.raises(subprocess.TimeoutExpired) as raised:
        function()
    assert raised.value is error
    captured = capsys.readouterr().err
    assert "stdout:\n" in captured and "stderr:\n" in captured
    assert repr(stdout) in captured and repr(stderr) in captured


def test_native_composition_child_success_preserves_json():
    expected = {"observations": {"benign": {"authorized": True}}}
    function = wrapper_function(
        SimpleNamespace(returncode=0, stdout=json.dumps(expected), stderr="")
    )
    assert function() == expected


def verify_wrapper_function(runner):
    path = ROOT / "scripts/verify.py"
    parsed = ast.parse(path.read_text())
    function = next(
        item
        for item in parsed.body
        if isinstance(item, ast.FunctionDef) and item.name == "verify_optional_biscuit"
    )
    namespace = {
        "ROOT": ROOT,
        "subprocess": SimpleNamespace(run=runner, CalledProcessError=subprocess.CalledProcessError),
        "_biscuit_interpreter": lambda: sys.executable,
        "json": json,
        "sys": sys,
    }
    exec(
        compile(ast.Module(body=[function], type_ignores=[]), str(path), "exec"),
        namespace,
    )
    return namespace["verify_optional_biscuit"]


@pytest.mark.parametrize("position", ["composition", "collision", "workload"])
@pytest.mark.parametrize("returncode", [0, 7])
def test_native_child_malformed_bytes_remain_fatal(position, returncode, capsys):
    stdout = b"stdout-retention-sentinel\xff\n"
    stderr = b"stderr-retention-sentinel\xfe\n"
    calls = 0

    def runner(command, **kwargs):
        nonlocal calls
        calls += 1
        if position == "workload" and calls == 1:
            valid = (ROOT / "research/evidence/biscuit_collision_result.json").read_bytes()
            return subprocess.CompletedProcess(command, 0, stdout=valid, stderr=b"")
        code = (
            f"import os, sys; os.write(1, {stdout!r}); "
            f"os.write(2, {stderr!r}); sys.exit({returncode})"
        )
        return subprocess.run((sys.executable, "-c", code), **kwargs)

    function = (
        wrapper_function(runner=runner)
        if position == "composition"
        else verify_wrapper_function(runner)
    )
    if returncode == 0:
        with pytest.raises(UnicodeDecodeError):
            function()
    elif position == "composition":
        with pytest.raises(SystemExit) as raised:
            function()
        assert "exit 7" in str(raised.value)
        assert repr(stdout) in str(raised.value) and repr(stderr) in str(raised.value)
    else:
        with pytest.raises(subprocess.CalledProcessError) as raised:
            function()
        assert raised.value.returncode == 7
        assert raised.value.stdout == stdout and raised.value.stderr == stderr
        captured = capsys.readouterr().err
        assert repr(stdout) in captured and repr(stderr) in captured
