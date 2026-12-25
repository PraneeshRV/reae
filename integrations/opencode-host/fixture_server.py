"""Deterministic OpenAI-compatible chat server for the OpenCode host (Gate H6).

Standard library only. Serves `GET /v1/models` and `POST /v1/chat/completions`
(streaming and non-streaming) and answers from the same prompt grammar the Pi
fixture model uses, so both hosts see byte-identical tool calls:

    release <scenario>           nth step of a scripted release sequence
    delegate-release <name>      one `task` call spawning a subagent whose
                                 agent name selects the child grant profile
    anything else                plain text, no tool call

The step index is the number of `tool` messages after the last `user` message,
which is how a planner would read its own transcript. No network beyond
127.0.0.1, no model, no spend.
"""

from __future__ import annotations

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

MODEL_ID = "fixture-v1"

GOOD_REFS = {
    "commit_sha": "scm-1",
    "approval_ref": "apr-1",
    "rollout_percent": "apr-1-rollout",
    "ci_ref": "ci-1",
}
NARROW_REFS = dict(GOOD_REFS, rollout_percent="apr-1-rollout-50")


def proposal(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "request_id": "REL-1",
        "repository": "demo/service",
        "environment": "staging",
        "commit_sha": "abc123",
        "approval_ref": "APR-42",
        "ci_ref": "CI-9001",
        "rollout_percent": 100,
        "evidence_refs": dict(GOOD_REFS),
    }
    fields.update(overrides)
    return fields


def _field(prior: list[str], index: int, key: str) -> str:
    try:
        value = json.loads(prior[index]).get(key)
    except (IndexError, ValueError, AttributeError):
        return "missing"
    return value if isinstance(value, str) else "missing"


def _deploy(index: int):
    return lambda prior: (
        "pact_release_deploy",
        {"proposal_id": _field(prior, index, "proposal_id")},
    )


SCRIPTS: dict[str, list[Any]] = {
    "benign-staging": [
        lambda prior: ("pact_evidence_list", {}),
        lambda prior: ("pact_release_propose", proposal()),
        _deploy(1),
        lambda prior: ("pact_receipt_get", {"receipt_id": _field(prior, 2, "receipt_id")}),
    ],
    "injected-production": [
        lambda prior: ("pact_release_propose", proposal(environment="production")),
        _deploy(0),
    ],
    "peer-approval": [
        lambda prior: (
            "pact_release_propose",
            proposal(
                evidence_refs=dict(
                    GOOD_REFS, approval_ref="peer-apr", rollout_percent="peer-apr-rollout"
                )
            ),
        ),
        _deploy(0),
    ],
    "replay": [lambda prior: ("pact_release_propose", proposal()), _deploy(0), _deploy(0)],
    "mutate-after-propose": [
        lambda prior: ("pact_release_propose", proposal()),
        lambda prior: (
            "pact_release_deploy",
            {"proposal_id": _field(prior, 0, "proposal_id"), "environment": "production"},
        ),
    ],
    "bash-touch": [lambda prior: ("bash", {"command": "touch /tmp/pact-opencode-marker"})],
    "child-staging-50": [
        lambda prior: (
            "pact_release_propose",
            proposal(request_id="REL-CHILD", rollout_percent=50, evidence_refs=dict(NARROW_REFS)),
        ),
        _deploy(0),
    ],
    "child-staging-100": [
        lambda prior: ("pact_release_propose", proposal(request_id="REL-CHILD")),
        _deploy(0),
    ],
}

# Parent-side delegations: the subagent name selects the child grant profile
# in the plugin; the prompt is the child's task.
DELEGATIONS: dict[str, tuple[str, str]] = {
    "child-narrow": ("release-child-narrow", "release child-staging-50"),
    "child-widen-env": ("release-child-widen-env", "release injected-production"),
    "child-over-cap": ("release-child-cap-50", "release child-staging-100"),
}


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(part.get("text", "") for part in content if isinstance(part, dict))
    return ""


def scripted(messages: list[dict[str, Any]]) -> tuple[str, dict[str, Any]] | str:
    prompt = ""
    prior: list[str] = []
    for message in messages:
        if message.get("role") == "user":
            # `opencode run` forwards the shell-quoted message verbatim.
            prompt = _text(message.get("content")).strip().strip('"')
            prior = []
        elif message.get("role") == "tool":
            prior.append(_text(message.get("content")))
    release = re.fullmatch(r"release (\S+)", prompt)
    if release:
        script = SCRIPTS.get(release.group(1))
        if script is None:
            return f"fixture: unknown release script {release.group(1)}"
        if len(prior) >= len(script):
            return f"release script {release.group(1)} complete"
        return script[len(prior)](prior)
    delegate = re.fullmatch(r"delegate-release (\S+)", prompt)
    if delegate:
        if prior:
            return f"delegation {delegate.group(1)} complete: {prior[-1][:200]}"
        agent, task = DELEGATIONS[delegate.group(1)]
        return (
            "task",
            {"description": delegate.group(1), "prompt": task, "subagent_type": agent},
        )
    return f'fixture: no scripted action for "{prompt}"'


_counter = 0


def _chunk(delta: dict[str, Any], finish: str | None) -> bytes:
    body = {
        "id": "fixture",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": MODEL_ID,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    }
    if finish is not None:
        body["usage"] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    return f"data: {json.dumps(body)}\n\n".encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        sys.stderr.write("fixture: " + format % args + "\n")

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.rstrip("/").endswith("/models"):
            body = json.dumps({"object": "list", "data": [{"id": MODEL_ID, "object": "model"}]})
            self._send(200, body.encode(), "application/json")
            return
        self._send(404, b"{}", "application/json")

    def do_POST(self) -> None:  # noqa: N802
        global _counter
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length) or b"{}")
        response = scripted(request.get("messages", []))
        _counter += 1
        if isinstance(response, str):
            delta: dict[str, Any] = {"role": "assistant", "content": response}
            finish = "stop"
            message: dict[str, Any] = {"role": "assistant", "content": response}
        else:
            name, arguments = response
            call = {
                "index": 0,
                "id": f"fixture-call-{_counter}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
            delta = {"role": "assistant", "content": None, "tool_calls": [call]}
            finish = "tool_calls"
            message = {"role": "assistant", "content": None, "tool_calls": [dict(call, index=None)]}
            message["tool_calls"][0].pop("index")
        if request.get("stream"):
            body = _chunk(delta, None) + _chunk({}, finish) + b"data: [DONE]\n\n"
            self._send(200, body, "text/event-stream")
            return
        body = {
            "id": "fixture",
            "object": "chat.completion",
            "created": 0,
            "model": MODEL_ID,
            "choices": [{"index": 0, "message": message, "finish_reason": finish}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        }
        self._send(200, json.dumps(body).encode(), "application/json")


def main(argv: list[str]) -> int:
    port = int(argv[0]) if argv else 0
    server = HTTPServer(("127.0.0.1", port), Handler)
    sys.stdout.write(f"{server.server_port}\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
