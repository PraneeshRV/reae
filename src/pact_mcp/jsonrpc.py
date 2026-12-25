"""Newline-delimited JSON-RPC 2.0 over stdio, which is MCP's stdio framing."""

from __future__ import annotations

import json
from typing import Any, IO

PROTOCOL_VERSION = "2024-11-05"


def read_message(stream: IO[str]) -> dict[str, Any] | None:
    """Read one message, or None at end of stream. Blank lines are skipped."""

    while True:
        line = stream.readline()
        if line == "":
            return None
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            # A peer that writes a partial line is a protocol fault, not our
            # crash: report it and keep the connection usable.
            return {"jsonrpc": "2.0", "id": None, "__malformed__": line}
        if isinstance(message, dict):
            return message
        return {"jsonrpc": "2.0", "id": None, "__malformed__": line}


def write_message(stream: IO[str], message: dict[str, Any]) -> None:
    stream.write(json.dumps(message, separators=(",", ":")) + "\n")
    stream.flush()


def result(request_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": payload}


def error(request_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    body: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        body["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": body}


def tool_text(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    """An MCP tool result carrying one JSON text block."""

    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": is_error,
    }
