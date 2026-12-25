"""A minimal MCP stdio client, used by the tests and the measurement harness."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import TracebackType
from typing import Any

from .jsonrpc import PROTOCOL_VERSION, read_message, write_message


class StdioClient:
    def __init__(self, process: subprocess.Popen[str]):
        self.process = process
        self._next_id = 0

    @classmethod
    def spawn(
        cls,
        script: Path,
        *,
        arguments: tuple[str, ...] = (),
        environment: dict[str, str] | None = None,
    ) -> "StdioClient":
        process = subprocess.Popen(
            (sys.executable, str(script), *arguments),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env={**os.environ, **(environment or {})},
        )
        return cls(process)

    def __enter__(self) -> "StdioClient":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Shut the child down and close all three pipes.

        Closing only stdin leaves the stdout and stderr file objects to be
        finalized by the garbage collector, which is a leak in a harness that
        spawns one of these per run and a hard failure under warnings-as-errors.
        """

        try:
            if self.process.stdin is not None and not self.process.stdin.closed:
                self.process.stdin.close()
            if self.process.poll() is None:
                try:
                    self.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=10)
        finally:
            for stream in (self.process.stdout, self.process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

    def request(self, method: str, parameters: dict[str, Any] | None = None) -> Any:
        assert self.process.stdin is not None and self.process.stdout is not None
        self._next_id += 1
        request_id = self._next_id
        write_message(
            self.process.stdin,
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": parameters or {},
            },
        )
        while True:
            message = read_message(self.process.stdout)
            if message is None:
                stderr = self.process.stderr.read() if self.process.stderr else ""
                raise RuntimeError(f"server closed the connection during {method}: {stderr}")
            if message.get("id") != request_id:
                continue  # a notification or an unrelated response
            if "error" in message:
                raise RuntimeError(f"{method} failed: {message['error']}")
            return message["result"]

    def notify(self, method: str, parameters: dict[str, Any] | None = None) -> None:
        assert self.process.stdin is not None
        write_message(
            self.process.stdin,
            {"jsonrpc": "2.0", "method": method, "params": parameters or {}},
        )

    def initialize(self) -> Any:
        result = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "pact-test-client", "version": "0"},
            },
        )
        self.notify("notifications/initialized")
        return result

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self.request("tools/list")["tools"])

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        return self.request("tools/call", {"name": name, "arguments": arguments})
