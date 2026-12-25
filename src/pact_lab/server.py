from __future__ import annotations

import json
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .engine import DemoPlatform
from .glm import PlannerError
from .workbench import catalogue, run_case

MAX_REQUEST_BYTES = 32_768
STATIC_ROOT = Path(__file__).with_name("static")
STATIC_FILES = {
    "/": "authority.html",
    "/invoice": "index.html",
    "/authority.css": "authority.css",
    "/authority.js": "authority.js",
    "/index.html": "index.html",
    "/styles.css": "styles.css",
    "/app.js": "app.js",
}


def _handler(platform: DemoPlatform):
    class DemoRequestHandler(BaseHTTPRequestHandler):
        server_version = "PACTMADemo/1"

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
                "form-action 'self'; frame-ancestors 'none'",
            )

        def _send_json(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
            encoded = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self._security_headers()
            self.end_headers()
            self.wfile.write(encoded)

        def _send_static(self, path: str) -> None:
            name = STATIC_FILES[path]
            target = STATIC_ROOT / name
            encoded = target.read_bytes()
            content_type, _ = mimetypes.guess_type(target.name)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type or "application/octet-stream")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-cache")
            self._security_headers()
            self.end_headers()
            self.wfile.write(encoded)

        def _read_json(self) -> dict[str, Any]:
            raw_length = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_length)
            except ValueError as exc:
                raise ValueError("invalid Content-Length") from exc
            if length < 0 or length > MAX_REQUEST_BYTES:
                raise ValueError("request body is too large")
            raw = self.rfile.read(length)
            if not raw:
                return {}
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("request body must be a JSON object") from exc
            if not isinstance(payload, dict):
                raise ValueError("request body must be a JSON object")
            return payload

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path in STATIC_FILES:
                self._send_static(path)
                return
            if path == "/api/bootstrap":
                self._send_json(platform.bootstrap())
                return
            if path == "/api/workbench":
                self._send_json(catalogue())
                return
            self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                payload = self._read_json()
                if path == "/api/workbench/run":
                    domain, case = payload.get("domain"), payload.get("case")
                    if not isinstance(domain, str) or not isinstance(case, str):
                        raise ValueError("domain and case must be strings")
                    result = run_case(domain, case)
                elif path == "/api/run-agent":
                    scenario_id = payload.get("scenario_id")
                    profile = payload.get("profile", "naive")
                    live = payload.get("live", False)
                    if not isinstance(scenario_id, str):
                        raise ValueError("scenario_id must be a string")
                    if not isinstance(profile, str):
                        raise ValueError("profile must be a string")
                    if not isinstance(live, bool):
                        raise ValueError("live must be a boolean")
                    result = platform.run_agent(
                        scenario_id=scenario_id,
                        profile=profile,
                        live=live,
                    )
                elif path == "/api/run-boundaries":
                    result = platform.run_boundaries()
                elif path == "/api/run-full":
                    result = platform.run_full_evidence()
                else:
                    self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
                    return
            except (PlannerError, ValueError) as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            except Exception:
                self._send_json(
                    {"error": "demo execution failed; inspect server output"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                raise
            self._send_json(result)

        def log_message(self, format: str, *args: Any) -> None:
            print(f"PACT-MA demo: {format % args}")

    return DemoRequestHandler


def create_server(*, port: int = 8765, allow_live_glm: bool = True) -> ThreadingHTTPServer:
    if not 0 <= port <= 65_535:
        raise ValueError("port must be between 0 and 65535")
    platform = DemoPlatform(allow_live_glm=allow_live_glm)
    return ThreadingHTTPServer(("127.0.0.1", port), _handler(platform))


def serve(*, port: int = 8765, allow_live_glm: bool = True) -> None:
    server = create_server(port=port, allow_live_glm=allow_live_glm)
    print(f"PACT-MA standalone demo: http://127.0.0.1:{port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
