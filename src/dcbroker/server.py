"""Broker HTTP API (standard library only), for the internal control network.

  GET  /state      voted plant state (backs the gateway's read tools)
  POST /precheck   {"tool", "args"} -> safety verdict on live state, no execution
  POST /execute    {"envelope", "tool", "args"} -> requires a valid signed receipt
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any

from dcbroker.broker import Broker
from dcbroker.plant_port import PlantUnavailable


MAX_BODY_BYTES = 64 * 1024


def make_server(broker: Broker, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: Any) -> None:
            payload = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _body(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length", "0"))
            if length > MAX_BODY_BYTES:
                return None
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return None
            return body if isinstance(body, dict) else None

        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/state":
                self._send(404, {"error": "not found"})
                return
            try:
                self._send(200, broker.read_state())
            except PlantUnavailable as exc:
                self._send(503, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            body = self._body()
            if body is None or not isinstance(body.get("tool"), str) or not isinstance(body.get("args"), dict):
                self._send(400, {"error": "expected JSON with string 'tool' and object 'args'"})
                return
            if self.path == "/precheck":
                decision = broker.precheck(body["tool"], body["args"])
                self._send(200, {"safe": decision.safe, "violations": list(decision.violations)})
            elif self.path == "/execute":
                self._send(200, broker.execute(body.get("envelope"), body["tool"], body["args"]).as_dict())
            else:
                self._send(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return ThreadingHTTPServer((host, port), Handler)
