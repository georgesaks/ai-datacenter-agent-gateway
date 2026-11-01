"""Thread-safe access to a running plant, plus a minimal HTTP API.

The HTTP server uses only the standard library: no web framework in the plant
zone. It serves the authoritative snapshot and typed commands; fault injection
is available only when explicitly enabled for scenarios and tests.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Any

from dcsim.plant import CommandResult, Plant


class PlantRunner:
    """Owns a plant and serializes every read, command, and time step."""

    def __init__(self, plant: Plant, *, speedup: float = 1.0):
        self.plant = plant
        self.speedup = speedup
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self.plant.snapshot()

    def command(self, action: str, args: dict[str, Any]) -> CommandResult:
        with self._lock:
            return self.plant.command(action, args)

    def step(self, seconds: int = 1) -> None:
        with self._lock:
            self.plant.step(seconds)

    def start(self) -> None:
        def loop() -> None:
            while not self._stop.wait(1.0 / self.speedup):
                self.step(1)

        self._thread = threading.Thread(target=loop, name="plant-clock", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


def make_server(runner: PlantRunner, host: str, port: int, *, enable_faults: bool = False) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: Any) -> None:
            payload = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(length) or b"{}")

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/state":
                self._send(200, runner.snapshot())
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                body = self._body()
            except (ValueError, json.JSONDecodeError):
                self._send(400, {"error": "invalid JSON"})
                return
            if self.path == "/command":
                result = runner.command(str(body.get("action")), dict(body.get("args") or {}))
                self._send(200, {"accepted": result.accepted, "reason": result.reason})
            elif self.path == "/faults" and enable_faults:
                with runner._lock:
                    runner.plant.inject_sensor_fault(body["measurement"], int(body["channel"]),
                                                     body["kind"], float(body.get("value", 0.0)))
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:  # quiet by default
            return

    return ThreadingHTTPServer((host, port), Handler)


def serve(host: str = "127.0.0.1", port: int = 9000, *, speedup: float = 1.0, enable_faults: bool = False) -> None:
    runner = PlantRunner(Plant(), speedup=speedup)
    runner.start()
    server = make_server(runner, host, port, enable_faults=enable_faults)
    print(f"dcsim: simulated data center on http://{host}:{port} (SIMULATION ONLY)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        runner.stop()
        server.server_close()
