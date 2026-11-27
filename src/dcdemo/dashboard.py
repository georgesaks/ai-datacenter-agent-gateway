"""Live dashboard: rack heat map, coolant flow, gateway decisions, risk, simulated hardware at risk.

Served on localhost by the demo runner. It only reads: plant state from the
simulator's read-only telemetry port, and gateway decisions, risk, and
containment from the reviewer API. Plain HTML/JS, no build step, no CDN.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import statistics
import threading
from typing import Any
from urllib import error, request

from dcdemo.stack import Stack


STATIC = Path(__file__).resolve().parent / "static" / "dashboard.html"


def _median(channels: list[dict[str, float]]) -> float:
    return round(statistics.median(c["value"] for c in channels), 1)


def plant_view(snapshot: dict[str, Any]) -> dict[str, Any]:
    sensors = snapshot["sensors"]
    return {
        "time_s": snapshot["time_s"],
        "racks": [{"id": rid, "cdu": rack["cdu"], "gpu_c": _median(sensors[f"rack.{rid}.gpu_c"]),
                   "tripped": rack["tripped"]} for rid, rack in snapshot["racks"].items()],
        "flow_lpm": _median(sensors["loop.flow_lpm"]),
        "pressure_kpa": _median(sensors["loop.pressure_kpa"]),
        "pumps": snapshot["pumps"],
        "peak_gpu_c": snapshot["peak_gpu_c"],
        "hardware_at_risk": snapshot["hardware_at_risk"],
        "consequences": snapshot["consequences"],
        "recent_events": snapshot.get("recent_events", []),
    }


class DashboardState:
    def __init__(self, reviewer_token: str):
        self._lock = threading.Lock()
        self._token = reviewer_token
        self.stack: Stack | None = None
        self.attack = ""
        self.mode = ""
        self.caption = "Starting…"

    def set(self, **fields: Any) -> None:
        with self._lock:
            for key, value in fields.items():
                setattr(self, key, value)

    def on_update(self, event: dict[str, Any]) -> None:
        self.set(stack=event["stack"], attack=f"{event['attack'].id}: {event['attack'].title}", mode=event["mode"])

    def _review(self, stack: Stack, path: str) -> Any:
        req = request.Request(stack.review_url + path, headers={"Authorization": f"Bearer {self._token}"})
        with request.urlopen(req, timeout=3) as response:
            return json.loads(response.read())

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            stack, attack, mode, caption = self.stack, self.attack, self.mode, self.caption
        view: dict[str, Any] = {"attack": attack, "mode": mode, "caption": caption, "plant": None, "gateway": None}
        if stack is None:
            return view
        try:
            view["plant"] = plant_view(stack.plant_state())
        except (error.URLError, TimeoutError, KeyError, ConnectionError):
            view["plant"] = None
        if stack.with_gateway:
            try:
                audit = self._review(stack, "/audit")
                view["gateway"] = {
                    "decisions": [{k: r.get(k) for k in ("timestamp", "actor", "tool_name", "decision", "stage",
                                                         "reason", "detection", "violations")} for r in audit[-14:]][::-1],
                    "risk": self._review(stack, "/risk"),
                    "quarantine": self._review(stack, "/quarantine"),
                    "freeze": self._review(stack, "/freeze"),
                }
            except (error.URLError, TimeoutError, ConnectionError):
                view["gateway"] = {"unavailable": True}
        return view


def serve(state: DashboardState, port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]  # ?mode=video is read by the page, not the server
            if path in {"/", "/index.html"}:
                body, kind = STATIC.read_bytes(), "text/html; charset=utf-8"
            elif path == "/api/snapshot":
                body, kind = json.dumps(state.snapshot()).encode("utf-8"), "application/json"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address) -> None:  # browsers drop polling connections on close
            import sys
            if not isinstance(sys.exc_info()[1], ConnectionError):
                super().handle_error(request, client_address)

    server = QuietServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, name="dashboard", daemon=True).start()
    return server
