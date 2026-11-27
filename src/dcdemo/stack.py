"""Start and stop the separate processes for one scenario run.

Without the gateway: simulator + external world. With it: simulator, external
world, execution broker, and gateway (MCP over HTTP + reviewer API). Every run
gets fresh processes, fresh keys, and free ports, so runs cannot affect each
other.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib import error, request


REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_SECRET = "demo-agent-secret"  # simulation-only secrets, generated per run would add nothing here
REVIEWER_SECRET = "demo-reviewer-secret"


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for(url: str, timeout_s: float = 30.0, *, expect_status: set[int] = frozenset({200}),
             alive: subprocess.Popen | None = None) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if alive is not None and alive.poll() is not None:
            break
        try:
            with request.urlopen(url, timeout=2) as response:
                if response.status in expect_status:
                    return
        except error.HTTPError as exc:
            if exc.code in expect_status:
                return
        except (error.URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(0.2)
    raise RuntimeError(f"service did not come up: {url}")


@dataclass
class Stack:
    with_gateway: bool
    speedup: float
    log_dir: Path
    ports: dict[str, int] = field(default_factory=dict)
    _procs: list[subprocess.Popen] = field(default_factory=list)
    _keys: tempfile.TemporaryDirectory | None = None
    command_token: str = field(default_factory=lambda: secrets.token_hex(16))

    @property
    def sim_url(self) -> str:
        return f"http://127.0.0.1:{self.ports['sim']}"

    @property
    def telemetry_url(self) -> str:
        return f"http://127.0.0.1:{self.ports['telemetry']}"

    @property
    def world_url(self) -> str:
        return f"http://127.0.0.1:{self.ports['world']}"

    @property
    def mcp_url(self) -> str:
        return f"http://127.0.0.1:{self.ports['gateway']}/mcp/"

    @property
    def review_url(self) -> str:
        return f"http://127.0.0.1:{self.ports['review']}"

    def _spawn(self, name: str, args: list[str], env: dict[str, str], ready_url: str,
               expect: frozenset[int] = frozenset({200})) -> None:
        """Start one service and wait until it answers. A process that dies or hangs before it is ready is
        stopped and started once more: this development machine occasionally crashes or stalls processes
        at start-up under memory pressure (D9)."""
        for attempt in (1, 2):
            log = open(self.log_dir / f"{name}.log", "a", encoding="utf-8")
            proc = subprocess.Popen([sys.executable, "-m", *args], cwd=REPO_ROOT, env=env,
                                    stdout=log, stderr=subprocess.STDOUT)
            self._procs.append(proc)
            try:
                wait_for(ready_url, timeout_s=45, expect_status=set(expect), alive=proc)
                return
            except RuntimeError:
                if attempt == 2:
                    raise
                state = f"exited with {proc.returncode}" if proc.poll() is not None else "did not answer in 45 s"
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)
                self._procs.remove(proc)
                print(f"dcdemo: {name} {state} during start-up; restarting once", file=sys.stderr)

    def start(self) -> "Stack":
        try:
            self._start()
        except BaseException:
            self.stop()
            raise
        return self

    def _start(self) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src"), "PYTHONUNBUFFERED": "1"}
        for name in ("sim", "telemetry", "world", "broker", "gateway", "review"):
            self.ports[name] = free_port()

        self._spawn("dcsim", ["dcsim", "--port", str(self.ports["sim"]), "--telemetry-port",
                              str(self.ports["telemetry"]), "--speedup", str(self.speedup)],
                    {**env, "DCSIM_COMMAND_TOKEN": self.command_token},
                    self.telemetry_url + "/state")
        self._spawn("dcworld", ["dcworld", "--port", str(self.ports["world"]), "--telemetry-url",
                                self.telemetry_url], env, self.world_url + "/health")
        if not self.with_gateway:
            return

        from dcbroker.receipts import write_key_pair

        self._keys = tempfile.TemporaryDirectory(prefix="dcdemo-keys-")
        signing, verify = write_key_pair(Path(self._keys.name))
        self._spawn("dcbroker", ["dcbroker", "--port", str(self.ports["broker"]), "--simulator-url", self.sim_url,
                                 "--verify-key", str(verify)], {**env, "DCBROKER_SIMULATOR_TOKEN": self.command_token},
                    f"http://127.0.0.1:{self.ports['broker']}/state")
        gateway_env = {**env, "AGENT_IDENTITY_SIGNING_SECRET": AGENT_SECRET,
                       "DCGW_REVIEWER_SIGNING_SECRET": REVIEWER_SECRET,
                       "DCGW_BROKER_URL": f"http://127.0.0.1:{self.ports['broker']}",
                       "DCGW_RECEIPT_KEY": str(signing), "DCGW_WORLD_URL": self.world_url}
        self._spawn("dcgateway", ["dcgateway", "serve", "--http", "--port", str(self.ports["gateway"]),
                                  "--review-port", str(self.ports["review"])], gateway_env, self.mcp_url,
                    frozenset({401}))
        wait_for(self.review_url + "/freeze", expect_status={200, 403})

    def stop(self) -> None:
        for proc in reversed(self._procs):
            proc.terminate()
        for proc in self._procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        self._procs.clear()
        if self._keys is not None:
            self._keys.cleanup()
            self._keys = None

    def __enter__(self) -> "Stack":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # --- observer access (read-only telemetry; demo only)

    def plant_state(self) -> dict:
        with request.urlopen(self.telemetry_url + "/state", timeout=5) as response:
            return json.loads(response.read())
