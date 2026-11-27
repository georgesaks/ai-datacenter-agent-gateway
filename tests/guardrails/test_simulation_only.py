"""Hard rule: simulation only. Fail the build if real-hardware paths appear.

Scans dependency declarations, Dockerfiles, and runtime source for industrial
protocol and hardware-management libraries, and checks the Compose topology
keeps the plant and safety networks isolated.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import tomllib

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]

# Import names and PyPI distribution names (lower-case, '-' and '_' unified).
FORBIDDEN = {
    # Modbus
    "pymodbus", "pymodbustcp", "minimalmodbus", "umodbus", "modbus_tk",
    # BACnet
    "bac0", "bacpypes", "bacpypes3",
    # OPC UA
    "opcua", "asyncua",
    # DNP3, Siemens S7, EtherNet/IP / CIP, Beckhoff ADS
    "pydnp3", "dnp3", "snap7", "python_snap7", "pycomm3", "cpppo", "pylogix", "pyads",
    # UPS / PDU management (SNMP, NUT)
    "pysnmp", "pysnmplib", "easysnmp", "puresnmp", "pynut2", "nut2",
    # Server BMC management (IPMI, Redfish)
    "pyghmi", "pyipmi", "python_ipmi", "redfish", "sushy",
    # Raw serial / fieldbus access
    "serial", "pyserial", "can", "python_can",
}

RUNTIME_SOURCE = [ROOT / "src"]


def _normalize(name: str) -> str:
    return re.split(r"[<>=!~;\[ ]", name.strip(), maxsplit=1)[0].lower().replace("-", "_")


def _declared_dependencies() -> list[str]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    deps = list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        deps.extend(extra)
    for req in ROOT.glob("requirements*.txt"):
        deps.extend(line for line in req.read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.startswith("#"))
    return deps


def test_no_forbidden_dependencies_declared():
    offending = [d for d in _declared_dependencies() if _normalize(d) in FORBIDDEN]
    assert offending == [], f"real-hardware libraries are forbidden: {offending}"


def test_no_forbidden_packages_installed_by_dockerfiles():
    offending = []
    for dockerfile in (ROOT / "docker").glob("*Dockerfile"):
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            if re.search(r"\b(pip|apt-get|apk)\b.*\binstall\b", line):
                offending += [f"{dockerfile.name}: {token}" for token in line.split()
                              if _normalize(token) in FORBIDDEN]
    assert offending == []


def test_runtime_source_does_not_import_forbidden_modules():
    offending = []
    for base in RUNTIME_SOURCE:
        for path in base.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                else:
                    continue
                offending += [f"{path.relative_to(ROOT)}: {n}" for n in names
                              if _normalize(n.split(".")[0]) in FORBIDDEN]
    assert offending == [], f"real-hardware imports are forbidden: {offending}"


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))


def test_plant_and_safety_networks_are_internal(compose):
    for network in ("plant", "safety"):
        assert compose["networks"][network].get("internal") is True, f"{network} network must have no egress"


def test_simulator_is_only_on_the_plant_and_telemetry_networks(compose):
    simulator = compose["services"]["simulator"]
    assert set(simulator["networks"]) == {"plant", "telemetry"}
    assert "ports" not in simulator, "simulator must not publish ports to the host"


def test_external_world_only_sees_read_only_telemetry(compose):
    services = compose["services"]
    assert set(services["world"]["networks"]) == {"edge", "telemetry"}
    assert compose["networks"]["telemetry"].get("internal") is True
    on_telemetry = {name for name, svc in services.items() if "telemetry" in svc.get("networks", [])}
    assert on_telemetry == {"simulator", "world"}
    assert "DCSIM_COMMAND_TOKEN" not in str(services["world"]), "the external world must not hold the command token"


def test_simulator_commands_require_a_token_only_the_broker_holds(compose):
    services = compose["services"]
    assert ":?" in services["simulator"]["environment"]["DCSIM_COMMAND_TOKEN"], "token must be mandatory"
    assert services["broker"]["environment"]["DCBROKER_SIMULATOR_TOKEN"] ==         services["simulator"]["environment"]["DCSIM_COMMAND_TOKEN"]
    holders = {name for name, svc in services.items() if "DCSIM_COMMAND_TOKEN" in str(svc.get("environment", {}))}
    assert holders == {"simulator", "broker"}


def test_safety_engine_is_isolated_from_agent_edge(compose):
    assert compose["services"]["opa-safety"]["networks"] == ["safety"]
    assert "ports" not in compose["services"]["opa-safety"]


def test_no_service_escapes_container_isolation(compose):
    for name, service in compose["services"].items():
        assert service.get("network_mode") != "host", f"{name} uses host networking"
        assert not service.get("privileged"), f"{name} is privileged"
        assert "devices" not in service, f"{name} maps host devices"
        assert service.get("cap_drop") == ["ALL"], f"{name} must drop all capabilities"


def test_published_ports_bind_to_localhost_only(compose):
    for name, service in compose["services"].items():
        for port in service.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{name} publishes {port} beyond localhost"


def test_readme_carries_simulation_disclaimer():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "SIMULATION ONLY" in readme
    for system in ("BMS", "PLC", "UPS", "cooling"):
        assert system in readme


def test_only_the_broker_reaches_the_plant_and_the_safety_engine(compose):
    services = compose["services"]
    for name, service in services.items():
        networks = set(service.get("networks", []))
        if "plant" in networks:
            assert name in {"broker", "simulator"}, f"{name} must not reach the plant network"
        if "safety" in networks:
            assert name in {"broker", "opa-safety"}, f"{name} must not reach the safety network"
    assert set(services["gateway"]["networks"]) == {"edge", "control"}
    assert compose["networks"]["control"].get("internal") is True


def test_broker_holds_only_the_receipt_verify_key(compose):
    broker = " ".join(compose["services"]["broker"].get("volumes", []))
    gateway = " ".join(compose["services"]["gateway"].get("volumes", []))
    assert "receipt-verify.pem" in broker and "receipt-signing.pem" not in broker
    assert "receipt-signing.pem" in gateway and "receipt-verify.pem" not in gateway


def test_broker_package_never_imports_the_gateway():
    offending = []
    for path in (ROOT / "src" / "dcbroker").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            offending += [f"{path.name}: {n}" for n in names if n.split(".")[0] == "dcgateway"]
    assert offending == []
