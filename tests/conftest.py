from __future__ import annotations

import pytest

from dcgateway import config, controlplane


@pytest.fixture(autouse=True)
def _reset_control_plane():
    controlplane.reset_state()
    yield
    controlplane.reset_state()


@pytest.fixture(scope="session")
def opa_binary() -> str:
    opa = config.find_opa()
    if not opa:
        pytest.fail("opa CLI not found: run `python scripts/install_opa.py` (or set DCGW_OPA_BIN)")
    return opa
