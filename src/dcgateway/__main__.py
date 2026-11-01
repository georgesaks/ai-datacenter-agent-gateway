"""Container entrypoint. Phase 1: proves the control-plane import, then exits."""

from dcgateway import controlplane


def main() -> None:
    print(f"dcgateway scaffold (Phase 1); control plane loaded from {controlplane.CONTROL_PLANE_ROOT}")
    print("SIMULATION ONLY: no connection to real BMS, PLC, UPS, or cooling hardware.")


if __name__ == "__main__":
    main()
