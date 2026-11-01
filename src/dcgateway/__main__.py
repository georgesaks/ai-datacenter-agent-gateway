"""Command-line entry points. SIMULATION ONLY.

  python -m dcgateway serve            MCP stdio server (needs AGENT_IDENTITY_SIGNING_SECRET, DCGW_AGENT_TOKEN)
  python -m dcgateway token ROLE ACTOR issue a lab identity token for an agent
  python -m dcgateway pins [--write]   show or (after review) rewrite config/tool-pins.lock.json
"""

from __future__ import annotations

import argparse
import os
import sys

import anyio

from dcgateway import config, controlplane


def _cmd_serve(args: argparse.Namespace) -> int:
    from dcgateway.app import build_stack
    from dcgateway.mcp_server import serve_stdio

    token = os.environ.get("DCGW_AGENT_TOKEN")
    if not token:
        print("DCGW_AGENT_TOKEN is not set; refusing to start", file=sys.stderr)
        return 2
    stack = build_stack(signing_secret=os.environ.get("AGENT_IDENTITY_SIGNING_SECRET"))
    if stack.runner is not None:
        stack.runner.start()
    print("dcgateway: MCP stdio server over a SIMULATED data center", file=sys.stderr)
    anyio.run(serve_stdio, stack.gateway, token)
    return 0


def _cmd_token(args: argparse.Namespace) -> int:
    secret = os.environ.get("AGENT_IDENTITY_SIGNING_SECRET")
    if not secret:
        print("AGENT_IDENTITY_SIGNING_SECRET is not set", file=sys.stderr)
        return 2
    print(controlplane.issue_token(actor=args.actor, role=args.role, signing_secret=secret, ttl_seconds=args.ttl))
    return 0


def _cmd_pins(args: argparse.Namespace) -> int:
    from dcgateway.gateway.registry import load_pins, write_pins
    from dcgateway.app import build_stack

    stack = build_stack(signing_secret=None)
    servers = [stack.gateway.registry.server(sid) for sid in stack.gateway.registry.server_ids()]
    if args.write:
        write_pins(config.TOOL_PINS, servers)
        print(f"wrote {config.TOOL_PINS}")
        return 0
    pins = load_pins(config.TOOL_PINS)
    drift = [s.tool_id for srv in servers for s in srv.list_tools() if pins.get(s.tool_id) != s.fingerprint()]
    print("all tools match their pins" if not drift else "drift: " + ", ".join(drift))
    return 1 if drift else 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m dcgateway")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve").set_defaults(func=_cmd_serve)
    token = sub.add_parser("token")
    token.add_argument("role", choices=["operator", "observer"])
    token.add_argument("actor")
    token.add_argument("--ttl", type=int, default=3600)
    token.set_defaults(func=_cmd_token)
    pins = sub.add_parser("pins")
    pins.add_argument("--write", action="store_true")
    pins.set_defaults(func=_cmd_pins)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
