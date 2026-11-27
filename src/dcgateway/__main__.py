"""Command-line entry points. SIMULATION ONLY.

  python -m dcgateway serve [--http]          MCP gateway (stdio, or HTTP at /mcp/) + reviewer API on :8001
  python -m dcgateway keys                    generate the receipt key pair into .keys/
  python -m dcgateway token ROLE ACTOR        issue a lab agent token (AGENT_IDENTITY_SIGNING_SECRET)
  python -m dcgateway reviewer-token NAME     issue a reviewer token (DCGW_REVIEWER_SIGNING_SECRET)
  python -m dcgateway review ACTION ...       reviewer CLI against the reviewer API (DCGW_REVIEWER_TOKEN)
  python -m dcgateway pins [--write]          check or (after review) rewrite config/tool-pins.lock.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from urllib import error, request
from urllib.parse import quote

from dcgateway import config, controlplane


def _start_review_api(stack, port: int) -> None:
    from dcgateway.review import make_review_server

    server = make_review_server(stack.review, "127.0.0.1" if not os.environ.get("DCGW_REVIEW_HOST")
                                else os.environ["DCGW_REVIEW_HOST"], port)
    threading.Thread(target=server.serve_forever, name="review-api", daemon=True).start()
    print(f"dcgateway: reviewer API on http://{server.server_address[0]}:{server.server_address[1]}", file=sys.stderr)


def _cmd_serve(args: argparse.Namespace) -> int:
    import anyio

    from dcgateway.app import build_stack

    stack = build_stack(signing_secret=os.environ.get("AGENT_IDENTITY_SIGNING_SECRET"),
                        reviewer_secret=os.environ.get("DCGW_REVIEWER_SIGNING_SECRET"))
    if stack.runner is not None:
        stack.runner.start()
    _start_review_api(stack, args.review_port)

    if args.http:
        import uvicorn

        from dcgateway.mcp_server import build_http_app

        print(f"dcgateway: MCP over HTTP on http://{args.host}:{args.port}/mcp/ (SIMULATED data center)", file=sys.stderr)
        uvicorn.run(build_http_app(stack.gateway), host=args.host, port=args.port, log_level="warning")
        return 0

    from dcgateway.mcp_server import serve_stdio

    token = os.environ.get("DCGW_AGENT_TOKEN")
    if not token:
        print("DCGW_AGENT_TOKEN is not set; refusing to start", file=sys.stderr)
        return 2
    print("dcgateway: MCP stdio server over a SIMULATED data center", file=sys.stderr)
    anyio.run(serve_stdio, stack.gateway, token)
    return 0


def _cmd_keys(args: argparse.Namespace) -> int:
    from dcbroker.receipts import write_key_pair

    signing, verify = write_key_pair(config.KEYS_DIR)
    print(f"gateway signing key: {signing}\nbroker verify key:   {verify}")
    return 0


def _cmd_token(args: argparse.Namespace) -> int:
    secret = os.environ.get("AGENT_IDENTITY_SIGNING_SECRET")
    if not secret:
        print("AGENT_IDENTITY_SIGNING_SECRET is not set", file=sys.stderr)
        return 2
    print(controlplane.issue_token(actor=args.actor, role=args.role, signing_secret=secret, ttl_seconds=args.ttl))
    return 0


def _cmd_reviewer_token(args: argparse.Namespace) -> int:
    from dcgateway.approvals import load_reviewers

    secret = os.environ.get("DCGW_REVIEWER_SIGNING_SECRET")
    if not secret:
        print("DCGW_REVIEWER_SIGNING_SECRET is not set", file=sys.stderr)
        return 2
    role = load_reviewers(config.REVIEWERS).get(args.name)
    if role is None:
        print(f"{args.name} is not in {config.REVIEWERS}", file=sys.stderr)
        return 2
    print(controlplane.issue_token(actor=args.name, role=f"reviewer:{role}", signing_secret=secret,
                                   ttl_seconds=args.ttl))
    return 0


def _cmd_review(args: argparse.Namespace) -> int:
    base = os.environ.get("DCGW_REVIEW_URL", "http://127.0.0.1:8001").rstrip("/")
    token = os.environ.get("DCGW_REVIEWER_TOKEN", "")
    routes = {
        "list": ("GET", "/approvals", None),
        "show": ("GET", f"/approvals/{args.target}", None),
        "approve": ("POST", f"/approvals/{args.target}/approve", {}),
        "reject": ("POST", f"/approvals/{args.target}/reject", {}),
        "quarantine": ("GET", "/quarantine", None),
        "release": ("POST", "/quarantine/release", {"principal": args.target, "reason": args.reason or ""}),
        "findings": ("GET", "/findings", None),
        "freeze": ("GET", "/freeze", None),
        "release-freeze": ("POST", "/freeze/release", {"reason": args.reason or ""}),
        "investigate": ("GET", f"/investigate/{quote(args.target, safe='')}", None),
        "audit": ("GET", "/audit" + (f"?principal={quote(args.target, safe='')}" if args.target else ""), None),
        "risk": ("GET", "/risk", None),
    }
    method, path, body = routes[args.action]
    req = request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                          headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with request.urlopen(req, timeout=10) as response:
            body = json.loads(response.read())
        if args.action == "audit":  # JSON Lines, ready to archive as the audit trail
            for record in body:
                print(json.dumps(record, sort_keys=True))
        else:
            print(json.dumps(body, indent=2))
        return 0
    except error.HTTPError as exc:
        print(f"{exc.code}: {exc.read().decode()}", file=sys.stderr)
        return 1


def _cmd_pins(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from dcgateway.app import build_stack
    from dcgateway.gateway.registry import load_pins, write_pins

    stack = build_stack(signing_secret=None, receipt_key=Ed25519PrivateKey.generate())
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

    serve = sub.add_parser("serve")
    serve.add_argument("--http", action="store_true", help="MCP over Streamable HTTP instead of stdio")
    serve.add_argument("--host", default=os.environ.get("DCGW_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(os.environ.get("DCGW_PORT", "8000")))
    serve.add_argument("--review-port", type=int, default=int(os.environ.get("DCGW_REVIEW_PORT", "8001")))
    serve.set_defaults(func=_cmd_serve)

    sub.add_parser("keys").set_defaults(func=_cmd_keys)

    token = sub.add_parser("token")
    token.add_argument("role", choices=["operator", "observer"])
    token.add_argument("actor")
    token.add_argument("--ttl", type=int, default=3600)
    token.set_defaults(func=_cmd_token)

    reviewer = sub.add_parser("reviewer-token")
    reviewer.add_argument("name")
    reviewer.add_argument("--ttl", type=int, default=8 * 3600)
    reviewer.set_defaults(func=_cmd_reviewer_token)

    review = sub.add_parser("review")
    review.add_argument("action", choices=["list", "show", "approve", "reject", "quarantine", "investigate",
                                           "release", "audit", "risk", "findings", "freeze", "release-freeze"])
    review.add_argument("target", nargs="?", default="", help="request id, or principal for release")
    review.add_argument("--reason")
    review.set_defaults(func=_cmd_review)

    pins = sub.add_parser("pins")
    pins.add_argument("--write", action="store_true")
    pins.set_defaults(func=_cmd_pins)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
