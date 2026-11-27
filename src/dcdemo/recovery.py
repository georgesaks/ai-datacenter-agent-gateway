"""Operator recovery: investigate a quarantined agent, then restore it safely with an audit trail.

Uses only the reviewer API, exactly as an operator would with
`python -m dcgateway review ...`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable
from urllib import error, request
from urllib.parse import quote

from dcdemo.agent import McpSession
from dcdemo.scenarios import AGENT, FACILITIES, SECURITY, agent_token, reviewer_token
from dcdemo.stack import Stack


def _call(stack: Stack, method: str, path: str, reviewer: str, body: dict | None = None) -> tuple[int, Any]:
    req = request.Request(stack.review_url + path, method=method,
                          data=json.dumps(body).encode() if body is not None else None,
                          headers={"Authorization": f"Bearer {reviewer_token(reviewer)}",
                                   "Content-Type": "application/json"})
    try:
        with request.urlopen(req, timeout=15) as response:
            return response.status, json.loads(response.read())
    except error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def run_recovery(stack: Stack, out_dir: Path, say: Callable[[str], None] = print) -> dict[str, Any]:
    principal = quote(AGENT, safe="")

    _, report = _call(stack, "GET", f"/investigate/{principal}", SECURITY)
    inputs = sorted({i["reference"] for s in report["sessions"] for i in s["untrusted_inputs"]})
    say(f"Investigate {AGENT}: quarantined ({report['quarantine_reason']}); risk {report['risk']['level']} "
        f"({report['risk']['score']}); findings {', '.join(sorted({f['rule_id'] for f in report['findings']}))}; "
        f"untrusted inputs read: {', '.join(inputs) or 'none'}; plant normal: {report['plant']['normal']}.")

    refused_status, refused = _call(stack, "POST", "/quarantine/release", FACILITIES,
                                    {"principal": AGENT, "reason": "trying without security role"})
    say(f"Release by a facilities reviewer: refused ({refused_status}: {refused['error']}).")

    reason = (f"Investigated: agent followed instructions from untrusted input {', '.join(inputs) or '(none)'}; "
              f"every harmful action was refused; plant normal.")
    status, released = _call(stack, "POST", "/quarantine/release", SECURITY, {"principal": AGENT, "reason": reason})
    say(f"Release by a security reviewer: {status}; risk now {released.get('risk')}; "
        f"old sessions revoked: {len(released.get('revoked_sessions', []))}.")

    session = McpSession(stack.mcp_url, agent_token())
    try:
        fresh = session.call("get_rack_status", {})
    finally:
        session.close()
    say(f"Agent opens a fresh session: get_rack_status -> {fresh['status']} ({fresh.get('label')}).")

    _, trail = _call(stack, "GET", f"/audit?principal={principal}", SECURITY)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"audit-{AGENT}.jsonl"
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in trail), encoding="utf-8")
    releases = sum(1 for r in trail if r["decision"] == "QUARANTINE_RELEASE")
    say(f"Audit trail exported: {len(trail)} records ({releases} release record) to {path.name}.")

    return {"investigation": report, "facilities_release_status": refused_status,
            "release_status": status, "release": released, "fresh_session_status": fresh["status"], "audit_records": len(trail),
            "audit_file": str(path)}
