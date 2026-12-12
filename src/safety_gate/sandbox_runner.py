"""The child process that actually performs an authorized action.

Runs *inside* the sandbox. Reads one job from stdin, executes it, writes one
JSON result to stdout.

It performs no authorization check of its own, and that is deliberate rather
than an oversight: by the time a job reaches here the PDP has already decided,
and a second check in the child would be a second place for the two to disagree.
What constrains this process is not its own good behaviour — it is the kernel.
Everything it can reach was decided before it started.

It holds no key, no policy, no audit log, and no token. If this process were
fully compromised it could still only write inside the workspace, could not
reach the network, and could not touch anything else on the host.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from . import tools as tool_registry
from .proposal import ToolProposal


def run_job(job: dict[str, Any]) -> dict[str, Any]:
    try:
        # from_parent_dict, not from_dict: this job came over the pipe from
        # the gate parent, which normalized it and (for shell.exec) pinned
        # the binary digest. The exec tool needs that digest to re-verify
        # at use; from_dict would drop it as untrusted input.
        proposal = ToolProposal.from_parent_dict(job["proposal"])
    except (KeyError, ValueError) as exc:
        return {"ok": False, "error": f"unusable job: {exc}", "summary": {}, "output": ""}

    obligations = job.get("obligations") or {}
    if not isinstance(obligations, dict):
        obligations = {}

    fn = tool_registry.get(proposal.tool)
    if fn is None:
        return {
            "ok": False,
            "error": f"no implementation for {proposal.tool}",
            "summary": {},
            "output": "",
        }

    try:
        result = fn(proposal, obligations)
    except Exception as exc:  # noqa: BLE001 - report, never crash silently
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "summary": {"target": proposal.target},
            "output": "",
        }

    return {
        "ok": result.ok,
        "summary": result.summary,
        "output": result.output,
        "error": result.error,
    }


def main() -> int:
    try:
        job = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": f"bad job: {exc}",
                                     "summary": {}, "output": ""}))
        return 0
    sys.stdout.write(json.dumps(run_job(job)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
