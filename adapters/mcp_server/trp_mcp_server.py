#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""MCP (Model Context Protocol) server that exposes the TRP (Trust Requirements Profile) reference code as tools.

Any MCP client can start this server over the stdio (standard input and output) transport and call four tools.
Each tool is a thin wrapper over the reference code, with no logic of its own.

    python adapters/mcp_server/trp_mcp_server.py

- evaluate_profile calls tools/evaluate.py and returns its output.
- validate_profile calls the profile checks in tools/evaluate.py and returns the problems it reports.
- verify_receipt calls verify or verify_batched in vtr/tools/vtr.py.
- explain_profile summarizes the profile the evaluator parses.

The example profiles under examples/ are served as resources. Built against the official MCP Python SDK 2.3.0.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.server.mcpserver.resources import FileResource
except ImportError:  # pragma: no cover
    sys.exit("The MCP Python SDK is missing. Install it with: pip install mcp")

ROOT = Path(__file__).resolve().parents[2]
INSTALLED = (__package__ or "").split(".")[0] == "trust_requirements_profile"
if INSTALLED:
    from ..tools import evaluate as trp
else:  # run from the source tree
    sys.path.insert(0, str(ROOT / "tools"))
    sys.path.insert(0, str(ROOT / "vtr" / "tools"))
    import evaluate as trp  # noqa: E402  the reference evaluator in tools/evaluate.py

server = MCPServer(
    "trp",
    instructions="Evaluates, validates, explains and verifies receipts for Trust Requirements Profiles (TRP) "
    "with the reference code of the TRP repository.",
)


# The errors the reference code raises for a document it refuses. The client receives the message as a tool error.
REFUSALS = (ValueError,)


def _as_object(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    return value


@server.tool()
def evaluate_profile(profile: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Evaluate evidence against a TRP profile with the reference evaluator and return its output."""
    try:
        parsed = trp.profile_from_dict(_as_object(profile, "profile"))
        drift = trp.DriftDetector(parsed.drift_window, parsed.drift_signals) if parsed.drift_window > 0 else None
        return trp.evaluate(parsed, _as_object(evidence, "evidence"), drift)
    except REFUSALS as err:
        raise ToolError(str(err)) from None


@server.tool()
def validate_profile(profile: dict[str, Any]) -> dict[str, Any]:
    """Check a TRP profile with the reference evaluator. The problems list is empty when the profile is valid."""
    problems = trp.check_profile(profile)
    if not problems:
        try:
            trp.profile_from_dict(profile)
        except trp.UnsupportedProfileError as err:
            problems = [str(err)]
    return {"valid": not problems, "problems": problems}


@server.tool()
def verify_receipt(
    receipt: str | dict[str, Any],
    jwks: dict[str, Any],
    profile: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
    allow_eddsa: bool = False,
) -> dict[str, Any]:
    """Verify a Verifiable Trust Receipt against a JWKS (JSON Web Key Set).

    A string is a compact receipt and an object is a batched receipt with claims and proof members. The optional
    profile and evidence let the verifier re-derive the digests and re-run the evaluation. The result carries
    valid and the verifier's reason, which is "valid" on success.
    """
    try:
        if INSTALLED:
            from ..vtr import vtr
        else:
            import vtr  # needs the cryptography package, which the receipts extra installs
    except ImportError as err:
        raise RuntimeError(f"receipt verification needs the cryptography package ({err})") from None
    kw = {"profile": profile, "evidence": evidence, "allow_eddsa": allow_eddsa}
    ok, reason = vtr.verify(receipt, jwks, **kw) if isinstance(receipt, str) else vtr.verify_batched(receipt, jwks, **kw)
    return {"valid": ok, "reason": reason}


@server.tool()
def explain_profile(profile: dict[str, Any]) -> dict[str, Any]:
    """Summarize the requirements of a TRP profile as the reference evaluator parses it."""
    try:
        p = trp.profile_from_dict(_as_object(profile, "profile"))
    except REFUSALS as err:
        raise ToolError(str(err)) from None
    return {
        "members": {"trp_id": p.trp_id, "spec_version": p.spec_version, "version": p.version, "name": p.name},
        "hard_rules": [
            {"rule": r.rule, "field": r.field_name, "condition": r.condition, "value": r.value, "action": r.action,
             **({"sources": [{"source": a, "path": b} for a, b in r.sources]} if r.sources else {})}
            for r in p.hard_rules
        ],
        "scored_signals": [
            {
                "signal": s.signal,
                "weight": s.weight,
                "direction": s.direction,
                "warning_threshold": s.warning_threshold,
                "critical_threshold": s.critical_threshold,
                "unit": s.unit,
                "on_missing": s.on_missing,
            }
            for s in p.scored_signals
        ],
        "standing_bands": [{"band": b.band, "severity": b.severity} for b in p.standing_bands],
        "minimum_acceptable_band": p.minimum_acceptable_band,
        "response_bands": dict(p.response_bands),
    }


def _register_examples() -> None:
    for path in sorted((ROOT / "examples").glob("*/trp.json")):
        name = path.parent.name
        server.add_resource(
            FileResource(
                uri=f"trp://examples/{name}",
                name=name,
                description=f"Example TRP profile {name}",
                mime_type="application/json",
                path=path,
            )
        )


_register_examples()


def main() -> None:
    server.run("stdio")


if __name__ == "__main__":
    main()
