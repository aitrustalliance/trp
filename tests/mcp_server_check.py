#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the TRP tools server for MCP (Model Context Protocol) through the official SDK client.

The SDK client starts adapters/mcp_server/trp_mcp_server.py as a subprocess over stdio, calls each tool against the
files in examples/ and vtr/vectors/, and compares every result with the direct call to the reference code. Needs the
`mcp` package (tested with version 2.3.0) and the `cryptography` package for receipts.

    pip install "mcp==2.3.0" cryptography && python tests/mcp_server_check.py

The test prints a skip message and exits with code 0 when either package is missing.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "adapters" / "mcp_server" / "trp_mcp_server.py"

try:
    from mcp import Client
    from mcp.client.stdio import StdioServerParameters
except ImportError:
    print("SKIP: the mcp package is not installed (pip install mcp)")
    sys.exit(0)
try:
    import cryptography  # noqa: F401
except ImportError:
    print("SKIP: the cryptography package is not installed (pip install cryptography)")
    sys.exit(0)

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evaluate as trp  # noqa: E402
import vtr  # noqa: E402


def read(rel: str | None):
    if rel is None:
        return None
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def without_clock(result: dict) -> dict:
    return {k: v for k, v in result.items() if k != "evaluation"}


async def run() -> list[tuple[str, bool, object]]:
    results: list[tuple[str, bool, object]] = []

    def check(name: str, ok: bool, detail: object = "") -> None:
        results.append((name, bool(ok), detail))

    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)])
    async with Client(params, read_timeout_seconds=60) as c:
        tools = sorted(t.name for t in (await c.list_tools()).tools)
        check("the server lists the four tools", tools == ["evaluate_profile", "explain_profile", "validate_profile", "verify_receipt"], tools)

        examples = sorted((ROOT / "examples").glob("*/trp.json"))
        uris = sorted(str(r.uri) for r in (await c.list_resources()).resources)
        check("the server lists each example profile as a resource", uris == [f"trp://examples/{p.parent.name}" for p in examples], uris)
        for p in examples:
            got = await c.read_resource(f"trp://examples/{p.parent.name}")
            check(f"the resource for {p.parent.name} serves the file", json.loads(got.contents[0].text) == json.loads(p.read_text()), got)

        evidence_files = sorted((ROOT / "vtr/vectors/evidence").glob("*.json"))
        for p in examples:
            profile = json.loads(p.read_text())
            name = p.parent.name
            r = await c.call_tool("validate_profile", {"profile": profile})
            check(f"validate_profile accepts {name}", not r.is_error and r.structured_content == {"valid": True, "problems": []}, r)
            broken = {k: v for k, v in profile.items() if k != "trp_id"}
            r = await c.call_tool("validate_profile", {"profile": broken})
            direct = trp.check_profile(broken)
            check(f"validate_profile reports what check_profile reports for {name}", r.structured_content == {"valid": False, "problems": direct} and direct, r)

            parsed = trp.profile_from_dict(profile)
            r = await c.call_tool("explain_profile", {"profile": profile})
            sc = r.structured_content or {}
            check(f"explain_profile lists every rule and signal of {name}",
                  [x["rule"] for x in sc.get("hard_rules", [])] == [x.rule for x in parsed.hard_rules]
                  and [x["signal"] for x in sc.get("scored_signals", [])] == [x.signal for x in parsed.scored_signals]
                  and sc.get("minimum_acceptable_band") == parsed.minimum_acceptable_band
                  and sc.get("members", {}).get("trp_id") == parsed.trp_id, r)

            if name != "manufacturing-safety":
                continue
            for ev in evidence_files:
                evidence = json.loads(ev.read_text())
                try:
                    direct_result = trp.evaluate(parsed, evidence, trp.DriftDetector(parsed.drift_window, parsed.drift_signals) if parsed.drift_window > 0 else None)
                except trp.InvalidEvidenceError:
                    continue
                r = await c.call_tool("evaluate_profile", {"profile": profile, "evidence": evidence})
                check(f"evaluate_profile on {ev.name} equals the direct call", not r.is_error and without_clock(r.structured_content or {}) == without_clock(direct_result), r)

        r = await c.call_tool("evaluate_profile", {"profile": {}, "evidence": {}})
        check("evaluate_profile returns a tool error for an invalid profile", r.is_error, r)

        counts = {"valid": 0, "invalid": 0}
        for d in ("valid", "invalid"):
            for f in sorted((ROOT / "vtr/vectors" / d).glob("*.json")):
                t = json.loads(f.read_text())
                if f.stem.startswith("lone-surrogate-"):
                    continue  # the protocol carries UTF-8, which has no form for a lone surrogate
                profile, evidence, jwks = read(t["profile"]), read(t["evidence"]), read(t["jwks"])
                kw = {"profile": profile, "evidence": evidence, "allow_eddsa": t["allow_eddsa"]}
                ok, reason = vtr.verify(t["receipt"], jwks, **kw) if isinstance(t["receipt"], str) else vtr.verify_batched(t["receipt"], jwks, **kw)
                r = await c.call_tool("verify_receipt", {"receipt": t["receipt"], "jwks": jwks, **kw})
                check(f"verify_receipt on {d}/{f.name} equals the direct call and the vector", not r.is_error and r.structured_content == {"valid": ok, "reason": reason} and reason == t["expect"], r)
                counts[d] += 1
        check("the vectors include valid and invalid receipts", all(counts.values()), counts)

        t = read("vtr/vectors/valid/es256-healthy.json")
        r = await c.call_tool("verify_receipt", {"receipt": t["receipt"], "jwks": read(t["jwks"])})
        check("verify_receipt accepts a receipt with no profile and evidence", r.structured_content == {"valid": True, "reason": "valid"}, r)
    return results


def main() -> int:
    results = asyncio.run(run())
    bad = [(n, x) for n, ok, x in results if not ok]
    for n, x in bad:
        print(f"FAIL  {n}  {x}")
    print(f"TRP tools server for MCP: {len(results) - len(bad)} checks passed" + (f", {len(bad)} failed" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
