#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks how the evidence sources of Section 17 read hostile input, in Python and Node.js alike.

    pip install cryptography jsonschema && python tests/source_hardening_check.py

It covers strict base64 in DSSE values, strict calendar dates, a parser exception that becomes a refused source with a reason and
never a traceback, and the numeric handling of a halt max_age and an attested token iat.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402

passed = 0
failed: list[str] = []


def check(name: str, ok: bool, detail="") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def node(script: str, *args: str) -> str | None:
    r = subprocess.run(["node", "-e", script, str(ROOT), *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


B64_CASES = ["", "YQ", "YQ==", "YQ=", "YQ===", "YWJj", "YWJj=", "YW-_", "YW+/", "YW+_", "Y", "YR", "YR==", "YQ==\n", " YQ", "YQ=A", "YWJjZA", "YWJjZA==", "YWJjZB"]

JS_B64 = """
const path = require("path");
const es = require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
const out = JSON.parse(process.argv[2]).map((t) => { try { return es.b64Strict(t).toString("hex"); } catch (e) { return null; } });
console.log(JSON.stringify(out));"""


def base64_checks() -> None:
    py = []
    for t in B64_CASES:
        try:
            py.append(es._b64_strict(t).hex())
        except es.SourceError:
            py.append(None)
    want = {"YQ": "61", "YQ==": "61", "YWJj": "616263", "YW-_": "616fbf", "YW+/": "616fbf", "YWJjZA": "61626364", "YWJjZA==": "61626364"}
    for t, h in want.items():
        check(f"canonical base64 {t!r} decodes", py[B64_CASES.index(t)] == h, py[B64_CASES.index(t)])
    for t in ("", "YQ=", "YQ===", "YWJj=", "YW+_", "Y", "YR", "YR==", "YQ==\n", " YQ", "YQ=A", "YWJjZB"):
        if t == "":
            continue
        check(f"base64 {t!r} is refused", py[B64_CASES.index(t)] is None, py[B64_CASES.index(t)])
    out = node(JS_B64, json.dumps(B64_CASES))
    check("Node.js strict base64 equals Python on every case", out is not None and json.loads(out) == py, out)


def date_checks() -> None:
    bad = ["2026-02-30T00:00:00Z", "2026-04-31T00:00:00Z", "2026-02-29T00:00:00Z", "0000-01-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z"]
    good = ["2024-02-29T00:00:00Z", "2026-02-28T23:59:59Z"]
    for t in bad:
        check(f"Python refuses the date {t}", es._seconds(t) is None)
    for t in good:
        check(f"Python reads the date {t}", es._seconds(t) is not None)
    out = node("""const path = require("path"); const es = require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
console.log(JSON.stringify(JSON.parse(process.argv[2]).map((t) => es.seconds(t))));""", json.dumps(bad + good))
    py = [es._seconds(t) for t in bad + good]
    check("Node.js dates equal Python on every case", out is not None and json.loads(out) == py, out)


def refusal_checks() -> None:
    """No object makes a source raise. A source that cannot read its object is refused with a reason."""
    profile = json.loads((ROOT / "tests/lineage/profile.json").read_text())
    keys = json.loads((ROOT / "tests/lineage/vectors/good-chain.json").read_text())["issuer_keys"]
    deep: object = "x"
    for _ in range(100000):
        deep = [deep]
    hostile = {"deep nesting": {"records": deep}, "a lone surrogate": {"records": ["\ud800"]},
               "a huge integer": {"records": [10 ** 5000]}, "year zero": {"records": [{"payload": "AAAA"}], "x": "0000-01-01T00:00:00Z"}}
    for name, obj in hostile.items():
        try:
            out = es.evidence_from_sources(profile, {"lineage": obj}, keys, {"loaded_weights_root_digest_sha256": "0" * 64}, 1793800000, None, {})
            item = out["report"][0]
            check(f"Python refuses {name} with a reason", item["status"] == "refused" and bool(item["reason"]), item)
        except BaseException as err:  # noqa: BLE001
            check(f"Python refuses {name} with a reason", False, repr(err)[:120])
    js = node("""const path = require("path"); const es = require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
const profile = JSON.parse(process.argv[2]); const keys = JSON.parse(process.argv[3]);
let deep = "x"; for (let i = 0; i < 100000; i++) deep = [deep];
const cases = [{ records: deep }, { records: ["\\ud800"] }, { records: [{ payload: "AAAA" }] }];
const out = cases.map((o) => { try { const r = es.evidenceFromSources(profile, { lineage: o }, keys, { loaded_weights_root_digest_sha256: "0".repeat(64) }, 1793800000, null, {}); return [r.report[0].status, !!r.report[0].reason]; } catch (e) { return ["raised", String(e)]; } });
console.log(JSON.stringify(out));""", json.dumps(profile), json.dumps(keys))
    check("Node.js refuses every hostile object with a reason and raises nothing",
          js is not None and all(x == ["refused", True] for x in json.loads(js)), js)


def numeric_checks() -> None:
    """Confirms two earlier fixes. A halt max_age of 900.0 and an integer-valued attested iat read the same in both languages."""
    r = subprocess.run([sys.executable, str(ROOT / "tests/halt_check.py")], capture_output=True, text=True)
    check("halt_check passes, which covers max_age 900.0 in both languages", r.returncode == 0 and "0 failed" in r.stdout.splitlines()[-1], r.stdout[-200:])
    r = subprocess.run([sys.executable, str(ROOT / "tests/attested_compute_check.py")], capture_output=True, text=True)
    check("attested_compute_check passes, which covers float-valued iat and exp", r.returncode == 0 and "0 failed" in r.stdout.splitlines()[-1], r.stdout[-200:])


def main() -> int:
    base64_checks()
    date_checks()
    refusal_checks()
    numeric_checks()
    print(f"Source hardening: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
