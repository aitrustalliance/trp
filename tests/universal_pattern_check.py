#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Runs docs/patterns/universal/minimal_integration.py on the manufacturing safety profile.

A safe sample from `tools/evaluate.py --generate-sample` must be allowed and the action must run. A sample that
triggers the emergency stop hard rule must halt and the action must not run. Every receipt must verify with the
Python reference verifier, with vtr/tools/vtr_verify.py and, when Node.js is installed, with vtr/tools/vtr_verify.js, and the second receipt must
chain to the first with `prev`.

    pip install cryptography && python tests/universal_pattern_check.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docs" / "patterns" / "universal"))
import minimal_integration as mi  # noqa: E402

vtr = mi.vtr
PROFILE = ROOT / "examples" / "manufacturing-safety" / "trp.json"
failed = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name, detail if not ok else "")
    if not ok:
        failed.append(name)


profile = vtr.trp.load_json(str(PROFILE))
safe = json.loads(subprocess.run([sys.executable, str(ROOT / "tools" / "evaluate.py"), str(PROFILE), "--generate-sample"],
                                 check=True, capture_output=True, text=True).stdout)
unsafe = dict(safe, estop_active=True)
key = vtr.Key.generate("ES256")
gov = mi.Governed(profile, key, iss="urn:example:issuer", sub="urn:example:cell:01")
ran = []

jws_allow, out = gov.run(lambda: ran.append("move") or "moved", safe)
check("safe sample allows and runs the action", out == "moved" and ran == ["move"])
claims_allow = vtr.verify(jws_allow, key.jwks(), profile=profile, evidence=safe)
check("allow receipt verifies with the evidence", claims_allow == (True, "valid"), claims_allow)

try:
    gov.run(lambda: ran.append("move again"), unsafe)
    check("hard rule halts", False, "no Halted raised")
    halted = None
except mi.Halted as h:
    halted = h
    check("hard rule halts", h.rules == ["estop_active"], h.rules)
check("halted action did not run", ran == ["move"], ran)
if halted:
    res = vtr.verify(halted.receipt, key.jwks(), profile=profile, evidence=unsafe)
    check("halt receipt verifies with the evidence", res == (True, "valid"), res)
    claims = json.loads(vtr.unb64u(halted.receipt.split(".")[1]))
    check("halt receipt records stop and the clause", claims["outcome"] == "stop" and claims["trp_clauses"] == ["rule:estop_active"])
    first = json.loads(vtr.unb64u(jws_allow.split(".")[1]))
    check("receipts chain with prev", claims["prev"] == vtr.digest(first))

with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    (d / "jwks.json").write_text(json.dumps(key.jwks()))
    (d / "evidence.json").write_text(json.dumps(safe))
    (d / "receipt.jws").write_text(jws_allow)
    p = subprocess.run([sys.executable, str(ROOT / "vtr" / "tools" / "vtr_verify.py"), str(d / "receipt.jws"), "--jwks",
                        str(d / "jwks.json"), "--profile", str(PROFILE), "--evidence", str(d / "evidence.json")],
                       capture_output=True, text=True)
    check("command line verifier accepts the allow receipt", p.returncode == 0 and "valid" in p.stdout, p.stdout + p.stderr)
    if shutil.which("node"):
        p = subprocess.run(["node", str(ROOT / "vtr" / "tools" / "vtr_verify.js"), str(d / "receipt.jws"), "--jwks",
                            str(d / "jwks.json"), "--profile", str(PROFILE), "--evidence", str(d / "evidence.json")],
                           capture_output=True, text=True)
        check("Node.js verifier accepts the allow receipt", p.returncode == 0 and "valid" in p.stdout, p.stdout + p.stderr)
    tampered = dict(safe, human_distance_m=0.1)
    (d / "evidence.json").write_text(json.dumps(tampered))
    p = subprocess.run([sys.executable, str(ROOT / "vtr" / "tools" / "vtr_verify.py"), str(d / "receipt.jws"), "--jwks",
                        str(d / "jwks.json"), "--profile", str(PROFILE), "--evidence", str(d / "evidence.json")],
                       capture_output=True, text=True)
    check("changed evidence fails verification", p.returncode == 1, p.stdout + p.stderr)

print(f"{len(failed)} failed")
sys.exit(1 if failed else 0)
