#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Draft for version 0.8. Checks required_standing.accepted_sources in both receipt verifiers.

A profile that lists accepted sources refuses a receipt from any other issuer, and refuses a receipt
signed with an unlisted key when the listed entries for that issuer name their keys. Python and
Node.js must give the same result and the same reason on every case, for single and batched receipts.

    pip install cryptography && python tests/accepted_sources_check.py
"""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

passed, failed = 0, []


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def main():
    profile = json.loads((ROOT / "examples/manufacturing-safety/trp.json").read_text())
    evidence = json.loads((ROOT / "vtr/vectors/evidence/healthy.json").read_text())
    iss = "https://evaluator.example.com"
    key, other = vtr.Key.generate(), vtr.Key.generate()
    kid, other_kid = vtr.thumbprint(key.jwk()), vtr.thumbprint(other.jwk())
    edge_iss = "urn:example:edge-evaluator:plant-7"

    def receipt(p, kind):
        issuer = edge_iss if kind == "edge" else iss
        claims = vtr.claims_for(p, evidence, iss=issuer, sub="urn:example:cell:01", iat=1793700000)
        if kind == "batched":
            return vtr.sign_batch([dict(claims, nonce=str(i)) for i in range(3)], key, iss, iat=1793700000)[1]
        return vtr.sign(claims, key)

    cases = [
        ("no accepted_sources keeps 0.7 behavior", None, "single", "valid"),
        ("listed https issuer without keys", [{"issuer": iss}], "single", "valid"),
        ("unlisted issuer", [{"issuer": "https://other.example"}], "single",
         "the issuer is not an accepted source for this profile"),
        ("listed issuer with the signing key", [{"issuer": iss, "keys": [kid]}], "single", "valid"),
        ("listed issuer with another key", [{"issuer": iss, "keys": [other_kid]}], "single",
         "the signing key is not an accepted key for this issuer"),
        ("one entry without keys admits any published key", [{"issuer": iss, "keys": [other_kid]}, {"issuer": iss}],
         "single", "valid"),
        ("edge issuer listed by key", [{"issuer": edge_iss, "keys": [kid]}], "edge", "valid"),
        ("edge issuer with another key", [{"issuer": edge_iss, "keys": [other_kid]}], "edge",
         "the signing key is not an accepted key for this issuer"),
        ("batched receipt, listed issuer", [{"issuer": iss, "keys": [kid]}], "batched", "valid"),
        ("batched receipt, another key", [{"issuer": iss, "keys": [other_kid]}], "batched",
         "the signing key is not an accepted key for this issuer"),
        ("batched receipt, unlisted issuer", [{"issuer": "https://other.example"}], "batched",
         "the issuer is not an accepted source for this profile"),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "jwks.json").write_text(json.dumps(key.jwks()))
        for name, sources, kind, want in cases:
            p = copy.deepcopy(profile)
            if sources is not None:
                p.setdefault("required_standing", {})["accepted_sources"] = sources
            (tmp / "p.json").write_text(json.dumps(p))
            r = receipt(p, kind)
            is_batch = isinstance(r, dict)
            (tmp / "r").write_text(json.dumps(r) if is_batch else r)
            fn = vtr.verify_batched if is_batch else vtr.verify
            _, py = fn(r, key.jwks(), profile=p)
            js = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js"), str(tmp / "r"), "--jwks", str(tmp / "jwks.json"),
                                 "--profile", str(tmp / "p.json")], capture_output=True, text=True, check=False).stdout.strip()
            check(name, py == want and js == want, f"python {py!r}, node {js!r}, expected {want!r}")
    print(f"Accepted sources: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
