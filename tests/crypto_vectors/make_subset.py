#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Rebuilds the vendored signature verification vectors of this folder from local checkouts of the two upstream repositories.

    python tests/crypto_vectors/make_subset.py --wycheproof <checkout of C2SP/wycheproof> --acvp <checkout of usnistgov/ACVP-Server>

The output depends only on the upstream files, so two runs on the same commits write the same bytes. manifest.json records
the commit of each checkout, the SHA-256 digest of every source file and of every vendored file, and the number of test
cases kept. README.md states what each subset leaves out.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import subprocess
from pathlib import Path

OUT = Path(__file__).resolve().parent
WYCHEPROOF_WHOLE = ("ed25519_test.json", "ecdsa_secp256r1_sha256_p1363_test.json", "ecdsa_secp384r1_sha384_p1363_test.json")
WYCHEPROOF_ML_DSA = tuple(f"mldsa_{n}_verify_test.json" for n in (44, 65, 87))
EDDSA = "gen-val/json-files/EDDSA-SigVer-1.0"
ML_DSA = "gen-val/json-files/ML-DSA-sigVer-FIPS204"
PLAIN_VALID_KEPT = 5  # valid ML-DSA cases with no other flag and no context member that each parameter set keeps


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def grouped(document: dict) -> bytes:
    """The document as JSON with one test case on each line."""
    head = {k: v for k, v in document.items() if k != "testGroups"}
    groups = []
    for group in document["testGroups"]:
        meta = compact({k: v for k, v in group.items() if k != "tests"})[:-1]
        groups.append(meta + ',"tests":[\n' + ",\n".join(compact(t) for t in group["tests"]) + "\n]}")
    return (compact(head)[:-1] + ',"testGroups":[\n' + ",\n".join(groups) + "\n]}\n").encode("ascii")


def ml_dsa_subset(document: dict) -> dict:
    """Every case that is not valid, every case with a flag other than ValidSignature, every case with a context member,
    and the first PLAIN_VALID_KEPT of the rest. The publicKeyDer member, a second form of publicKey, is left out."""
    plain, groups = 0, []
    for group in document["testGroups"]:
        tests = []
        for t in group["tests"]:
            if t["result"] == "valid" and t.get("flags") == ["ValidSignature"] and "ctx" not in t:
                plain += 1
                if plain > PLAIN_VALID_KEPT:
                    continue
            tests.append(t)
        if tests:
            groups.append(dict({k: v for k, v in group.items() if k != "publicKeyDer"}, tests=tests))
    out = dict(document, testGroups=groups)
    out["numberOfTests"] = sum(len(g["tests"]) for g in groups)
    return out


def acvp_ml_dsa_subset(prompt: dict, expected: dict) -> dict:
    """The groups of the external interface with no pre-hash, which is the form of RFC 9964, with testPassed joined in."""
    results = {(g["tgId"], t["tcId"]): t["testPassed"] for g in expected["testGroups"] for t in g["tests"]}
    groups = [dict(g, tests=[dict(t, testPassed=results[g["tgId"], t["tcId"]]) for t in g["tests"]])
              for g in prompt["testGroups"] if g["signatureInterface"] == "external" and g["preHash"] == "pure"]
    return dict(prompt, testGroups=groups)


def commit(checkout: Path) -> str:
    return subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wycheproof", type=Path, required=True)
    parser.add_argument("--acvp", type=Path, required=True)
    args = parser.parse_args()
    sources, files = {}, {}

    def read(repo: str, root: Path, rel: str) -> bytes:
        data = (root / rel).read_bytes()
        sources[f"{repo}/{rel}"] = sha256(data)
        return data

    def write(rel: str, data: bytes) -> None:
        """Writes data to rel, compressed with a fixed time stamp when rel ends in .gz. The digest is of data itself."""
        target = OUT / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(gzip.compress(data, compresslevel=9, mtime=0) if rel.endswith(".gz") else data)
        document = json.loads(data)
        cases = sum(len(g["tests"]) for g in document["testGroups"])
        files[rel] = {"sha256": sha256(data), "cases": cases}

    for name in WYCHEPROOF_WHOLE:
        write(f"wycheproof/{name}", read("wycheproof", args.wycheproof, f"testvectors_v1/{name}"))
    for name in WYCHEPROOF_ML_DSA:
        document = json.loads(read("wycheproof", args.wycheproof, f"testvectors_v1/{name}"))
        write(f"wycheproof/{name}.gz", grouped(ml_dsa_subset(document)))
    for name in ("prompt.json", "expectedResults.json"):
        write(f"acvp/EDDSA-SigVer-1.0/{name}", read("acvp", args.acvp, f"{EDDSA}/{name}"))
    prompt, expected = (json.loads(read("acvp", args.acvp, f"{ML_DSA}/{name}")) for name in ("prompt.json", "expectedResults.json"))
    write("acvp/ML-DSA-sigVer-FIPS204/external-pure.json.gz", grouped(acvp_ml_dsa_subset(prompt, expected)))

    manifest = {"commits": {"wycheproof": commit(args.wycheproof), "acvp": commit(args.acvp)}, "sources": sources, "files": files}
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    total = sum((OUT / rel).stat().st_size for rel in files)
    print(f"wrote {len(files)} vector files, {total} bytes")


if __name__ == "__main__":
    main()
