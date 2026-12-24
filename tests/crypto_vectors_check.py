#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Runs published signature verification vectors through the verify functions of both reference implementations.

The vectors come from Project Wycheproof and from the Automated Cryptographic Validation Protocol (ACVP) server of the
National Institute of Standards and Technology (NIST). tests/crypto_vectors/README.md records their source and states the
result this check expects for each kind of case. No network is used. A case fails when either runtime differs from the
expected result, or when the two runtimes differ from each other, which includes the reason for refusing a key.

Each case takes one or more of these paths.

- receipt: the function that checks receipt signatures, Key.from_jwk and Key.check in vtr/tools/vtr.py, publicKey and
  checkSignature in vtr/tools/vtr_verify.js. It covers ES256, Ed25519 and ML-DSA.
- attested: the function that checks hardware attestation tokens, _verify in vtr/tools/sources/attested_compute.py,
  verifySig in vtr/tools/sources/attested_compute.js. It covers ES256, ES384 and Ed25519.
- library: the ML-DSA library of each runtime with the context string of the vector. The verifiers always use the empty
  context string, so this path is the only one that can accept a NIST case that has a context string.

It needs the Python package cryptography and Node.js. The ML-DSA cases also need cryptography 50.0.1 or later and the npm
package @noble/post-quantum 0.8.0, installed in the repository root without saving it to package.json. A runtime that lacks
ML-DSA skips those cases with a message, and --require-ml-dsa turns that skip into a failure.

    pip install cryptography==50.0.1
    npm install --no-save --no-package-lock @noble/post-quantum@0.8.0
    python tests/crypto_vectors_check.py
"""
from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources  # noqa: E402,F401  registers the attestation module with its host
import vtr  # noqa: E402
from sources import attested_compute  # noqa: E402

VECTORS = ROOT / "tests" / "crypto_vectors"
SMALL_ORDER = f"refused: {vtr.WEAK_ED25519}"
NOT_CANONICAL = f"refused: {vtr.NOT_CANONICAL}"

# The expected result of each Wycheproof flag that appears on a case marked "acceptable". A flag that is not listed fails
# the check, so a refreshed vector file cannot bring in a new kind of case without a decision.
ACCEPTABLE = {
    "SmallOrderPublicKey": "refuse",  # the strict key check of 0.9.1
    "MixedOrderPublicKey": "accept",  # not a small-order point, and both libraries verify the equation without a cofactor
}


def load(rel: str, manifest: dict) -> dict:
    data = (VECTORS / rel).read_bytes()
    if rel.endswith(".gz"):
        data = gzip.decompress(data)
    if hashlib.sha256(data).hexdigest() != manifest["files"][rel]["sha256"]:
        raise SystemExit(f"FAIL  {rel} does not match its digest in manifest.json")
    document = json.loads(data)
    if sum(len(g["tests"]) for g in document["testGroups"]) != manifest["files"][rel]["cases"]:
        raise SystemExit(f"FAIL  {rel} does not have the number of cases in manifest.json")
    return document


# ---------------------------------------------------------------- the cases
#
# A case is {name, alg, path, pk, msg, sig, ctx, expect}, with bytes as hexadecimal text. `expect` is "accept", "reject"
# (any result but accept) or one exact "refused: <reason>".

def wycheproof_cases(rel: str, alg: str, manifest: dict, paths: tuple) -> list:
    cases = []
    for group in load(rel, manifest)["testGroups"]:
        key = group["publicKey"]
        if alg.startswith("ML-DSA"):
            pk = key if isinstance(key, str) else key["pk"]
        else:
            pk = key["pk"] if alg == "Ed25519" else key["uncompressed"]
        for t in group["tests"]:
            small_order = "SmallOrderPublicKey" in t.get("flags", [])
            if t["result"] == "acceptable":
                decisions = {ACCEPTABLE.get(flag, "undecided") for flag in t["flags"]}
                if len(decisions) != 1 or "undecided" in decisions:
                    raise SystemExit(f"FAIL  {rel} tcId {t['tcId']} is acceptable with no decided policy for {t['flags']}")
                accept = decisions == {"accept"}
            else:
                accept = t["result"] == "valid"
            if t.get("ctx"):  # signed under a context string, and the verifiers use the empty one
                accept = False
            for path in paths:
                expect = "accept" if accept else "reject"
                if small_order and path == "receipt":
                    expect = SMALL_ORDER
                cases.append({"name": f"{Path(rel).name.split('.')[0]} tcId {t['tcId']}", "alg": alg, "path": path,
                              "pk": pk, "msg": t["msg"], "sig": t["sig"], "ctx": "", "expect": expect})
    return cases


def eddsa_acvp_cases(manifest: dict) -> list:
    """The pure Ed25519 group. The verifiers have no Ed25519ph and no Ed448."""
    base = "acvp/EDDSA-SigVer-1.0"
    results = {(g["tgId"], t["tcId"]): t["testPassed"]
               for g in load(f"{base}/expectedResults.json", manifest)["testGroups"] for t in g["tests"]}
    return [{"name": f"ACVP EdDSA tcId {t['tcId']}", "alg": "Ed25519", "path": path, "pk": t["q"], "msg": t["message"],
             "sig": t["signature"], "ctx": "", "expect": "accept" if results[g["tgId"], t["tcId"]] else "reject"}
            for g in load(f"{base}/prompt.json", manifest)["testGroups"] if g["curve"] == "ED-25519" and not g["preHash"]
            for t in g["tests"] for path in ("receipt", "attested")]


def ml_dsa_acvp_cases(manifest: dict) -> list:
    cases = []
    for g in load("acvp/ML-DSA-sigVer-FIPS204/external-pure.json.gz", manifest)["testGroups"]:
        for t in g["tests"]:
            for path in ("receipt", "library"):
                accept = t["testPassed"] and (path == "library" or not t["context"])
                cases.append({"name": f"ACVP {g['parameterSet']} tcId {t['tcId']}", "alg": g["parameterSet"], "path": path,
                              "pk": t["pk"], "msg": t["message"], "sig": t["signature"], "ctx": t["context"],
                              "expect": "accept" if accept else "reject"})
    return cases


def all_cases(manifest: dict) -> list:
    w = "wycheproof"
    cases = wycheproof_cases(f"{w}/ed25519_test.json", "Ed25519", manifest, ("receipt", "attested"))
    cases += wycheproof_cases(f"{w}/ecdsa_secp256r1_sha256_p1363_test.json", "ES256", manifest, ("receipt", "attested"))
    cases += wycheproof_cases(f"{w}/ecdsa_secp384r1_sha384_p1363_test.json", "ES384", manifest, ("attested",))
    for n in (44, 65, 87):
        cases += wycheproof_cases(f"{w}/mldsa_{n}_verify_test.json.gz", f"ML-DSA-{n}", manifest, ("receipt",))
    return cases + eddsa_acvp_cases(manifest) + ml_dsa_acvp_cases(manifest)


# ---------------------------------------------------------------- the two runtimes

def jwk_of(alg: str, pk: bytes) -> dict:
    if alg == "Ed25519":
        return {"kty": "OKP", "crv": "Ed25519", "x": vtr.b64u(pk)}
    if alg.startswith("ML-DSA"):
        return {"kty": "AKP", "alg": alg, "pub": vtr.b64u(pk)}
    size = 32 if alg == "ES256" else 48
    if len(pk) != 1 + 2 * size or pk[0] != 4:
        raise SystemExit("FAIL  a vector public key is not an uncompressed point")
    return {"kty": "EC", "crv": "P-256" if alg == "ES256" else "P-384",
            "x": vtr.b64u(pk[1:1 + size]), "y": vtr.b64u(pk[1 + size:])}


def python_outcome(case: dict) -> str:
    alg = case["alg"]
    pk, msg, sig, ctx = (bytes.fromhex(case[k]) for k in ("pk", "msg", "sig", "ctx"))
    try:
        if case["path"] == "library":
            from cryptography.exceptions import InvalidSignature
            try:
                vtr._mldsa_class(alg, "PublicKey").from_public_bytes(pk).verify(sig, msg, ctx)
            except (InvalidSignature, ValueError):
                return "reject"
            return "accept"
        if case["path"] == "attested":
            ok = attested_compute._verify(jwk_of(alg, pk), alg, msg, sig)
        else:
            ok = vtr.Key.from_jwk(jwk_of(alg, pk)).check(msg, sig)
    except vtr.VTRError as err:
        return f"refused: {err}"
    except Exception as err:  # a verifier that raises anything else is a defect the comparison must show
        return f"error: {type(err).__name__}: {err}"
    return "accept" if ok else "reject"


# checkSignature and verifySig are not exported, so the runner compiles each module with one added export line. The files
# on disk are not changed.
NODE_RUNNER = r"""
const fs = require("fs"); const path = require("path"); const Module = require("module");
const root = process.argv[1];
function withExport(rel, name) {
  const file = path.join(root, rel);
  const m = new Module(file, null);
  m.filename = file;
  m.paths = Module._nodeModulePaths(path.dirname(file));
  m._compile(fs.readFileSync(file, "utf8") + `\nmodule.exports.__under_test = ${name};\n`, file);
  return m.exports;
}
const v = withExport("vtr/tools/vtr_verify.js", "checkSignature");
const attested = withExport("vtr/tools/sources/attested_compute.js", "verifySig");
attested.register({}, { v });
const b64u = (b) => b.toString("base64url");
function jwkOf(alg, pk) {
  if (alg === "Ed25519") return { kty: "OKP", crv: "Ed25519", x: b64u(pk) };
  if (alg.startsWith("ML-DSA")) return { kty: "AKP", alg, pub: b64u(pk) };
  const size = alg === "ES256" ? 32 : 48;
  return { kty: "EC", crv: alg === "ES256" ? "P-256" : "P-384", x: b64u(pk.subarray(1, 1 + size)), y: b64u(pk.subarray(1 + size)) };
}
function outcome(c) {
  const [pk, msg, sig, ctx] = [c.pk, c.msg, c.sig, c.ctx].map((h) => Buffer.from(h, "hex"));
  try {
    let ok;
    if (c.path === "library") {
      const lib = require(require.resolve("@noble/post-quantum/ml-dsa.js", { paths: [root] }))[`ml_dsa${c.alg.split("-")[2]}`];
      try { ok = lib.verify(new Uint8Array(sig), new Uint8Array(msg), new Uint8Array(pk), { context: new Uint8Array(ctx) }); }
      catch (err) { return "reject"; }
    } else if (c.path === "attested") {
      ok = attested.__under_test(jwkOf(c.alg, pk), c.alg, msg, sig);
    } else {
      ok = v.__under_test(v.publicKey(jwkOf(c.alg, pk)), msg, sig);
    }
    return ok === true ? "accept" : "reject";
  } catch (err) {
    return err instanceof v.VTRError ? `refused: ${err.message}` : `error: ${err.name}: ${err.message}`;
  }
}
console.log(JSON.stringify(JSON.parse(fs.readFileSync(process.argv[2], "utf8")).map(outcome)));
"""


def node_outcomes(cases: list) -> list:
    with tempfile.TemporaryDirectory() as tmp:
        payload = Path(tmp) / "cases.json"
        payload.write_text(json.dumps(cases))
        r = subprocess.run(["node", "-e", NODE_RUNNER, str(ROOT), str(payload)], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"FAIL  the Node.js runner stopped: {r.stderr[:2000]}")
    return json.loads(r.stdout)


def python_has_ml_dsa() -> bool:
    try:
        vtr._mldsa()
    except vtr.VTRError:
        return False
    return True


def node_has_ml_dsa() -> bool:
    return subprocess.run(["node", "-e", 'require.resolve("@noble/post-quantum/ml-dsa.js")'], cwd=ROOT,
                          capture_output=True).returncode == 0


def matches(outcome: str, expect: str) -> bool:
    if expect == "reject":
        return outcome == "reject" or outcome.startswith("refused: ")
    return outcome == expect


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--require-ml-dsa", action="store_true", help="fail when a runtime cannot run the ML-DSA cases")
    args = parser.parse_args()
    manifest = json.loads((VECTORS / "manifest.json").read_text())
    cases = all_cases(manifest)
    skipped = []
    if not node_has_ml_dsa():
        skipped.append("the npm package @noble/post-quantum is not installed for Node.js")
    if not python_has_ml_dsa():
        skipped.append("this cryptography release has no ML-DSA support")
    if skipped:
        count = sum(c["alg"].startswith("ML-DSA") for c in cases)
        cases = [c for c in cases if not c["alg"].startswith("ML-DSA")]
        for reason in skipped:
            print(f"{'FAIL' if args.require_ml_dsa else 'SKIP'}  {count} ML-DSA checks were not run: {reason}")
        if args.require_ml_dsa:
            return 1

    failures = []
    node_results = node_outcomes(cases)
    if len(node_results) != len(cases):
        raise SystemExit("FAIL  the Node.js runner did not return one result for each case")
    for case, js in zip(cases, node_results):
        py = python_outcome(case)
        if py != js or not matches(py, case["expect"]) or not matches(js, case["expect"]):
            failures.append(f"{case['name']} ({case['alg']}, {case['path']}): expected {case['expect']}, "
                            f"Python {py}, Node.js {js}")
    # Both runtimes must accept and refuse something on every algorithm and path, so a runner that does nothing cannot pass.
    seen = collections.defaultdict(set)
    for case in cases:
        seen[case["alg"], case["path"]].add(case["expect"] == "accept")
    failures += [f"{alg} on the {path} path lacks an accepted or a rejected case"
                 for (alg, path), kinds in seen.items() if kinds != {True, False}]

    for line in failures[:40]:
        print(f"FAIL  {line}")
    for (alg, path), n in sorted(collections.Counter((c["alg"], c["path"]) for c in cases).items()):
        print(f"  {alg:<10} {path:<9} {n} cases in each runtime")
    print(f"crypto vectors: {len(cases)} cases in Python and Node.js, {len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
