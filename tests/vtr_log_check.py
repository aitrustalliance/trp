#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the issuer log, the log anchors and the COSE_Sign1 serialization of the VTR reference code. The Python and
Node.js verifiers must return the expected reason on every vector in vtr/vectors/log and vtr/vectors/cose and must
agree with each other, a receipt in the JWS and COSE encodings must verify to the same result, and the command line
tools must take the same options. RFC 3161 tokens come from the test time-stamping authority and SCITT receipts from
the test transparency service in vtr/tools/make_log_vectors.py. No real service is contacted.

When the cbor2 Python package and the cbor-x Node.js package are installed, the check also runs both as independent
CBOR readers over every COSE message in the vectors and verifies the signature from their output.

    pip install cryptography && python tests/vtr_log_check.py
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "vtr" / "tools"
sys.path.insert(0, str(TOOLS))
import vtr  # noqa: E402

LOG, COSE = ROOT / "vtr" / "vectors" / "log", ROOT / "vtr" / "vectors" / "cose"
passed, failed = 0, []


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def read(rel):
    return json.loads((ROOT / rel).read_text()) if rel else None


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def certs(paths):
    return [c for p in paths for c in vtr.load_certificates((ROOT / p).read_bytes())]


def python_verify(t):
    o = dict(t["options"])
    if "tsa_certs" in o:
        o["tsa_certs"] = certs(o["tsa_certs"])
    return vtr.verify_any(t["input"], t["jwks"], profile=read(t["profile"]), evidence=read(t["evidence"]), allow_eddsa=t["allow_eddsa"], **o)[1]


NODE = r"""
const v = require(process.argv[1]); const fs = require("fs"); const path = require("path");
const root = process.argv[2]; const out = {};
const rd = (p) => (p ? JSON.parse(fs.readFileSync(path.join(root, p), "utf8")) : null);
for (const set of ["log", "cose"]) for (const d of ["valid", "invalid"]) {
  const dir = path.join(root, "vtr/vectors", set, d);
  for (const f of fs.readdirSync(dir).sort()) {
    const t = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
    const o = t.options;
    const opts = { profile: rd(t.profile), evidence: rd(t.evidence), allowEdDSA: t.allow_eddsa, now: o.now, maxAge: o.max_age,
      clockSkew: o.clock_skew, requireTimestamp: o.require_timestamp, requireInclusion: o.require_inclusion,
      transparencyKeys: o.transparency_keys,
      tsaCerts: (o.tsa_certs || []).flatMap((p) => v.loadCertificates(fs.readFileSync(path.join(root, p)))) };
    out[set + "/" + d + "/" + f] = v.verifyAny(t.input, t.jwks, opts)[1];
  }
}
console.log(JSON.stringify(out));
"""


def vector_checks():
    node = json.loads(run(["node", "-e", NODE, str(TOOLS / "vtr_verify.js"), str(ROOT)], check=True).stdout)
    count = {}
    for set_dir in (LOG, COSE):
        for d in ("valid", "invalid"):
            for f in sorted((set_dir / d).glob("*.json")):
                t = json.loads(f.read_text())
                key = f"{set_dir.name}/{d}/{f.name}"
                py = python_verify(t)
                check(f"Python verifier on {key}", py == t["expect"] and (py == "valid") == (d == "valid"), py)
                check(f"Node.js verifier on {key}", node.get(key) == t["expect"], node.get(key))
                count[(set_dir.name, d)] = count.get((set_dir.name, d), 0) + 1
    check("at least 24 valid and 45 invalid log vectors and 25 valid and 26 invalid COSE vectors",
          count.get(("log", "valid"), 0) >= 24 and count.get(("log", "invalid"), 0) >= 45
          and count.get(("cose", "valid"), 0) >= 25 and count.get(("cose", "invalid"), 0) >= 26, count)
    named = {"log/valid": ["inclusion-leaf-3-of-7", "consistency-3-to-7", "log-copy-holds-every-receipt-a-party-saw", "anchor-rfc3161", "anchor-scitt",
                           "inclusion-of-a-cose-receipt", "inclusion-required-and-present"],
             "log/invalid": ["inclusion-path-altered", "inclusion-required-and-absent", "consistency-rewritten-history", "consistency-same-size-different-root",
                             "log-copy-withholds-a-receipt", "log-copy-entry-rewritten", "anchor-scitt-service-not-trusted", "anchor-rfc3161-other-signature"],
             "cose/valid": ["es256-healthy", "ed25519-healthy", "vtr-0.5-eddsa-healthy"],
             "cose/invalid": ["bad-signature", "cbor-integer-not-shortest", "alg-es256-deprecated", "payload-not-canonical"]}
    check("the vectors this check names exist",
          all((ROOT / "vtr/vectors" / k.split("/")[0] / k.split("/")[1] / f"{n}.json").exists() for k, names in named.items() for n in names))


# ---------------------------------------------------------------- COSE and JWS agree on every existing receipt vector

ENVELOPE_REASONS = ("bad signature", "no key in the key set has this kid", "typ must be", "EdDSA is allowed only", "alg ", "not a compact JWS",
                    "the protected header must carry", "kid is not the RFC 7638", "header or payload is not in RFC 8785", "malformed JWS",
                    "base64url text", "the key's", "alg does not match", "EdDSA receipts are refused")


def reissue(jws_text, issuer, ed):
    """The claims of a JWS vector as a COSE_Sign1 message, or None when the claims cannot carry the CWT members."""
    header = json.loads(vtr.unb64u(jws_text.split(".")[0]))
    payload = vtr.unb64u(jws_text.split(".")[1])
    claims = json.loads(payload)
    if header.get("alg") not in ("ES256", "Ed25519", "EdDSA") or not isinstance(claims, dict) \
            or not all(isinstance(claims.get(k), str) for k in ("iss", "sub")) or payload != vtr.canonical(claims).encode():
        return None
    key = issuer if header["alg"] == "ES256" else ed
    return vtr.cose_sign1(payload, key, {vtr.COSE_CTYPE: vtr.RECEIPT_CTYPE, vtr.COSE_CWT: {vtr.CWT_ISS: claims["iss"], vtr.CWT_SUB: claims["sub"]}}), key


def agreement_checks():
    issuer, ed = vtr.Key.load(ROOT / "vtr/vectors/keys/issuer-es256.pem"), vtr.Key.load(ROOT / "vtr/vectors/keys/issuer-ed25519.pem")
    both = {"keys": [issuer.jwk(), ed.jwk()]}
    cases = []
    for d in ("valid", "invalid"):
        for f in sorted((ROOT / "vtr/vectors" / d).glob("*.json")):
            t = json.loads(f.read_text())
            if not isinstance(t["receipt"], str):
                continue
            allow = t["allow_eddsa"]
            jws_ok, jws_reason = vtr.verify_any(t["receipt"], both, profile=read(t["profile"]), evidence=read(t["evidence"]), allow_eddsa=allow)
            if jws_reason != "valid" and jws_reason.startswith(ENVELOPE_REASONS):
                continue  # the failure is in the JWS envelope, which has no COSE counterpart
            made = reissue(t["receipt"], issuer, ed)
            if made is None:
                continue
            cases.append((f"{d}/{f.name}", t, made[0], jws_ok, jws_reason, allow))
    check("at least 30 existing vectors have a COSE counterpart to compare", len(cases) >= 30, len(cases))
    js_in = [{"cose": vtr.b64u(c[2]), "profile": read(c[1]["profile"]), "evidence": read(c[1]["evidence"]), "allow": c[5]} for c in cases]
    js = json.loads(run(["node", "-e", """const v=require(process.argv[1]);const d=JSON.parse(require("fs").readFileSync(0,"utf8"));
      console.log(JSON.stringify(d.cases.map(c=>v.verifyAny(c.cose,d.jwks,{profile:c.profile,evidence:c.evidence,allowEdDSA:c.allow})[1])))""",
                        str(TOOLS / "vtr_verify.js")], input=json.dumps({"cases": js_in, "jwks": both}), check=True).stdout)
    for (name, t, cose, jws_ok, jws_reason, allow), node_reason in zip(cases, js):
        py = vtr.verify_any(cose, both, profile=read(t["profile"]), evidence=read(t["evidence"]), allow_eddsa=allow)
        check(f"COSE and JWS give the same result on {name}", py == (jws_ok, jws_reason), (py, jws_reason))
        check(f"Node.js gives the same COSE result as Python on {name}", node_reason == py[1], (node_reason, py[1]))


# ---------------------------------------------------------------- the Merkle tree, from RFC 9162 section 2.1

def naive_root(leaves):
    """MTH from the definition in RFC 9162 section 2.1.1, written separately from the library's."""
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return vtr._node(naive_root(leaves[:k]), naive_root(leaves[k:]))


def tree_checks():
    issuer = vtr.Key.load(ROOT / "vtr/vectors/keys/issuer-es256.pem")
    iss = "https://evaluator.example.com"
    log = vtr.IssuerLog(iss, issuer, digests=[vtr.b64u(bytes([i]) * 32) for i in range(33)])
    jwks = {"keys": [issuer.jwk()]}
    bad = []
    for n in range(1, 34):
        if log.root(n) != naive_root(log._leaves[:n]):
            bad.append(("root", n))
        for i in range(n):
            p = log.inclusion_proof(i, n)
            if vtr._root_from_path(i, n, log._leaves[i], [vtr.unb64u(h) for h in p["path"]]) != log.root(n):
                bad.append(("inclusion", i, n))
    check("inclusion proofs verify for every leaf of every tree of 1 to 33 entries and match the definition of the root", not bad, bad[:3])
    bad = []
    for second in range(2, 34):
        for first in range(1, second + 1):
            st = {"first": log.tree_head(first, iat=1), "second": log.tree_head(second, iat=2), "proof": log.consistency_proof(first, second)}
            if vtr.verify_any(st, jwks) != (True, "valid"):
                bad.append((first, second))
            if first < second:
                # Any other tree of the same size is refused, so the proof binds the history.
                other = vtr.IssuerLog(iss, issuer, digests=[vtr.b64u(bytes([i + (1 if i == 0 else 0)]) * 32) for i in range(second)])
                forged = {"first": log.tree_head(first, iat=1), "second": other.tree_head(second, iat=2), "proof": other.consistency_proof(first, second)}
                if vtr.verify_any(forged, jwks)[0] and first > 0:
                    bad.append(("forged", first, second))
    check("consistency proofs verify for every pair of sizes up to 33, and a log with a changed first entry never verifies", not bad, bad[:3])
    path = log.inclusion_proof(5, 20)["path"]
    check("a leaf cannot verify as an interior node", vtr._root_from_path(0, 2, vtr._node(log._leaves[0], log._leaves[1]), []) != log.root(2))
    check("an inclusion proof of the wrong length fails", vtr._root_from_path(5, 20, log._leaves[5], [vtr.unb64u(h) for h in path[:-1]]) is None
          or vtr._root_from_path(5, 20, log._leaves[5], [vtr.unb64u(h) for h in path[:-1]]) != log.root(20))


def scenario_checks():
    """What the issuer log lets a relying party detect, which per-subject prev chains cannot."""
    issuer = vtr.Key.load(ROOT / "vtr/vectors/keys/issuer-es256.pem")
    iss = "https://evaluator.example.com"
    profile = vtr.trp.load_resolved(str(ROOT / "examples/manufacturing-safety/trp.json"), [])
    evidence = vtr.trp.load_json(str(ROOT / "vtr/vectors/evidence/healthy.json"))
    jwks = {"keys": [issuer.jwk()]}
    claims = [vtr.claims_for(profile, evidence, iss=iss, sub=f"urn:example:cell:{i:02d}", iat=1790000000 + i) for i in range(6)]
    log = vtr.IssuerLog(iss, issuer)
    for c in claims[:5]:
        log.append(c)
    held = log.logged(vtr.sign(claims[2], issuer), 2, 5, iat=1790000100)  # the subject of receipt 2 keeps this
    check("a logged receipt verifies", vtr.verify_any(held, jwks, require_inclusion=True) == (True, "valid"))
    # The issuer later publishes a log that drops receipt 2 and adds a replacement, then signs a head for it.
    digests = list(log.digests)
    digests[2] = vtr.digest(claims[5])
    rewritten = vtr.IssuerLog(iss, issuer, digests=digests)
    later = {"tree_head": rewritten.tree_head(5, iat=1790000200), "entries": digests, "must_contain": [vtr.digest(claims[2])]}
    check("a relying party that holds receipt 2 sees the published log withhold it",
          vtr.verify_any(later, jwks) == (False, f"the log does not contain the receipt {vtr.digest(claims[2])}"))
    check("the head of the rewritten log is inconsistent with the head the subject holds",
          vtr.verify_any({"first": held["log"]["tree_head"], "second": rewritten.tree_head(5, iat=1790000200), "proof": []}, jwks)
          == (False, "the tree heads have the same size and different roots"))
    grown = vtr.IssuerLog(iss, issuer, digests=digests + [vtr.digest(claims[0])])
    check("a larger log built on the rewrite fails the consistency check",
          vtr.verify_any({"first": held["log"]["tree_head"], "second": grown.tree_head(6, iat=1790000300), "proof": grown.consistency_proof(5, 6)}, jwks)
          == (False, "the consistency proof does not lead to both signed roots"))
    check("a receipt the issuer never logged is refused by a relying party that requires inclusion",
          vtr.verify_any(vtr.sign(claims[5], issuer), jwks, require_inclusion=True)
          == (False, "the receipt carries no log inclusion proof and the relying party requires one"))
    check("per-subject prev chaining alone accepts that receipt, which is the gap the log closes", vtr.verify_any(vtr.sign(claims[5], issuer), jwks) == (True, "valid"))
    check("the same claims share one log leaf in the JWS and COSE encodings",
          vtr.verify_any(log.logged(vtr.b64u(vtr.sign_cose(claims[2], issuer)), 2, 5, iat=1790000100), jwks, require_inclusion=True) == (True, "valid"))


# ---------------------------------------------------------------- CBOR and COSE against independent libraries

def cbor2_checks():
    try:
        import cbor2
    except ImportError:
        print("skipped  cbor2 is not installed, so the Python CBOR cross-check did not run")
        return
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    n = 0
    for f in sorted((COSE / "valid").glob("*.json")) + sorted((LOG / "valid").glob("anchor-*.json")):
        t = json.loads(f.read_text())
        raw = t["input"] if isinstance(t["input"], str) else None
        if raw is None:
            continue
        data = vtr.unb64u(raw)
        msg = cbor2.loads(data)
        check(f"cbor2 reads {f.name} as a tagged COSE_Sign1 and writes the same bytes back in canonical form", msg.tag == 18 and cbor2.dumps(msg, canonical=True) == data)
        ours = vtr.cbor_decode(data)
        check(f"the reference decoder agrees with cbor2 on {f.name}", cbor2.dumps(msg.value[1:3], canonical=True) == vtr.cbor_encode(ours.value[1:3]))
        if f.parent == COSE / "valid":
            prot = msg.value[0]
            pmap = cbor2.loads(prot)
            jwk = next(k for k in t["jwks"]["keys"] if k["kid"] == vtr.b64u(pmap[4]))
            tbs = cbor2.dumps(["Signature1", prot, b"", msg.value[2]])
            try:
                if pmap[1] == -9:
                    pub = ec.EllipticCurvePublicNumbers(int.from_bytes(vtr.unb64u(jwk["x"]), "big"), int.from_bytes(vtr.unb64u(jwk["y"]), "big"), ec.SECP256R1()).public_key()
                    pub.verify(encode_dss_signature(int.from_bytes(msg.value[3][:32], "big"), int.from_bytes(msg.value[3][32:], "big")), tbs, ec.ECDSA(hashes.SHA256()))
                else:
                    from cryptography.hazmat.primitives.asymmetric import ed25519
                    ed25519.Ed25519PublicKey.from_public_bytes(vtr.unb64u(jwk["x"])).verify(msg.value[3], tbs)
                ok = True
            except InvalidSignature:
                ok = False
            check(f"the signature on {f.name} verifies from the cbor2 output and the RFC 9052 Sig_structure", ok)
            n += 1
    check("the cbor2 cross-check covered at least 25 COSE receipts", n >= 25, n)
    for name, bad in (("a float", bytes.fromhex("fb3ff0000000000000")), ("an indefinite length array", bytes.fromhex("9fff")), ("tag 24", bytes.fromhex("d81840")),
                      ("a non-shortest length", bytes.fromhex("5801aa")), ("a simple value", bytes.fromhex("f0"))):
        try:
            vtr.cbor_decode(bad)
            check(f"the reference decoder refuses {name}", False)
        except vtr.VTRError:
            check(f"the reference decoder refuses {name}", True)


CBORX = r"""
const cbor = require("cbor-x"); const fs = require("fs"); const path = require("path");
const v = require(process.argv[1]); const root = process.argv[2]; const out = [];
for (const d of ["valid"]) for (const f of fs.readdirSync(path.join(root, "vtr/vectors/cose", d)).sort()) {
  const t = JSON.parse(fs.readFileSync(path.join(root, "vtr/vectors/cose", d, f), "utf8"));
  const data = Buffer.from(t.input, "base64url");
  const theirs = cbor.decode(data);
  const ours = v.cborDecode(data);
  out.push([f, theirs.tag === 18 && ours.tag === 18 && Buffer.compare(Buffer.from(theirs.value[0]), ours.value[0]) === 0
    && Buffer.compare(Buffer.from(theirs.value[3]), ours.value[3]) === 0 && Buffer.compare(v.cborEncode(ours), data) === 0]);
}
console.log(JSON.stringify(out));
"""


def cbor_x_checks():
    node_path = os.environ.get("NODE_PATH", "")
    probe = run(["node", "-e", "require('cbor-x')"], env=dict(os.environ, NODE_PATH=node_path))
    if probe.returncode != 0:
        print("skipped  cbor-x is not installed, so the Node.js CBOR cross-check did not run")
        return
    out = json.loads(run(["node", "-e", CBORX, str(TOOLS / "vtr_verify.js"), str(ROOT)], env=dict(os.environ, NODE_PATH=node_path), check=True).stdout)
    for f, ok in out:
        check(f"cbor-x and the reference decoder agree on {f}, and the reference encoder writes the same bytes", ok)
    check("the cbor-x cross-check covered at least 25 COSE receipts", len(out) >= 25, len(out))


# ---------------------------------------------------------------- command line tools and containers

def cli_checks():
    cases = [("log", "valid", "inclusion-required-and-present", ["--require-inclusion"]), ("log", "invalid", "inclusion-required-and-absent", ["--require-inclusion"]),
             ("log", "valid", "consistency-3-to-7", []), ("log", "invalid", "consistency-rewritten-history", []), ("log", "valid", "log-copy", []),
             ("log", "invalid", "log-copy-entry-rewritten", []), ("log", "valid", "anchor-scitt", ["--transparency-keys", "KEYS"]),
             ("log", "invalid", "anchor-scitt-no-trusted-service", []), ("log", "valid", "anchor-rfc3161", ["--tsa-cert", "RSA"]),
             ("log", "invalid", "anchor-rfc3161-authority-not-trusted", ["--tsa-cert", "EC"]), ("cose", "valid", "es256-healthy", []),
             ("cose", "invalid", "bad-signature", []), ("cose", "valid", "ed25519-healthy", ["--allow-eddsa"])]
    tsa = ROOT / "vtr/vectors/keys/relying-party/tsa"
    for set_dir, d, name, extra in cases:
        t = json.loads((ROOT / "vtr/vectors" / set_dir / d / f"{name}.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "jwks.json").write_text(json.dumps(t["jwks"]))
            (tmp / "keys.json").write_text(json.dumps(t["options"].get("transparency_keys") or {"keys": []}))
            inputs = {"text": tmp / "in"}
            if isinstance(t["input"], str):
                inputs["text"].write_text(t["input"])
                if set_dir == "cose" and d == "valid":
                    inputs["bytes"] = tmp / "in.cose"
                    inputs["bytes"].write_bytes(vtr.unb64u(t["input"]))
            else:
                inputs["text"].write_text(json.dumps(t["input"]))
            args = ["--jwks", str(tmp / "jwks.json"), "--profile", str(ROOT / t["profile"]), "--evidence", str(ROOT / t["evidence"])]
            for e in extra:
                args.append({"KEYS": str(tmp / "keys.json"), "RSA": str(tsa / "tsa-rsa.pem"), "EC": str(tsa / "tsa-ec.pem")}.get(e, e))
            for kind, path in inputs.items():
                py = run([sys.executable, str(TOOLS / "vtr_verify.py"), str(path)] + args)
                js = run(["node", str(TOOLS / "vtr_verify.js"), str(path)] + args)
                want = 0 if d == "valid" else 1
                check(f"both command line verifiers give {t['expect']!r} on {set_dir}/{name} as {kind}",
                      py.stdout.strip() == js.stdout.strip() == t["expect"] and py.returncode == js.returncode == want, (py.stdout, js.stdout, py.stderr[-200:], js.stderr[-200:]))


def container_checks():
    """Malformed containers get one reason from both verifiers, and a plain receipt verifies as before."""
    jwks = read("vtr/vectors/keys/jwks.json")
    receipt = read("vtr/vectors/valid/es256-healthy.json")["receipt"]
    cases = [({"receipt": receipt}, "a timestamped receipt carries exactly receipt and timestamp"),
             ({"receipt": receipt, "log": 5}, "the log member must carry leaf_index, tree_size, path and tree_head and may carry anchors"),
             ({"receipt": receipt, "log": {}, "x": 1}, "a logged receipt carries only receipt, log and timestamp"),
             ({"receipt": receipt, "log": {}, "timestamp": 5}, "the timestamp member must carry exactly method and token"),
             ({"first": "a.b.c", "second": "a.b.c", "proof": 5}, "the first tree head is invalid (base64url text is not canonical)"),
             ({"first": "x", "proof": []}, "a consistency statement carries exactly first, second and proof"),
             ({"entries": []}, "a log copy carries tree_head and entries and may carry must_contain")]
    py = [vtr.verify_any(c, jwks)[1] for c, _ in cases]
    js = json.loads(run(["node", "-e", "const v=require(process.argv[1]);console.log(JSON.stringify(JSON.parse(process.argv[2]).map(c=>v.verifyAny(c,JSON.parse(process.argv[3]),{})[1])))",
                         str(TOOLS / "vtr_verify.js"), json.dumps([c for c, _ in cases]), json.dumps(jwks)], check=True).stdout)
    want = [m for _, m in cases]
    check("both verifiers refuse a malformed container with the same reasons", py == js == want, (py, js))


def schema_checks():
    try:
        import jsonschema
    except ImportError:
        return
    schemas = {n: json.loads((ROOT / f"vtr/schema/vtr-{n}.schema.json").read_text()) for n in ("tree-head", "logged", "consistency", "log-copy")}
    for s in schemas.values():
        jsonschema.Draft202012Validator.check_schema(s)
    val = {n: jsonschema.Draft202012Validator(s) for n, s in schemas.items()}
    claims_of = lambda jws: json.loads(vtr.unb64u(jws.split(".")[1]))  # noqa: E731
    problems = []
    for f in sorted((LOG / "valid").glob("*.json")):
        t = json.loads(f.read_text())
        i = t["input"]
        if not isinstance(i, dict):
            continue
        if "log" in i:
            if not val["logged"].is_valid(i):
                problems.append(f.name)
            if not val["tree-head"].is_valid(claims_of(i["log"]["tree_head"])):
                problems.append(f.name + " head")
        elif "proof" in i and not val["consistency"].is_valid(i):
            problems.append(f.name)
        elif "entries" in i and not val["log-copy"].is_valid(i):
            problems.append(f.name)
    check("the schemas accept every valid logged receipt, consistency statement and log copy in the vectors", not problems, problems)
    check("the logged receipt schema rejects a container with a member it may not carry",
          not val["logged"].is_valid({"receipt": "a.b.c", "log": {"leaf_index": 0, "tree_size": 1, "path": [], "tree_head": "a.b.c"}, "x": 1}))
    check("the logged receipt schema rejects an anchor with another method",
          not val["logged"].is_valid({"receipt": "a.b.c", "log": {"leaf_index": 0, "tree_size": 1, "path": [], "tree_head": "a.b.c", "anchors": [{"method": "x", "token": "AA"}]}}))
    check("the tree head schema rejects a head with a member it may not carry",
          not val["tree-head"].is_valid({"vtr_version": "0.6", "iss": "i", "iat": 1, "tree_size": 1, "root": "A" * 43, "x": 1}))


def main():
    for f in (vector_checks, agreement_checks, tree_checks, scenario_checks, cbor2_checks, cbor_x_checks, container_checks, cli_checks, schema_checks):
        f()
    print(f"VTR log: {passed} checks passed" if not failed else f"{len(failed)} FAILED, {passed} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
