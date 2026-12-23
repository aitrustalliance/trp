#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the post-quantum signatures of the Verifiable Trust Receipt (VTR) in both reference verifiers.

The Module-Lattice-Based Digital Signature Algorithm (ML-DSA, FIPS 204) signs receipts under the identifiers of RFC 9964,
alone or together with a classical signature in a hybrid receipt, which is a JSON Web Signature (JWS) in the General JSON
Serialization of RFC 7515 Section 7.2.1. The check covers these points.

- Every vector in vtr/vectors/post-quantum gives the expected result in the Python library, in the Node.js verifier and
  through the command line of each, with the exact reason of vtr/spec.md.
- Regenerating the vectors with vtr/tools/make_pq_vectors.py into a temporary folder gives a different set of signature bytes
  and the same result for every vector, because the signing library of ML-DSA is randomized.
- The thumbprint of an ML-DSA key follows RFC 9964 Section 6, which covers alg, kty and pub, and matches a thumbprint that
  this file computes without the library.
- The Node.js package @noble/post-quantum signs deterministically, and its signature verifies in Python from the same seed,
  which shows that the two libraries agree on FIPS 204.
- Tree heads, key status lists, admission statements, delegation grants, key validity windows and receipt sets accept ML-DSA
  keys, and both verifiers return the same result object.
- An issuer signs ML-DSA-65 only and only as VTR 0.7, a verifier refuses ML-DSA on any other version, and without the optional
  library each verifier fails closed with its own reason.

It needs the Python package cryptography 50.0.1 or later with ML-DSA support, jsonschema, Node.js 20.19 or later and the npm
package @noble/post-quantum 0.8.0, installed in the repository root without saving it to package.json.

    pip install cryptography==50.0.1 jsonschema
    npm install --no-save --no-package-lock @noble/post-quantum@0.8.0
    python tests/pq_check.py
"""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

passed, failed = 0, []
VECTORS = ROOT / "vtr" / "vectors" / "post-quantum"
PYTHON_VERIFY = ROOT / "vtr" / "tools" / "vtr_verify.py"
NODE_VERIFY = ROOT / "vtr" / "tools" / "vtr_verify.js"
NOW = 1793800000
T0 = NOW - 600
SUBJECT = "urn:example:cell:01"
PROFILE = json.loads((ROOT / "examples/manufacturing-safety/trp.json").read_text())
HEALTHY = json.loads((ROOT / "vtr/vectors/evidence/healthy.json").read_text())
CLAUSES = sorted(vtr.profile_clauses(PROFILE), key=vtr._utf16)


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def run(cmd, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)


def node(script, payload):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "input.json"
        f.write_text(json.dumps(payload))
        return run(["node", "-e", script, ROOT, f])


# ---------------------------------------------------------------- the vectors

def vector_files():
    return sorted(VECTORS.glob("*/*.json"))


def jwks_of(t):
    return t["jwks"] if isinstance(t["jwks"], dict) else json.loads((ROOT / t["jwks"]).read_text())


def python_outcome(t):
    o = t["options"]
    kw = {k: o[k] for k in ("now", "key_status") if k in o}
    profile = vtr.trp.load_resolved(str(ROOT / t["profile"]), [])
    evidence = vtr.trp.load_json(str(ROOT / t["evidence"]))
    ok, reason = vtr.verify_any(t["receipt"], jwks_of(t), profile=profile, evidence=evidence, allow_eddsa=t["allow_eddsa"],
                                require_pq=o.get("require_pq", False), **kw)
    return "valid" if ok else reason


NODE_VECTORS = r"""
const fs = require("fs"); const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const trp = require(path.join(process.argv[1], "tools/evaluate.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map((c) => {
  const o = c.options;
  const [ok, reason] = v.verifyAny(c.receipt, c.jwks, {
    profile: trp.loadResolved(path.join(process.argv[1], c.profile), []), evidence: trp.loadJson(path.join(process.argv[1], c.evidence)),
    allowEdDSA: c.allow_eddsa, now: o.now, keyStatus: o.key_status, requirePq: o.require_pq === true });
  return ok ? "valid" : reason;
})));
"""


def vector_checks(files=None, label="committed", jwks_from=jwks_of):
    files = files if files is not None else vector_files()
    tests = [json.loads(f.read_text()) for f in files]
    check(f"the {label} vectors cover both valid and invalid receipts",
          len(tests) >= 40 and {f.parent.name for f in files} == {"valid", "invalid"}, len(tests))
    py = [python_outcome(t) for t in tests]
    payload = [dict(t, jwks=jwks_from(t)) for t in tests]
    run_js = node(NODE_VECTORS, payload)
    check(f"the Node.js runner ran over the {label} vectors", run_js.returncode == 0, run_js.stderr[:300])
    js = json.loads(run_js.stdout) if run_js.returncode == 0 else [None] * len(tests)
    for f, t, p, j in zip(files, tests, py, js):
        name = f"{f.parent.name}/{f.stem}"
        check(f"{label} {name}: Python gives the expected result", p == t["expect"], (p, t["expect"]))
        check(f"{label} {name}: Node.js gives the expected result", j == t["expect"], (j, t["expect"]))
    return py


def cli_checks():
    """The command lines of both verifiers on one vector of each kind, with --require-pq and the exit codes."""
    with tempfile.TemporaryDirectory() as tmp:
        for rel, want, extra in (("valid/ml-dsa-65-healthy", 0, []), ("valid/hybrid-es256-ml-dsa-65-require-pq", 0, ["--require-pq"]),
                                 ("valid/cose-ml-dsa-65-healthy", 0, ["--require-pq"]), ("invalid/es256-require-pq", 1, ["--require-pq"]),
                                 ("invalid/hybrid-swapped-signatures", 1, [])):
            t = json.loads((VECTORS / f"{rel}.json").read_text())
            receipt = Path(tmp) / "receipt"
            receipt.write_text(t["receipt"] if isinstance(t["receipt"], str) else json.dumps(t["receipt"]))
            allow = ["--allow-eddsa"] if t["allow_eddsa"] else []
            for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
                r = run([*tool, receipt, "--jwks", ROOT / t["jwks"], *allow, *extra])
                check(f"{Path(tool[1]).name} {rel} exits {want}", r.returncode == want and r.stdout.strip() == t["expect"], (r.returncode, r.stdout, r.stderr))


def regeneration_checks(committed):
    """New signature bytes, the same result for every vector."""
    with tempfile.TemporaryDirectory() as tmp:
        r = run(["python3", ROOT / "vtr" / "tools" / "make_pq_vectors.py", "--out", tmp])
        check("make_pq_vectors.py regenerates the vectors", r.returncode == 0, r.stdout + r.stderr)
        if r.returncode != 0:
            return
        fresh = sorted(Path(tmp).glob("*/*.json"))
        check("the regenerated set has the same vectors as the committed set",
              [f"{f.parent.name}/{f.name}" for f in fresh] == [f"{f.parent.name}/{f.name}" for f in vector_files()])
        a = {f"{f.parent.name}/{f.name}": json.loads(f.read_text()) for f in fresh}
        b = {f"{f.parent.name}/{f.name}": json.loads(f.read_text()) for f in vector_files()}
        check("every regenerated vector expects what the committed vector expects", all(a[k]["expect"] == b[k]["expect"] for k in a if k in b))
        check("regeneration changes the signature bytes of a signed vector",
              a["valid/ml-dsa-65-healthy.json"]["receipt"] != b["valid/ml-dsa-65-healthy.json"]["receipt"])
        vector_checks(fresh, "regenerated")


# ---------------------------------------------------------------- keys and thumbprints

def key_checks():
    k65 = vtr.Key.generate("ML-DSA-65")
    jwk = k65.jwk()
    check("an ML-DSA-65 key is an AKP key with alg, pub, kid and use", set(jwk) == {"alg", "kty", "kid", "pub", "use"} and jwk["kty"] == "AKP"
          and jwk["alg"] == "ML-DSA-65" and len(vtr.unb64u(jwk["pub"])) == 1952, jwk.keys())
    text = json.dumps({"alg": "ML-DSA-65", "kty": "AKP", "pub": jwk["pub"]}, separators=(",", ":"))
    want = vtr.b64u(hashlib.sha256(text.encode()).digest())
    check("kid is the RFC 7638 thumbprint over alg, kty and pub, computed apart from the library", jwk["kid"] == want)
    check("two parameter sets from the same bytes would have two kids, because alg is a thumbprint member",
          vtr.thumbprint(dict(jwk, alg="ML-DSA-44")) != jwk["kid"])
    for alg, size in (("ML-DSA-44", 1312), ("ML-DSA-87", 2592)):
        j = vtr.Key.generate(alg).jwk()
        check(f"a {alg} key has a public key of {size} bytes", len(vtr.unb64u(j["pub"])) == size and j["alg"] == alg)
    check("Key.load reads an ML-DSA PEM and signs with the same key",
          vtr.Key.load(ROOT / "vtr/vectors/keys/post-quantum/test-issuer-ml-dsa-65.pem").jwk()["kid"]
          == json.loads((ROOT / "vtr/vectors/keys/post-quantum/jwks.json").read_text())["keys"][3]["kid"])
    check("the key checks refuse an alg that does not match the parameter set",
          _raises(lambda: vtr.check_jwk(dict(jwk, alg="ML-DSA-44"), "ML-DSA-65")))
    check("a private member in a key set is refused", _raises(lambda: vtr.Key.from_jwk(dict(jwk, priv="AA"))))


def _raises(fn, text=None):
    try:
        fn()
    except vtr.VTRError as err:
        return text is None or text in str(err)
    return False


# ---------------------------------------------------------------- versions and issuing rules

def claims(**extra):
    return vtr.claims_for(PROFILE, HEALTHY, iss="https://issuer.example", sub=SUBJECT, iat=T0, **extra)


def rule_checks():
    pq, es, ed = vtr.Key.generate("ML-DSA-65"), vtr.Key.generate("ES256"), vtr.Key.generate("Ed25519")
    check("an ML-DSA receipt of VTR 0.6 is not signed", _raises(lambda: vtr.sign(claims(), pq), "must be VTR 0.7"))
    check("a classical receipt of VTR 0.7 without delegation is not signed", _raises(lambda: vtr.sign(claims(post_quantum=True), es), "must be VTR 0.6"))
    check("an issuer does not sign with ML-DSA-44", _raises(lambda: vtr.sign(claims(post_quantum=True), vtr.Key.generate("ML-DSA-44")), "ML-DSA-65 only"))
    check("an issuer does not sign a COSE receipt with ML-DSA-87", _raises(lambda: vtr.sign_cose(claims(post_quantum=True), vtr.Key.generate("ML-DSA-87"))))
    check("a hybrid receipt needs a classical key and an ML-DSA key", _raises(lambda: vtr.sign_hybrid(claims(post_quantum=True), pq, pq))
          and _raises(lambda: vtr.sign_hybrid(claims(post_quantum=True), es, es)))
    check("a hybrid receipt is not signed as VTR 0.6", _raises(lambda: vtr.sign_hybrid(claims(), es, pq), "must be VTR 0.7"))
    c = claims(post_quantum=True)
    jwks = {"keys": [pq.jwk(), es.jwk(), ed.jwk()]}
    check("an ML-DSA receipt is VTR 0.7 and verifies", c["vtr_version"] == "0.7" and vtr.verify(vtr.sign(c, pq), jwks) == (True, "valid"))
    check("a classical receipt of VTR 0.6 verifies as before", vtr.verify(vtr.sign(claims(), es), jwks) == (True, "valid"))
    h = vtr.sign_hybrid(c, es, pq)
    check("a hybrid receipt has exactly payload and signatures, each signature with protected and signature",
          set(h) == {"payload", "signatures"} and all(set(s) == {"protected", "signature"} for s in h["signatures"]))
    check("the two signatures of a hybrid receipt are ES256 then ML-DSA-65 over one payload",
          [json.loads(vtr.unb64u(s["protected"]))["alg"] for s in h["signatures"]] == ["ES256", "ML-DSA-65"])
    for i, s in enumerate(h["signatures"]):
        compact = f"{s['protected']}.{h['payload']}.{s['signature']}"
        check(f"signature {i + 1} of a hybrid receipt verifies alone as a compact JWS", vtr.verify(compact, jwks) == (True, "valid"))
    check("a hybrid receipt verifies", vtr.verify_any(h, jwks) == (True, "valid") and vtr.verify_any(h, jwks, require_pq=True) == (True, "valid"))
    check("a hybrid receipt has no timestamped form", vtr.verify_any({"receipt": h, "timestamp": {"method": "rfc3161", "token": "AA"}}, jwks)
          == (False, vtr.HYBRID_REFUSED))
    check("a hybrid receipt has no logged form when a log is required", vtr.verify_any(h, jwks, require_inclusion=True)
          == (False, "the receipt carries no log inclusion proof and the relying party requires one"))
    check("require_pq refuses an ES256 receipt with the reason of the specification",
          vtr.verify(vtr.sign(claims(), es), jwks, require_pq=True) == (False, vtr.PQ_REQUIRED))
    batch = vtr.sign_batch([c, claims(post_quantum=True, nonce="x")], pq, "https://issuer.example", iat=T0)
    check("a batched receipt with an ML-DSA batch statement verifies", vtr.verify_batched(batch[0], jwks) == (True, "valid")
          and vtr.verify_batched(batch[1], jwks, require_pq=True) == (True, "valid"))
    classical_batch = vtr.sign_batch([claims()], es, "https://issuer.example", iat=T0)
    check("require_pq refuses a batch whose statement has a classical signature",
          vtr.verify_batched(classical_batch[0], jwks, require_pq=True) == (False, vtr.PQ_REQUIRED))


# ---------------------------------------------------------------- interoperability of the two libraries

NOBLE_SIGN = r"""
const path = require("path"); const fs = require("fs");
const { ml_dsa65 } = require("@noble/post-quantum/ml-dsa.js");
const input = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const seed = Buffer.from(input.seed, "hex");
const keys = ml_dsa65.keygen(new Uint8Array(seed));
const msg = new Uint8Array(Buffer.from(input.message, "ascii"));
const one = ml_dsa65.sign(msg, keys.secretKey, { extraEntropy: false });
const two = ml_dsa65.sign(msg, keys.secretKey, { extraEntropy: false });
console.log(JSON.stringify({ pub: Buffer.from(keys.publicKey).toString("base64url"), sig: Buffer.from(one).toString("base64url"),
  same: Buffer.from(one).equals(Buffer.from(two)) }));
"""


def interop_checks():
    from cryptography.hazmat.primitives.asymmetric import mldsa
    seed = bytes(range(32))
    py_key = vtr.Key(private=mldsa.MLDSA65PrivateKey.from_seed_bytes(seed))
    c = claims(post_quantum=True)
    header = vtr.b64u(vtr.canonical({"alg": "ML-DSA-65", "kid": py_key.jwk()["kid"], "typ": vtr.TYP}).encode())
    signing_input = header + "." + vtr.b64u(vtr.canonical(c).encode())
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "in.json"
        f.write_text(json.dumps({"seed": seed.hex(), "message": signing_input}))
        r = run(["node", "-e", NOBLE_SIGN, f], cwd=ROOT)
    check("the Node.js package signs", r.returncode == 0, r.stderr[:300])
    if r.returncode != 0:
        return
    out = json.loads(r.stdout)
    check("the same seed gives the same public key in both libraries", vtr.unb64u(out["pub"]) == vtr.unb64u(py_key.jwk()["pub"]))
    check("the Node.js package signs deterministically with extraEntropy false", out["same"] is True)
    jws = signing_input + "." + out["sig"]
    check("a deterministic signature from the Node.js package verifies in Python", vtr.verify(jws, {"keys": [py_key.jwk()]}) == (True, "valid"))
    sig_a, sig_b = py_key.sign(signing_input.encode()), py_key.sign(signing_input.encode())
    check("the Python library signs with a hedged default, so two signatures differ and both verify",
          sig_a != sig_b and py_key.check(signing_input.encode(), sig_a) and py_key.check(signing_input.encode(), sig_b))
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "r").write_text(jws)
        (Path(tmp) / "k").write_text(json.dumps({"keys": [py_key.jwk()]}))
        r = run(["node", NODE_VERIFY, Path(tmp) / "r", "--jwks", Path(tmp) / "k"])
    check("the Node.js verifier accepts its own deterministic signature", r.stdout.strip() == "valid", r.stdout + r.stderr)


# ---------------------------------------------------------------- key infrastructure with ML-DSA keys

NODE_SETS = r"""
const fs = require("fs"); const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map((c) => {
  try {
    return v.canonical(v.verifySet(c.receipts, c.keys, c.profile, c.subject, { now: c.now, admissions: c.admissions, grants: c.grants,
      requiredParties: c.required_parties, keyStatus: c.key_status, requirePq: c.require_pq === true }));
  } catch (err) { return "error: " + err.message; }
})));
"""

NODE_LOG = r"""
const fs = require("fs"); const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map((c) => v.verifyAny(c.input, c.jwks, { requireInclusion: c.require_inclusion === true }))));
"""


def profile_with(**required):
    p = copy.deepcopy(PROFILE)
    p.setdefault("required_standing", {}).update(required)
    return p


def infrastructure_checks():
    names = ("https://anchor.example", "https://admitted.example", "https://intermediary.example", "urn:example:delegate:1",
             "https://status.example", "https://classic.example")
    anchor, admitted, inter, d1, status, classic = names
    keys = {n: vtr.Key.generate("ML-DSA-65") for n in names[:5]}
    keys[classic] = vtr.Key.generate("ES256")
    sets = {n: {"keys": [k.jwk()]} for n, k in keys.items()}
    sets[admitted]["keys"].append(keys[status].jwk())  # the signer of a key status list is in the key set of the issuer it covers

    def pq_receipt(profile, iss, **extra):
        return vtr.sign(vtr.claims_for(profile, HEALTHY, iss=iss, sub=SUBJECT, iat=T0, post_quantum=True, **extra), keys[iss])

    # An admission statement and a delegation grant signed with ML-DSA keys.
    p_anchor = profile_with(trust_anchors=[{"issuer": anchor, "key": keys[anchor].jwk()["kid"]}])
    admission = vtr.sign_admission({"iss": anchor, "iat": T0 - 1000, "admits": [{"issuer": admitted}]}, keys[anchor])
    p_deleg = profile_with(accepted_sources=[{"issuer": inter, "keys": [keys[inter].jwk()["kid"]]}],
                           required_parties=[{"party": "intermediary", "issuers": [inter], "class": "urn:trp:class:intermediary"}])
    grant = vtr.sign_grant({"iss": inter, "iat": T0 - 3000, "exp": T0 + 3000, "sub": SUBJECT, "delegate": d1, "trp_ref": vtr.trp_ref(p_deleg),
                            "clauses": sorted(CLAUSES, key=vtr._utf16), "depth_limit": 0, "delegate_key": keys[d1].jwk()["kid"]}, keys[inter])
    deleg_receipt = pq_receipt(p_deleg, d1, grant_digest=vtr.statement_digest(grant))
    revoked_list = vtr.sign_key_status([{"kid": keys[admitted].jwk()["kid"], "revoked_at": T0 - 10}], keys[status], admitted, iat=T0 - 100, exp=NOW + 9999)
    plain = pq_receipt(p_deleg, inter)
    cases = [
        ("admission signed by an ML-DSA anchor meets", dict(profile=p_anchor, receipts=[pq_receipt(p_anchor, admitted)], admissions=[admission]), "meets", "accepted"),
        ("admission with the admitted ML-DSA key revoked is refused", dict(profile=p_anchor, receipts=[pq_receipt(p_anchor, admitted)],
                                                                         admissions=[admission], key_status={admitted: revoked_list}), "incomplete", "refused"),
        ("delegation grant signed by an ML-DSA grantor meets", dict(profile=p_deleg, receipts=[plain, deleg_receipt], grants=[grant]), "meets", "accepted"),
        ("the receipt of the ML-DSA grantor is accepted without a grant", dict(profile=p_deleg, receipts=[plain]), "meets", "accepted"),
        ("require_pq accepts a set of ML-DSA receipts", dict(profile=p_deleg, receipts=[plain, deleg_receipt], grants=[grant], require_pq=True), "meets", "accepted"),
        ("require_pq refuses an ES256 receipt in a set", dict(profile=profile_with(), receipts=[vtr.sign(vtr.claims_for(PROFILE, HEALTHY, iss=classic, sub=SUBJECT, iat=T0), keys[classic])],
                                                                  require_pq=True), "incomplete", "refused"),
    ]
    payload = []
    for name, c, want, status_want in cases:
        payload.append({"receipts": c["receipts"], "keys": sets, "profile": c["profile"], "subject": SUBJECT, "now": NOW,
                        "admissions": c.get("admissions"), "grants": c.get("grants"), "key_status": c.get("key_status"),
                        "require_pq": c.get("require_pq", False)})
    run_js = node(NODE_SETS, payload)
    check("the Node.js set runner ran", run_js.returncode == 0, run_js.stderr[:300])
    js = json.loads(run_js.stdout) if run_js.returncode == 0 else [None] * len(cases)
    for (name, c, want, status_want), p, j in zip(cases, payload, js):
        py = vtr.verify_set(p["receipts"], p["keys"], p["profile"], SUBJECT, now=NOW, admissions=p["admissions"], grants=p["grants"],
                            key_status=p["key_status"], require_pq=p["require_pq"])
        check(f"{name}: both verifiers return the same result object", vtr.canonical(py) == j, (py["result"], j))
        check(f"{name}: the result is {want}", py["result"] == want, py["result"])
        check(f"{name}: the receipt under test is {status_want}", py["receipts"][-1]["status"] == status_want, py["receipts"][-1])
    refused = vtr.verify_set(payload[-1]["receipts"], sets, payload[-1]["profile"], SUBJECT, now=NOW, require_pq=True)["receipts"][0]
    check("require_pq in a set refuses with the reason of the specification", refused["reason"] == vtr.PQ_REQUIRED, refused)
    revoked = vtr.verify_set(payload[1]["receipts"], sets, p_anchor, SUBJECT, now=NOW, admissions=[admission], key_status={admitted: revoked_list})["receipts"][0]
    check("a revoked ML-DSA key is refused in a set", "was revoked at" in revoked["reason"], revoked)

    # An issuer log whose tree heads carry an ML-DSA signature.
    log_key = keys[admitted]
    log = vtr.IssuerLog(admitted, log_key)
    items = [vtr.claims_for(PROFILE, HEALTHY, iss=admitted, sub=SUBJECT, iat=T0 + i, post_quantum=True) for i in range(5)]
    for i in items:
        log.append(i)
    jwks = sets[admitted]
    held = log.logged(vtr.sign(items[2], log_key), 2, 5, iat=T0 + 100)
    consistency = {"first": log.tree_head(3, iat=T0 + 50), "second": log.tree_head(5, iat=T0 + 100), "proof": log.consistency_proof(3, 5)}
    copy_ = {"tree_head": log.tree_head(5, iat=T0 + 100), "entries": [vtr.digest(i) for i in items], "must_contain": [vtr.digest(items[2])]}
    inputs = [{"input": held, "jwks": jwks, "require_inclusion": True}, {"input": consistency, "jwks": jwks}, {"input": copy_, "jwks": jwks}]
    run_js = node(NODE_LOG, inputs)
    check("the Node.js log runner ran", run_js.returncode == 0, run_js.stderr[:300])
    js = json.loads(run_js.stdout) if run_js.returncode == 0 else [None] * 3
    for label, i, j in zip(("a logged receipt", "a consistency statement", "a log copy"), inputs, js):
        py = vtr.verify_any(i["input"], jwks, require_inclusion=i.get("require_inclusion", False))
        check(f"{label} under tree heads signed with ML-DSA verifies in Python", py == (True, "valid"), py)
        check(f"{label} under tree heads signed with ML-DSA verifies in Node.js", j == [True, "valid"], j)
    head = vtr.trp.parse_json(vtr.unb64u(held["log"]["tree_head"].split(".")[0]).decode())
    check("the tree head header names ML-DSA-65", head["alg"] == "ML-DSA-65")
    forged = copy.deepcopy(held)
    forged["log"]["tree_head"] = log.tree_head(5, iat=T0 + 100).rsplit(".", 1)[0] + "." + vtr.b64u(bytes(3309))
    check("a tree head with another ML-DSA signature is refused", vtr.verify_any(forged, jwks, require_inclusion=True)[1].startswith("the tree head is invalid"))
    check("a key status list signed by an ML-DSA key is read", vtr.check_key_status(revoked_list, {"keys": [keys[status].jwk()]}, admitted,
                                                                                      keys[admitted].jwk()["kid"], T0 - 20, NOW) == T0 - 10)


# ---------------------------------------------------------------- the optional libraries

HOOK = r"""
const Module = require("module");
const load = Module._load;
Module._load = function (request, ...rest) {
  if (request.startsWith("@noble/post-quantum")) throw new Error("not installed");
  return load.call(this, request, ...rest);
};
"""


def missing_library_checks():
    with tempfile.TemporaryDirectory() as tmp:
        hook = Path(tmp) / "hook.js"
        hook.write_text(HOOK)
        t = json.loads((VECTORS / "valid" / "ml-dsa-65-healthy.json").read_text())
        (Path(tmp) / "r").write_text(t["receipt"])
        r = run(["node", "-r", hook, NODE_VERIFY, Path(tmp) / "r", "--jwks", ROOT / t["jwks"]])
        check("Node.js without @noble/post-quantum exits 3 with the reason on standard error",
              r.returncode == 3 and "@noble/post-quantum" in r.stderr and r.stdout == "", (r.returncode, r.stdout, r.stderr))
        es = json.loads((VECTORS / "invalid" / "es256-require-pq.json").read_text())
        (Path(tmp) / "e").write_text(es["receipt"])
        r = run(["node", "-r", hook, NODE_VERIFY, Path(tmp) / "e", "--jwks", ROOT / es["jwks"]])
        check("Node.js without the package still verifies a classical receipt", r.stdout.strip() == "valid", r.stdout + r.stderr)
        sitecustomize = Path(tmp) / "sitecustomize.py"
        sitecustomize.write_text("""import builtins
real = builtins.__import__
def fake(name, globals=None, locals=None, fromlist=(), level=0):
    if fromlist and "mldsa" in fromlist:
        raise ImportError("no ML-DSA")
    return real(name, globals, locals, fromlist, level)
builtins.__import__ = fake
""")
        env = {"PYTHONPATH": tmp, "PATH": "/usr/bin:/bin:/usr/local/bin"}
        r = run(["python3", PYTHON_VERIFY, Path(tmp) / "r", "--jwks", ROOT / t["jwks"]], env=env)
        check("Python without ML-DSA support exits 3 with the reason on standard error",
              r.returncode == 3 and "cryptography release with ML-DSA support" in r.stderr and r.stdout == "", (r.returncode, r.stdout, r.stderr))
        r = run(["python3", PYTHON_VERIFY, Path(tmp) / "e", "--jwks", ROOT / es["jwks"]], env=env)
        check("Python without ML-DSA support still verifies a classical receipt", r.stdout.strip() == "valid", r.stdout + r.stderr)


# ---------------------------------------------------------------- tools, schemas and documents

def tool_checks():
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        emit = ROOT / "vtr" / "tools" / "vtr_emit.py"
        for name, alg in (("pq", "ml-dsa-65"), ("es", "es256")):
            (t / f"{name}.pem").write_text(run(["python3", emit, "--new-key", alg]).stdout)
        keys = run(["python3", emit, "--jwks", t / "es.pem"]).stdout, run(["python3", emit, "--jwks", t / "pq.pem"]).stdout
        (t / "jwks.json").write_text(json.dumps({"keys": json.loads(keys[0])["keys"] + json.loads(keys[1])["keys"]}))
        base = ["--profile", ROOT / "examples/manufacturing-safety/trp.json", "--evidence", ROOT / "vtr/vectors/evidence/healthy.json",
                "--iss", "https://issuer.example", "--sub", SUBJECT]
        outputs = {"pure": run(["python3", emit, *base, "--key", t / "pq.pem"]), "cose": run(["python3", emit, *base, "--key", t / "pq.pem", "--cose"]),
                   "hybrid": run(["python3", emit, *base, "--key", t / "es.pem", "--pq-key", t / "pq.pem"]),
                   "classical": run(["python3", emit, *base, "--key", t / "es.pem"])}
        for name, r in outputs.items():
            check(f"vtr_emit.py writes a {name} receipt", r.returncode == 0 and r.stdout.strip() != "", r.stderr)
            (t / name).write_text(r.stdout)
        for name, want in (("pure", "valid"), ("cose", "valid"), ("hybrid", "valid"), ("classical", vtr.PQ_REQUIRED)):
            for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
                r = run([*tool, t / name, "--jwks", t / "jwks.json", "--require-pq"])
                check(f"{Path(tool[1]).name} with --require-pq gives {want[:30]} on the emitted {name} receipt", r.stdout.strip() == want, r.stdout + r.stderr)
        r = run(["python3", emit, *base, "--key", t / "es.pem", "--pq-key", t / "pq.pem", "--cose"])
        check("a hybrid receipt has no COSE form in the emit tool", r.returncode != 0)
        # verify-set takes --require-pq on both command lines
        profile = ROOT / "examples/manufacturing-safety/trp.json"
        issuers = {"https://issuer.example": json.loads((t / "jwks.json").read_text())}
        (t / "issuers.json").write_text(json.dumps(issuers))
        for tool in (["python3", PYTHON_VERIFY, "set"], ["node", NODE_VERIFY, "set"]):
            args = [*tool, "--profile", profile, "--keys", t / "issuers.json", "--subject", SUBJECT, "--now", str(int(time_now()))]
            met = run([*args, t / "hybrid"])
            refused = run([*args, "--require-pq", t / "classical"])
            check(f"{Path(tool[1]).name} set meets with a hybrid receipt under --require-pq",
                  json.loads(run([*args, "--require-pq", t / "hybrid"]).stdout)["receipts"][0]["status"] == "accepted", met.stdout[:200])
            check(f"{Path(tool[1]).name} set refuses a classical receipt under --require-pq",
                  json.loads(refused.stdout)["receipts"][0]["reason"] == vtr.PQ_REQUIRED, refused.stdout[:300])


def time_now():
    import time
    return time.time()


def schema_checks():
    try:
        import jsonschema
    except ImportError:
        check("jsonschema is installed for the schema checks", False, "pip install jsonschema")
        return
    hybrid = jsonschema.Draft202012Validator(json.loads((ROOT / "vtr/schema/vtr-hybrid.schema.json").read_text()))
    akp = jsonschema.Draft202012Validator(json.loads((ROOT / "vtr/schema/vtr-akp-key.schema.json").read_text()))
    for schema in ("vtr-hybrid", "vtr-akp-key"):
        jsonschema.Draft202012Validator.check_schema(json.loads((ROOT / f"vtr/schema/{schema}.schema.json").read_text()))
    check("the hybrid schema accepts every valid hybrid vector",
          all(hybrid.is_valid(json.loads(f.read_text())["receipt"]) for f in (VECTORS / "valid").glob("hybrid-*.json")))
    check("the hybrid schema rejects a third signature and an extra member",
          not hybrid.is_valid({"payload": "AA", "signatures": [{"protected": "AA", "signature": "AA"}] * 3})
          and not hybrid.is_valid({"payload": "AA", "signatures": [{"protected": "AA", "signature": "AA"}] * 2, "header": {}}))
    keys = json.loads((ROOT / "vtr/vectors/keys/post-quantum/jwks.json").read_text())["keys"]
    pq = [k for k in keys if k["kty"] == "AKP"]
    check("the key schema accepts the ML-DSA keys of the vectors", len(pq) == 4 and all(akp.is_valid(k) for k in pq), [k["alg"] for k in pq])
    check("the key schema rejects a key with priv, with another alg size or with a wrong length",
          not akp.is_valid(dict(pq[0], priv="AA")) and not akp.is_valid(dict(pq[0], pub=pq[0]["pub"][:-4])) and not akp.is_valid(dict(pq[0], alg="Ed25519")))
    claims_schema = jsonschema.Draft202012Validator(json.loads((ROOT / "vtr/schema/vtr.schema.json").read_text()))
    c = claims(post_quantum=True)
    check("the claims schema accepts a VTR 0.7 receipt without a grant_digest claim", claims_schema.is_valid(c))


def document_checks():
    spec = (ROOT / "vtr/spec.md").read_text()
    for needle, label in (("RFC 9964", "the ML-DSA identifier document"), ("draft-ietf-cose-dilithium-11", "the draft it came from"),
                          ("draft-ietf-jose-pq-composite-sigs-07", "the composite JOSE draft"), ("RFC 10073", "the composite certificate document"),
                          ("General JSON Serialization", "the hybrid encoding"), ("--require-pq", "the relying party option"),
                          ("ML-DSA-65", "the emitted parameter set"), ("@noble/post-quantum", "the Node.js library"),
                          ("the receipt carries no ML-DSA signature and the relying party requires one", "the require-pq reason"),
                          ("ML-DSA is allowed only on a VTR 0.7 receipt", "the version reason"),
                          ("a hybrid receipt carries one classical signature and one ML-DSA signature", "the pairing reason")):
        check(f"vtr/spec.md names {label}", needle in spec, needle)
    changelog = (ROOT / "CHANGELOG.md").read_text()
    release = changelog.split("\n## [0.8.0]", 1)[-1].split("\n## [", 1)[0]
    check("the changelog has a 0.8.0 entry for ML-DSA receipts", "ML-DSA" in release)
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    check("the CI workflow runs this check with the pinned optional packages", "tests/pq_check.py" in ci and "cryptography==50.0.1" in ci
          and "@noble/post-quantum@0.8.0" in ci)


def main():
    key_checks()
    rule_checks()
    committed = vector_checks()
    cli_checks()
    regeneration_checks(committed)
    interop_checks()
    infrastructure_checks()
    missing_library_checks()
    tool_checks()
    schema_checks()
    document_checks()
    print(f"Post-quantum: {passed} checks passed" if not failed else f"{len(failed)} FAILED, {passed} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
