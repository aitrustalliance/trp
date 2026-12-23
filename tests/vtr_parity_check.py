#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the relying party features of the VTR reference code, which are key validity windows, the signed key
status list, RFC 3161 time stamp tokens and receipt freshness. Both verifiers, Python and Node.js, must return the
expected reason on every vector in vtr/vectors/relying-party and must agree with each other, and the command line
tools must take the same options. Time stamp tokens in the vectors come from a test time-stamping authority, and
the live round trip below runs it again when the OpenSSL command line is installed. No real authority is contacted.

    pip install cryptography && python tests/vtr_parity_check.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

VECTORS = ROOT / "vtr" / "vectors" / "relying-party"
TOOLS = ROOT / "vtr" / "tools"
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


def certs(paths):
    return [c for p in paths for c in vtr.load_certificates((ROOT / p).read_bytes())]


def python_verify(t):
    o = dict(t["options"])
    if "tsa_certs" in o:
        o["tsa_certs"] = certs(o["tsa_certs"])
    return vtr.verify_any(t["receipt"], t["jwks"], profile=read(t["profile"]), evidence=read(t["evidence"]), allow_eddsa=t["allow_eddsa"], **o)[1]


NODE = r"""
const v = require(process.argv[1]); const fs = require("fs"); const path = require("path");
const root = process.argv[2]; const out = {};
const rd = (p) => (p ? JSON.parse(fs.readFileSync(path.join(root, p), "utf8")) : null);
for (const d of ["valid", "invalid"]) for (const f of fs.readdirSync(path.join(root, "vtr/vectors/relying-party", d)).sort()) {
  const t = JSON.parse(fs.readFileSync(path.join(root, "vtr/vectors/relying-party", d, f), "utf8"));
  const o = t.options;
  const opts = { profile: rd(t.profile), evidence: rd(t.evidence), allowEdDSA: t.allow_eddsa, now: o.now, maxAge: o.max_age,
    clockSkew: o.clock_skew, requireNonce: o.require_nonce, expectNonce: o.expect_nonce, keyStatus: o.key_status,
    requireTimestamp: o.require_timestamp,
    tsaCerts: (o.tsa_certs || []).flatMap((p) => v.loadCertificates(fs.readFileSync(path.join(root, p)))) };
  out[d + "/" + f] = v.verifyAny(t.receipt, t.jwks, opts)[1];
}
console.log(JSON.stringify(out));
"""


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def vector_checks():
    node = json.loads(run(["node", "-e", NODE, str(TOOLS / "vtr_verify.js"), str(ROOT)], check=True).stdout)
    count = {"valid": 0, "invalid": 0}
    for d in ("valid", "invalid"):
        for f in sorted((VECTORS / d).glob("*.json")):
            t = json.loads(f.read_text())
            key = f"{d}/{f.name}"
            py = python_verify(t)
            check(f"Python verifier on {key}", py == t["expect"] and (py == "valid") == (d == "valid"), py)
            check(f"Node.js verifier on {key}", node.get(key) == t["expect"], node.get(key))
            count[d] += 1
    check("at least 16 valid and 28 invalid relying party vectors", count["valid"] >= 16 and count["invalid"] >= 28, count)
    wanted = ["key-window-contains-iat", "key-status-key-not-listed", "timestamp-rsa-signer-pinned", "timestamp-ec-signer-issued-by-pinned-root",
              "timestamp-batched-receipt", "fresh-receipt", "nonce-matches-expected", "all-checks-together"]
    wanted_bad = ["key-expired", "key-not-yet-valid", "key-status-revoked-at-iat", "key-status-list-tampered", "key-status-list-expired",
                  "timestamp-over-different-signature", "timestamp-signer-not-trusted", "timestamp-token-altered", "timestamp-earlier-than-iat",
                  "key-revoked-before-time-stamp", "receipt-stale", "nonce-missing", "nonce-mismatch", "timestamp-required-and-absent"]
    check("the vectors for the features this check names exist",
          all((VECTORS / "valid" / f"{n}.json").exists() for n in wanted) and all((VECTORS / "invalid" / f"{n}.json").exists() for n in wanted_bad))


def library_checks():
    """Receipts with none of the new members verify as before, and the new members have the forms the specification gives."""
    key = vtr.Key.load(ROOT / "vtr/vectors/keys/issuer-es256.pem")
    check("a key with no validity window has no nbf or exp member", not {"nbf", "exp"} & set(key.jwk()))
    j = key.jwk(nbf=10, exp=20)
    check("a key's window uses the registered JWK members nbf and exp", j["nbf"] == 10 and j["exp"] == 20)
    check("the window does not change the RFC 7638 thumbprint", j["kid"] == key.jwk()["kid"] == vtr.thumbprint(j))
    old = read("vtr/vectors/valid/es256-healthy.json")
    check("a receipt from before this change verifies with no relying party option",
          vtr.verify(old["receipt"], read(old["jwks"]), profile=read(old["profile"]), evidence=read(old["evidence"]))[1] == "valid")
    # RFC 3161 request bytes equal what OpenSSL writes for the same digest.
    if shutil.which("openssl"):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "d"
            data.write_bytes(b"signature octets")
            theirs = subprocess.run(["openssl", "ts", "-query", "-data", str(data), "-sha256", "-cert", "-no_nonce"], capture_output=True).stdout
            check("the time stamp request matches the bytes OpenSSL writes for the same signature",
                  vtr.timestamp_request(b"signature octets") == theirs and len(theirs) > 40)
    for bad in (b"", b"\x30\x00"):
        check("a malformed time-stamping response raises the malformed reason",
              _raises(lambda: vtr.timestamp_from_response(bad), "the time-stamping response is malformed"))
    check("a response that refuses a token names its status",
          _raises(lambda: vtr.timestamp_from_response(bytes.fromhex("30053003020102")), "the time-stamping authority did not grant a token (status 2)"))


def _raises(fn, message):
    try:
        fn()
    except vtr.VTRError as err:
        return str(err) == message
    return False


def cli_checks():
    """Both command line verifiers take the same options and print the same reasons."""
    for d, flag in (("valid", "valid"), ("invalid", "invalid")):
        for name in ("all-checks-together", "key-expired", "key-status-revoked-at-iat", "timestamp-over-different-signature", "receipt-stale",
                     "nonce-mismatch", "timestamp-batched-receipt", "timestamp-signer-not-trusted"):
            path = VECTORS / d / f"{name}.json"
            if not path.exists():
                continue
            t = json.loads(path.read_text())
            o = t["options"]
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                receipt = tmp / "receipt"
                receipt.write_text(t["receipt"] if isinstance(t["receipt"], str) else json.dumps(t["receipt"]))
                (tmp / "jwks.json").write_text(json.dumps(t["jwks"]))
                args = [str(receipt), "--jwks", str(tmp / "jwks.json"), "--profile", str(ROOT / t["profile"]), "--evidence", str(ROOT / t["evidence"])]
                for opt, flag_name in (("now", "--now"), ("max_age", "--max-age"), ("clock_skew", "--clock-skew"), ("expect_nonce", "--expect-nonce")):
                    if opt in o:
                        args += [flag_name, str(o[opt])]
                for opt, flag_name in (("require_nonce", "--require-nonce"), ("require_timestamp", "--require-timestamp")):
                    if o.get(opt):
                        args.append(flag_name)
                if "key_status" in o:
                    (tmp / "status.jwt").write_text(o["key_status"])
                    args += ["--key-status", str(tmp / "status.jwt")]
                for c in o.get("tsa_certs", []):
                    args += ["--tsa-cert", str(ROOT / c)]
                py = run([sys.executable, str(TOOLS / "vtr_verify.py")] + args)
                js = run(["node", str(TOOLS / "vtr_verify.js")] + args)
                want = (0 if d == "valid" else 1)
                check(f"both command line verifiers give {t['expect']!r} on {name}",
                      py.stdout.strip() == js.stdout.strip() == t["expect"] and py.returncode == js.returncode == want,
                      (py.stdout, js.stdout, py.returncode, js.returncode))


def emit_checks():
    """The issuer tool writes key sets with windows, key status lists and time stamp requests the verifiers accept."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        emit = [sys.executable, str(TOOLS / "vtr_emit.py")]
        new, old = tmp / "new.pem", tmp / "old.pem"
        for p in (new, old):
            p.write_text(run(emit + ["--new-key", "es256"]).stdout)
        jwks = json.loads(run(emit + ["--jwks", f"{new},1790000000", "--jwks", f"{old},,1790000000"]).stdout)
        windows = [(k.get("nbf"), k.get("exp")) for k in jwks["keys"]]
        check("--jwks writes one key per PEM with its own window", windows == [(1790000000, None), (None, 1790000000)], windows)
        plain = json.loads(run(emit + ["--jwks", str(new)]).stdout)
        check("--jwks with no window writes the key set as before", plain == vtr.Key.load(new).jwks())
        profile, evidence = ROOT / "examples/manufacturing-safety/trp.json", ROOT / "vtr/vectors/evidence/healthy.json"
        kid = vtr.Key.load(old).jwk()["kid"]
        status = run(emit + ["--key-status", "--key", str(new), "--iss", "https://e.example", "--revoke", f"{kid},1790000100,superseded", "--iat", "1790000200"])
        check("--key-status prints a signed list", status.returncode == 0 and status.stdout.count(".") == 2, status.stderr)
        (tmp / "jwks.json").write_text(json.dumps(jwks))
        (tmp / "status.jwt").write_text(status.stdout)
        receipt = run(emit + ["--profile", str(profile), "--evidence", str(evidence), "--key", str(old), "--iss", "https://e.example",
                              "--sub", "urn:example:cell:01", "--nonce", "n-1"]).stdout.strip()
        (tmp / "receipt.jws").write_text(receipt)
        iat = json.loads(vtr.unb64u(receipt.split(".")[1]))["iat"]
        base = [str(tmp / "receipt.jws"), "--jwks", str(tmp / "jwks.json"), "--profile", str(profile), "--evidence", str(evidence)]
        # The key's window ended at 1790000000, which is before this receipt's iat, so it fails on the window.
        for runner in ([sys.executable, str(TOOLS / "vtr_verify.py")], ["node", str(TOOLS / "vtr_verify.js")]):
            out = run(runner + base).stdout.strip()
            check(f"{Path(runner[-1]).name} refuses a receipt signed after its key's window", out == f"the signing key had expired at iat (exp 1790000000, iat {iat})", out)
        if not shutil.which("openssl"):
            return
        roundtrip(tmp, emit, profile, evidence)


def roundtrip(tmp, emit, profile, evidence):
    """The whole path for a time stamp, with the issuer tool, the test authority run through OpenSSL and both verifiers."""
    tsa = ROOT / "vtr" / "vectors" / "keys" / "relying-party" / "tsa"
    key = tmp / "issuer.pem"
    key.write_text(run(emit + ["--new-key", "es256"]).stdout)
    (tmp / "jwks.json").write_text(run(emit + ["--jwks", str(key)]).stdout)
    receipt = tmp / "live.jws"
    receipt.write_text(run(emit + ["--profile", str(profile), "--evidence", str(evidence), "--key", str(key), "--iss", "https://e.example",
                                   "--sub", "urn:example:cell:01"]).stdout)
    request = subprocess.run(emit + ["--timestamp-request", str(receipt)], capture_output=True).stdout
    (tmp / "q.tsq").write_bytes(request)
    (tmp / "serial").write_text("0A\n")
    (tmp / "tsa.cnf").write_text(f"""oid_section = oids
[oids]
test_policy = 1.2.3.4.1
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = {tmp}/serial
crypto_device = builtin
signer_cert = {tsa / 'tsa-ec.pem'}
certs = {tsa / 'tsa-ec.pem'}
signer_key = {tsa / 'tsa-ec.key'}
signer_digest = sha256
default_policy = test_policy
other_policies = test_policy
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
""")
    reply = run(["openssl", "ts", "-reply", "-config", str(tmp / "tsa.cnf"), "-section", "tsa_config", "-queryfile", str(tmp / "q.tsq"),
                 "-out", str(tmp / "r.tsr")])
    check("the test time-stamping authority answers the request the issuer tool wrote", reply.returncode == 0, reply.stderr[-300:])
    ca = tsa / "ca.pem"
    verified = run(["openssl", "ts", "-verify", "-queryfile", str(tmp / "q.tsq"), "-in", str(tmp / "r.tsr"), "-CAfile", str(ca)])
    check("OpenSSL verifies the same response against the test root", "OK" in verified.stdout, verified.stdout + verified.stderr)
    attached = run(emit + ["--timestamp-attach", str(receipt), "--timestamp-response", str(tmp / "r.tsr"), "--tsa-cert", str(ca)])
    check("the issuer tool attaches the token after checking it", attached.returncode == 0, attached.stderr)
    stamped = tmp / "stamped.json"
    stamped.write_text(attached.stdout)
    for runner in ([sys.executable, str(TOOLS / "vtr_verify.py")], ["node", str(TOOLS / "vtr_verify.js")]):
        args = runner + [str(stamped), "--jwks", str(tmp / "jwks.json"), "--tsa-cert", str(ca), "--require-timestamp", "--max-age", "600"]
        out = run(args)
        check(f"{Path(runner[-1]).name} accepts the live timestamped receipt", out.stdout.strip() == "valid" and out.returncode == 0, out.stdout + out.stderr)
        out = run(runner + [str(stamped), "--jwks", str(tmp / "jwks.json"), "--tsa-cert", str(tsa / "tsa-rsa.pem")])
        check(f"{Path(runner[-1]).name} refuses it under another authority's certificate",
              out.stdout.strip() == "the time stamp signer is not a trusted time-stamping authority", out.stdout)
    other = tmp / "other.jws"
    other.write_text(run(emit + ["--profile", str(profile), "--evidence", str(evidence), "--key", str(key), "--iss", "https://e.example",
                                 "--sub", "urn:example:cell:02"]).stdout)
    refused = run(emit + ["--timestamp-attach", str(other), "--timestamp-response", str(tmp / "r.tsr"), "--tsa-cert", str(ca)])
    check("the issuer tool refuses to attach a token that covers another signature",
          refused.returncode == 1 and "message imprint" in refused.stderr, refused.stderr)


def wrapper_checks():
    """Malformed timestamped receipts get one reason from both verifiers."""
    jwks = read("vtr/vectors/keys/jwks.json")
    receipt = read("vtr/vectors/valid/es256-healthy.json")["receipt"]
    cases = [({"receipt": receipt}, "a timestamped receipt carries exactly receipt and timestamp"),
             ({"receipt": receipt, "timestamp": "x"}, "the timestamp member must carry exactly method and token"),
             ({"receipt": receipt, "timestamp": {"method": "rfc3161", "token": 5}}, "the timestamp member must carry exactly method and token"),
             ({"receipt": receipt, "timestamp": {"method": "scitt", "token": "AAAA"}}, "the timestamp method must be rfc3161"),
             ({"receipt": receipt, "timestamp": {"method": "rfc3161", "token": "AAAA", "x": 1}}, "the timestamp member must carry exactly method and token")]
    js = json.loads(run(["node", "-e", "const v=require(process.argv[1]);console.log(JSON.stringify(JSON.parse(process.argv[2]).map(c=>v.verifyAny(c,JSON.parse(process.argv[3]),{})[1])))",
                         str(TOOLS / "vtr_verify.js"), json.dumps([c for c, _ in cases]), json.dumps(jwks)], check=True).stdout)
    py = [vtr.verify_any(c, jwks)[1] for c, _ in cases]
    check("both verifiers refuse a malformed timestamped receipt with the same reasons", py == js == [m for _, m in cases], (py, js))


def schema_checks():
    try:
        import jsonschema
    except ImportError:
        return
    status_schema = json.loads((ROOT / "vtr/schema/vtr-key-status.schema.json").read_text())
    stamped_schema = json.loads((ROOT / "vtr/schema/vtr-timestamped.schema.json").read_text())
    jwk_schema = json.loads((ROOT / "vtr/schema/vtr-key-validity.schema.json").read_text())
    for s in (status_schema, stamped_schema, jwk_schema):
        jsonschema.Draft202012Validator.check_schema(s)
    sv, tv, jv = (jsonschema.Draft202012Validator(s) for s in (status_schema, stamped_schema, jwk_schema))
    claims_of = lambda jws: json.loads(vtr.unb64u(jws.split(".")[1]))  # noqa: E731
    bad_status, bad_stamped, bad_jwk = [], [], []
    for f in sorted((VECTORS / "valid").glob("*.json")) + sorted((VECTORS / "invalid").glob("*.json")):
        t = json.loads(f.read_text())
        if "key_status" in t["options"]:
            c = claims_of(t["options"]["key_status"])
            # Only the vector with an extra list member breaks the list schema.
            if sv.is_valid(c) == (f.stem == "key-status-list-malformed-claims"):
                bad_status.append(f.name)
        if isinstance(t["receipt"], dict) and "timestamp" in t["receipt"] and not tv.is_valid(t["receipt"]):
            if f.stem not in ("timestamp-malformed",):
                bad_stamped.append(f.name)
        for k in t["jwks"]["keys"]:
            if not jv.is_valid(k) and f.stem not in ("key-window-not-an-integer",):
                bad_jwk.append(f.name)
    check("the key status schema accepts every list in the vectors and rejects the malformed one", not bad_status, bad_status)
    check("the timestamped receipt schema accepts every wrapper in the vectors", not bad_stamped, bad_stamped)
    check("the key validity schema accepts every key in the vectors except the one with a string exp", not bad_jwk, bad_jwk)
    check("the timestamped receipt schema rejects a wrapper with a member it may not carry",
          not tv.is_valid({"receipt": "a.b.c", "timestamp": {"method": "rfc3161", "token": "AAAA"}, "x": 1}))
    check("the timestamped receipt schema rejects another method",
          not tv.is_valid({"receipt": "a.b.c", "timestamp": {"method": "scitt", "token": "AAAA"}}))
    check("the key validity schema rejects a window given as text", not jv.is_valid({"kty": "OKP", "nbf": "2026-01-01T00:00:00Z"}))


def alias_checks():
    """One P-256 key written with a leading zero byte on x has a second RFC 7638 thumbprint. A revocation by thumbprint must not
    let a receipt signed under the second one through, and both verifiers refuse the second form with one reason."""
    import hashlib
    key, status = vtr.Key.generate(), vtr.Key.generate()
    j = key.jwk()
    alias = {m: v for m, v in j.items() if m != "kid"}
    alias["x"] = vtr.b64u(b"\x00" + vtr.unb64u(j["x"]))
    alias["kid"] = vtr.b64u(hashlib.sha256(json.dumps({m: alias[m] for m in ("crv", "kty", "x", "y")}, separators=(",", ":")).encode()).digest())
    iss, now = "https://issuer.example", 1793800000
    claims = vtr.claims_for(read("examples/manufacturing-safety/trp.json"), read("vtr/vectors/evidence/healthy.json"),
                            iss=iss, sub="urn:example:cell:01", iat=now - 600)
    jwks = {"keys": [j, alias, status.jwk()]}
    ks = vtr.sign_key_status([{"kid": j["kid"], "revoked_at": now - 700}], status, iss, iat=now - 60, exp=now + 3600)

    def receipt(kid):
        h = vtr.b64u(vtr.canonical({"alg": "ES256", "kid": kid, "typ": vtr.TYP}).encode())
        si = h + "." + vtr.b64u(vtr.canonical(claims).encode())
        return si + "." + vtr.b64u(key.sign(si.encode("ascii")))
    both = [receipt(j["kid"]), receipt(alias["kid"])]
    code = ("const v = require(process.argv[1]); const t = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
            " console.log(JSON.stringify(t.receipts.map((r) => v.verify(r, t.jwks, { keyStatus: t.key_status, now: t.now })[1])));")
    js = json.loads(run(["node", "-e", code, str(TOOLS / "vtr_verify.js")], input=json.dumps({"receipts": both, "jwks": jwks, "key_status": ks, "now": now})).stdout)
    py = [vtr.verify(r, jwks, key_status=ks, now=now)[1] for r in both]
    check("a revoked key and its leading-zero alias are both refused in both verifiers, the alias for its form",
          py == js and js[1] == "the key is not in canonical form" and "revoked" in js[0], (py, js))


def main():
    for f in (vector_checks, library_checks, wrapper_checks, cli_checks, emit_checks, schema_checks, alias_checks):
        f()
    print(f"VTR relying party: {passed} checks passed" if not failed else f"{len(failed)} FAILED, {passed} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
