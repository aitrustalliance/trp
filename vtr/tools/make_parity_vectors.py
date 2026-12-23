#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the relying party test vectors in vtr/vectors/relying-party.

    python vtr/tools/make_parity_vectors.py [--new-tsa]

The vectors cover key validity windows, the signed key status list, RFC 3161 time stamp tokens and receipt
freshness. Every time stamp token comes from a test time-stamping authority that this script creates with the
Python cryptography package and runs with `openssl ts -reply`. No real authority is ever contacted. The keys in
vtr/vectors/keys/relying-party exist only to sign these vectors and MUST NOT sign anything real. Run the script
again only with the OpenSSL command line installed. A rerun changes every ES256 signature and every token. The
vectors keep their relations to each other because every time in them derives from one clock reading taken at the
start of the run. --new-tsa also creates new authority keys and certificates.

A vector is a JSON object with `description`, `receipt` (a compact JWS, a batched receipt or a timestamped
receipt), `jwks`, `profile` and `evidence` (paths, or null), `allow_eddsa`, `options` and `expect`. `options` carries
any of now, max_age, clock_skew, require_nonce, expect_nonce, key_status (the compact JWS), tsa_certs (paths) and
require_timestamp, which are the relying party options of vtr/spec.md.
"""
import base64
import datetime
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtr  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vtr" / "vectors" / "relying-party"
KEYS = ROOT / "vtr" / "vectors" / "keys" / "relying-party"
TSA = KEYS / "tsa"
ISS = "https://evaluator.example.com"
PROFILE = "examples/manufacturing-safety/trp.json"
EVIDENCE = "vtr/vectors/evidence/healthy.json"
CERTS = {"ca": "ca.pem", "rsa": "tsa-rsa.pem", "ec": "tsa-ec.pem", "expired": "tsa-expired.pem", "noeku": "tsa-noeku.pem"}
ISSUER_PEM = ROOT / "vtr/vectors/keys/issuer-es256.pem"
STATUS_PEM = KEYS / "status-es256.pem"
RETIRED_PEM = KEYS / "retired-es256.pem"


def load(rel):
    return json.loads((ROOT / rel).read_text())


def make_tsa():
    """The test time-stamping authority, a root with four signing certificates, written once."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    TSA.mkdir(parents=True, exist_ok=True)

    def write_key(name, key):
        (TSA / name).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    def make(cn, key, issuer_cn, issuer_key, start, end, eku_critical=True, with_eku=True, ca=False):
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False))
        if ca:
            b = b.add_extension(x509.BasicConstraints(ca=True, path_length=0), True).add_extension(
                x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
        else:
            b = b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            if with_eku:
                b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), eku_critical)
        return b.sign(issuer_key, hashes.SHA256())

    utc = datetime.timezone.utc
    start, end = datetime.datetime(2026, 1, 1, tzinfo=utc), datetime.datetime(2046, 1, 1, tzinfo=utc)
    ca = ec.generate_private_key(ec.SECP256R1())
    write_key("ca.key", ca)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    (TSA / CERTS["ca"]).write_bytes(pem(make("VTR Test Time-Stamping Root", ca, "VTR Test Time-Stamping Root", ca, start, end, ca=True)))
    issuer_cn = "VTR Test Time-Stamping Root"
    for name, key, kw in (
        ("rsa", rsa.generate_private_key(65537, 2048), {}),
        ("ec", ec.generate_private_key(ec.SECP256R1()), {}),
        ("expired", ec.generate_private_key(ec.SECP256R1()), {"start": datetime.datetime(2020, 1, 1, tzinfo=utc), "end": datetime.datetime(2021, 1, 1, tzinfo=utc)}),
        ("noeku", ec.generate_private_key(ec.SECP256R1()), {"eku_critical": False}),
    ):
        write_key(f"tsa-{name}.key", key)
        (TSA / CERTS[name]).write_bytes(pem(make(f"VTR Test Time-Stamping Authority {name}", key, issuer_cn, ca,
                                                  kw.get("start", start), kw.get("end", end), kw.get("eku_critical", True))))


def stamp(signature, name):
    """The base64url time stamp token the test authority `name` issues for a signature, through `openssl ts -reply`."""
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "serial").write_text("01\n")
        (t / "tsa.cnf").write_text(f"""oid_section = oids
[oids]
test_policy = 1.2.3.4.1
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = {t}/serial
crypto_device = builtin
signer_cert = {TSA / CERTS[name]}
certs = {TSA / CERTS[name]}
signer_key = {TSA / f"tsa-{name}.key"}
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
        (t / "q.tsq").write_bytes(vtr.timestamp_request(signature, nonce=int.from_bytes(b"vtr-test", "big")))
        subprocess.run(["openssl", "ts", "-reply", "-config", str(t / "tsa.cnf"), "-section", "tsa_config",
                        "-queryfile", str(t / "q.tsq"), "-out", str(t / "r.tsr")], check=True, capture_output=True)
        return vtr.timestamp_from_response((t / "r.tsr").read_bytes())


def stamp_cms(signature, name):
    """A token built with `openssl cms -sign` around a TSTInfo this script writes. `openssl ts -reply` refuses a
    signer certificate whose time-stamping key usage is not critical, and a verifier must refuse such a token."""
    import hashlib
    der = vtr._der_enc
    imprint = der(0x30, der(0x30, der(0x06, bytes.fromhex("608648016503040201")) + b"\x05\x00") + der(0x04, hashlib.sha256(signature).digest()))
    gen = time.strftime("%Y%m%d%H%M%SZ", time.gmtime()).encode()
    tst = der(0x30, b"\x02\x01\x01" + der(0x06, bytes.fromhex("2a030401")) + imprint + b"\x02\x01\x01" + der(0x18, gen))
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "tst.der").write_bytes(tst)
        subprocess.run(["openssl", "cms", "-sign", "-binary", "-nodetach", "-econtent_type", "1.2.840.113549.1.9.16.1.4",
                        "-in", str(t / "tst.der"), "-signer", str(TSA / CERTS[name]), "-inkey", str(TSA / f"tsa-{name}.key"),
                        "-md", "sha256", "-outform", "DER", "-out", str(t / "token.der")], check=True, capture_output=True)
        return vtr.b64u((t / "token.der").read_bytes())


def tamper_gen_time(token):
    """The token with one digit of the time stamp time changed, which breaks the authority's signature."""
    raw = bytearray(vtr.unb64u(token))
    at = raw.index(b"Z", raw.index(b"2026")) - 1
    raw[at] = ord("0") if raw[at] != ord("0") else ord("1")
    return vtr.b64u(bytes(raw))


def main():
    new_tsa = "--new-tsa" in sys.argv
    if new_tsa or not (TSA / CERTS["ca"]).exists():
        make_tsa()
    KEYS.mkdir(parents=True, exist_ok=True)
    for pem in (STATUS_PEM, RETIRED_PEM):
        if not pem.exists():
            pem.write_text(vtr.Key.generate("ES256").pem())
    issuer, status_key, retired = vtr.Key.load(ISSUER_PEM), vtr.Key.load(STATUS_PEM), vtr.Key.load(RETIRED_PEM)
    profile, evidence = load(PROFILE), load(EVIDENCE)
    t0 = int(time.time())
    iat = t0 - 5
    tsa_paths = {n: f"vtr/vectors/keys/relying-party/tsa/{f}" for n, f in CERTS.items()}

    def claims(sub="urn:example:cell:01", **kw):
        return vtr.claims_for(profile, evidence, iss=ISS, sub=sub, iat=kw.pop("iat", iat), **kw)

    def jws(key=issuer, **kw):
        return vtr.sign(claims(**kw), key)

    def sig(receipt):
        return vtr.signature_of(receipt)

    def keyset(*pairs):
        return {"keys": [k.jwk(**w) for k, w in pairs]}

    plain = {"keys": [issuer.jwk()]}
    status = lambda revoked, key=status_key, **kw: vtr.sign_key_status(revoked, key, ISS, **dict({"iat": iat + 1}, **kw))  # noqa: E731
    both = lambda extra=(): {"keys": [issuer.jwk(), status_key.jwk(), retired.jwk()] + list(extra)}  # noqa: E731
    kid = issuer.jwk()["kid"]
    base = {"profile": PROFILE, "evidence": EVIDENCE, "allow_eddsa": False}
    valid, invalid = {}, {}

    def add(table, name, description, receipt, jwks, expect, **options):
        table[name] = dict(description=description, receipt=receipt, jwks=jwks, **base, options=options, expect=expect)

    # Key validity windows
    r = jws()
    add(valid, "key-window-contains-iat", "The signing key's nbf and exp bracket iat", r,
        keyset((issuer, {"nbf": iat - 1000, "exp": iat + 1000})), "valid")
    add(valid, "key-window-end-excluded-before", "iat is the last second before exp", r, keyset((issuer, {"exp": iat + 1})), "valid")
    add(invalid, "key-expired", "iat equals exp, and exp is excluded", r, keyset((issuer, {"exp": iat})),
        f"the signing key had expired at iat (exp {iat}, iat {iat})")
    add(invalid, "key-not-yet-valid", "iat is before nbf", r, keyset((issuer, {"nbf": iat + 10})),
        f"the signing key was not yet valid at iat (nbf {iat + 10}, iat {iat})")
    add(invalid, "key-window-empty", "nbf is not before exp", r, keyset((issuer, {"nbf": iat + 5, "exp": iat + 5})),
        "the key's nbf must be before its exp")
    add(invalid, "key-window-not-an-integer", "exp is a string", r, {"keys": [dict(issuer.jwk(), exp="soon")]},
        "the key's exp must be an integer Unix time")

    # Key status list
    clean = status([{"kid": retired.jwk()["kid"], "revoked_at": iat - 100, "reason": "superseded"}])
    add(valid, "key-status-key-not-listed", "The list names another key", r, both(), "valid", now=iat + 60, key_status=clean)
    after = status([{"kid": kid, "revoked_at": iat + 500, "reason": "compromised"}])
    add(valid, "key-status-revoked-after-iat", "The key was revoked after the receipt's iat", r, both(), "valid", now=iat + 60, key_status=after)
    exact = status([{"kid": kid, "revoked_at": iat, "reason": "compromised"}])
    add(invalid, "key-status-revoked-at-iat", "The key was revoked at the receipt's iat", r, both(),
        f"the signing key was revoked at {iat} and iat {iat} is not before that time", now=iat + 60, key_status=exact)
    before = status([{"kid": kid, "revoked_at": iat - 10}])
    add(invalid, "key-status-revoked-before-iat", "The key was revoked before iat, with no reason given", r, both(),
        f"the signing key was revoked at {iat - 10} and iat {iat} is not before that time", now=iat + 60, key_status=before)
    head, body, tail = clean.split(".")
    forged = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    forged["revoked_keys"] = []
    forged_body = vtr.b64u(vtr.canonical(forged).encode())
    add(invalid, "key-status-list-tampered", "A list edited after signing", jws(), both(),
        "the key status list is invalid (bad signature)", now=iat + 60, key_status=f"{head}.{forged_body}.{tail}")
    add(invalid, "key-status-list-expired", "now is at the list's exp", r, both(), f"the key status list expired at {iat + 100} (now {iat + 100})",
        now=iat + 100, key_status=status([], exp=iat + 100))
    other = vtr.sign_key_status([], status_key, "https://other.example.com", iat=iat + 1)
    add(invalid, "key-status-list-other-issuer", "A list another issuer signed", r, both(), "the key status list is for another issuer",
        now=iat + 60, key_status=other)
    add(invalid, "key-status-list-signed-by-revoked-key", "A list signed by a key the list revokes", r, both(),
        "the key status list is signed by a key it lists as revoked", now=iat + 60,
        key_status=status([{"kid": status_key.jwk()["kid"], "revoked_at": iat}]))
    add(invalid, "key-status-list-unknown-signer", "A list signed by a key outside the key set", r, plain,
        "the key status list is invalid (no key in the key set has this kid)", now=iat + 60, key_status=clean)
    add(invalid, "key-status-list-malformed-claims", "A list with a member it may not carry", r, both(),
        "the key status list is invalid (the claims are malformed)", now=iat + 60,
        key_status=vtr._jws({"iss": ISS, "iat": iat + 1, "exp": iat + 900, "revoked_keys": [], "extra": 1}, status_key, vtr.KEY_STATUS_TYP))
    add(invalid, "key-status-list-signer-expired", "The list's signing key had expired at the list's iat", r,
        {"keys": [issuer.jwk(), status_key.jwk(exp=iat)]},
        f"the key status list signing key had expired at iat (exp {iat}, iat {iat + 1})", now=iat + 60, key_status=clean)

    # Trusted time
    rsa_token = stamp(sig(r), "rsa")
    stamped = vtr.wrap_timestamped(r, rsa_token)
    gen_rsa = vtr.verify_timestamp(rsa_token, sig(r), [c for c in vtr.load_certificates((TSA / CERTS["rsa"]).read_bytes())])
    add(valid, "timestamp-rsa-signer-pinned", "A token whose RSA signer is the pinned certificate", stamped, plain, "valid",
        tsa_certs=[tsa_paths["rsa"]])
    ec_stamped = vtr.wrap_timestamped(r, stamp(sig(r), "ec"))
    add(valid, "timestamp-ec-signer-issued-by-pinned-root", "A token whose ECDSA signer certificate the pinned root issued", ec_stamped, plain,
        "valid", tsa_certs=[tsa_paths["ca"]])
    add(valid, "timestamp-required-and-present", "The relying party requires a token and the receipt has one", stamped, plain, "valid",
        tsa_certs=[tsa_paths["rsa"]], require_timestamp=True)
    batch = vtr.sign_batch([claims(sub=f"urn:example:cell:{i}") for i in range(3)], issuer, iss=ISS, iat=iat)
    add(valid, "timestamp-batched-receipt", "The token covers the batch statement's signature", vtr.wrap_timestamped(batch[1], stamp(sig(batch[1]), "ec")),
        plain, "valid", tsa_certs=[tsa_paths["ca"]])
    add(valid, "timestamp-not-required-and-absent", "No token and no requirement for one", r, plain, "valid", tsa_certs=[tsa_paths["rsa"]])
    other_r = jws(sub="urn:example:cell:02")
    add(invalid, "timestamp-over-different-signature", "A genuine token for another receipt's signature",
        vtr.wrap_timestamped(r, stamp(sig(other_r), "rsa")), plain, "the time stamp message imprint does not match the receipt signature",
        tsa_certs=[tsa_paths["rsa"]])
    add(invalid, "timestamp-signer-not-trusted", "A token from an authority the relying party does not pin", ec_stamped, plain,
        "the time stamp signer is not a trusted time-stamping authority", tsa_certs=[tsa_paths["rsa"]])
    add(invalid, "timestamp-token-altered", "One digit of the time stamp time changed", vtr.wrap_timestamped(r, tamper_gen_time(rsa_token)), plain,
        "the time stamp token signature is invalid", tsa_certs=[tsa_paths["rsa"]])
    add(invalid, "timestamp-required-and-absent", "The relying party requires a token and the receipt has none", r, plain,
        "the receipt carries no time stamp token and the relying party requires one", tsa_certs=[tsa_paths["rsa"]], require_timestamp=True)
    add(invalid, "timestamp-no-trusted-authority", "A token and no certificate to check it against", stamped, plain,
        "the verifier has no trusted time-stamping authority certificate to check the time stamp token against")
    add(invalid, "timestamp-malformed", "A token that is not DER", vtr.wrap_timestamped(r, vtr.b64u(b"not a token")), plain,
        "the time stamp token is malformed", tsa_certs=[tsa_paths["rsa"]])
    add(invalid, "timestamp-signer-certificate-expired", "The signer's certificate ended before the time stamp time",
        vtr.wrap_timestamped(r, stamp(sig(r), "expired")), plain, "the time stamp signer certificate was not valid at the time stamp time",
        tsa_certs=[tsa_paths["expired"]])
    add(invalid, "timestamp-signer-eku-not-critical", "The signer's time-stamping key usage is not marked critical",
        vtr.wrap_timestamped(r, stamp_cms(sig(r), "noeku")), plain, "the time stamp signer certificate lacks the critical time-stamping extended key usage",
        tsa_certs=[tsa_paths["noeku"]])
    late = jws(iat=t0 + 7200)
    late_token = stamp(sig(late), "rsa")
    gen_late = vtr.verify_timestamp(late_token, sig(late), vtr.load_certificates((TSA / CERTS["rsa"]).read_bytes()))
    add(invalid, "timestamp-earlier-than-iat", "The receipt claims a time two hours after the time stamp", vtr.wrap_timestamped(late, late_token), plain,
        f"iat {t0 + 7200} is later than the time stamp time {gen_late}", tsa_certs=[tsa_paths["rsa"]])
    early = jws(iat=gen_rsa - 3600)
    early_token = stamp(sig(early), "rsa")
    gen_early = vtr.verify_timestamp(early_token, sig(early), vtr.load_certificates((TSA / CERTS["rsa"]).read_bytes()))
    revoked_between = status([{"kid": kid, "revoked_at": gen_early - 1800}], iat=gen_early - 1700)
    add(valid, "key-revoked-after-iat-and-no-timestamp", "Without a token only iat decides, so a later revocation does not apply", early, both(), "valid",
        now=gen_early + 60, key_status=revoked_between)
    add(invalid, "key-revoked-before-time-stamp", "iat predates the revocation but the time stamp does not",
        vtr.wrap_timestamped(early, early_token), both(),
        f"the signing key was revoked at {gen_early - 1800} and the time stamp time {gen_early} is not before that time",
        now=gen_early + 60, key_status=revoked_between, tsa_certs=[tsa_paths["rsa"]])

    # Freshness
    nonced = jws(nonce="challenge-7f3a")
    add(valid, "fresh-receipt", "The receipt is younger than the maximum age", r, plain, "valid", now=iat + 3600, max_age=3600)
    add(valid, "receipt-age-equals-maximum", "An age equal to the maximum is fresh", r, plain, "valid", now=iat + 600, max_age=600)
    add(valid, "nonce-present-and-required", "The receipt carries a nonce and the relying party requires one", nonced, plain, "valid", require_nonce=True)
    add(valid, "nonce-matches-expected", "The nonce equals the challenge the relying party issued", nonced, plain, "valid", expect_nonce="challenge-7f3a")
    add(valid, "iat-within-clock-skew", "iat is 30 seconds ahead of the verifier and the skew allows 60", r, plain, "valid", now=iat - 30, max_age=600)
    add(invalid, "receipt-stale", "The receipt is one second older than the maximum age", r, plain,
        "the receipt is stale, its age of 3601 seconds exceeds the maximum of 3600 seconds", now=iat + 3601, max_age=3600)
    add(invalid, "receipt-from-the-future", "iat is beyond the clock skew", r, plain, f"the receipt iat {iat} is in the future (now {iat - 61})",
        now=iat - 61, max_age=600)
    add(invalid, "nonce-missing", "The relying party requires a nonce and the receipt carries none", r, plain,
        "the receipt carries no nonce and the relying party requires one", require_nonce=True)
    add(invalid, "nonce-missing-when-expected", "The relying party issued a challenge and the receipt carries none", r, plain,
        "the receipt carries no nonce and the relying party requires one", expect_nonce="challenge-7f3a")
    add(invalid, "nonce-mismatch", "The nonce is another challenge's", nonced, plain,
        "the receipt nonce does not match the nonce the relying party issued", expect_nonce="challenge-0000")

    # All of them at once
    nonced_now = jws(nonce="challenge-7f3a")
    add(valid, "all-checks-together", "Key window, key status, time stamp, maximum age and nonce on one receipt",
        vtr.wrap_timestamped(nonced_now, stamp(sig(nonced_now), "rsa")), {"keys": [issuer.jwk(nbf=iat - 1000, exp=iat + 1000), status_key.jwk(), retired.jwk()]},
        "valid", now=iat + 60, max_age=3600, expect_nonce="challenge-7f3a", key_status=clean, tsa_certs=[tsa_paths["rsa"]], require_timestamp=True)

    for folder, table in (("valid", valid), ("invalid", invalid)):
        d = OUT / folder
        d.mkdir(parents=True, exist_ok=True)
        for old in d.glob("*.json"):
            old.unlink()
        for name, v in table.items():
            (d / f"{name}.json").write_text(json.dumps(v, indent=2) + "\n")
    print(f"wrote {len(valid)} valid and {len(invalid)} invalid vectors in {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
