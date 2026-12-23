#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the post-quantum test vectors in vtr/vectors/post-quantum.

    python vtr/tools/make_pq_vectors.py [--out DIR]

The vectors cover receipts signed with the Module-Lattice-Based Digital Signature Algorithm (ML-DSA, FIPS 204) under the
identifiers of RFC 9964, as a compact JSON Web Signature (JWS), as a COSE_Sign1 message and in the hybrid form, one JWS in
the General JSON Serialization of RFC 7515 Section 7.2.1 with a classical and an ML-DSA signature over the same payload.
They also cover the key validity window and the signed key status list for ML-DSA keys, and the relying party option
--require-pq. Every receipt in them is VTR 0.7, except the receipts that test the refusal of ML-DSA on another version.

The keys in vtr/vectors/keys/post-quantum are test keys. Each file name starts with `test-`, and they exist only to sign
these vectors and MUST NOT sign anything real. The script writes a key the first time it runs and reads it after that.

Determinism. The Python `cryptography` package 50.0.1 signs with ML-DSA through a hedged default and has no parameter for
the deterministic variant of FIPS 204 Algorithm 2, and ES256 signatures are randomized as well. The vectors therefore
carry fixed signatures that the script wrote once. A rerun writes new signature bytes and the same verification outcome
for every vector, which tests/pq_check.py confirms by regenerating the vectors in a temporary folder with --out and
comparing every outcome with the committed one. Every time in the vectors comes from the constants IAT and NOW.

A vector is a JSON object with `description`, `receipt` (a compact JWS, the base64url text of a COSE_Sign1 message, a
batched receipt or a hybrid receipt), `jwks` (a path from the repository root, or the key set inline), `profile` and
`evidence` (paths), `allow_eddsa`, `options` and `expect`. `options` carries any of now, key_status (the compact JWS of a
key status list) and require_pq, which are the relying party options of vtr/spec.md.
"""
import argparse
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtr  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
KEYS = ROOT / "vtr" / "vectors" / "keys" / "post-quantum"
ISS = "https://evaluator.example.com"
SUB = "urn:example:cell:01"
PROFILE = "examples/manufacturing-safety/trp.json"
EVIDENCE = "vtr/vectors/evidence/healthy.json"
JWKS = "vtr/vectors/keys/post-quantum/jwks.json"
IAT = 1793700000  # 2026-11-03T08:00:00Z, the same fixed time as vtr/vectors
NOW = IAT + 3600
NAMES = {
    "issuer-ml-dsa-65": "ML-DSA-65", "issuer-ml-dsa-44": "ML-DSA-44", "issuer-ml-dsa-87": "ML-DSA-87",
    "other-ml-dsa-65": "ML-DSA-65", "status-ml-dsa-65": "ML-DSA-65", "issuer-es256": "ES256", "issuer-ed25519": "Ed25519",
    "status-es256": "ES256",
}
BAD_SIGNATURE = "bad signature"
ONLY_07 = "ML-DSA is allowed only on a VTR 0.7 receipt"
REQUIRED = "the receipt carries no ML-DSA signature and the relying party requires one"


def keys():
    KEYS.mkdir(parents=True, exist_ok=True)
    out = {}
    for name, alg in NAMES.items():
        pem = KEYS / f"test-{name}.pem"
        if not pem.exists():
            pem.write_text(vtr.Key.generate(alg).pem())
        out[name] = vtr.Key.load(pem)
    return out


K = keys()
PROFILE_RAW = vtr.trp.load_resolved(str(ROOT / PROFILE), [])
EVIDENCE_RAW = vtr.trp.load_json(str(ROOT / EVIDENCE))


def claims(version="0.7", **extra):
    c = vtr.claims_for(PROFILE_RAW, EVIDENCE_RAW, iss=ISS, sub=SUB, iat=IAT, post_quantum=True, **extra)
    c["vtr_version"] = version
    return c


def raw_jws(c, key, alg=None, kid=None):
    """A compact JWS signed by `key` with an optional header alg or kid that departs from the key's own."""
    header = {"alg": alg or key.alg, "kid": kid or key.jwk()["kid"], "typ": vtr.TYP}
    si = vtr.b64u(vtr.canonical(header).encode()) + "." + vtr.b64u(vtr.canonical(c).encode())
    return si + "." + vtr.b64u(key.sign(si.encode("ascii")))


def flip(text):
    """The base64url text with one bit of its first byte changed."""
    data = bytearray(vtr.unb64u(text))
    data[0] ^= 1
    return vtr.b64u(bytes(data))


def truncate(text):
    return vtr.b64u(vtr.unb64u(text)[:-1])


def hybrid(c, classical, pq):
    return vtr.sign_hybrid(c, K[classical], K[pq])


def hybrid_raw(c, first, second):
    """A hybrid receipt whose two signatures come from raw_jws, so a test can choose the versions and keys."""
    payload = vtr.b64u(vtr.canonical(c).encode())
    sigs = []
    for key in (first, second):
        jws = raw_jws(c, key)
        protected, _, signature = jws.split(".")
        sigs.append({"protected": protected, "signature": signature})
    return {"payload": payload, "signatures": sigs}


def jwks_of(*names, **windows):
    return {"keys": [K[n].jwk(**windows.get(n, {})) for n in names]}


def status_list(revoked, signer="status-ml-dsa-65"):
    return vtr.sign_key_status(revoked, K[signer], ISS, iat=IAT, exp=NOW + 86400)


def vector(description, receipt, expect, jwks=JWKS, allow_eddsa=False, **options):
    v = {"description": description, "receipt": receipt, "jwks": jwks, "profile": PROFILE, "evidence": EVIDENCE,
         "allow_eddsa": allow_eddsa, "options": options, "expect": expect}
    return v


def outcome(v):
    """The result the Python reference verifier gives for a vector, to check the expectation before the file is written."""
    jwks = v["jwks"] if isinstance(v["jwks"], dict) else json.loads((ROOT / v["jwks"]).read_text())
    o = v["options"]
    kw = {k: o[k] for k in ("now", "key_status") if k in o}
    ok, reason = vtr.verify_any(v["receipt"], jwks, profile=PROFILE_RAW, evidence=EVIDENCE_RAW, allow_eddsa=v["allow_eddsa"],
                                require_pq=o.get("require_pq", False), **kw)
    return "valid" if ok else reason


def build():
    valid, invalid = {}, {}
    c = claims()
    es, ed = K["issuer-es256"], K["issuer-ed25519"]

    # Valid receipts.
    valid["ml-dsa-65-healthy"] = vector("A VTR 0.7 receipt with an ML-DSA-65 signature", vtr.sign(c, K["issuer-ml-dsa-65"]), "valid")
    valid["ml-dsa-65-require-pq"] = vector("The same kind of receipt under the relying party option require_pq",
                                           vtr.sign(c, K["issuer-ml-dsa-65"]), "valid", require_pq=True)
    for size in ("44", "87"):
        valid[f"ml-dsa-{size}-healthy"] = vector(
            f"A verifier accepts ML-DSA-{size} although an issuer signs with ML-DSA-65 only",
            raw_jws(c, K[f"issuer-ml-dsa-{size}"]), "valid")
    valid["cose-ml-dsa-65-healthy"] = vector("The COSE_Sign1 form of a receipt with an ML-DSA-65 signature, alg -49",
                                             vtr.b64u(vtr.sign_cose(c, K["issuer-ml-dsa-65"])), "valid", require_pq=True)
    valid["hybrid-es256-ml-dsa-65-healthy"] = vector(
        "A hybrid receipt with an ES256 signature and an ML-DSA-65 signature over the same payload",
        hybrid(c, "issuer-es256", "issuer-ml-dsa-65"), "valid")
    valid["hybrid-es256-ml-dsa-65-require-pq"] = vector(
        "A hybrid receipt meets require_pq because it carries a valid ML-DSA signature",
        hybrid(c, "issuer-es256", "issuer-ml-dsa-65"), "valid", require_pq=True)
    valid["hybrid-ed25519-ml-dsa-65-healthy"] = vector(
        "A hybrid receipt with an Ed25519 signature, which the verifier allows, and an ML-DSA-65 signature",
        hybrid(c, "issuer-ed25519", "issuer-ml-dsa-65"), "valid", allow_eddsa=True, require_pq=True)
    batch = vtr.sign_batch([c, claims(nonce="second")], K["issuer-ml-dsa-65"], ISS, iat=IAT)
    valid["batch-ml-dsa-65"] = vector("A receipt from a batch whose statement carries an ML-DSA-65 signature", batch[1], "valid", require_pq=True)
    valid["key-window-contains-iat"] = vector(
        "The ML-DSA-65 key is valid from before iat until after it", vtr.sign(c, K["issuer-ml-dsa-65"]), "valid",
        jwks=jwks_of("issuer-ml-dsa-65", **{"issuer-ml-dsa-65": {"nbf": IAT - 100, "exp": IAT + 100}}))
    valid["key-revoked-after-iat"] = vector(
        "A key status list signed with ML-DSA lists the signing key as revoked after iat", vtr.sign(c, K["issuer-ml-dsa-65"]), "valid",
        now=NOW, key_status=status_list([{"kid": K["issuer-ml-dsa-65"].jwk()["kid"], "revoked_at": IAT + 1}]))

    # Invalid receipts, pure mode.
    good = vtr.sign(c, K["issuer-ml-dsa-65"])
    h, p, s = good.split(".")
    other_claims = claims(nonce="another")
    invalid["ml-dsa-65-tampered-payload"] = vector(
        "The payload is another canonical claims object, so the signature does not cover it",
        f"{h}.{vtr.b64u(vtr.canonical(dict(c, iat=IAT + 1)).encode())}.{s}", BAD_SIGNATURE)
    invalid["ml-dsa-65-swapped-signature"] = vector(
        "The signature belongs to another receipt of the same key", f"{h}.{p}.{vtr.sign(other_claims, K['issuer-ml-dsa-65']).split('.')[2]}", BAD_SIGNATURE)
    invalid["ml-dsa-65-flipped-signature"] = vector("One bit of the signature is changed", f"{h}.{p}.{flip(s)}", BAD_SIGNATURE)
    invalid["ml-dsa-65-truncated-signature"] = vector("The signature is one byte short", f"{h}.{p}.{truncate(s)}", BAD_SIGNATURE)
    wrong = K["other-ml-dsa-65"]
    invalid["ml-dsa-65-wrong-key"] = vector(
        "The header names the kid of another ML-DSA-65 key that the key set lists, and the signing key differs",
        raw_jws(c, K["issuer-ml-dsa-65"], kid=wrong.jwk()["kid"]), BAD_SIGNATURE, jwks=jwks_of("other-ml-dsa-65"))
    invalid["ml-dsa-65-unknown-kid"] = vector("The key set does not list the signing key", good, "no key in the key set has this kid",
                                              jwks=jwks_of("other-ml-dsa-65"))
    invalid["ml-dsa-65-on-version-0.6"] = vector(
        "ML-DSA signs a version 0.6 receipt, which a verifier refuses", raw_jws(claims(version="0.6"), K["issuer-ml-dsa-65"]), ONLY_07)
    invalid["ml-dsa-65-alg-mismatch"] = vector(
        "The header names ML-DSA-44 and the key is an ML-DSA-65 key", raw_jws(c, K["issuer-ml-dsa-65"], alg="ML-DSA-44"),
        "alg does not match the key type")
    pub = K["issuer-ml-dsa-65"].jwk()
    bad_kid = dict(pub, kid=K["issuer-ml-dsa-44"].jwk()["kid"])
    invalid["ml-dsa-65-kid-not-thumbprint"] = vector(
        "The key set lists the key under a kid that is not its RFC 7638 thumbprint",
        raw_jws(c, K["issuer-ml-dsa-65"], kid=bad_kid["kid"]), "kid is not the RFC 7638 thumbprint of its key", jwks={"keys": [bad_kid]})
    short = {"alg": "ML-DSA-65", "kty": "AKP", "pub": vtr.b64u(vtr.unb64u(pub["pub"])[:-1])}
    short = dict(short, kid=vtr.thumbprint(short), use="sig")
    invalid["ml-dsa-65-public-key-wrong-size"] = vector(
        "The public key in the key set is one byte short, with a kid that matches it", raw_jws(c, K["issuer-ml-dsa-65"], kid=short["kid"]),
        "the ML-DSA public key has the wrong size", jwks={"keys": [short]})
    no_alg = {"kty": "AKP", "pub": pub["pub"], "kid": pub["kid"], "use": "sig"}
    invalid["ml-dsa-65-key-without-alg"] = vector(
        "An AKP key without alg, which RFC 9964 requires and the thumbprint covers", good,
        "an AKP key must carry alg and pub as text", jwks={"keys": [no_alg]})
    invalid["es256-require-pq"] = vector(
        "A version 0.6 ES256 receipt under require_pq", vtr.sign(claims(version="0.6"), es), REQUIRED, require_pq=True)
    invalid["ed25519-require-pq"] = vector(
        "A version 0.7 Ed25519 receipt under require_pq", raw_jws(c, ed), REQUIRED, allow_eddsa=True, require_pq=True)

    # Key validity window and key status.
    kid = K["issuer-ml-dsa-65"].jwk()["kid"]
    invalid["key-expired"] = vector(
        "The ML-DSA-65 key expired at iat", good, f"the signing key had expired at iat (exp {IAT}, iat {IAT})",
        jwks=jwks_of("issuer-ml-dsa-65", **{"issuer-ml-dsa-65": {"exp": IAT}}))
    invalid["key-not-yet-valid"] = vector(
        "The ML-DSA-65 key becomes valid one second after iat", good, f"the signing key was not yet valid at iat (nbf {IAT + 1}, iat {IAT})",
        jwks=jwks_of("issuer-ml-dsa-65", **{"issuer-ml-dsa-65": {"nbf": IAT + 1}}))
    revoked = f"the signing key was revoked at {IAT} and iat {IAT} is not before that time"
    invalid["key-revoked"] = vector(
        "A key status list signed with ML-DSA lists the ML-DSA-65 signing key as revoked at iat", good, revoked,
        now=NOW, key_status=status_list([{"kid": kid, "revoked_at": IAT}]))
    invalid["key-status-list-signed-by-revoked-ml-dsa-key"] = vector(
        "The key status list is signed by an ML-DSA key that it lists as revoked", good,
        "the key status list is signed by a key it lists as revoked", now=NOW,
        key_status=status_list([{"kid": K["status-ml-dsa-65"].jwk()["kid"], "revoked_at": IAT - 10}]))
    invalid["key-status-list-tampered"] = vector(
        "One bit of the ML-DSA signature of the key status list is changed", good,
        "the key status list is invalid (bad signature)", now=NOW,
        key_status=".".join(status_list([{"kid": kid, "revoked_at": IAT + 1}]).split(".")[:2] + [flip(status_list([]).split(".")[2])]))

    # Invalid receipts, hybrid mode.
    hy = hybrid(c, "issuer-es256", "issuer-ml-dsa-65")
    swapped = copy.deepcopy(hy)
    swapped["signatures"][0]["signature"], swapped["signatures"][1]["signature"] = hy["signatures"][1]["signature"], hy["signatures"][0]["signature"]
    invalid["hybrid-swapped-signatures"] = vector("The two signatures change places, so each sits under the other's header", swapped, BAD_SIGNATURE)
    tampered = copy.deepcopy(hy)
    tampered["payload"] = vtr.b64u(vtr.canonical(dict(c, iat=IAT + 1)).encode())
    invalid["hybrid-tampered-payload"] = vector("The shared payload is another canonical claims object", tampered, BAD_SIGNATURE)
    bad_pq = copy.deepcopy(hy)
    bad_pq["signatures"][1]["signature"] = flip(bad_pq["signatures"][1]["signature"])
    invalid["hybrid-bad-ml-dsa-signature"] = vector("The ES256 signature is valid and the ML-DSA signature is not", bad_pq, BAD_SIGNATURE, require_pq=True)
    bad_classical = copy.deepcopy(hy)
    bad_classical["signatures"][0]["signature"] = flip(bad_classical["signatures"][0]["signature"])
    invalid["hybrid-bad-classical-signature"] = vector("The ML-DSA signature is valid and the ES256 signature is not", bad_classical, BAD_SIGNATURE)
    both_sigs = hybrid_raw(c, es, K["issuer-ml-dsa-65"])
    wrong_pair = copy.deepcopy(both_sigs)
    wrong_pair["signatures"][1] = hybrid_raw(c, es, K["issuer-ml-dsa-65"])["signatures"][1]
    protected = vtr.b64u(vtr.canonical({"alg": "ML-DSA-65", "kid": wrong.jwk()["kid"], "typ": vtr.TYP}).encode())
    wrong_pair["signatures"][1] = {"protected": protected, "signature": vtr.b64u(
        K["issuer-ml-dsa-65"].sign((protected + "." + wrong_pair["payload"]).encode("ascii")))}
    invalid["hybrid-wrong-ml-dsa-key"] = vector(
        "The second signature names the other ML-DSA-65 key, which signed nothing", wrong_pair, BAD_SIGNATURE, jwks=jwks_of("issuer-es256", "other-ml-dsa-65"))
    one = copy.deepcopy(hy)
    one["signatures"] = one["signatures"][:1]
    invalid["hybrid-one-signature"] = vector("A hybrid receipt with one signature", one,
                                             "a hybrid receipt carries exactly two signatures, each with protected and signature")
    extra = dict(copy.deepcopy(hy), header={"alg": "ES256"})
    invalid["hybrid-extra-member"] = vector("A hybrid receipt with a member beyond payload and signatures", extra,
                                            "a hybrid receipt carries exactly payload and signatures")
    invalid["hybrid-two-classical"] = vector(
        "Two valid classical signatures and no ML-DSA signature", hybrid_raw(c, es, ed),
        "a hybrid receipt carries one classical signature and one ML-DSA signature", allow_eddsa=True)
    invalid["hybrid-on-version-0.6"] = vector(
        "The payload is a version 0.6 receipt, which refuses the ML-DSA signature", hybrid_raw(claims(version="0.6"), es, K["issuer-ml-dsa-65"]), ONLY_07)
    invalid["hybrid-ml-dsa-key-revoked"] = vector(
        "Both signatures verify and the ML-DSA key is listed as revoked at iat, in a list signed with ES256", hy, revoked,
        now=NOW, key_status=status_list([{"kid": kid, "revoked_at": IAT}], signer="status-es256"))
    invalid["hybrid-classical-key-revoked"] = vector(
        "Both signatures verify and the ES256 key is listed as revoked at iat", hy,
        f"the signing key was revoked at {IAT} and iat {IAT} is not before that time", now=NOW,
        key_status=status_list([{"kid": es.jwk()["kid"], "revoked_at": IAT}]))
    invalid["hybrid-ml-dsa-key-expired"] = vector(
        "Both signatures verify and the ML-DSA key expired at iat", hy, f"the signing key had expired at iat (exp {IAT}, iat {IAT})",
        jwks=jwks_of("issuer-es256", "issuer-ml-dsa-65", **{"issuer-ml-dsa-65": {"exp": IAT}}))

    # COSE.
    cose = vtr.sign_cose(c, K["issuer-ml-dsa-65"])
    invalid["cose-ml-dsa-65-flipped-signature"] = vector(
        "One bit of the ML-DSA signature in a COSE_Sign1 message is changed", vtr.b64u(cose[:-1] + bytes([cose[-1] ^ 1])), BAD_SIGNATURE)
    old = vtr.cose_sign1(vtr.canonical(claims(version="0.6")).encode(), K["issuer-ml-dsa-65"],
                         {vtr.COSE_CTYPE: vtr.RECEIPT_CTYPE, vtr.COSE_CWT: {vtr.CWT_ISS: ISS, vtr.CWT_SUB: SUB}})
    invalid["cose-ml-dsa-65-on-version-0.6"] = vector("ML-DSA signs a version 0.6 receipt in the COSE_Sign1 form", vtr.b64u(old), ONLY_07)
    return valid, invalid


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", help="write the vectors here in place of vtr/vectors/post-quantum, and leave the key files alone")
    a = ap.parse_args()
    out = Path(a.out) if a.out else ROOT / "vtr" / "vectors" / "post-quantum"
    jwks = {"keys": [K[n].jwk() for n in ("issuer-es256", "issuer-ed25519", "issuer-ml-dsa-44", "issuer-ml-dsa-65", "issuer-ml-dsa-87",
                                           "status-ml-dsa-65", "status-es256")]}
    (KEYS / "jwks.json").write_text(json.dumps(jwks, indent=2) + "\n")
    valid, invalid = build()
    for folder, items in (("valid", valid), ("invalid", invalid)):
        (out / folder).mkdir(parents=True, exist_ok=True)
        for name, v in items.items():
            got = outcome(v)
            if got != v["expect"]:
                raise SystemExit(f"{folder}/{name}: expected {v['expect']!r}, the reference verifier gave {got!r}")
            (out / folder / f"{name}.json").write_text(json.dumps(v, indent=2) + "\n")
    print(f"wrote {len(valid)} valid and {len(invalid)} invalid vectors to {out}")


if __name__ == "__main__":
    main()
