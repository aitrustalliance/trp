#!/usr/bin/env python3
"""Evaluates evidence against a TRP profile and prints the Verifiable Trust Receipt (VTR) as a compact JWS.

    python vtr/tools/vtr_emit.py --profile trp.json --evidence evidence.json --key issuer.pem \\
        --iss https://evaluator.example.com --sub urn:example:cell:01 [--mode enforced] [--nonce N] [--prev DIGEST] \\
        [--window 2026-11-03T10:00:00Z,2026-11-03T10:05:00Z] [--cose]
    --cose prints the receipt as the base64url text of a COSE_Sign1 message instead of a compact JWS
    --pq-key ML-DSA.pem makes a hybrid receipt, one JWS in the General JSON Serialization with a signature by --key
        (ES256 or Ed25519) and a signature by the ML-DSA-65 key over the same payload. A receipt signed with an ML-DSA-65
        key, alone or in a hybrid receipt, is VTR 0.7, and ML-DSA needs a cryptography package with ML-DSA support
        (tested with 50.0.1)
    python vtr/tools/vtr_emit.py --new-key es256 > issuer.pem      a fresh signing key for testing, es256, ed25519 or ml-dsa-65
    python vtr/tools/vtr_emit.py --jwks issuer.pem                 the key set to publish at /.well-known/jwks.json
    python vtr/tools/vtr_emit.py --jwks new.pem,1790000000 --jwks old.pem,,1790000000    a key set with validity windows,
        each value PEM[,NOT_BEFORE[,NOT_AFTER]] in Unix seconds, and the last bound excluded
    python vtr/tools/vtr_emit.py --key-status --key issuer.pem --iss https://evaluator.example.com \\
        --revoke KID,REVOKED_AT[,REASON] [--status-ttl 604800]   the signed key status list to publish at
        /.well-known/vtr-key-status.jwt, with --revoke repeatable and the list signed by a key that is not listed

A receipt time stamp needs a time-stamping authority, which this tool never contacts.
    python vtr/tools/vtr_emit.py --timestamp-request receipt.jws > request.tsq        the RFC 3161 request for the receipt's signature
    curl -H 'Content-Type: application/timestamp-query' --data-binary @request.tsq URL > response.tsr
    python vtr/tools/vtr_emit.py --timestamp-attach receipt.jws --timestamp-response response.tsr [--tsa-cert tsa.pem]
        prints the timestamped receipt JSON, after checking the token against the receipt when --tsa-cert is given
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtr  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile")
    ap.add_argument("--base-dir", dest="base_dirs", action="append", default=[], metavar="DIR",
                    help="folder to search for the base of an extends profile, repeatable")
    ap.add_argument("--evidence")
    ap.add_argument("--key")
    ap.add_argument("--iss")
    ap.add_argument("--sub")
    ap.add_argument("--kind", default="evaluation")
    ap.add_argument("--mode", default="enforced")
    ap.add_argument("--nonce")
    ap.add_argument("--prev")
    ap.add_argument("--window", help="start,end in RFC 3339")
    ap.add_argument("--cose", action="store_true", help="write the receipt as a COSE_Sign1 message in base64url text")
    ap.add_argument("--new-key", choices=["es256", "ed25519", "eddsa", "ml-dsa-65"], help="eddsa is the older name for ed25519")
    ap.add_argument("--pq-key", metavar="PEM", help="an ML-DSA-65 key, which makes the receipt a hybrid receipt with --key")
    ap.add_argument("--jwks", metavar="PEM[,NBF[,EXP]]", action="append", help="repeatable, with an optional validity window")
    ap.add_argument("--key-status", action="store_true", help="print a signed key status list for --key, --iss and --revoke")
    ap.add_argument("--revoke", action="append", default=[], metavar="KID,REVOKED_AT[,REASON]")
    ap.add_argument("--status-ttl", type=int, default=7 * 24 * 3600, help="seconds until the key status list expires")
    ap.add_argument("--iat", type=int, help="issue time for the key status list, default now")
    ap.add_argument("--timestamp-request", metavar="RECEIPT", help="print the RFC 3161 request for a receipt's signature")
    ap.add_argument("--timestamp-attach", metavar="RECEIPT", help="print a receipt with the token from --timestamp-response")
    ap.add_argument("--timestamp-response", metavar="TSR")
    ap.add_argument("--tsa-cert", action="append", default=[], metavar="FILE")
    a = ap.parse_args()
    if a.new_key:
        print(vtr.Key.generate({"es256": "ES256", "ml-dsa-65": "ML-DSA-65"}.get(a.new_key, "Ed25519")).pem(), end="")
        return 0
    if a.jwks:
        keys = []
        for spec in a.jwks:
            path, *window = spec.split(",")
            if len(window) > 2:
                ap.error("--jwks takes PEM[,NBF[,EXP]]")
            nbf, exp = ((int(w) if w else None) for w in window + [""] * (2 - len(window)))
            keys += vtr.Key.load(path).jwks(nbf, exp)["keys"]
        print(json.dumps({"keys": keys}, indent=2))
        return 0
    if a.key_status:
        if not all([a.key, a.iss]):
            ap.error("give --key and --iss")
        revoked = []
        for r in a.revoke:
            kid, at, *reason = r.split(",", 2)
            revoked.append(dict({"kid": kid, "revoked_at": int(at)}, **({"reason": reason[0]} if reason else {})))
        print(vtr.sign_key_status(revoked, vtr.Key.load(a.key), a.iss, iat=a.iat, ttl=a.status_ttl))
        return 0
    if a.timestamp_request or a.timestamp_attach:
        path = a.timestamp_request or a.timestamp_attach
        text = Path(path).read_text().strip()
        receipt = json.loads(text) if text.startswith("{") else text
        signature = vtr.signature_of(receipt)
        if a.timestamp_request:
            sys.stdout.buffer.write(vtr.timestamp_request(signature))
            return 0
        if not a.timestamp_response:
            ap.error("give --timestamp-response")
        token = vtr.timestamp_from_response(Path(a.timestamp_response).read_bytes())
        if a.tsa_cert:
            vtr.verify_timestamp(token, signature, [c for f in a.tsa_cert for c in vtr.load_certificates(Path(f).read_bytes())])
        print(json.dumps(vtr.wrap_timestamped(receipt, token), indent=2))
        return 0
    if not all([a.profile, a.evidence, a.key, a.iss, a.sub]):
        ap.error("give --profile, --evidence, --key, --iss and --sub")
    opt = {k: v for k, v in (("nonce", a.nonce), ("prev", a.prev)) if v}
    if a.window:
        start, end = a.window.split(",")
        opt["window"] = {"start": start, "end": end}
    key = vtr.Key.load(a.key)
    pq_key = vtr.Key.load(a.pq_key) if a.pq_key else None
    claims = vtr.claims_for(vtr.trp.load_resolved(a.profile, a.base_dirs), vtr.trp.load_json(a.evidence),
                            iss=a.iss, sub=a.sub, kind=a.kind, mode=a.mode,
                            post_quantum=key.alg in vtr.PQ_ALGS or pq_key is not None, **opt)
    if pq_key is not None:
        if a.cose:
            ap.error("a hybrid receipt has no COSE form")
        print(json.dumps(vtr.sign_hybrid(claims, key, pq_key), indent=2))
        return 0
    print(vtr.b64u(vtr.sign_cose(claims, key)) if a.cose else vtr.sign(claims, key))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except vtr.VTRError as err:
        print(err, file=sys.stderr)
        sys.exit(1)
