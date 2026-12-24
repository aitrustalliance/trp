#!/usr/bin/env python3
"""Verifies a Verifiable Trust Receipt (VTR) and prints "valid" or the first reason it fails.

    python vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json [--profile trp.json --evidence evidence.json] [--allow-eddsa]
    python vtr/tools/vtr_verify.py batched.json --jwks jwks.json ...      a receipt from a signed batch
    python vtr/tools/vtr_verify.py stamped.json --jwks jwks.json --tsa-cert tsa.pem   a receipt with its RFC 3161 time stamp token
    python vtr/tools/vtr_verify.py receipt.cose --jwks jwks.json     a receipt in the COSE_Sign1 serialization, as bytes or base64url text
    python vtr/tools/vtr_verify.py logged.json --jwks jwks.json [--require-inclusion] [--transparency-keys keys.json] [--tsa-cert tsa.pem]
        a receipt with its issuer log inclusion proof, tree head and optional anchors
    python vtr/tools/vtr_verify.py hybrid.json --jwks jwks.json [--require-pq]
        a hybrid receipt, one JWS in the General JSON Serialization with a classical and an ML-DSA signature
    python vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --require-attested-mode --attesters attesters.json
           [--mode-attestations attestations.json]
        counts an enforced receipt only when a valid mode attestation from an accepted attester covers it
    python vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --max-age S --nonce-store PATH
        refuses a receipt that this relying party already accepted, keeping the record in a file on this host
    python vtr/tools/vtr_verify.py consistency.json --jwks jwks.json    two signed tree heads and the proof between them
    python vtr/tools/vtr_verify.py logcopy.json --jwks jwks.json        a published copy of an issuer log

    python vtr/tools/vtr_verify.py set --profile trp.json --keys issuers.json --subject SUB [--policy policy.json]
           [--now T] [--max-age S] [--clock-skew S] [--key-status statuses.json] [--tsa-cert tsa.pem]
           [--require-timestamp] [--require-inclusion] [--transparency-keys keys.json] [--admissions FILE] [--grants FILE]
           [--allow-eddsa] [--require-pq] [--require-attested-mode --attesters FILE [--mode-attestations FILE]]
           [--nonce-store PATH] RECEIPT...
        a receipt set (TRP Section 16.2), with the admission statements of a trust anchor chain and the delegation
        grants of a delegation chain (TRP Section 16.3), each a JSON array of compact JWS

    python vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile trp.json --halt halt.json
        a profile that declares a halt feed (halt) refuses a receipt issued at or after an effective halt notice in scope with the
        reason `halted`, and refuses every receipt it cannot prove the feed state for. halt.json is a JSON object with feed and liveness
        (compact JWS), quiescence (an array of them), keys (each halt issuer mapped to its key set), key_status and expected_descendants.
        --expected-descendants FILE adds the expected descendants of the relying party, a JSON object from each root authorization id to a list of
        instance ids. The halt declaration of the profile can carry the same member.
        The command then prints a second line, halt: and the feed state in RFC 8785 canonical form.

Relying party options, each off unless given. --now sets the verifier's time in Unix seconds, --max-age and --clock-skew
bound a receipt's age, --require-nonce and --expect-nonce ask for a nonce, --key-status names a signed key status list,
--tsa-cert (repeatable) names a trusted time-stamping authority certificate and --require-timestamp asks for a time stamp,
--require-inclusion asks for an issuer log inclusion proof and --transparency-keys names the key set of the SCITT
transparency services whose receipts the relying party trusts. --require-pq refuses a receipt that carries no valid
ML-DSA signature, and a hybrid receipt always carries one. --require-attested-mode counts a receipt whose mode is
enforced only when a valid mode attestation covers it, --attesters names a JSON object that maps each accepted attester
to its key set, with an optional key_status member that carries its signed key status list, and --mode-attestations names a
JSON array of compact JWS that receipts name by digest. --nonce-store names the file of a replay store, needs --max-age
(or a profile max_receipt_age in a set) and refuses a receipt it already recorded.

ML-DSA signatures (RFC 9964) need a cryptography package with ML-DSA support (tested with 50.0.1), which is imported only
when an ML-DSA key or identifier appears. When it is missing, the command exits 3 with the message on standard error.
It accepts VTR 0.7, VTR 0.6 and VTR 0.5 receipts, and ML-DSA on VTR 0.7 only. --allow-eddsa accepts Ed25519 signatures,
named Ed25519 on any receipt or EdDSA on a VTR 0.5 receipt. With the profile, the verifier checks trp_ref against it. With
the evidence too, it re-runs the evaluation and checks result_digest, standing, results and coverage. The exit code is 0
for valid and 1 otherwise.

The set command verifies several receipts from several issuers against one owner profile and prints the result object
of TRP Section 16.2 in RFC 8785 canonical form. issuers.json maps each issuer to the key set the relying party holds
for it, and statuses.json maps each issuer to its signed key status list. A receipt file holds one compact JWS, one
COSE_Sign1 message as base64url text, one batched receipt, one timestamped or logged receipt, or a JSON array of them.
The relying party options above apply to every receipt of the set, except the nonce options, which a set does not take.
A set also takes the mode attestation and nonce store options. The exit code is 0 when the set meets the profile, 1
when it does not and 2 when an input is malformed.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtr  # noqa: E402


def read_receipts(path):
    """The receipts in one file: a compact JWS, a batched receipt object or a JSON array of either."""
    text = Path(path).read_text(encoding="utf-8").strip()
    if text.startswith("["):
        value = vtr.trp.parse_json_nested(text)
        return list(value)
    if text.startswith("{"):
        return [vtr.trp.parse_json_nested(text)]
    return [text]


def add_attestation_options(ap):
    ap.add_argument("--require-attested-mode", action="store_true",
                    help="count an enforced receipt only when a valid mode attestation covers it")
    ap.add_argument("--attesters", metavar="FILE", help="JSON object mapping each accepted attester to its key set")
    ap.add_argument("--mode-attestations", metavar="FILE", help="JSON array of mode attestations, compact JWS")


def set_options(argv):
    ap = argparse.ArgumentParser(prog="vtr_verify.py set")
    ap.add_argument("receipts", nargs="+")
    ap.add_argument("--profile", required=True)
    ap.add_argument("--keys", required=True, help="JSON object mapping each issuer to its key set")
    ap.add_argument("--policy", help="JSON object with the relying party's subject, now, max_receipt_age, "
                    "required_parties, modes, period, allow_eddsa, require_pq, admissions, grants, require_attested_mode, "
                    "attesters and mode_attestations")
    ap.add_argument("--subject")
    ap.add_argument("--now", type=int)
    ap.add_argument("--max-age", type=int)
    ap.add_argument("--clock-skew", type=int)
    ap.add_argument("--key-status", metavar="FILE", help="JSON object mapping each issuer to its signed key status list")
    ap.add_argument("--tsa-cert", dest="tsa_certs", action="append", default=[], metavar="FILE")
    ap.add_argument("--require-timestamp", action="store_true")
    ap.add_argument("--require-inclusion", action="store_true")
    ap.add_argument("--transparency-keys", metavar="FILE")
    ap.add_argument("--admissions", metavar="FILE", help="JSON array of admission statements, compact JWS")
    ap.add_argument("--grants", metavar="FILE", help="JSON array of delegation grants, compact JWS")
    ap.add_argument("--base-dir", dest="base_dirs", action="append", default=[], metavar="DIR")
    ap.add_argument("--allow-eddsa", action="store_true")
    ap.add_argument("--require-pq", action="store_true", help="refuse a receipt with no valid ML-DSA signature")
    add_attestation_options(ap)
    ap.add_argument("--nonce-store", metavar="PATH", help="file of the replay store, refuses a receipt it already recorded")
    ap.add_argument("--halt", metavar="FILE", help="JSON object with the halt feed, liveness token and quiescence certificates")
    ap.add_argument("--expected-descendants", metavar="FILE",
                    help="JSON object that maps each root authorization id to the instance ids the relying party expects under it")
    return ap.parse_args(argv)


HALT_NEEDS_PROFILE = "error: --halt needs --profile, because only a profile that declares halt applies a halt feed"


def run_set(a):
    """The result object of a receipt set check, from parsed set options."""
    policy = vtr.trp.load_json(a.policy) if a.policy else {}
    if not isinstance(policy, dict):
        raise vtr.VTRError("the policy must be a JSON object")
    receipts = [r for path in a.receipts for r in read_receipts(path)]
    return vtr.verify_set(
        receipts, vtr.trp.load_json(a.keys), vtr.trp.load_resolved(a.profile, a.base_dirs),
        a.subject if a.subject is not None else policy.get("subject"),
        now=a.now if a.now is not None else policy.get("now"),
        max_receipt_age=a.max_age if a.max_age is not None else policy.get("max_receipt_age"),
        required_parties=policy.get("required_parties"), modes=policy.get("modes", ["enforced"]),
        period=policy.get("period"), allow_eddsa=a.allow_eddsa or policy.get("allow_eddsa") is True,
        key_status=vtr.trp.load_json(a.key_status) if a.key_status else policy.get("key_status"),
        tsa_certs=[c for f in a.tsa_certs for c in vtr.load_certificates(Path(f).read_bytes())] or None,
        require_timestamp=a.require_timestamp, require_inclusion=a.require_inclusion,
        transparency_keys=vtr.trp.load_json(a.transparency_keys) if a.transparency_keys else None,
        clock_skew=a.clock_skew if a.clock_skew is not None else policy.get("clock_skew"),
        admissions=vtr.trp.load_json(a.admissions) if a.admissions else policy.get("admissions"),
        grants=vtr.trp.load_json(a.grants) if a.grants else policy.get("grants"),
        require_pq=a.require_pq or policy.get("require_pq") is True,
        require_attested_mode=a.require_attested_mode or policy.get("require_attested_mode") is True,
        attesters=vtr.trp.load_json(a.attesters) if a.attesters else policy.get("attesters"),
        mode_attestations=vtr.trp.load_json(a.mode_attestations) if a.mode_attestations else policy.get("mode_attestations"),
        nonce_store=vtr.FileNonceStore(a.nonce_store, clock_skew=a.clock_skew if a.clock_skew is not None else
                                       policy.get("clock_skew") if policy.get("clock_skew") is not None else vtr.DEFAULT_CLOCK_SKEW)
        if a.nonce_store else None,
        halt=vtr.merge_expected_descendants(vtr.trp.load_json(a.halt) if a.halt else policy.get("halt"),
                                            vtr.trp.load_json(a.expected_descendants) if a.expected_descendants else None))


def main_set(argv):
    try:
        result = run_set(set_options(argv))
    except (OSError, ValueError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    print(vtr.canonical(result))
    return 0 if result["result"] == "meets" else 1


def main():
    if sys.argv[1:2] == ["set"]:
        return main_set(sys.argv[2:])
    ap = argparse.ArgumentParser()
    ap.add_argument("receipt")
    ap.add_argument("--jwks", required=True)
    ap.add_argument("--profile")
    ap.add_argument("--base-dir", dest="base_dirs", action="append", default=[], metavar="DIR",
                    help="folder to search for the base of an extends profile, repeatable")
    ap.add_argument("--evidence")
    ap.add_argument("--allow-eddsa", action="store_true", help="accept Ed25519 signatures")
    ap.add_argument("--require-pq", action="store_true", help="refuse a receipt that carries no valid ML-DSA signature")
    ap.add_argument("--now", type=int, help="the verifier's time in Unix seconds, for a repeatable check")
    ap.add_argument("--max-age", type=int, help="refuse a receipt whose iat is older than this many seconds")
    ap.add_argument("--clock-skew", type=int, help=f"seconds of clock difference to tolerate, default {vtr.DEFAULT_CLOCK_SKEW}")
    ap.add_argument("--require-nonce", action="store_true", help="refuse a receipt that carries no nonce")
    ap.add_argument("--expect-nonce", help="refuse a receipt whose nonce is not this value")
    ap.add_argument("--key-status", metavar="FILE", help="a signed key status list, the compact JWS an issuer publishes at /.well-known/vtr-key-status.jwt")
    ap.add_argument("--tsa-cert", dest="tsa_certs", action="append", default=[], metavar="FILE",
                    help="a PEM or DER certificate of a trusted time-stamping authority or of the authority that issued its key, repeatable")
    ap.add_argument("--require-timestamp", action="store_true", help="refuse a receipt that carries no RFC 3161 time stamp token")
    ap.add_argument("--require-inclusion", action="store_true", help="refuse a receipt that carries no issuer log inclusion proof")
    ap.add_argument("--transparency-keys", metavar="FILE", help="the JSON Web Key Set of the trusted SCITT transparency services")
    add_attestation_options(ap)
    ap.add_argument("--nonce-store", metavar="PATH", help="file of the replay store, needs --max-age, refuses a receipt it already recorded")
    ap.add_argument("--halt", metavar="FILE", help="JSON object with the halt feed, liveness token and quiescence certificates")
    ap.add_argument("--expected-descendants", metavar="FILE",
                    help="JSON object that maps each root authorization id to the instance ids the relying party expects under it")
    a = ap.parse_args()
    if a.nonce_store and a.max_age is None:
        print(f"error: {vtr.NONCE_STORE_NEEDS_AGE}", file=sys.stderr)
        return 2
    if (a.halt or a.expected_descendants) and not a.profile:
        print(HALT_NEEDS_PROFILE if a.halt else HALT_NEEDS_PROFILE.replace("--halt", "--expected-descendants"), file=sys.stderr)
        return 2
    read = lambda p: vtr.trp.load_json(p) if p else None  # noqa: E731  strict UTF-8, no NaN or Infinity
    raw = Path(a.receipt).read_bytes()
    text = raw.decode("utf-8", "replace").strip()
    profile = vtr.trp.load_resolved(a.profile, a.base_dirs) if a.profile else None
    kw = dict(profile=profile, evidence=read(a.evidence), allow_eddsa=a.allow_eddsa, now=a.now, max_age=a.max_age,
              require_nonce=a.require_nonce, expect_nonce=a.expect_nonce, require_timestamp=a.require_timestamp,
              key_status=Path(a.key_status).read_text().strip() if a.key_status else None,
              tsa_certs=[c for f in a.tsa_certs for c in vtr.load_certificates(Path(f).read_bytes())],
              require_inclusion=a.require_inclusion, transparency_keys=read(a.transparency_keys), require_pq=a.require_pq,
              require_attested_mode=a.require_attested_mode, attesters=read(a.attesters), mode_attestations=read(a.mode_attestations))
    if a.clock_skew is not None:
        kw["clock_skew"] = a.clock_skew
    if a.nonce_store:
        kw["nonce_store"] = vtr.FileNonceStore(a.nonce_store, clock_skew=kw.get("clock_skew", vtr.DEFAULT_CLOCK_SKEW))
    kw["halt"] = vtr.merge_expected_descendants(read(a.halt), read(a.expected_descendants))
    # A COSE_Sign1 file is either the bytes, which start with the tag byte 0xd2, or their base64url text.
    try:
        receipt = raw if raw[:1] == b"\xd2" else json.loads(text, parse_constant=vtr.trp._reject_constant) if text.startswith("{") else text
    except (ValueError, RecursionError):
        print("the receipt cannot be read")
        return 1
    ok, reason = vtr.verify_any(receipt, read(a.jwks), **kw)
    if reason == vtr.PQ_UNAVAILABLE:  # the optional ML-DSA library is absent, which the conformance harness records as unsupported
        print(f"error: {reason}", file=sys.stderr)
        return 3
    print(reason)
    state = vtr._halt().receipt_report(receipt, read(a.jwks), profile, kw["halt"], a.now, a.allow_eddsa) if profile else None
    if state is not None:
        print("halt: " + vtr.canonical(state))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
