#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the halt test vectors in vtr/vectors/halt.

    python vtr/tools/make_halt_vectors.py [--out DIR]

The vectors cover the halt feed, the liveness token, the quorum approvals and the quiescence certificate of
Section 17.5 of the specification and the relying party check of both verifiers. Every signature is Ed25519, which signs deterministically,
and every time derives from the constants IAT and NOW, so a rerun with the same keys writes the same bytes. The keys in
vtr/vectors/keys/halt are test keys. Each file name starts with `test-`, and they exist only to sign these vectors and MUST NOT
sign anything real. The script writes a key the first time it runs and reads it after that.

A vector is a JSON object with `description`, `profile` (the object, which declares halt), `subject`, `now`, `issuer_keys`
({iss: JWKS} of the receipt issuer), `halt` (the halt options of halt.prepare), `receipt` (a compact JWS), `allow_eddsa` (true),
`expect` (`single`, the text verify_any gives, and `set`, the result and the status and reason of the receipt in a receipt set),
`state` (the feed state the verifiers report, or null) and `output`, the result object of verify_set. A verifier passes the vector
when it returns `expect` and, for the set, `output` byte for byte after canonical JSON.
"""
import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import halt  # noqa: E402
import vtr  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
KEYS = ROOT / "vtr" / "vectors" / "keys" / "halt"
OUT = ROOT / "vtr" / "vectors" / "halt"
ISSUER = "https://issuer.example"
HALT = "https://halt.example"
OTHER = "https://other-halt.example"
STATUS = "https://status.example"
AUTH = {"a": "https://authority-a.example", "b": "https://authority-b.example", "c": "https://authority-c.example"}
SUB = "urn:example:cell:01"
IAT = 1793700000  # 2026-11-03T08:00:00Z, the same fixed time as vtr/vectors
EFFECTIVE = IAT + 600
NOW = IAT + 3600
LATE = EFFECTIVE + 60  # the iat of a receipt issued after the halt
MAX_AGE = 900
EVIDENCE = "vtr/vectors/evidence/healthy.json"
BASE = "examples/manufacturing-safety/trp.json"
NAMES = {"issuer": "Ed25519", "feed": "Ed25519", "other": "Ed25519", "status": "Ed25519", "a": "Ed25519", "b": "Ed25519", "c": "Ed25519"}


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
BASE_PROFILE = vtr.trp.load_resolved(str(ROOT / BASE), [])
EVIDENCE_RAW = vtr.trp.load_json(str(ROOT / EVIDENCE))
JWKS = {"keys": [K["issuer"].jwk()]}
HALT_KEYS = {HALT: {"keys": [K["feed"].jwk()]}, OTHER: {"keys": [K["other"].jwk()]}, STATUS: {"keys": [K["status"].jwk()]},
             **{AUTH[n]: {"keys": [K[n].jwk()]} for n in AUTH}}


def kid(name):
    return vtr.thumbprint(K[name].jwk())


def profile(quorum=None, feed_issuer=HALT, accepted_feed=True, signers=False, expected=None):
    p = copy.deepcopy(BASE_PROFILE)
    sources = [{"issuer": ISSUER, "keys": [kid("issuer")]}]
    if accepted_feed:
        sources.append({"issuer": HALT, "keys": [kid("feed")]})
    p.setdefault("required_standing", {})["accepted_sources"] = sources
    d = {"feed": {"issuer": feed_issuer}, "liveness": {"max_age": MAX_AGE}}
    if quorum is not None:
        d["authorities"] = [{"authority": f"authority-{n}", "issuer": AUTH[n], "keys": [kid(n)]} for n in "abc"]
        d["quorum"] = quorum
    if signers:
        d["quiescence_signers"] = [{"issuer": OTHER, "keys": [kid("other")]}]
    if expected is not None:
        d["expected_descendants"] = expected
    p["halt"] = d
    return p


def notice(nid="halt-1", scope=None, kind="immediate", effective=EFFECTIVE, reason="safety_incident", approvals=None, grace=None):
    n = {"id": nid, "scope": scope or {"type": "owner_profile", "id": BASE_PROFILE["trp_id"]}, "kind": kind, "effective": effective,
         "issuer": "urn:example:board", "reason": reason}
    if grace is not None:
        n["grace_seconds"] = grace
    if approvals is not None:
        n["approvals"] = approvals
    return n


def approval(notice_obj, who, authority=None, feed=HALT, digest=None):
    return halt.sign_approval({"iss": AUTH[who], "iat": NOW - 100, "authority": authority or f"authority-{who}", "feed": feed,
                               "notice": digest or halt.notice_digest(notice_obj)}, K[who])


def feed(notices=(), sequence=7, signer="feed", iss=HALT, iat=NOW - 120):
    n = sorted(notices, key=lambda x: vtr._utf16(x["id"]))
    return halt.sign_feed({"iss": iss, "iat": iat, "sequence": sequence, "notices": n}, K[signer])


def feed_digest(feed_jws):
    """The digest a liveness token carries, taken over the claims of the feed it vouches for."""
    return vtr.digest(vtr.trp.parse_json(vtr.unb64u(feed_jws.split(".")[1]).decode("utf-8")))


def liveness(sequence=7, iat=NOW - 300, exp=NOW + 300, signer="feed", iss=HALT, feed_issuer=HALT, vouches=None):
    """A liveness token. `vouches` is the feed it names by digest, and the empty feed of sequence 7 when it is omitted."""
    return halt.sign_liveness({"iss": iss, "iat": iat, "exp": exp, "feed": feed_issuer, "sequence": sequence,
                               "feed_digest": feed_digest(vouches if vouches is not None else feed())}, K[signer])


def quiescence(root, halt_id="halt-1", descendants=(("agent-1", EFFECTIVE - 30), ("agent-2", EFFECTIVE - 10)), iat=EFFECTIVE + 30, signer="feed", iss=HALT):
    d = [{"instance": i, "last_action": t} for i, t in sorted(descendants)]
    return halt.sign_quiescence({"iss": iss, "iat": iat, "root": root, "halt": halt_id, "descendants": d}, K[signer])


def options(f, live="default", quiescent=None, quorum=False, **extra):
    """The halt options. A default liveness token vouches for the feed `f`, and a profile with a quorum needs one token per authority."""
    o = {"keys": HALT_KEYS}
    if f is not None:
        o["feed"] = f
    if live == "default":
        seq = vtr.trp.parse_json(vtr.unb64u(f.split(".")[1]).decode("utf-8"))["sequence"] if f is not None else 7
        live = ([liveness(seq, signer=n, iss=AUTH[n], vouches=f) for n in "ab"] if quorum else liveness(seq, vouches=f))
    if live is not None:
        o["liveness"] = live
    if quiescent is not None:
        o["quiescence"] = quiescent
    o.update(extra)
    return o


TSA_DIR = ROOT / "vtr" / "vectors" / "keys" / "relying-party" / "tsa"
TSA_CERT = "vtr/vectors/keys/relying-party/tsa/tsa-rsa.pem"


def timestamp_token(signature, gen_time):
    """The base64url RFC 3161 token that the test authority `tsa-rsa` gives for a signature at gen_time. RSA PKCS#1 v1.5 signs
    deterministically, so a rerun gives the same bytes. The token is built here because `openssl ts` stamps the wall clock."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    der = vtr._der_enc
    oid = lambda h: der(0x06, bytes.fromhex(h))  # noqa: E731
    sha256, null = oid("608648016503040201"), b"\x05\x00"
    imprint = der(0x30, der(0x30, sha256 + null) + der(0x04, hashlib.sha256(signature).digest()))
    gen = time_text(gen_time)
    tst = der(0x30, b"\x02\x01\x01" + oid("2a030401") + imprint + b"\x02\x01\x01" + der(0x18, gen))
    cert_der = vtr.load_certificates((TSA_DIR / "tsa-rsa.pem").read_bytes())[0]
    cert = vtr._Cert(cert_der)
    attrs = (der(0x30, oid("2a864886f70d010903") + der(0x31, oid("2a864886f70d0109100104")))
             + der(0x30, oid("2a864886f70d010904") + der(0x31, der(0x04, hashlib.sha256(tst).digest()))))
    key = serialization.load_pem_private_key((TSA_DIR / "tsa-rsa.key").read_bytes(), None)
    sig = key.sign(der(0x31, attrs), padding.PKCS1v15(), hashes.SHA256())
    signer = der(0x30, b"\x02\x01\x01" + der(0x30, cert.issuer + der(0x02, cert.serial)) + der(0x30, sha256 + null)
                 + der(0xA0, attrs) + der(0x30, oid("2a864886f70d010101") + null) + der(0x04, sig))
    signed = der(0x30, b"\x02\x01\x03" + der(0x31, der(0x30, sha256 + null)) + der(0x30, oid("2a864886f70d0109100104") + der(0xA0, der(0x04, tst)))
                 + der(0xA0, cert_der) + der(0x31, signer))
    return vtr.b64u(der(0x30, oid("2a864886f70d010702") + der(0xA0, signed)))


def time_text(t):
    import time as _t
    return _t.strftime("%Y%m%d%H%M%SZ", _t.gmtime(t)).encode()


def stamped(rcpt, gen_time):
    """The receipt in a timestamped container, with a token for the time gen_time."""
    return vtr.wrap_timestamped(rcpt, timestamp_token(vtr.signature_of(rcpt), gen_time))


class IssuerLogHelper:
    @staticmethod
    def logged(rcpt, anchor_time):
        """The receipt in an issuer log of one entry. The tree head carries an RFC 3161 anchor for anchor_time, or none when it is None."""
        log = vtr.IssuerLog(ISSUER, K["issuer"])
        log.append(vtr._claims_of(rcpt))
        out = log.logged(rcpt, 0, 1, iat=IAT + 10)
        if anchor_time is not None:
            head_sig = vtr.unb64u(out["log"]["tree_head"].split(".")[2])
            out["log"]["anchors"] = [{"method": "rfc3161", "token": timestamp_token(head_sig, anchor_time)}]
        return out


def receipt(p, iat=IAT):
    return vtr.sign(vtr.claims_for(p, EVIDENCE_RAW, iss=ISSUER, sub=SUB, iat=iat, mode="enforced"), K["issuer"])


def tsa_certs():
    return vtr.load_certificates((ROOT / TSA_CERT).read_bytes())


def vector(folder, name, description, p, rcpt, opts, outdir=OUT, trusted_time=False):
    """`trusted_time` makes the relying party trust the test time-stamping authority, which a vector needs when the receipt carries a token."""
    tsa = tsa_certs() if trusted_time else None
    ok, reason = vtr.verify_any(rcpt, JWKS, profile=p, evidence=EVIDENCE_RAW, allow_eddsa=True, now=NOW, halt=opts, tsa_certs=tsa)
    single = "valid" if ok else reason
    out = vtr.verify_set([rcpt], {ISSUER: JWKS}, p, SUB, now=NOW, allow_eddsa=True, halt=opts, tsa_certs=tsa)
    entry = out["receipts"][0]
    doc = {"description": f"Test data. {description}", "profile": p, "subject": SUB, "now": NOW, "issuer_keys": {ISSUER: JWKS}, "halt": opts,
           "receipt": rcpt, "allow_eddsa": True, **({"tsa_certs": [TSA_CERT]} if trusted_time else {}),
           "expect": {"single": single, "set": {"result": out["result"], "status": entry["status"], "reason": entry["reason"]}},
           "state": out.get("halt"), "output": out}
    path = outdir / folder / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n")
    return doc


def tampered(jws):
    head, payload, sig = jws.split(".")
    return ".".join([head, payload, ("B" if sig[0] == "A" else "A") + sig[1:]])


def main(outdir=OUT):
    p = profile()
    late, early = receipt(p, LATE), receipt(p, IAT)
    imm = notice()
    vector("valid", "no-halt", "A feed with no notice and a fresh liveness token. The receipt is accepted.", p, early, options(feed()), outdir)
    vector("invalid", "receipt-before-halt-no-proof", "An immediate notice is in effect and the receipt iat is before its effective time. Nothing the issuer cannot set shows the receipt predates the notice.",
           p, early, options(feed([imm])), outdir)
    vector("valid", "receipt-before-halt-timestamped", "An immediate notice is in effect and a time stamp token from a trusted authority shows the receipt existed before the effective time.",
           p, stamped(early, EFFECTIVE - 100), options(feed([imm])), outdir, trusted_time=True)
    backdated = receipt(p, EFFECTIVE - 1)
    vector("invalid", "receipt-backdated-no-proof", "The receipt was signed after the halt and carries an iat before the effective time. It carries no time stamp token.",
           p, backdated, options(feed([imm])), outdir)
    vector("invalid", "receipt-backdated-timestamp-after-halt", "The receipt iat is before the effective time and the time stamp token of a trusted authority shows a time after it.",
           p, stamped(backdated, EFFECTIVE + 100), options(feed([imm])), outdir, trusted_time=True)
    vector("invalid", "receipt-timestamp-authority-not-trusted", "The receipt carries a time stamp token before the effective time and the relying party trusts no time-stamping authority.",
           p, stamped(early, EFFECTIVE - 100), options(feed([imm])), outdir)
    logged = IssuerLogHelper.logged(early, anchor_time=EFFECTIVE - 100)
    vector("valid", "receipt-before-halt-log-anchored", "The receipt is in an issuer log whose tree head carries an RFC 3161 anchor from before the effective time.",
           p, logged, options(feed([imm])), outdir, trusted_time=True)
    vector("invalid", "receipt-before-halt-log-unanchored", "The receipt is in an issuer log whose tree head the issuer signed and nothing anchors, so the log gives no trusted time.",
           p, IssuerLogHelper.logged(early, anchor_time=None), options(feed([imm])), outdir, trusted_time=True)
    vector("invalid", "receipt-after-halt-refused", "An immediate notice for the owner profile is in effect and the receipt was issued after it.", p,
           late, options(feed([imm])), outdir)
    vector("invalid", "receipt-at-effective-time-refused", "The receipt iat equals the effective time of the immediate notice.", p,
           receipt(p, EFFECTIVE), options(feed([imm])), outdir)
    gr = notice("halt-2", kind="graceful", grace=300)
    vector("invalid", "graceful-halt-in-scope", "A graceful notice with a grace of 300 seconds is in scope and the receipt was issued after the grace.", p,
           receipt(p, EFFECTIVE + 301), options(feed([gr])), outdir)
    vector("invalid", "graceful-halt-within-grace-no-proof", "A graceful notice is in scope, its grace is over and the receipt iat is within the grace. Nothing shows the receipt was issued then.", p,
           receipt(p, EFFECTIVE + 299), options(feed([gr])), outdir)
    vector("valid", "graceful-halt-within-grace", "A graceful notice is in scope, its grace is over and a trusted time stamp shows the receipt existed within the grace.", p,
           stamped(receipt(p, EFFECTIVE + 299), EFFECTIVE + 299), options(feed([gr])), outdir, trusted_time=True)
    other = notice("halt-3", scope={"type": "owner_profile", "id": "another-profile"})
    vector("valid", "immediate-halt-out-of-scope", "An immediate notice names another owner profile, so the receipt is accepted.", p, late,
           options(feed([other])), outdir)
    vector("valid", "subject-pattern-out-of-scope", "An immediate notice names a subject pattern that does not match the subject.", p, late,
           options(feed([notice("halt-4", scope={"type": "subject", "pattern": "urn:example:plant:*"})])), outdir)
    vector("invalid", "subject-pattern-in-scope", "An immediate notice names a subject pattern that matches the subject.", p, late,
           options(feed([notice("halt-5", scope={"type": "subject", "pattern": "urn:example:cell:*"})])), outdir)
    vector("invalid", "scope-all", "An immediate notice for all scopes.", p, late, options(feed([notice("halt-6", scope={"type": "all"})])), outdir)
    vector("valid", "notice-not-yet-effective", "The notice takes effect after the verification time, so the receipt is accepted.", p, early,
           options(feed([notice("halt-7", effective=NOW + 1)])), outdir)

    q = profile(quorum=2)
    qn = notice()
    both = [approval(qn, "a"), approval(qn, "b")]
    qn2 = dict(qn, approvals=both)
    qlate = receipt(q, LATE)
    vector("invalid", "quorum-met", "Two of three listed authorities approved the notice, so it counts and the receipt is refused.", q, qlate,
           options(feed([qn2]), quorum=True), outdir)
    one = dict(qn, approvals=[approval(qn, "a")])
    vector("valid", "quorum-not-met", "One approval where the profile requires two, so the notice does not count and the receipt is accepted.", q, qlate,
           options(feed([one]), quorum=True), outdir)
    twice = dict(qn, approvals=[approval(qn, "a"), approval(qn, "a")])
    vector("valid", "quorum-one-authority-twice", "The same authority approved twice, which counts once.", q, qlate, options(feed([twice]), quorum=True), outdir)
    wrong = dict(qn, approvals=[approval(qn, "a"), approval(qn, "b", digest=halt.notice_digest(notice("halt-9")))])
    vector("valid", "quorum-approval-for-another-notice", "One approval names the digest of another notice.", q, qlate, options(feed([wrong]), quorum=True), outdir)
    stray = dict(qn, approvals=[approval(qn, "a"), approval(qn, "b", authority="authority-c")])
    vector("valid", "quorum-approval-wrong-authority", "An approval signed by the key of authority b names authority c.", q, qlate, options(feed([stray]), quorum=True), outdir)
    elsewhere = dict(qn, approvals=[approval(qn, "a"), approval(qn, "b", feed=OTHER)])
    vector("valid", "quorum-approval-for-another-feed", "An approval names another feed issuer.", q, qlate, options(feed([elsewhere]), quorum=True), outdir)
    nokeys = dict(qn, approvals=[approval(qn, "a"), approval(qn, "b")])
    vector("valid", "quorum-notice-changed-after-approval", "The notice kind changed after the approvals were signed.", q, qlate,
           options(feed([dict(nokeys, kind="graceful", grace_seconds=0, effective=EFFECTIVE)]), quorum=True), outdir)

    qf = feed()
    vector("invalid", "liveness-quorum-single-authority", "The profile has a quorum of 2 and one authority signed a liveness token.", q, receipt(q, IAT),
           options(qf, liveness(7, signer="a", iss=AUTH["a"], vouches=qf)), outdir)
    old_q = feed([], sequence=7)
    vector("invalid", "liveness-quorum-old-feed-replayed", "One authority signed a token that vouches for an older feed and the notice-free old feed is presented. One token does not meet the quorum of 2.", q, qlate,
           options(old_q, liveness(7, signer="a", iss=AUTH["a"], vouches=old_q)), outdir)
    vector("valid", "liveness-quorum-met", "Two authorities signed liveness tokens for the feed, which carries no notice that reaches the receipt.", q, receipt(q, IAT),
           options(feed(), quorum=True), outdir)
    vector("invalid", "liveness-quorum-one-authority-twice", "One authority signed two liveness tokens, which counts once against a quorum of 2.", q, receipt(q, IAT),
           options(feed(), [liveness(7, signer="a", iss=AUTH["a"]), liveness(7, iat=NOW - 200, signer="a", iss=AUTH["a"])]), outdir)
    vector("invalid", "liveness-feed-issuer-token-under-quorum", "Under a quorum the feed issuer signs a liveness token, which does not count.", q, receipt(q, IAT),
           options(feed(), liveness()), outdir)
    vector("invalid", "liveness-token-stale", "The liveness token is 2000 seconds old and the profile allows 900.", p, early,
           options(feed(), liveness(iat=NOW - 2000, exp=NOW + 600)), outdir)
    vector("invalid", "liveness-token-expired", "The liveness token expired one second before the verification time.", p, early,
           options(feed(), liveness(iat=NOW - 600, exp=NOW - 1)), outdir)
    vector("invalid", "liveness-token-missing", "The relying party supplied no liveness token.", p, early, options(feed(), live=None), outdir)
    vector("invalid", "liveness-names-newer-sequence", "The token names feed sequence 8 and the feed is at 7, a feed that was rolled back.", p, early,
           options(feed(sequence=7), liveness(sequence=8)), outdir)
    vector("invalid", "liveness-names-older-sequence", "The token names feed sequence 6 and the feed is at 7.", p, early,
           options(feed(sequence=7), liveness(sequence=6)), outdir)
    vector("invalid", "liveness-digest-of-another-feed", "The token carries the digest of another feed of the same sequence.", p, early,
           options(feed(sequence=7), liveness(sequence=7, vouches=feed([notice("halt-0")], sequence=7))), outdir)
    old = feed([], sequence=6)
    vector("invalid", "liveness-old-feed-replayed", "The relying party presents an old feed of sequence 6 and a token for sequence 7 that vouches for the newer feed.", p, early,
           options(old, liveness(sequence=7, vouches=feed())), outdir)
    vector("invalid", "liveness-names-another-feed", "The token names another feed issuer.", p, early,
           options(feed(), liveness(feed_issuer=OTHER)), outdir)
    vector("invalid", "liveness-tampered", "One character of the token signature changed.", p, early, options(feed(), tampered(liveness())), outdir)
    vector("invalid", "stale-token-and-halt", "The token is stale and an immediate notice is in effect. The notice gives the reason.", p, late,
           options(feed([imm]), liveness(iat=NOW - 2000, exp=NOW + 600, vouches=feed([imm]))), outdir)

    vector("invalid", "feed-missing", "The profile declares a halt feed and the relying party supplied none.", p, early, options(None), outdir)
    vector("invalid", "feed-tampered", "One character of the feed signature changed.", p, early, options(tampered(feed())), outdir)
    vector("invalid", "feed-signed-by-unlisted-key", "The feed issuer is listed and the feed is signed by another key of the relying party's key set.", p, early,
           options(feed(signer="other"), keys={**HALT_KEYS, HALT: {"keys": [K["feed"].jwk(), K["other"].jwk()]}}), outdir)
    vector("invalid", "feed-from-another-issuer", "The feed names another issuer than the profile declares.", p, early,
           options(feed(signer="other", iss=OTHER)), outdir)
    vector("invalid", "feed-unsorted-notices", "The notices are not sorted by id.", p, early,
           options(vtr._jws({"iss": HALT, "iat": NOW - 120, "sequence": 7, "notices": [notice("b"), notice("a")]}, K["feed"], halt.FEED_TYP)), outdir)
    vector("invalid", "feed-issued-in-the-future", "The feed iat is more than the clock skew after the verification time.", p, early,
           options(feed(iat=NOW + 1000)), outdir)
    status = vtr.sign_key_status([{"kid": kid("feed"), "revoked_at": NOW - 1000}], K["status"], HALT, iat=NOW - 60, exp=NOW + 3600)
    revoked_keys = {**HALT_KEYS, HALT: {"keys": [K["feed"].jwk(), K["status"].jwk()]}}
    vector("invalid", "feed-key-revoked", "The feed signing key was revoked before the feed iat in the signed key status list of the feed issuer.", p, early,
           options(feed(), keys=revoked_keys, key_status={HALT: status}), outdir)
    vector("invalid", "feed-issuer-not-accepted", "The profile declares a feed issuer that is not in its accepted sources.", profile(accepted_feed=False),
           receipt(profile(accepted_feed=False)), options(feed()), outdir)

    root = "ROOT-GRANT-DIGEST-0000000000000000000000000"
    rn = notice("halt-8", scope={"type": "root_authorization", "id": root})
    known = {root: ["agent-1", "agent-2"]}  # the descendants that the relying party knows
    vector("valid", "quiescence-verified", "A notice for a root authorization is in effect and a certificate lists both descendants as stopped before the effective time.",
           p, early, options(feed([rn]), quiescent=[quiescence(root, "halt-8")], expected_descendants=known), outdir)
    vector("valid", "quiescence-no-expected-list", "A certificate lists both descendants as stopped and the relying party supplied no expected descendant list, so it does not verify.",
           p, early, options(feed([rn]), quiescent=[quiescence(root, "halt-8")]), outdir)
    vector("valid", "quiescence-missing", "A notice for a root authorization is in effect and no certificate was supplied.", p, early,
           options(feed([rn]), expected_descendants=known), outdir)
    vector("valid", "quiescence-descendant-acted-late", "One descendant acted after the effective time.", p, early,
           options(feed([rn]), quiescent=[quiescence(root, "halt-8", descendants=(("agent-1", EFFECTIVE - 30), ("agent-2", EFFECTIVE + 5)))], expected_descendants=known), outdir)
    vector("valid", "quiescence-omits-expected-descendant", "The relying party knows a third descendant that the certificate omits.", p, early,
           options(feed([rn]), quiescent=[quiescence(root, "halt-8")], expected_descendants={root: ["agent-1", "agent-2", "agent-3"]}), outdir)
    pd = profile(expected=known)
    vector("valid", "quiescence-declared-list-verified", "The owner profile declares the expected descendants in its halt member, the relying party supplies none, and the certificate lists both.",
           pd, receipt(pd), options(feed([rn]), quiescent=[quiescence(root, "halt-8")]), outdir)
    pd3 = profile(expected={root: ["agent-1", "agent-2", "agent-3"]})
    vector("valid", "quiescence-declared-list-omits-descendant", "The owner profile declares a third descendant that the certificate omits.",
           pd3, receipt(pd3), options(feed([rn]), quiescent=[quiescence(root, "halt-8")]), outdir)
    ps = profile(signers=True)
    vector("valid", "quiescence-signed-by-listed-signer", "The certificate is signed by a quiescence signer the profile lists.", ps, receipt(ps),
           options(feed([rn]), quiescent=[quiescence(root, "halt-8", signer="other", iss=OTHER)], expected_descendants=known), outdir)
    vector("valid", "quiescence-signed-by-unlisted-signer", "The certificate is signed by an issuer the profile does not list as a quiescence signer.", p, early,
           options(feed([rn]), quiescent=[quiescence(root, "halt-8", signer="other", iss=OTHER)], expected_descendants=known), outdir)
    dup = profile(quorum=2)
    dup["halt"]["authorities"][1]["keys"] = list(dup["halt"]["authorities"][0]["keys"])  # one key under two authority labels
    vector("invalid", "quorum-one-key-two-labels", "The declaration lists one key under two authority labels, so the profile is refused and a quorum of 2 cannot be met by one signer.",
           dup, receipt(dup), options(feed([]), quorum=True), outdir)
    fa = profile(quorum=1)
    fa["halt"]["authorities"] = [{"authority": "board", "issuer": HALT, "keys": [kid("feed")]}]  # the pinned feed key is also the only authority
    vector("invalid", "feed-key-listed-as-authority", "The declaration lists the pinned feed key as a halt authority, so the feed would approve its own notices and the profile is refused.",
           fa, receipt(fa), options(feed([]), quorum=True), outdir)
    print(f"wrote {len(list(outdir.rglob('*.json')))} halt vectors to {outdir}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT, help="folder to write the vectors to, default vtr/vectors/halt")
    main(ap.parse_args().out)
