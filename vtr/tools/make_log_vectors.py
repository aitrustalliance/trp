#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the issuer log vectors in vtr/vectors/log and the COSE_Sign1 vectors in vtr/vectors/cose.

    python vtr/tools/make_log_vectors.py

The log vectors cover inclusion proofs, consistency proofs, published log copies and anchors. The anchors use an RFC
3161 token from the test time-stamping authority of make_parity_vectors.py, which needs the OpenSSL command line, and
a SCITT transparent statement from the test transparency service in this file. No real service is contacted. The two
transparency service keys in vtr/vectors/keys/log exist only to sign these vectors and MUST NOT sign anything real. A
rerun changes every ES256 signature and every token. The vectors keep their relations to each other because every time
in them derives from one clock reading taken at the start of the run.

The COSE vectors re-sign the claims of each valid JWS vector in vtr/vectors/valid as a COSE_Sign1 message, so a
verifier must give the same result for both encodings, and add malformed and altered messages.

A vector is a JSON object with `description`, `input` (what the verifier is given, which is a compact JWS, the
base64url text of a COSE_Sign1 message, or a logged receipt, a consistency statement or a log copy), `jwks`, `profile`
and `evidence` (paths, or null), `allow_eddsa`, `options` and `expect`. `options` carries any of now, max_age,
clock_skew, tsa_certs (paths), require_inclusion and transparency_keys (a key set), which are the relying party
options of vtr/spec.md.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_parity_vectors as mp  # noqa: E402
import vtr  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT_LOG = ROOT / "vtr" / "vectors" / "log"
OUT_COSE = ROOT / "vtr" / "vectors" / "cose"
KEYS = ROOT / "vtr" / "vectors" / "keys"
LOG_KEYS = KEYS / "log"
ISS = "https://evaluator.example.com"
PROFILE = "examples/manufacturing-safety/trp.json"
EVIDENCE = "vtr/vectors/evidence/healthy.json"


class TestTransparencyService:
    """A SCITT transparency service for tests. It registers signed statements in an RFC 9162 tree whose leaves are the
    statements as registered, which are COSE_Sign1 messages with an empty unprotected header, and it returns COSE
    Receipts under RFC 9942. RFC 9943 leaves the content of an entry to the service, so this choice belongs to the
    reference verifiers and a real service may differ."""

    def __init__(self, key):
        self.key = key
        self.entries = []

    def register(self, statement):
        self.entries.append(statement)
        return len(self.entries) - 1

    def receipt(self, index, size=None, vds=vtr.VDS_RFC9162_SHA256, detached=True):
        size = size or len(self.entries)
        leaves = [vtr._leaf(e) for e in self.entries[:size]]
        path = vtr._path(index, leaves)
        root = vtr._root(leaves)
        protected = vtr.cbor_encode({vtr.COSE_ALG: vtr.COSE_ALG_OF[self.key.alg], vtr.COSE_KID: vtr.unb64u(self.key.jwk()["kid"]),
                                     vtr.COSE_VDS: vds})
        sig = self.key.sign(vtr._sig_structure(protected, root))
        proof = vtr.cbor_encode([size, index, path])
        return vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [protected, {vtr.COSE_VDP: {-1: [proof]}}, None if detached else root, sig]))

    def transparent(self, statement, index, size=None, **kw):
        """The statement with a receipt in its unprotected header, a transparent statement under RFC 9943 section 7."""
        protected, _, _, payload, sig = vtr._cose_parts(statement)
        return vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [protected, {vtr.COSE_RECEIPTS: [self.receipt(index, size, **kw)]}, payload, sig]))


def flip(data, at=-1):
    out = bytearray(data)
    out[at] ^= 1
    return bytes(out)


def main():
    LOG_KEYS.mkdir(parents=True, exist_ok=True)
    for name in ("transparency-service-es256.pem", "untrusted-service-es256.pem"):
        if not (LOG_KEYS / name).exists():
            (LOG_KEYS / name).write_text(vtr.Key.generate("ES256").pem())
    service_key, rogue_key = (vtr.Key.load(LOG_KEYS / n) for n in ("transparency-service-es256.pem", "untrusted-service-es256.pem"))
    issuer, ed = vtr.Key.load(KEYS / "issuer-es256.pem"), vtr.Key.load(KEYS / "issuer-ed25519.pem")
    profile, evidence = mp.load(PROFILE), mp.load(EVIDENCE)
    t0 = int(time.time())
    iat = t0 - 60
    tsa = {n: f"vtr/vectors/keys/relying-party/tsa/{f}" for n, f in mp.CERTS.items()}
    plain = {"keys": [issuer.jwk()]}
    base = {"profile": PROFILE, "evidence": EVIDENCE, "allow_eddsa": False}

    def claims(i, **kw):
        return vtr.claims_for(profile, evidence, iss=kw.pop("iss", ISS), sub=f"urn:example:cell:{i:02d}", iat=kw.pop("iat", iat + i), **kw)

    def vec(table, name, description, input_, jwks, expect, allow_eddsa=False, **options):
        table[name] = dict(description=description, input=input_, jwks=jwks, **dict(base, allow_eddsa=allow_eddsa), options=options, expect=expect)

    # ---------------------------------------------------------------- log
    valid, invalid = {}, {}
    cl = [claims(i) for i in range(7)]
    jws = [vtr.sign(c, issuer) for c in cl]
    log = vtr.IssuerLog(ISS, issuer)
    for c in cl:
        log.append(c)
    head_iat = iat + 30

    def logged(i, n=7, receipt=None, **kw):
        return log.logged(receipt or jws[i], i, n, iat=head_iat, **kw)

    for i in (0, 3, 6):
        vec(valid, f"inclusion-leaf-{i}-of-7", f"Leaf {i} of a log of 7 receipts against the signed tree head", logged(i), plain, "valid")
    vec(valid, "inclusion-in-an-earlier-head", "Leaf 4 against the tree head of size 5, while the log holds 7", logged(4, 5), plain, "valid")
    solo = vtr.IssuerLog(ISS, issuer)
    solo.append(cl[0])
    vec(valid, "inclusion-single-entry-log", "A log of one receipt, whose tree head root is the leaf hash", solo.logged(jws[0], 0, 1, iat=head_iat), plain, "valid")
    vec(valid, "inclusion-required-and-present", "The relying party requires inclusion and the receipt carries it", logged(2), plain, "valid", require_inclusion=True)
    vec(valid, "inclusion-not-required-and-absent", "A receipt with no log member and no requirement for one", jws[2], plain, "valid")
    vec(valid, "inclusion-of-a-cose-receipt", "The COSE_Sign1 form of a receipt shares its log leaf with the JWS form",
        logged(2, receipt=vtr.b64u(vtr.sign_cose(cl[2], issuer))), plain, "valid", require_inclusion=True)
    token = mp.stamp(vtr.signature_of(jws[2]), "rsa")
    both = dict(logged(2), timestamp={"method": "rfc3161", "token": token})
    vec(valid, "inclusion-with-a-receipt-time-stamp", "A logged receipt that also carries an RFC 3161 token over its signature", both, plain, "valid",
        tsa_certs=[tsa["rsa"]], require_inclusion=True, require_timestamp=True)
    ed_log = vtr.IssuerLog(ISS, ed)
    ed_claims = claims(0)
    ed_log.append(ed_claims)
    vec(valid, "inclusion-ed25519-head", "A tree head and a receipt signed with Ed25519",
        ed_log.logged(vtr.sign(ed_claims, ed), 0, 1, iat=head_iat), {"keys": [ed.jwk()]}, "valid", allow_eddsa=True)

    for a, b in ((1, 2), (1, 7), (3, 7), (4, 7), (5, 7), (6, 7), (2, 3)):
        vec(valid, f"consistency-{a}-to-{b}", f"The tree of {a} entries is a prefix of the tree of {b}",
            {"first": log.tree_head(a, iat=head_iat - 10), "second": log.tree_head(b, iat=head_iat), "proof": log.consistency_proof(a, b)}, plain, "valid")
    vec(valid, "consistency-same-size-same-root", "Two heads of the same size and root, with an empty proof",
        {"first": log.tree_head(7, iat=head_iat - 10), "second": log.tree_head(7, iat=head_iat), "proof": []}, plain, "valid")
    digests = [vtr.digest(c) for c in cl]
    vec(valid, "log-copy", "A published copy of the 7 entries against the signed tree head",
        {"tree_head": log.tree_head(7, iat=head_iat), "entries": digests}, plain, "valid")
    vec(valid, "log-copy-holds-every-receipt-a-party-saw", "The copy contains the three receipts the relying party names",
        {"tree_head": log.tree_head(7, iat=head_iat), "entries": digests, "must_contain": [digests[1], digests[4], digests[6]]}, plain, "valid")

    # Invalid inclusion
    good = logged(2)
    vec(invalid, "inclusion-wrong-leaf-index", "The proof is for leaf 2 and the index says 3", dict(good, log=dict(good["log"], leaf_index=3)), plain,
        "the inclusion proof does not lead to the signed root")
    altered = list(good["log"]["path"])
    altered[0] = vtr.b64u(vtr.unb64u(altered[0])[:-1] + bytes([vtr.unb64u(altered[0])[-1] ^ 1]))
    vec(invalid, "inclusion-path-altered", "One hash of the path changed", dict(good, log=dict(good["log"], path=altered)), plain,
        "the inclusion proof does not lead to the signed root")
    vec(invalid, "inclusion-receipt-not-in-the-log", "A receipt the issuer never logged, with the proof of another receipt",
        dict(good, receipt=vtr.sign(claims(9), issuer)), plain, "the inclusion proof does not lead to the signed root")
    vec(invalid, "inclusion-path-too-short", "The path is missing its last hash", dict(good, log=dict(good["log"], path=good["log"]["path"][:-1])), plain,
        "the inclusion proof does not lead to the signed root")
    vec(invalid, "inclusion-leaf-index-outside-the-tree", "leaf_index equals tree_size", dict(good, log=dict(good["log"], leaf_index=7)), plain,
        "the inclusion proof does not lead to the signed root")
    vec(invalid, "inclusion-path-not-base64url", "A path hash with padding", dict(good, log=dict(good["log"], path=[good["log"]["path"][0] + "="])), plain,
        "the inclusion proof is malformed")
    vec(invalid, "inclusion-tree-size-mismatch", "tree_size differs from the signed tree head", dict(good, log=dict(good["log"], tree_size=6)), plain,
        "tree_size does not match the signed tree head")
    head_other = vtr.IssuerLog("https://other.example.com", issuer)
    head_other.append(claims(2, iss="https://other.example.com"))
    vec(invalid, "inclusion-head-from-another-issuer", "The tree head names another issuer", dict(good, log=dict(good["log"], tree_head=head_other.tree_head(iat=head_iat))), plain,
        "the tree head was signed by another issuer")
    head = good["log"]["tree_head"]
    h, b, s = head.split(".")
    vec(invalid, "inclusion-head-bad-signature", "The tree head's signature is another receipt's", dict(good, log=dict(good["log"], tree_head=f"{h}.{b}.{jws[0].split('.')[2]}")), plain,
        "the tree head is invalid (bad signature)")
    batch_like = vtr._jws({"vtr_version": "0.6", "iss": ISS, "iat": head_iat, "tree_size": 7, "root": vtr.b64u(log.root(7))}, issuer, vtr.BATCH_TYP)
    vec(invalid, "inclusion-head-has-another-typ", "A batch statement presented as a tree head", dict(good, log=dict(good["log"], tree_head=batch_like)), plain,
        f"the tree head is invalid (typ must be {vtr.TREE_HEAD_TYP})")
    extra = vtr._jws({"vtr_version": "0.6", "iss": ISS, "iat": head_iat, "tree_size": 7, "root": vtr.b64u(log.root(7)), "extra": 1}, issuer, vtr.TREE_HEAD_TYP)
    vec(invalid, "inclusion-head-has-an-unknown-member", "A signed tree head with a member it may not carry", dict(good, log=dict(good["log"], tree_head=extra)), plain,
        "the tree head is malformed")
    vec(invalid, "inclusion-head-key-expired", "The tree head's signing key expired before the head's iat", good, {"keys": [issuer.jwk(exp=head_iat)]},
        f"the tree head signing key had expired at iat (exp {head_iat}, iat {head_iat})")
    vec(invalid, "inclusion-required-and-absent", "A receipt with no log member, which a relying party that requires inclusion refuses", jws[2], plain,
        "the receipt carries no log inclusion proof and the relying party requires one", require_inclusion=True)
    vec(invalid, "inclusion-log-member-incomplete", "The log member lacks its tree head", dict(good, log={k: v for k, v in good["log"].items() if k != "tree_head"}), plain,
        "the log member must carry leaf_index, tree_size, path and tree_head and may carry anchors")
    vec(invalid, "inclusion-container-member-unknown", "A logged receipt with a member it may not carry", dict(good, extra=1), plain,
        "a logged receipt carries only receipt, log and timestamp")
    vec(invalid, "inclusion-receipt-itself-invalid", "A logged receipt whose receipt fails first", dict(good, receipt=jws[2][:-4] + "AAAA"), plain, "bad signature")

    # Consistency
    first, second = log.tree_head(3, iat=head_iat - 10), log.tree_head(7, iat=head_iat)
    proof = log.consistency_proof(3, 7)
    vec(invalid, "consistency-proof-altered", "One hash of the proof changed", {"first": first, "second": second, "proof": [vtr.b64u(flip(vtr.unb64u(proof[0])))] + proof[1:]}, plain,
        "the consistency proof does not lead to both signed roots")
    vec(invalid, "consistency-proof-empty", "No proof for two different sizes", {"first": first, "second": second, "proof": []}, plain,
        "the consistency proof does not lead to both signed roots")
    vec(invalid, "consistency-proof-truncated", "The proof is missing its last hash", {"first": first, "second": second, "proof": proof[:-1]}, plain,
        "the consistency proof does not lead to both signed roots")
    # A rewritten history. The issuer replaces receipt 1 and signs a larger head, then produces the proof its new tree gives.
    forged = vtr.IssuerLog(ISS, issuer, digests=digests[:1] + [vtr.digest(claims(8))] + digests[2:] + [vtr.digest(claims(7))])
    vec(invalid, "consistency-rewritten-history", "The larger head comes from a log in which entry 1 was replaced, with the proof that log gives",
        {"first": first, "second": forged.tree_head(8, iat=head_iat), "proof": forged.consistency_proof(3, 8)}, plain,
        "the consistency proof does not lead to both signed roots")
    vec(invalid, "consistency-same-size-different-root", "Two heads of size 7 with different roots, which shows a rewritten or forked log",
        {"first": log.tree_head(7, iat=head_iat - 10), "second": forged.tree_head(7, iat=head_iat), "proof": []}, plain,
        "the tree heads have the same size and different roots")
    vec(invalid, "consistency-heads-in-the-wrong-order", "The larger head comes first", {"first": second, "second": first, "proof": proof}, plain,
        "the first tree head is larger than the second")
    vec(invalid, "consistency-same-size-with-a-proof", "Equal sizes take an empty proof", {"first": second, "second": second, "proof": proof}, plain,
        "the consistency proof is malformed")
    vec(invalid, "consistency-heads-from-different-issuers", "The second head belongs to another issuer",
        {"first": first, "second": head_other.tree_head(iat=head_iat), "proof": proof}, plain, "the tree heads are from different issuers")
    vec(invalid, "consistency-first-head-bad-signature", "The first head carries another signature",
        {"first": ".".join(first.split(".")[:2] + [jws[0].split(".")[2]]), "second": second, "proof": proof}, plain, "the first tree head is invalid (bad signature)")
    vec(invalid, "consistency-proof-not-base64url", "A proof hash that is not canonical base64url", {"first": first, "second": second, "proof": ["AA=="] + proof[1:]}, plain,
        "the consistency proof is malformed")

    # Withheld and rewritten logs, seen from a log copy
    withheld = digests[:2] + [vtr.digest(claims(8))] + digests[3:]
    vec(invalid, "log-copy-withholds-a-receipt", "The relying party holds receipt 2, and the published log does not contain it",
        {"tree_head": vtr.IssuerLog(ISS, issuer, digests=withheld).tree_head(7, iat=head_iat), "entries": withheld, "must_contain": [digests[2]]}, plain,
        f"the log does not contain the receipt {digests[2]}")
    vec(invalid, "log-copy-entry-rewritten", "An entry of the copy differs from the one the signed head covers",
        {"tree_head": log.tree_head(7, iat=head_iat), "entries": withheld}, plain, "the log entries do not lead to the signed root")
    vec(invalid, "log-copy-truncated", "The copy has 5 entries and the head names 7", {"tree_head": log.tree_head(7, iat=head_iat), "entries": digests[:5]}, plain,
        "the log has 5 entries and the tree head names 7")
    vec(invalid, "log-copy-head-bad-signature", "The head of the copy has another signature",
        {"tree_head": ".".join(log.tree_head(7, iat=head_iat).split(".")[:2] + [jws[0].split(".")[2]]), "entries": digests}, plain, "the tree head is invalid (bad signature)")
    vec(invalid, "log-copy-member-unknown", "A log copy with a member it may not carry", {"tree_head": log.tree_head(7, iat=head_iat), "entries": digests, "extra": 1}, plain,
        "a log copy carries tree_head and entries and may carry must_contain")

    # Anchors
    head7 = log.tree_head(7, iat=head_iat)
    head_sig = vtr.unb64u(head7.split(".")[2])
    rfc = {"method": "rfc3161", "token": mp.stamp(head_sig, "rsa")}
    anchored = lambda *anchors, head=head7: dict(good, log=dict(good["log"], tree_head=head, anchors=list(anchors)))  # noqa: E731
    service = TestTransparencyService(service_key)
    for i in range(3):
        service.register(vtr.sign_scitt_statement(log.tree_head(i + 1, iat=head_iat), issuer))
    statement = vtr.sign_scitt_statement(head7, issuer)
    index = service.register(statement)
    service.register(vtr.sign_scitt_statement(log.tree_head(6, iat=head_iat), issuer))
    registered = service.entries[index]
    transparent = vtr.b64u(service.transparent(statement, index))
    scitt = {"method": "scitt", "statement": transparent}
    keys = {"keys": [service_key.jwk()]}
    vec(valid, "anchor-rfc3161", "The tree head carries an RFC 3161 token over its signature", anchored(rfc), plain, "valid", tsa_certs=[tsa["rsa"]])
    vec(valid, "anchor-scitt", "The tree head is registered as a SCITT signed statement and carries the transparent statement", anchored(scitt), plain, "valid",
        transparency_keys=keys)
    vec(valid, "anchor-rfc3161-and-scitt", "Both anchors on one tree head", anchored(rfc, scitt), plain, "valid", tsa_certs=[tsa["rsa"]], transparency_keys=keys)
    rparts = vtr._cose_parts(registered)
    two_receipts = vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [rparts[0], {vtr.COSE_RECEIPTS: [service_rogue_receipt(rogue_key, registered), service.receipt(index)]},
                                                         rparts[3], rparts[4]]))
    vec(valid, "anchor-scitt-second-receipt-trusted", "The transparent statement carries a receipt from an untrusted service and one from a trusted service",
        anchored({"method": "scitt", "statement": vtr.b64u(two_receipts)}), plain, "valid", transparency_keys=keys)
    vec(invalid, "anchor-rfc3161-other-signature", "A token over another tree head's signature", anchored({"method": "rfc3161", "token": mp.stamp(vtr.unb64u(log.tree_head(6, iat=head_iat).split(".")[2]), "rsa")}),
        plain, "the time stamp message imprint does not match the receipt signature", tsa_certs=[tsa["rsa"]])
    vec(invalid, "anchor-rfc3161-authority-not-trusted", "The token's signer is not the authority the relying party trusts", anchored(rfc), plain,
        "the time stamp signer is not a trusted time-stamping authority", tsa_certs=[tsa["ec"]])
    late = log.tree_head(7, iat=t0 + 7200)
    late_token = mp.stamp(vtr.unb64u(late.split(".")[2]), "rsa")
    gen_time = vtr.verify_timestamp(late_token, vtr.unb64u(late.split(".")[2]), vtr.load_certificates((mp.TSA / mp.CERTS["rsa"]).read_bytes()))
    vec(invalid, "anchor-rfc3161-head-later-than-the-token", "The head's iat is later than the token's time by more than the clock skew",
        anchored({"method": "rfc3161", "token": late_token}, head=late), plain,
        f"the tree head iat {t0 + 7200} is later than the anchor time {gen_time}", tsa_certs=[tsa["rsa"]])
    vec(invalid, "anchor-method-unknown", "An anchor with another method", anchored({"method": "opentimestamps", "token": "AAAA"}), plain, "the anchor method must be rfc3161 or scitt")
    vec(invalid, "anchor-member-unknown", "An RFC 3161 anchor with a member it may not carry", anchored(dict(rfc, extra=1)), plain,
        "an anchor with method rfc3161 must carry exactly method and token", tsa_certs=[tsa["rsa"]])
    vec(invalid, "anchors-empty", "An empty anchors array", anchored(), plain, "anchors must be a non-empty array")
    other_statement = vtr.sign_scitt_statement(log.tree_head(6, iat=head_iat), issuer)
    vec(invalid, "anchor-scitt-statement-for-another-head", "The transparent statement carries tree head 6 and the log member carries tree head 7",
        anchored({"method": "scitt", "statement": vtr.b64u(service.transparent(other_statement, 3 + 1))}), plain,
        "the SCITT statement does not carry this tree head", transparency_keys=keys)
    vec(invalid, "anchor-scitt-service-not-trusted", "The receipt comes from a service the relying party does not trust", anchored(scitt), plain,
        "no key in the key set has this kid", transparency_keys={"keys": [rogue_key.jwk()]})
    vec(invalid, "anchor-scitt-no-trusted-service", "The relying party gave no transparency service key", anchored(scitt), plain,
        "the verifier has no trusted transparency service key to check the SCITT anchor against")
    plain_receipt = service.receipt(index)
    other_receipt = service.receipt(index + 1)
    parts = vtr._cose_parts(statement)
    swap = lambda r: vtr.b64u(vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [parts[0], {vtr.COSE_RECEIPTS: [r]}, parts[3], parts[4]])))  # noqa: E731
    vec(invalid, "anchor-scitt-receipt-for-another-entry", "A receipt for the next entry of the service, which proves another statement",
        anchored({"method": "scitt", "statement": swap(other_receipt)}), plain, "the receipt signature is invalid", transparency_keys=keys)
    vec(invalid, "anchor-scitt-receipt-signature-altered", "The last byte of the receipt's signature changed",
        anchored({"method": "scitt", "statement": swap(flip(plain_receipt))}), plain, "the receipt signature is invalid", transparency_keys=keys)
    vec(invalid, "anchor-scitt-receipt-payload-attached", "The receipt carries its root instead of detaching it",
        anchored({"method": "scitt", "statement": vtr.b64u(service.transparent(statement, index, detached=False))}), plain,
        "the receipt payload must be detached", transparency_keys=keys)
    vec(invalid, "anchor-scitt-receipt-unsupported-structure", "The receipt names a verifiable data structure other than RFC9162_SHA256",
        anchored({"method": "scitt", "statement": vtr.b64u(service.transparent(statement, index, vds=2))}), plain,
        "the receipt does not use the RFC9162_SHA256 verifiable data structure", transparency_keys=keys)
    vec(invalid, "anchor-scitt-statement-without-receipt", "A signed statement that no service registered", anchored({"method": "scitt", "statement": vtr.b64u(statement)}), plain,
        "the SCITT statement carries no receipt", transparency_keys=keys)
    vec(invalid, "anchor-scitt-statement-bad-signature", "The issuer's signature on the statement changed",
        anchored({"method": "scitt", "statement": vtr.b64u(service.transparent(vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [parts[0], {}, parts[3], flip(parts[4])])), index))}), plain,
        "bad signature", transparency_keys=keys)

    # ---------------------------------------------------------------- COSE
    cose_valid, cose_invalid = {}, {}
    for f in sorted((ROOT / "vtr/vectors/valid").glob("*.json")):
        v = json.loads(f.read_text())
        if not isinstance(v["receipt"], str):
            continue
        header = json.loads(vtr.unb64u(v["receipt"].split(".")[0]))
        payload = vtr.unb64u(v["receipt"].split(".")[1])
        claims_ = json.loads(payload)
        key = issuer if header["alg"] == "ES256" else ed
        cose = vtr.cose_sign1(payload, key, {vtr.COSE_CTYPE: vtr.RECEIPT_CTYPE, vtr.COSE_CWT: {vtr.CWT_ISS: claims_["iss"], vtr.CWT_SUB: claims_["sub"]}})
        cose_valid[f.stem] = dict(description=f"COSE_Sign1 form of the claims in vtr/vectors/valid/{f.name}", input=vtr.b64u(cose), jwks=mp.load(v["jwks"]),
                                  profile=v["profile"], evidence=v["evidence"], allow_eddsa=v["allow_eddsa"], options={}, expect="valid")
    base_claims = claims(1)
    payload = vtr.canonical(base_claims).encode()
    cwt = {vtr.CWT_ISS: ISS, vtr.CWT_SUB: base_claims["sub"]}
    hdr = {vtr.COSE_CTYPE: vtr.RECEIPT_CTYPE, vtr.COSE_CWT: cwt}
    good_cose = vtr.sign_cose(base_claims, issuer)
    kidb = vtr.unb64u(issuer.jwk()["kid"])

    def cvec(name, description, data, expect, jwks=plain, allow_eddsa=False):
        cose_invalid[name] = dict(description=description, input=data if isinstance(data, str) else vtr.b64u(data), jwks=jwks, **dict(base, allow_eddsa=allow_eddsa),
                                  options={}, expect=expect)

    def custom(prot_map, payload_=payload, unprot=None, key=issuer, alg=None, sign_alg=None):
        pb = vtr.cbor_encode(prot_map)
        sig = key.sign(vtr._sig_structure(pb, payload_ if payload_ is not None else b""))
        return vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [pb, unprot or {}, payload_, sig]))

    std = {vtr.COSE_ALG: -9, vtr.COSE_CTYPE: vtr.RECEIPT_CTYPE, vtr.COSE_KID: kidb, vtr.COSE_CWT: cwt}
    cvec("bad-signature", "The last byte of the signature changed", flip(good_cose), "bad signature")
    cvec("payload-altered-after-signing", "The payload carries a different standing than the one signed", good_cose.replace(b'"coverage":1', b'"coverage":0'), "bad signature")
    cvec("alg-es256-deprecated", "The deprecated COSE identifier ES256, -7, which RFC 9864 replaces with ESP256", custom({**std, **{vtr.COSE_ALG: -7}}), "alg -7 is not allowed")
    cvec("alg-eddsa-deprecated", "The deprecated COSE identifier EdDSA, -8", custom({**std, **{vtr.COSE_ALG: -8}}), "alg -8 is not allowed")
    cvec("ed25519-not-allowed", "An Ed25519 signature to a verifier that did not allow Ed25519",
         custom({**std, **{vtr.COSE_ALG: -19, vtr.COSE_KID: vtr.unb64u(ed.jwk()["kid"])}}, key=ed), "Ed25519 receipts are refused unless the verifier allows Ed25519",
         jwks={"keys": [ed.jwk()]})
    cvec("alg-does-not-match-the-key", "alg says Ed25519 and the key is P-256", custom({**std, **{vtr.COSE_ALG: -19}}), "alg does not match the key type", allow_eddsa=True)
    cvec("payload-not-canonical", "The payload is the same claims with extra spaces", custom(std, json.dumps(base_claims, sort_keys=True).encode()),
         "header or payload is not in RFC 8785 canonical form")
    cvec("cwt-sub-differs", "The CWT claims name another sub", custom({**std, vtr.COSE_CWT: {vtr.CWT_ISS: ISS, vtr.CWT_SUB: "urn:example:cell:99"}}),
         "the CWT claims do not equal the receipt's iss and sub")
    cvec("cwt-claim-not-text", "The CWT sub is an integer", custom({**std, vtr.COSE_CWT: {vtr.CWT_ISS: ISS, vtr.CWT_SUB: 5}}), "the CWT claims must carry exactly iss and sub as text")
    cvec("protected-header-extra-member", "The protected header carries typ, label 16", custom({**std, **{16: "application/vtr+cose"}}),
         "the protected header must carry exactly alg, content type, kid and CWT claims")
    cvec("protected-header-missing-kid", "The protected header has no kid", custom({k: v for k, v in std.items() if k != vtr.COSE_KID}),
         "the protected header must carry exactly alg, content type, kid and CWT claims")
    cvec("content-type-differs", "The content type is application/cwt", custom({**std, **{vtr.COSE_CTYPE: "application/cwt"}}), "the content type must be application/json")
    cvec("unprotected-header-not-empty", "The unprotected header carries a receipts array", custom(std, unprot={vtr.COSE_RECEIPTS: []}), "the unprotected header must be empty")
    cvec("payload-detached", "The payload is null", custom(std, None), "the payload must not be detached")
    cvec("kid-not-in-the-key-set", "No key in the key set has the kid", good_cose, "no key in the key set has this kid", jwks={"keys": [ed.jwk()]})
    cvec("kid-not-a-byte-string", "The kid is text", custom({**std, **{vtr.COSE_KID: issuer.jwk()["kid"]}}), "kid must be a byte string")
    cvec("claims-with-an-unknown-member", "Claims signed with a member the format does not define",
         custom(std, vtr.canonical(dict(base_claims, extra=1)).encode()), "unknown claim extra")
    cvec("claims-with-a-missing-member", "Claims signed without trp_ref",
         custom(std, vtr.canonical({k: v for k, v in base_claims.items() if k != "trp_ref"}).encode()), "missing required claim trp_ref")
    cvec("cbor-integer-not-shortest", "Label 1 is written with a one-byte head, which RFC 8949 section 4.2.1 forbids",
         vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [bytes.fromhex("a1180126"), {}, payload, b"\0" * 64])), "the CBOR is not in deterministic form")
    cvec("cbor-map-keys-unsorted", "The protected header lists label 3 before label 1",
         vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [bytes.fromhex("a203600128"), {}, payload, b"\0" * 64])), "the CBOR is not in deterministic form")
    cvec("cbor-trailing-bytes", "Extra bytes after the message", good_cose + b"\x00", "the CBOR is malformed")
    cvec("cbor-truncated", "The message ends inside the signature", good_cose[:-5], "the CBOR is malformed")
    cvec("cbor-not-a-tagged-array", "The array is not tagged 18", vtr.cbor_encode([b"", {}, payload, b""]), "not a COSE_Sign1 message")
    cvec("cbor-wrong-array-length", "The tagged array has three items", vtr.cbor_encode(vtr.Tag(vtr.COSE_TAG, [b"", {}, payload])), "not a COSE_Sign1 message")
    cvec("text-has-padding", "base64url text with padding", vtr.b64u(good_cose) + "=", "not a compact JWS or a COSE_Sign1 message (base64url text must not carry padding)")
    cvec("text-not-cose", "base64url text of three zero bytes", "AAAA", "the CBOR is malformed")

    for table, out_dir in ((valid, OUT_LOG / "valid"), (invalid, OUT_LOG / "invalid"), (cose_valid, OUT_COSE / "valid"), (cose_invalid, OUT_COSE / "invalid")):
        out_dir.mkdir(parents=True, exist_ok=True)
        for old in out_dir.glob("*.json"):
            old.unlink()
        for name, v in table.items():
            (out_dir / f"{name}.json").write_text(json.dumps(v, indent=2) + "\n")
    print(f"wrote {len(valid)} valid and {len(invalid)} invalid log vectors, {len(cose_valid)} valid and {len(cose_invalid)} invalid COSE vectors")


def service_rogue_receipt(key, statement):
    """A receipt from a service the relying party does not trust, over a one-entry-plus-filler tree."""
    svc = TestTransparencyService(key)
    svc.register(b"filler")
    return svc.receipt(svc.register(statement))


if __name__ == "__main__":
    main()
