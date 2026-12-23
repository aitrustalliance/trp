#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Foreign receipts as TRP evidence (TRP Section 3.9), the Python reference.

A profile's evidence_sources name receipts and attestations in other formats that supply evidence fields. This module
checks each one for its signature and its issuer with the keys the relying party keeps, and only then
copies the values its field selectors reach into the evidence. A source that is absent or fails a check sets none of
its fields, so the profile's on_missing and the inconclusive rule of TRP Sections 3.3 and 3.4 govern. A value the
evidence provider wrote for a mapped field is removed, so a provider can never stand in for a refused source.

    python vtr/tools/evidence_sources.py PROFILE --keys ISSUERS --source LABEL=FILE ... [--evidence E] [--subject S] [--nonce N]
           [--now T] [--anchors A]

prints {"evidence": ..., "report": ..., "removed": [...]} in RFC 8785 canonical form. evidence_sources.js does the
same check for check, and tests/multi_party_check.py requires both to agree byte for byte.

Formats, each read on 2026-12-13.
  scitt-signed-statement  RFC 9943 Section 6 signed statement, a COSE_Sign1 of RFC 9052 Section 4.2 checked as
                          RFC 9052 Section 4.4 states, with COSE Receipts of RFC 9942 Section 5.2 when the source names a
                          transparency service
  in-toto-svr             in-toto Statement v1 with the Simple Verification Result predicate v0.2 in a DSSE v1.0.2
                          envelope
  vaara-receipt           decision receipt of draft-sirkkavaara-vaara-receipt-15, Sections 3 to 4
  acta-receipt            envelope shape of draft-farley-acta-signed-receipts-04, Sections 2 and 5
  model-signing           OpenSSF Model Signing bundle (model-signing 1.1.1, predicate https://model_signing/signature/v1.0), a
                          Sigstore bundle of media type application/vnd.dev.sigstore.bundle.v0.3+json that carries a DSSE
                          envelope signed with a public key. Certificate based and keyless bundles are refused.
  model-inspection        a signed inspection result for a model, predicate https://aitrustalliance.com/predicates/model-inspection/v1 in a
                          DSSE envelope (Section 17.9 of the specification), whose fields are experimental (Section 17.10)
  lineage-record          signed model lineage records, predicate https://aitrustalliance.com/predicates/lineage/v1 in a DSSE
                          envelope, chained from a declared root model digest to the loaded weights digest (Section 17.2 of the specification)
  gaip-act-receipt        act entry of draft-gaip-act-receipt-00, Sections 3 and 5, with its hash chain records up to a
                          chain head the relying party knows from the service's daily anchors
  halt-state              halt feed, liveness token and quiescence certificates of Section 17.5 of the specification, read as the halt
                          state of the profile's halt declaration (vtr/tools/sources/halt.py)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import math
import re
import sys
import time
from pathlib import Path
from typing import Any

if (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
    from . import vtr
    from .sources import lineage as _lineage
    from .sources import selfmod as _selfmod
    from .sources import action_log as _action_log
    from .sources import proliferation
    from .sources import halt as halt_source
    from .sources import attested_compute as _ac
    from .sources import model_inspection as _mi
else:  # run from the source tree
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import vtr  # noqa: E402
    from sources import lineage as _lineage  # noqa: E402
    from sources import selfmod as _selfmod  # noqa: E402
    from sources import action_log as _action_log  # noqa: E402
    from sources import proliferation  # noqa: E402
    from sources import halt as halt_source  # noqa: E402
    from sources import attested_compute as _ac  # noqa: E402
    from sources import model_inspection as _mi  # noqa: E402

trp = vtr.trp
VTRError = vtr.VTRError

COSE_ALGS = {-7: "ES256", -9: "ES256", -8: "Ed25519", -19: "Ed25519"}  # RFC 9053 and RFC 9864 identifiers
SVR_TYPE = "https://in-toto.io/attestation/svr/v0.2"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_TYPES = ("application/vnd.in-toto+json", "application/vnd.in-toto.svr+json")
VAARA_DECISION = ("version", "alg", "backLink", "decisionDerived", "issuerAsserted")
VAARA_MEMBERS = set(VAARA_DECISION) | {"signature", "timestampAnchors"}
VAARA_ISSUER = ("iss", "sub", "iat", "nonce", "alg", "secretVersion")
ACTA_CARRIED_KEYS = ("public_key", "verification_key", "verification_jwk")
MODEL_SIGNING_TYPE = "https://model_signing/signature/v1.0"
BUNDLE_MEDIA = "application/vnd.dev.sigstore.bundle"
GAIP_SCHEMA = "gaip.act.v1"
GAIP_PURPOSE = "gaip.act.entry_sha256.v1"
GAIP_UNDIGESTED = ("receipt_id", "observation_id", "entry_sha256", "signature", "signature_status", "cosigner",
                   "handle_hash_retention", "content_retention", "erasure")  # draft-gaip-act-receipt-00 Section 5.1
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
HEX = re.compile(r"[0-9a-f]*")
B64 = re.compile(r"[A-Za-z0-9+/_-]*={0,2}")
INDEX = re.compile(r"0|[1-9][0-9]*")


class SourceError(ValueError):
    """A foreign object that fails a check. The message is the reason the report gives."""


# ---------------------------------------------------------------- CBOR (RFC 8949), the subset COSE needs

class Tag:
    def __init__(self, number: int, value: Any):
        self.number, self.value = number, value


def cbor_decode(data: bytes) -> Any:
    """Strict CBOR decoding with definite lengths, the shortest argument form, unique map keys of integer or text type
    and no floating point or undefined value. Raises SourceError."""
    value, end = _item(data, 0, 0)
    if end != len(data):
        raise SourceError("the CBOR item has trailing bytes")
    return value


def _arg(data: bytes, pos: int) -> tuple[int, int, int]:
    if pos >= len(data):
        raise SourceError("the CBOR item ends early")
    ib = data[pos]
    major, ai = ib >> 5, ib & 31
    if ai < 24:
        return major, ai, pos + 1
    if ai > 27:
        raise SourceError("indefinite lengths and reserved CBOR values are not accepted")
    if major == 7:
        raise SourceError("floating point CBOR values are not accepted")
    size = 1 << (ai - 24)
    if pos + 1 + size > len(data):
        raise SourceError("the CBOR item ends early")
    n = int.from_bytes(data[pos + 1:pos + 1 + size], "big")
    if n < (24 if size == 1 else 1 << (4 * size)):
        raise SourceError("a CBOR argument is not in its shortest form")
    return major, n, pos + 1 + size


def _item(data: bytes, pos: int, depth: int) -> tuple[Any, int]:
    if depth > 16:
        raise SourceError("the CBOR item nests too deeply")
    major, n, pos = _arg(data, pos)
    if major in (0, 1):
        if n >= trp.SAFE_INTEGER:
            raise SourceError("a CBOR integer is beyond 2^53")
        return (n if major == 0 else -1 - n), pos
    if major in (2, 3):
        if pos + n > len(data):
            raise SourceError("the CBOR item ends early")
        raw = data[pos:pos + n]
        if major == 2:
            return bytes(raw), pos + n
        try:
            return raw.decode("utf-8"), pos + n
        except UnicodeDecodeError:
            raise SourceError("a CBOR text string is not UTF-8") from None
    if major == 4:
        items = []
        for _ in range(n):
            v, pos = _item(data, pos, depth + 1)
            items.append(v)
        return items, pos
    if major == 5:
        out: dict = {}
        for _ in range(n):
            k, pos = _item(data, pos, depth + 1)
            if isinstance(k, bool) or not isinstance(k, (int, str)):
                raise SourceError("a CBOR map key is not an integer or a text string")
            if k in out:
                raise SourceError("a CBOR map repeats a key")
            out[k], pos = _item(data, pos, depth + 1)
        return out, pos
    if major == 6:
        v, pos = _item(data, pos, depth + 1)
        return Tag(n, v), pos
    if n == 20:
        return False, pos
    if n == 21:
        return True, pos
    if n == 22:
        return None, pos
    raise SourceError("an undefined or unassigned CBOR simple value is not accepted")


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise SourceError("a CBOR argument is too large")


def cbor_encode(v: Any) -> bytes:
    """CBOR in the preferred serialization of RFC 8949 Section 4.1, with map keys in the order given."""
    if v is None:
        return b"\xf6"
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        raw = v.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    if isinstance(v, dict):
        return _head(5, len(v)) + b"".join(cbor_encode(k) + cbor_encode(x) for k, x in v.items())
    if isinstance(v, Tag):
        return _head(6, v.number) + cbor_encode(v.value)
    raise SourceError(f"{type(v).__name__} has no CBOR form here")


# ---------------------------------------------------------------- keys and signatures

def _keys_for(jwks: Any, accepted: list[str], kid: str | None = None) -> list[dict]:
    """The keys of a key set whose RFC 7638 thumbprint the source lists, or the one key whose kid is given."""
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise SourceError("no key set is known for this issuer")
    keys = [k for k in jwks["keys"] if isinstance(k, dict) and k.get("kty") in ("EC", "OKP")]
    if kid is not None:
        keys = [k for k in keys if k.get("kid") == kid]
        if not keys:
            raise SourceError("no key in the key set has this kid")
    out = []
    bad = False
    for k in keys:
        try:
            if vtr.thumbprint(k) in accepted:
                out.append(k)
        except KeyError:
            continue
        except VTRError:
            bad = True
    if not out:
        raise SourceError(vtr.NOT_CANONICAL if bad else "the signing key is not listed for this source")
    return out


def _check_sig(jwk: dict, alg: str, data: bytes, sig: bytes, der_allowed: bool = False) -> bool:
    try:
        key = vtr.Key.from_jwk(jwk)
        vtr.check_jwk(jwk, key.alg)
    except (VTRError, ValueError, KeyError):
        return False
    if key.alg != alg:
        return False
    if alg == "ES256" and len(sig) != 64:
        if not der_allowed:
            return False
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        try:
            key.public.verify(sig, data, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False
    return key.check(data, sig)


def _hex(text: Any) -> bytes:
    if not isinstance(text, str) or not HEX.fullmatch(text) or len(text) % 2:
        raise SourceError("the signature is not lowercase hexadecimal")
    return bytes.fromhex(text)


def _b64(text: Any) -> bytes:
    """Standard or URL-safe base64, with or without padding, as DSSE v1.0.2 requires a verifier to accept."""
    if not isinstance(text, str) or not B64.fullmatch(text) or len(text.rstrip("=")) % 4 == 1:
        raise SourceError("a DSSE value is not base64")
    body = text.rstrip("=").replace("-", "+").replace("_", "/")
    return base64.b64decode(body + "=" * (-len(body) % 4))


def _b64_strict(text: Any) -> bytes:
    """One of the two canonical forms: unpadded base64url, or standard base64 with exact padding. A value that mixes the two
    alphabets, carries wrong or extra padding or sets bits past the end of the data is refused. The new source types read DSSE
    values with this function."""
    if not isinstance(text, str):
        raise SourceError("a DSSE value is not canonical base64")
    if re.fullmatch(r"[A-Za-z0-9_-]*", text) and len(text) % 4 != 1:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") == text:
            return raw
    elif re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", text) and len(text) % 4 == 0:
        raw = base64.b64decode(text)
        if base64.b64encode(raw).decode("ascii") == text:
            return raw
    raise SourceError("a DSSE value is not canonical base64")


def _seconds(text: Any) -> int | None:
    """Whole seconds since the epoch of an RFC 3339 date-time, or None."""
    t = trp._instant(text)
    return None if t is None else t[0]


def _fresh(seconds: int | None, entry: dict, now: int) -> None:
    if "max_age" not in entry:
        return
    if seconds is None:
        raise SourceError("the object states no time, and the source sets max_age")
    if seconds > now + vtr.FUTURE_SKEW:
        raise SourceError("the object is dated after the verification time")
    if now - seconds > entry["max_age"]:
        raise SourceError(f"the object is {now - seconds} seconds old, over the limit of {entry['max_age']}")


def _obj(v: Any, what: str) -> dict:
    if not isinstance(v, dict):
        raise SourceError(f"{what} must be a JSON object")
    return v


# ---------------------------------------------------------------- the four formats

def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    """RFC 9052 Section 4.4 ToBeSigned for a COSE_Sign1 with no external data."""
    return cbor_encode(["Signature1", protected, b"", payload])


def _cose_sign1(value: Any, what: str) -> tuple[bytes, dict, dict, bytes | None, bytes]:
    if not isinstance(value, Tag) or value.number != 18:
        raise SourceError(f"the {what} is not a COSE_Sign1 tagged 18")
    parts = value.value
    if not isinstance(parts, list) or len(parts) != 4 or not isinstance(parts[0], bytes) \
            or not isinstance(parts[1], dict) or not (parts[2] is None or isinstance(parts[2], bytes)) \
            or not isinstance(parts[3], bytes):
        raise SourceError(f"the {what} is not a COSE_Sign1")
    protected = cbor_decode(parts[0]) if parts[0] else {}
    if not isinstance(protected, dict):
        raise SourceError(f"the {what} protected header is not a map")
    return parts[0], protected, parts[1], parts[2], parts[3]


def _cose_key(protected: dict, jwks: Any, accepted: list[str], what: str) -> tuple[str, list[dict]]:
    alg = COSE_ALGS.get(protected.get(1)) if isinstance(protected.get(1), int) else None
    if alg is None:
        raise SourceError(f"the {what} alg is not ES256, ESP256, EdDSA or Ed25519")
    kid = protected.get(4)
    if not isinstance(kid, bytes) or len(kid) != 32:
        raise SourceError(f"the {what} kid is not a 32-byte RFC 7638 thumbprint")
    kid_text = vtr.b64u(kid)
    keys = _keys_for(jwks, accepted, kid_text)
    if any(vtr.thumbprint(k) != kid_text for k in keys):
        raise SourceError("kid is not the RFC 7638 thumbprint of its key")
    return alg, keys


def _cwt(protected: dict, what: str) -> dict:
    claims = protected.get(15)
    if not isinstance(claims, dict) or not isinstance(claims.get(1), str) or not isinstance(claims.get(2), str):
        raise SourceError(f"the {what} CWT Claims lack iss and sub, which RFC 9943 Section 6 requires")
    return claims


def scitt_signed_statement(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
    if not isinstance(data, (bytes, bytearray)):
        raise SourceError("a SCITT signed statement is CBOR bytes")
    data = bytes(data)
    raw_protected, protected, unprotected, payload, signature = _cose_sign1(cbor_decode(data), "signed statement")
    claims = _cwt(protected, "signed statement")
    if claims[1] != entry["issuer"]:
        raise SourceError("the object names another issuer")
    alg, keys = _cose_key(protected, issuer_keys.get(entry["issuer"]), entry["keys"], "signed statement")
    if payload is None:
        raise SourceError("the payload is detached, so no field can be read")
    if not any(_check_sig(k, alg, _sig_structure(raw_protected, payload), signature) for k in keys):
        raise SourceError("bad signature")
    ctype = protected.get(3)
    if not isinstance(ctype, str) or not (ctype == "application/json" or ctype.endswith("+json")):
        raise SourceError("the content type is not JSON")
    if "transparency" in entry:
        _scitt_receipts(raw_protected, payload, signature, unprotected, entry["transparency"], issuer_keys)
    iat = claims.get(6)
    _fresh(iat if isinstance(iat, int) and not isinstance(iat, bool) else None, entry, now)
    if subject is not None and claims[2] != subject:
        raise SourceError("the object is about another subject")
    try:
        view = trp.parse_json_bounded(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise SourceError("the payload is not strict JSON") from None
    return view, vtr.b64u(hashlib.sha256(data).digest())


def _scitt_receipts(raw_protected: bytes, payload: bytes, signature: bytes, unprotected: dict, ts: dict,
                    issuer_keys: dict) -> None:
    """At least one COSE Receipt of RFC 9942 Section 5.2.1 from the named transparency service must verify.

    The entry is the signed statement with an empty unprotected header, in the preferred serialization. RFC 9943 and
    RFC 9942 leave the entry to each transparency service, so this construction is this module's choice.
    """
    receipts = unprotected.get(394)
    if not isinstance(receipts, list) or not receipts:
        raise SourceError("the statement carries no COSE Receipt, and the source names a transparency service")
    entry_bytes = cbor_encode(Tag(18, [raw_protected, {}, payload, signature]))
    leaf = vtr._leaf(entry_bytes)
    first = None
    for raw in receipts:
        try:
            if not isinstance(raw, bytes):
                raise SourceError("a COSE Receipt is not a byte string")
            rp_raw, rp, ru, rpayload, rsig = _cose_sign1(cbor_decode(raw), "COSE Receipt")
            if rp.get(395) != 1:
                raise SourceError("the COSE Receipt does not name RFC9162_SHA256")
            if _cwt(rp, "COSE Receipt")[1] != ts["issuer"]:
                raise SourceError("the COSE Receipt names another transparency service")
            alg, keys = _cose_key(rp, issuer_keys.get(ts["issuer"]), ts["keys"], "COSE Receipt")
            proofs = ru.get(396)
            inclusion = proofs.get(-1) if isinstance(proofs, dict) else None
            if not isinstance(inclusion, list) or not inclusion:
                raise SourceError("the COSE Receipt carries no inclusion proof")
            ok = False
            for proof_raw in inclusion:
                proof = cbor_decode(proof_raw) if isinstance(proof_raw, bytes) else None
                if not (isinstance(proof, list) and len(proof) == 3 and isinstance(proof[2], list)
                        and all(isinstance(h, bytes) for h in proof[2])):
                    raise SourceError("an inclusion proof is malformed")
                root = vtr._root_from_path(proof[1], proof[0], leaf, proof[2])
                if root is None or (rpayload is not None and rpayload != root):
                    continue
                if any(_check_sig(k, alg, _sig_structure(rp_raw, root), rsig) for k in keys):
                    ok = True
                    break
            if not ok:
                raise SourceError("no inclusion proof in the COSE Receipt verifies")
            return
        except SourceError as err:
            first = first or str(err)
    raise SourceError(first)


def in_toto_svr(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
    env = _obj(data, "a DSSE envelope")
    if not isinstance(env.get("payload"), str) or not isinstance(env.get("payloadType"), str) \
            or not isinstance(env.get("signatures"), list) or not env["signatures"]:
        raise SourceError("a DSSE envelope needs payload, payloadType and signatures")
    if env["payloadType"] not in DSSE_TYPES:
        raise SourceError("the payloadType is not an in-toto JSON statement")
    body = _b64(env["payload"])
    ptype = env["payloadType"].encode("utf-8")
    pae = b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype + b" " + str(len(body)).encode() + b" " + body
    keys = _keys_for(issuer_keys.get(entry["issuer"]), entry["keys"])
    sigs = []
    for s in env["signatures"]:
        if not isinstance(s, dict):
            raise SourceError("a DSSE signature must be a JSON object")
        sigs.append(_b64(s.get("sig")))
    if not any(_check_sig(k, a, pae, sig, der_allowed=True) for sig in sigs for k in keys
               for a in ("ES256", "Ed25519")):
        raise SourceError("bad signature")
    try:
        st = trp.parse_json_bounded(body.decode("utf-8"))  # the bytes that were verified, never a second parse of the envelope
    except (ValueError, UnicodeDecodeError):
        raise SourceError("the statement is not strict JSON") from None
    st = _obj(st, "the statement")
    if st.get("_type") != STATEMENT_TYPE or st.get("predicateType") != SVR_TYPE:
        raise SourceError("the statement is not an in-toto Statement v1 with the SVR v0.2 predicate")
    subjects = st.get("subject")
    if not isinstance(subjects, list) or not subjects or not all(isinstance(x, dict) and isinstance(x.get("digest"), dict)
                                                                 for x in subjects):
        raise SourceError("every statement subject needs a digest")
    pred = _obj(st.get("predicate"), "the predicate")
    verifier = _obj(pred.get("verifier"), "predicate.verifier")
    if not isinstance(verifier.get("id"), str) or not isinstance(verifier.get("policies"), list) \
            or not isinstance(pred.get("properties"), list) or not all(isinstance(p, str) for p in pred["properties"]):
        raise SourceError("the predicate needs verifier.id, verifier.policies and properties")
    if verifier["id"] != entry["issuer"]:
        raise SourceError("the object names another issuer")
    created = _seconds(pred.get("timeCreated"))
    if created is None:
        raise SourceError("timeCreated is not an RFC 3339 date-time")
    _fresh(created, entry, now)
    if subject is not None and not any(subject in (x.get("name"), x.get("uri")) for x in subjects):
        raise SourceError("the object is about another subject")
    return st, vtr.digest(env)


def model_signing(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
    """An OpenSSF Model Signing bundle signed with a public key. The signed content names no issuer and no time, so
    the entry's pinned key thumbprints identify the signer and max_age refuses the object."""
    bundle = _obj(data, "a Sigstore bundle")
    media = bundle.get("mediaType")
    if not isinstance(media, str) or not media.startswith(BUNDLE_MEDIA):
        raise SourceError("the object is not a Sigstore bundle")
    material = _obj(bundle.get("verificationMaterial"), "verificationMaterial")
    if "certificate" in material or "x509CertificateChain" in material:
        raise SourceError("certificate and keyless bundles need identity and trust root checks this importer does not make")
    if "publicKey" not in material:
        raise SourceError("the bundle names no public key")
    env = _obj(bundle.get("dsseEnvelope"), "the DSSE envelope")
    if not isinstance(env.get("payload"), str) or not isinstance(env.get("signatures"), list) or not env["signatures"]:
        raise SourceError("a DSSE envelope needs payload, payloadType and signatures")
    if env.get("payloadType") != "application/vnd.in-toto+json":
        raise SourceError("the payloadType is not an in-toto JSON statement")
    body = _b64(env["payload"])
    ptype = env["payloadType"].encode("utf-8")
    pae = b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype + b" " + str(len(body)).encode() + b" " + body
    keys = _keys_for(issuer_keys.get(entry["issuer"]), entry["keys"])
    sigs = []
    for s in env["signatures"]:
        if not isinstance(s, dict):
            raise SourceError("a DSSE signature must be a JSON object")
        sigs.append(_b64(s.get("sig")))
    if not any(_check_sig(k, a, pae, sig, der_allowed=True) for sig in sigs for k in keys for a in ("ES256", "Ed25519")):
        raise SourceError("bad signature")
    try:
        st = trp.parse_json_bounded(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise SourceError("the statement is not strict JSON") from None
    st = _obj(st, "the statement")
    if st.get("_type") != STATEMENT_TYPE or st.get("predicateType") != MODEL_SIGNING_TYPE:
        raise SourceError("the statement is not an in-toto Statement v1 with the model signing v1.0 predicate")
    subjects = st.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], dict) \
            or not isinstance(subjects[0].get("name"), str) or not isinstance(subjects[0].get("digest"), dict) \
            or set(subjects[0]["digest"]) != {"sha256"} or not _sha256_text(subjects[0]["digest"]["sha256"]):
        raise SourceError("the statement needs one subject with a name and a sha256 digest")
    pred = _obj(st.get("predicate"), "the predicate")
    resources = pred.get("resources")
    if not isinstance(resources, list) or not resources or not isinstance(pred.get("serialization"), dict):
        raise SourceError("the predicate needs resources and serialization")
    names, root = set(), hashlib.sha256()
    for r in resources:
        if not isinstance(r, dict) or not isinstance(r.get("name"), str) or r["name"] in names or r.get("algorithm") != "sha256" \
                or not _sha256_text(r.get("digest")):
            raise SourceError("a resource needs a unique name, the algorithm sha256 and a sha256 digest")
        names.add(r["name"])
        root.update(bytes.fromhex(r["digest"]))
    if root.hexdigest() != subjects[0]["digest"]["sha256"]:
        raise SourceError("the subject digest does not match the resource digests")
    _fresh(None, entry, now)
    if subject is not None and subject not in (subjects[0]["name"], "sha256:" + subjects[0]["digest"]["sha256"]):
        raise SourceError("the object is about another subject")
    return st, vtr.digest(env)


def _sha256_text(v: Any) -> bool:
    return isinstance(v, str) and SHA256_HEX.fullmatch(v) is not None


def vaara_receipt(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
    r = _obj(data, "a Vaara receipt")
    if "outcomeDerived" in r or "receiptAsserted" in r:
        raise SourceError("only Vaara decision receipts are accepted")
    if set(r) - VAARA_MEMBERS or not set(VAARA_DECISION) | {"signature"} <= set(r):
        raise SourceError("the receipt carries a member Vaara does not define or lacks a required one")
    if r["version"] != 1 or isinstance(r["version"], bool):
        raise SourceError("version must be 1")
    if r["alg"] == "HS256":
        raise SourceError("an HS256 receipt is verifiable only with the shared secret")
    if r["alg"] != "ES256":
        raise SourceError(f"alg {r['alg']} is not supported here")
    ia = _obj(r["issuerAsserted"], "issuerAsserted")
    if not all(isinstance(ia.get(k), str) and ia[k] for k in VAARA_ISSUER):
        raise SourceError("issuerAsserted needs iss, sub, iat, nonce, alg and secretVersion")
    if ia["alg"] != r["alg"]:
        raise SourceError("the envelope alg and the issuer block alg differ")
    if ia["iss"] != entry["issuer"]:
        raise SourceError("the object names another issuer")
    keys = _keys_for(issuer_keys.get(entry["issuer"]), entry["keys"], ia["secretVersion"])
    signed = {k: r[k] for k in VAARA_DECISION}
    try:
        data_bytes = vtr.canonical(signed).encode("utf-8")
    except VTRError as err:
        raise SourceError(str(err)) from None
    if not any(_check_sig(k, "ES256", data_bytes, _hex(r["signature"])) for k in keys):
        raise SourceError("bad signature")
    dd = _obj(r["decisionDerived"], "decisionDerived")
    if dd.get("decision") not in ("allow", "block", "escalate") or not isinstance(dd.get("decidedAt"), str):
        raise SourceError("decisionDerived needs a decision of allow, block or escalate and decidedAt")
    _fresh(_seconds(ia["iat"]), entry, now)
    if subject is not None and ia["sub"] != subject:
        raise SourceError("the object is about another subject")
    return signed, vtr.digest(r)


def acta_receipt(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
    r = _obj(data, "an Acta receipt")
    if isinstance(r.get("signature"), str):
        raise SourceError("only the Acta envelope shape is accepted")
    if set(r) != {"payload", "signature"}:
        raise SourceError("an Acta envelope carries exactly payload and signature")
    payload, sig = _obj(r["payload"], "payload"), _obj(r["signature"], "signature")
    if set(sig) != {"alg", "kid", "sig"} or not all(isinstance(sig[k], str) for k in sig):
        raise SourceError("the signature object needs alg, kid and sig")
    if "signature" in payload:
        raise SourceError("the payload carries a signature member")
    if any(k in payload for k in ACTA_CARRIED_KEYS):
        raise SourceError("the payload carries a key, which a verifier never uses")
    alg = {"EdDSA": "Ed25519", "ES256": "ES256"}.get(sig["alg"])
    if alg is None:
        raise SourceError(f"alg {sig['alg']} is not supported here")
    if not isinstance(payload.get("type"), str) or not isinstance(payload.get("issued_at"), str):
        raise SourceError("the payload needs type and issued_at")
    if payload.get("issuer_id") != sig["kid"]:
        raise SourceError("issuer_id differs from signature.kid")
    if sig["kid"] != entry["issuer"]:
        raise SourceError("the object names another issuer")
    keys = _keys_for(issuer_keys.get(entry["issuer"]), entry["keys"], sig["kid"])
    try:
        data_bytes = vtr.canonical(payload).encode("utf-8")
    except VTRError as err:
        raise SourceError(str(err)) from None
    issued = trp._instant(payload["issued_at"])
    if issued is None:
        raise SourceError("issued_at is not an RFC 3339 date-time")
    good = [k for k in keys if _check_sig(k, alg, data_bytes, _hex(sig["sig"]))]
    if not good:
        raise SourceError("bad signature")
    for k in good:  # draft-farley-acta-signed-receipts-04 Section 5.6
        start, end = (trp._instant(k[m]) if m in k else None for m in ("valid_from", "valid_until"))
        if any(m in k and t is None for m, t in (("valid_from", start), ("valid_until", end))):
            raise SourceError("the key's validity window cannot be applied")
        if (start is not None and trp._compare_instants(issued, start) < 0) or \
                (end is not None and trp._compare_instants(issued, end) >= 0):
            raise SourceError("the receipt was issued outside its key's validity window")
    _fresh(issued[0], entry, now)
    if subject is not None and payload.get("agent_id") != subject:
        raise SourceError("the object is about another subject")
    return payload, vtr.digest(r)


def _sha256_hex(value: Any) -> str:
    """SHA-256 in lower-case hexadecimal over the RFC 8785 form of a JSON value.

    draft-gaip-act-receipt-00 Section 5.1 hashes JSON with sorted keys, no spaces and UTF-8. For keys in the ASCII
    range and integer numbers, which covers every field its Section 3 defines, that is the RFC 8785 form.
    """
    try:
        return hashlib.sha256(vtr.canonical(value).encode("utf-8")).hexdigest()
    except VTRError as err:
        raise SourceError(str(err)) from None


def gaip_act_receipt(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None, anchors: dict):
    bundle = _obj(data, "an act receipt bundle")
    if set(bundle) != {"entry", "chain"}:
        raise SourceError("an act receipt bundle carries exactly entry and chain")
    act = _obj(bundle["entry"], "entry")
    if act.get("schema_version") != GAIP_SCHEMA:
        raise SourceError(f"schema_version must be {GAIP_SCHEMA}")
    body = {k: v for k, v in act.items() if k not in GAIP_UNDIGESTED}
    if act.get("brand") != entry["issuer"]:
        raise SourceError("the object names another issuer")
    digest_hex = _sha256_hex(body)
    if act.get("entry_sha256") != digest_hex:
        raise SourceError("entry_sha256 does not match the entry")
    sig = _obj(act.get("signature"), "signature")
    message = f"{GAIP_PURPOSE}:{digest_hex}"
    if sig.get("alg") != "Ed25519" or sig.get("purpose") != GAIP_PURPOSE or sig.get("signed_message") != message \
            or not isinstance(sig.get("kid"), str):
        raise SourceError("the signature object must name Ed25519, the entry purpose, its kid and the signed message")
    keys = _keys_for(issuer_keys.get(entry["issuer"]), entry["keys"], sig["kid"])
    allowed = entry.get("key_status", ["active"])
    keys = [k for k in keys if k.get("status") in allowed]
    if not keys:
        raise SourceError("the key's status is not one the source accepts")
    try:
        raw_sig = vtr.unb64u(sig.get("sig"))
    except VTRError:
        raise SourceError("the signature is not base64url") from None
    good = []
    for k in keys:
        try:
            raw_key = vtr.unb64u(k["x"])
        except (VTRError, KeyError):
            continue
        if hashlib.sha256(raw_key).hexdigest()[:16] == sig["kid"] and _check_sig(k, "Ed25519", message.encode("ascii"), raw_sig):
            good.append(k)
    if not good:
        raise SourceError("bad signature")
    chain = bundle["chain"]
    if not isinstance(chain, list) or not chain:
        raise SourceError("the bundle carries no hash chain record")
    previous = None
    for i, record in enumerate(chain):
        record = _obj(record, "a chain record")
        if not {"previous_record_sha256", "observation"} <= set(record) or set(record) - {"previous_record_sha256", "observation", "record_sha256"}:
            raise SourceError("a chain record carries previous_record_sha256 and observation")
        if i == 0:
            obs = _obj(record["observation"], "the first record's observation")
            if _sha256_hex({k: v for k, v in obs.items() if k not in GAIP_UNDIGESTED}) != digest_hex:
                raise SourceError("the first chain record does not record this entry")
        elif record["previous_record_sha256"] != previous:
            raise SourceError("the chain records do not link")
        previous = _sha256_hex({"previous_record_sha256": record["previous_record_sha256"], "observation": record["observation"]})
        if "record_sha256" in record and record["record_sha256"] != previous:
            raise SourceError("record_sha256 does not match its record")
    heads = anchors.get(entry["issuer"]) if isinstance(anchors, dict) else None
    if not isinstance(heads, list) or not heads:
        raise SourceError("no anchored chain head is known for this issuer")
    if previous not in heads:
        raise SourceError("the chain does not reach an anchored chain head")
    _fresh(_seconds(act.get("recorded_at_utc")), entry, now)
    if subject is not None and act.get("subject_sha256") != hashlib.sha256(subject.encode("utf-8")).hexdigest():
        raise SourceError("the object is about another subject")
    return body, vtr.digest(bundle)


def lineage_record(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None, evidence: dict):
    """Section 17.2 of the specification. The module in sources/lineage.py reads the loaded weights digest from the evidence."""
    return _lineage.lineage_record(data, entry, issuer_keys, now, subject, evidence, sys.modules[__name__])


def model_inspection(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None, context: dict):
    """Section 17.9 of the specification. The module in sources/model_inspection.py reads the signed weights digests and the TEE levels from the context."""
    return _mi.model_inspection(data, entry, issuer_keys, now, subject, context, sys.modules[__name__])


FORMATS = {"lineage-record": lineage_record, "scitt-signed-statement": scitt_signed_statement, "in-toto-svr": in_toto_svr, "model-signing": model_signing,
           "vaara-receipt": vaara_receipt, "acta-receipt": acta_receipt, "gaip-act-receipt": gaip_act_receipt}
FORMATS.update(_selfmod.formats(sys.modules[__name__]))  # selfmod-chain and control-evaluation
FORMATS["model-inspection"] = model_inspection
FORMATS.update(_action_log.formats(sys.modules[__name__]))  # action-log


def spawn_graph(*args):  # the proliferation module, vtr/tools/sources/proliferation.py
    return proliferation.spawn_graph(sys.modules[__name__], *args)


def oauth_act_chain(*args):
    return proliferation.oauth_act_chain(sys.modules[__name__], *args)


FORMATS.update({"spawn-graph": spawn_graph, "oauth-act-chain": oauth_act_chain})  # proliferation


def halt_state(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None, profile: dict):
    return halt_source.halt_state(data, entry, issuer_keys, now, subject, profile, SourceError, _fresh)


FORMATS["halt-state"] = halt_state
_ac.register(FORMATS, sys.modules[__name__])  # gpu-attestation and tee-attestation, Section 17.6 of the specification


# ---------------------------------------------------------------- selectors and the evidence

def _pointer(view: Any, pointer: str) -> tuple[bool, Any]:
    """RFC 6901 JSON Pointer evaluation. (False, None) when the pointer reaches nothing."""
    if pointer == "":
        return True, view
    cur = view
    for token in pointer[1:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and token in cur:
            cur = cur[token]
        elif isinstance(cur, list) and INDEX.fullmatch(token) and int(token) < len(cur):
            cur = cur[int(token)]
        else:
            return False, None
    return True, cur


def _scalar(v: Any) -> bool:
    if isinstance(v, (bool, str)):
        return True
    if isinstance(v, int):
        return abs(v) <= trp.SAFE_INTEGER
    return isinstance(v, float) and math.isfinite(v)


RESERVED_PREFIXES = ("model_inspection_", "lineage_derivation_", "lineage_chain_")
RESERVED_NAMES = frozenset(_ac.DERIVED) | {"loaded_weights_digest_signed", "lineage_parent_digest_match", "run_manifest_signed", _lineage.SIGNED_FIELD}


def reserved(name: str) -> bool:
    """Whether a source owns the evidence field, so that only a source sets it (Section 3.9). The verifier removes a provider's value."""
    return name in RESERVED_NAMES or name.startswith(RESERVED_PREFIXES)


def evidence_from_sources(profile: dict, objects: dict, issuer_keys: dict, evidence: dict | None = None,
                          now: int | None = None, subject: str | None = None, anchors: dict | None = None,
                          nonce: str | None = None) -> dict:
    """The evidence after every evidence source of the profile is checked, with a report for each source.

    objects maps a source label to its foreign object, CBOR bytes for scitt-signed-statement and a parsed JSON value
    for the other types. subject is what the evidence is about and nonce is the value the relying party issued for this
    evaluation, which gpu-attestation, tee-attestation and model-inspection read. issuer_keys maps each issuer to the key set the relying party keeps for it, and anchors maps an
    act log service to the chain head digests it knows from that service's daily anchors. Raises VTRError
    when the inputs other than the foreign objects are malformed.
    """
    profile = vtr.resolved(profile)
    sources = profile.get("evidence_sources") if isinstance(profile, dict) else None
    if not isinstance(sources, list):
        raise VTRError("the profile names no evidence_sources")
    if not isinstance(objects, dict) or not isinstance(issuer_keys, dict):
        raise VTRError("objects and issuer keys must be JSON objects")
    if evidence is not None and not isinstance(evidence, dict):
        raise VTRError("the evidence must be a JSON object")
    if anchors is not None and not isinstance(anchors, dict):
        raise VTRError("anchors must map each service to its anchored chain heads")
    now = int(time.time()) if now is None else now
    if not vtr._is_count(now):
        raise VTRError("now must be integer Unix seconds")
    unknown = sorted(set(objects) - {s["source"] for s in sources}, key=vtr._utf16)
    if unknown:
        raise VTRError(f"the profile names no evidence source {unknown[0]}")
    mapped = {name for s in sources for name in s["fields"]}
    gone = lambda k: k in mapped or reserved(k)  # noqa: E731 - Section 17.1.4 and Section 3.9 remove a provider's derived fields always
    out = {k: v for k, v in (evidence or {}).items() if not gone(k)}
    removed = sorted((k for k in (evidence or {}) if gone(k)), key=vtr._utf16)
    report, used = [], []
    derived = _ac.prepare(sources, objects, issuer_keys, now, nonce)
    signed_weights = []  # the weights digests that a model-signing source of this profile verifies, which a lineage chain may end at
    for e in sources:
        if e["type"] == "model-signing" and e["source"] in objects:
            try:
                signed_weights.append(model_signing(objects[e["source"]], e, issuer_keys, now, subject)[0]["subject"][0]["digest"]["sha256"])
            except Exception:  # noqa: BLE001 - a source that does not verify signs nothing, and its own pass reports why
                pass
    lineage_evidence = {**(evidence or {}), _lineage.SIGNED_FIELD: sorted(set(signed_weights))}  # replaces any value the provider sent
    inspection_context = _mi.prepare(sources, objects, issuer_keys, now, nonce, derived, signed_weights,
                                     FORMATS["tee-attestation"], _ac.role_conflict(sources, issuer_keys), (evidence or {}).get(_lineage.LOADED_FIELD))
    for entry in sources:
        names = sorted(entry["fields"], key=vtr._utf16)
        item = {"source": entry["source"], "type": entry["type"], "issuer": entry["issuer"], "status": "absent",
                "reason": "no object was supplied for this source", "digest": None, "fields": [], "unset": names}
        report.append(item)
        if entry["source"] not in objects:
            continue
        if entry["type"] in _ac.TYPES and _ac.role_conflict(sources, issuer_keys):
            item.update(status="refused", reason=_ac.ROLE_CONFLICT)
            continue
        try:
            fmt = FORMATS[entry["type"]]
            args = (objects[entry["source"]], entry, issuer_keys, now, nonce if entry["type"] in _ac.TYPES else subject)
            extra = {gaip_act_receipt: anchors or {}, lineage_record: lineage_evidence, halt_state: profile, model_inspection: inspection_context}
            view, d = fmt(*args, extra[fmt]) if fmt in extra else fmt(*args)
            view = _ac.attach(view, entry, derived)
        except SourceError as err:
            item.update(status="refused", reason=str(err))
            continue
        except Exception:  # noqa: BLE001 - any parser exception, such as ValueError or RecursionError, refuses the source with a reason
            item.update(status="refused", reason="the object is malformed")
            continue
        item.update(status="accepted", reason=None, digest=d)
        got, unset = [], []
        for name in names:
            selector = entry["fields"][name]
            if selector.startswith("property:"):
                props = view.get("predicate", {}).get("properties", [])
                found, value = (True, True) if selector[9:] in props else (False, None)
            else:
                found, value = _pointer(view, selector)
            if found and _scalar(value):
                out[name] = value
                got.append(name)
            else:
                unset.append(name)
        item.update(fields=got, unset=unset)
        used.append({"source": entry["source"], "type": entry["type"], "issuer": entry["issuer"], "digest": d})
    out.setdefault("assurance_level", derived["assurance_level"] if derived is not None else 1)  # Section 17.1.4, level 1 in every other case
    if used:
        out["x_evidence_sources"] = used
    return {"evidence": out, "report": report, "removed": removed}


def read_object(path: str | Path, kind: str) -> Any:
    """A foreign object from a file, bytes for scitt-signed-statement and strict JSON for the other types."""
    data = Path(path).read_bytes()
    if kind in ("scitt-signed-statement", *_ac.TYPES):
        return data
    return trp.parse_json_bounded(data.decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="evidence_sources.py")
    ap.add_argument("profile")
    ap.add_argument("--keys", required=True)
    ap.add_argument("--source", action="append", default=[], metavar="LABEL=FILE")
    ap.add_argument("--evidence")
    ap.add_argument("--subject")
    ap.add_argument("--nonce", help="the nonce the relying party issued for this evaluation, read by the attestation and inspection sources")
    ap.add_argument("--now", type=int)
    ap.add_argument("--anchors", help="JSON object mapping each act log service to its anchored chain head digests")
    ap.add_argument("--base-dir", dest="base_dirs", action="append", default=[], metavar="DIR")
    a = ap.parse_args(argv)
    try:
        profile = trp.load_resolved(a.profile, a.base_dirs)
        kinds = {s["source"]: s["type"] for s in profile.get("evidence_sources", [])}
        objects = {}
        for spec in a.source:
            label, sep, path = spec.partition("=")
            if not sep or label not in kinds:
                raise VTRError(f"--source {spec} names no evidence source of the profile")
            objects[label] = read_object(path, kinds[label])
        result = evidence_from_sources(profile, objects, trp.load_json(a.keys),
                                       trp.load_json(a.evidence) if a.evidence else None, a.now, a.subject,
                                       trp.load_json(a.anchors) if a.anchors else None, a.nonce)
    except (OSError, ValueError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    print(vtr.canonical(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
