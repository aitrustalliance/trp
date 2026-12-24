"""Verifiable Trust Receipt (VTR) v0.6, the reference library.

A VTR is a signed statement that one evaluation of an entity against a Trust
Requirements Profile (TRP) happened and what it found. This module builds the
claims from a profile and an evidence object with the reference evaluator,
signs them as a compact JSON Web Signature (JWS), verifies a receipt with or
without the profile and evidence, and signs batches of receipts once over an
RFC 9162 Merkle tree root. It also keeps an issuer log of every receipt under signed tree heads, with inclusion and
consistency proofs, and signs and verifies receipts in the COSE_Sign1 serialization of RFC 9052. vtr/spec.md is the
normative text.

New receipts are VTR 0.6 and name Ed25519 signatures with the fully specified
JOSE identifier Ed25519 of RFC 9864. The verifier also accepts VTR 0.5
receipts, and only on those the deprecated polymorphic identifier EdDSA.

    from vtr import claims_for, sign, verify, Key
    key = Key.load("issuer-es256.pem")
    jws = sign(claims_for(profile, evidence, iss="https://example.com", sub="urn:example:cell:01"), key)
    ok, reason = verify(jws, key.jwks(), profile=profile, evidence=evidence)
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import os
import re
import sys
import threading
import time
from decimal import ROUND_HALF_EVEN, Decimal
from pathlib import Path

if (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
    from ..tools import evaluate as trp
else:  # run from the source tree
    ROOT = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT / "tools"))
    import evaluate as trp  # noqa: E402  the reference evaluator in tools/evaluate.py

VTR_VERSION = "0.6"  # the version of a receipt this library signs when it carries no `grant_digest` claim
DELEGATION_VERSION = "0.7"  # the version of a receipt with a `grant_digest` or `mode_attestation` claim, of an admission statement, a delegation grant and a mode attestation
VERSIONS = ("0.5", "0.6", "0.7")  # the versions a verifier accepts
NEW_VERSIONS = (VTR_VERSION, DELEGATION_VERSION)  # the versions an issuer may sign
VERSION_CLAIMS = {"grant_digest": DELEGATION_VERSION, "mode_attestation": DELEGATION_VERSION}  # each claim that only a later version allows, with that version
LEGACY_EDDSA_VERSION = "0.5"  # the only version on which the deprecated JOSE identifier EdDSA is accepted
ALGS = ("ES256", "Ed25519", "EdDSA")
# The post-quantum signature ML-DSA of FIPS 204, under the JOSE and COSE identifiers of RFC 9964 (published May 2026 from
# draft-ietf-cose-dilithium-11). A verifier accepts the three parameter sets and an issuer signs with ML-DSA-65 only.
# ML-DSA needs a `cryptography` release that ships cryptography.hazmat.primitives.asymmetric.mldsa, which is version
# 50.0.1 here, and the module is imported only when an ML-DSA key or identifier appears.
PQ_ALGS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
PQ_EMIT_ALG = "ML-DSA-65"
PQ_PUBLIC_SIZES = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
PQ_VERSION = DELEGATION_VERSION  # the only receipt version that carries an ML-DSA signature or a hybrid receipt
PQ_UNAVAILABLE = "ML-DSA needs a cryptography release with ML-DSA support (tested with 50.0.1)"
PQ_REQUIRED = "the receipt carries no ML-DSA signature and the relying party requires one"
TYP = "vtr+jwt"
BATCH_TYP = "vtr-batch+jwt"
EVALUATOR = {"implementation": "trp-reference-python", "version": "0.9.2"}
KINDS = {"evaluation", "conformance", "drill", "variance"}
MODES = {"enforced", "test", "shadow", "observed"}
OUTCOMES = {"satisfied", "warning", "violated", "inconclusive"}
RESULTS = {"meets", "does_not_meet", "incomplete"}
RESPONSES = {"full", "restricted", "suspended", "revoked"}
VERDICTS = {"allow", "stop", "escalate"}
HYBRID_MEMBERS = {"payload", "signatures"}  # a hybrid receipt is a JWS in General JSON Serialization, RFC 7515 Section 7.2.1
REQUIRED = ["vtr_version", "iss", "iat", "sub", "kind", "mode", "trp_ref", "standing", "coverage", "results",
            "evidence_digest", "result_digest", "evaluator"]
OPTIONAL = ["window", "nonce", "prev", "risk", "evaluators", "build", "fallback", "principal", "on_behalf_of", "agent",
            "model", "tool", "cost", "outcome", "trp_clauses", "policy_digest", "input_digest", "escalation", "details", "grant_digest",
            "mode_attestation"]


class VTRError(ValueError):
    """A refusal. Its text is the reason, with any lone surrogate that came from the receipt shown as U+FFFD."""

    def __init__(self, reason):
        super().__init__(re.sub("[\ud800-\udfff]", "\ufffd", str(reason)))


# ---------------------------------------------------------------- RFC 8785 canonical form and digests

def _number(v):
    if isinstance(v, bool):
        raise VTRError("booleans are not numbers")
    if isinstance(v, int):
        if abs(v) > 2 ** 53:
            raise VTRError("integers beyond 2^53 cannot be canonicalized exactly")
        return str(v)
    if not math.isfinite(v):
        raise VTRError("NaN and infinity have no JSON form")
    if v == 0:
        return "0"
    sign = "-" if v < 0 else ""
    t = Decimal(repr(abs(v))).normalize().as_tuple()  # repr gives the shortest digits that round-trip, as ECMAScript does
    digits = "".join(map(str, t.digits)).rstrip("0") or "0"
    k = len(digits)
    n = t.exponent + len("".join(map(str, t.digits)))
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        s = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + s


def canonical(v):
    """The RFC 8785 JSON Canonicalization Scheme form of a JSON value, as a string."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return _number(v)
    if isinstance(v, str):
        _utf8(v)
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(canonical(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=_utf16)
        for k in keys:
            _utf8(k)
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(v[k]) for k in keys) + "}"
    raise VTRError(f"{type(v).__name__} is not a JSON value")


def _utf16(text):
    """The sort key RFC 8785 and VTR use for strings, UTF-16 code units."""
    return text.encode("utf-16-be", "surrogatepass")  # a lone surrogate sorts here and is refused where it is encoded


def _utf8(text):
    if not isinstance(text, str) or trp.has_lone_surrogate(text):
        raise VTRError("a lone surrogate has no UTF-8 form")


_B64U = re.compile(r"[A-Za-z0-9_-]*")


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text):
    """Strict base64url without padding (RFC 4648 section 5), so each value has exactly one text form."""
    if not isinstance(text, str) or "=" in text:
        raise VTRError("base64url text must not carry padding")
    if not _B64U.fullmatch(text) or len(text) % 4 == 1:
        raise VTRError("base64url text is not canonical")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64u(data) != text:
        raise VTRError("base64url text is not canonical")
    return data


def digest(v):
    """RFC 8785 canonical form, then SHA-256, then base64url without padding."""
    return b64u(hashlib.sha256(canonical(v).encode("utf-8")).digest())


# ---------------------------------------------------------------- the determination

def resolved(profile_raw):
    """The profile with `extends` resolved, which is the profile a receipt binds and an evaluation reads.

    A profile with no `extends` is returned as it is. Bases come from the packaged packs only, so a caller that
    needs other folders resolves the profile first with `trp.load_resolved(path, base_dirs)` and passes the result.
    """
    if isinstance(profile_raw, dict) and "extends" in profile_raw:
        return trp.resolve_profile(profile_raw)
    return profile_raw


def evaluator_output(profile_raw, evidence):
    """The reference evaluator's output with no drift history and without its `evaluation` member.

    The `evaluation` member carries the evaluation time, which differs from run to run, and the evaluator's name, which
    differs between the Python and Node.js evaluators. Every other member is the same in both. `governing_action`
    came after VTR 0.6 fixed the members it digests, and the standing already reports a fired rule as does_not_meet, so
    it is left out too and receipts issued before it stay verifiable.
    """
    r = trp.evaluate(trp.profile_from_dict(resolved(profile_raw)), evidence)
    return {k: v for k, v in r.items() if k not in ("evaluation", "governing_action")}


def standing_of(profile_raw, out):
    """The standing `{result, band, response}` that follows from one evaluator output.

    A triggered hard rule is a known violation and gives does_not_meet even when other evidence is missing.
    A critical condition, a scored signal in its critical range or one missing with on_missing critical, sets the
    worst band whatever else is missing, so it gives does_not_meet even when other evidence is missing whenever that
    band does not meet the profile. Otherwise missing required evidence or an inconclusive hard rule gives incomplete,
    and then the band decides. A signal with weight 0 is informational under TRP Section 3.3 and never changes the
    standing.
    """
    severity = {b["band"]: b["severity"] for b in profile_raw.get("standing_bands", [])}
    band = out["standing"] if out["standing"] in severity else None
    response = out["response"] if out["response"] in RESPONSES else None
    if out["hard_rules_triggered"]:
        return {"result": "does_not_meet", "band": band, "response": response}
    informational = {s["signal"] for s in profile_raw.get("scored_signals", []) if s.get("weight") == 0}
    experimental = {s["signal"] for s in profile_raw.get("scored_signals", []) if s.get("experimental") is True}  # Section 17.10 caps these at the middle band
    present = [s for s in out["signal_results"] if s["signal"] not in informational | experimental]
    missing = [m for m in out["missing_signals"] if m["signal"] not in informational | experimental]
    critical = any(s["in_critical"] for s in present) or any(m["on_missing"] == "critical" for m in missing)
    incomplete = any(m["on_missing"] == "incomplete" for m in missing) or bool(out["hard_rules_inconclusive"])
    floor = (profile_raw.get("required_standing") or {}).get("minimum_acceptable_band")
    limit = severity[floor] if floor in severity else min(severity.values(), default=None)
    meets = band is not None and limit is not None and severity[band] <= limit
    if incomplete and (meets or not critical):
        return {"result": "incomplete", "band": None, "response": None}
    return {"result": "meets" if meets else "does_not_meet", "band": band, "response": response}


def determination(profile_raw, evidence):
    """Standing, coverage, one result per declared requirement and the result digest, from the reference evaluator."""
    profile_raw = resolved(profile_raw)
    out = evaluator_output(profile_raw, evidence)
    results = []
    by_signal = {s["signal"]: s for s in out["signal_results"]}
    for s in profile_raw.get("scored_signals", []):
        name = s["signal"]
        if name not in by_signal:
            outcome = "inconclusive"
        else:
            x = by_signal[name]
            outcome = "violated" if x["in_critical"] else "warning" if x["in_warning"] else "satisfied"
        results.append({"clause": f"signal:{name}", "outcome": outcome})
    triggered = {x["rule"] for x in out["hard_rules_triggered"]}
    inconclusive = {x["rule"] for x in out["hard_rules_inconclusive"]}
    for h in profile_raw.get("hard_rules", []):
        name = h["rule"]
        outcome = "inconclusive" if name in inconclusive else "violated" if name in triggered else "satisfied"
        results.append({"clause": f"rule:{name}", "outcome": outcome})
    results.sort(key=lambda x: _utf16(x["clause"]))
    checked = sum(1 for x in results if x["outcome"] != "inconclusive")  # a check is made only when it has an outcome
    total = len(results)
    coverage = 1.0 if total == 0 else float(Decimal(checked / total).quantize(Decimal("0.0001"), rounding=ROUND_HALF_EVEN))
    return {"standing": standing_of(profile_raw, out), "coverage": coverage, "results": results, "result_digest": digest(out)}


def trp_ref(profile_raw):
    """The profile applied, with the digest of the resolved profile."""
    profile_raw = resolved(profile_raw)
    return {"id": profile_raw["trp_id"], "version": profile_raw["version"], "digest": digest(profile_raw)}


def result_digest(profile_raw, evidence):
    """The digest of the evaluator output, which any verifier with the profile and evidence recomputes by re-running it."""
    return digest(evaluator_output(profile_raw, evidence))


def claims_for(profile_raw, evidence, iss, sub, kind="evaluation", mode="enforced", iat=None, post_quantum=False, **optional):
    """VTR claims for one evaluation of `evidence` against `profile_raw`. `post_quantum` makes the claims VTR 0.7, the
    version of a receipt that carries an ML-DSA signature, and so does a `grant_digest` or `mode_attestation` claim."""
    profile_raw = resolved(profile_raw)
    d = determination(profile_raw, evidence)
    claims = {
        "vtr_version": DELEGATION_VERSION if post_quantum or any(k in optional for k in VERSION_CLAIMS) else VTR_VERSION, "iss": iss,
        "iat": int(iat if iat is not None else time.time()), "sub": sub, "kind": kind, "mode": mode, "trp_ref": trp_ref(profile_raw), "standing": d["standing"],
        "coverage": d["coverage"], "results": d["results"], "evidence_digest": digest(evidence),
        "result_digest": d["result_digest"], "evaluator": dict(EVALUATOR, spec_version=profile_raw.get("spec_version", "0.5")),
    }
    for k, v in optional.items():
        if k not in OPTIONAL:
            raise VTRError(f"{k} is not a VTR v{VTR_VERSION} claim")
        claims[k] = v
    check_claims(claims)
    return claims


# ---------------------------------------------------------------- claim rules

def check_claims(c):
    """Raises VTRError naming the first rule a claims object breaks."""
    if not isinstance(c, dict):
        raise VTRError("claims must be a JSON object")
    for k in REQUIRED:
        if k not in c:
            raise VTRError(f"missing required claim {k}")
    for k in c:
        if k not in REQUIRED and k not in OPTIONAL:
            raise VTRError(f"unknown claim {k}")
    if c["vtr_version"] not in VERSIONS:
        raise VTRError("vtr_version must be " + ", ".join(VERSIONS[:-1]) + " or " + VERSIONS[-1])
    for k, v in VERSION_CLAIMS.items():
        if k in c and c["vtr_version"] != v:
            raise VTRError(f"the claim {k} needs vtr_version {v} and this receipt is version {c['vtr_version']}")
    if not isinstance(c["iat"], int) or isinstance(c["iat"], bool) or abs(c["iat"]) >= trp.SAFE_INTEGER:
        raise VTRError("iat must be integer Unix seconds")
    for k in ("iss", "sub", "evidence_digest", "result_digest"):
        if not isinstance(c[k], str) or not c[k]:
            raise VTRError(f"{k} must be a non-empty string")
    for k in ("kind", "mode"):
        if not isinstance(c[k], str):
            raise VTRError(f"{k} must be a string")
    if c["kind"] not in KINDS:
        raise VTRError(f"unknown kind {c['kind']}")
    if c["mode"] not in MODES:
        raise VTRError(f"unknown mode {c['mode']}")
    ref = c["trp_ref"]
    if not isinstance(ref, dict) or set(ref) != {"id", "version", "digest"}:
        raise VTRError("trp_ref must carry exactly id, version and digest")
    check_standing(c["standing"])
    cov = c["coverage"]
    if isinstance(cov, bool) or not isinstance(cov, (int, float)) or not 0 <= cov <= 1:
        raise VTRError("coverage must be a number from 0 to 1")
    res = c["results"]
    if not isinstance(res, list) or any(not isinstance(x, dict) or set(x) != {"clause", "outcome"} for x in res):
        raise VTRError("each result must carry exactly clause and outcome")
    if any(not isinstance(x["outcome"], str) or x["outcome"] not in OUTCOMES for x in res):
        raise VTRError("result outcome must be satisfied, warning, violated or inconclusive")
    if any(not isinstance(x["clause"], str) for x in res):
        raise VTRError("each result clause must be a string")
    if [x["clause"] for x in res] != sorted((x["clause"] for x in res), key=_utf16):
        raise VTRError("results must be sorted by clause")
    ev = c["evaluator"]
    if not isinstance(ev, dict) or not {"implementation", "version", "spec_version"} <= set(ev):
        raise VTRError("evaluator must carry implementation, version and spec_version")
    if "outcome" in c and c["outcome"] is not None and (not isinstance(c["outcome"], str) or c["outcome"] not in VERDICTS):
        raise VTRError("outcome must be allow, stop or escalate")
    if "risk" in c and c["risk"] not in ({}, None):
        raise VTRError("risk must be empty")
    if c["kind"] != "evaluation" and not isinstance(c.get("details"), dict):
        raise VTRError(f"kind {c['kind']} requires a details object")
    if c.get("grant_digest") is not None and not _is_digest(c["grant_digest"]):
        raise VTRError("grant_digest must be the digest of a delegation grant")
    if c.get("mode_attestation") is not None and not _mode_attestation_ref_ok(c["mode_attestation"]):
        raise VTRError(MODE_ATTESTATION_CLAIM)


def check_standing(s):
    if not isinstance(s, dict) or set(s) != {"result", "band", "response"}:
        raise VTRError("standing must carry exactly result, band and response")
    if not isinstance(s["result"], str) or s["result"] not in RESULTS:
        raise VTRError("standing result must be meets, does_not_meet or incomplete")
    if s["band"] is not None and (not isinstance(s["band"], str) or not s["band"]):
        raise VTRError("standing band must be a band name or null")
    if s["response"] is not None and (not isinstance(s["response"], str) or s["response"] not in RESPONSES):
        raise VTRError("standing response must be full, restricted, suspended, revoked or null")
    if s["result"] == "incomplete" and (s["band"] is not None or s["response"] is not None):
        raise VTRError("an incomplete standing carries a null band and a null response")
    if s["result"] != "incomplete" and s["band"] is None:
        raise VTRError("a standing of meets or does_not_meet names its band")


# ---------------------------------------------------------------- keys and signatures

# The order of the P-256 group. An ES256 signature (r, s) and its twin (r, n - s) both verify. The library signs only
# the form whose s is in the lower half. A verifier still accepts both, since receipts issued before this rule carry
# either form, and a receipt is identified by its claims digest, which the twin shares.
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _mldsa():
    """The cryptography module for ML-DSA, imported only when an ML-DSA key or identifier appears."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        raise VTRError(PQ_UNAVAILABLE) from None
    return mldsa


def _mldsa_class(alg, what):
    """The cryptography class of an ML-DSA parameter set, `what` being PrivateKey or PublicKey."""
    return getattr(_mldsa(), "MLDSA" + alg.split("-")[2] + what)


def _pq_alg_of(public):
    """The ML-DSA identifier of a cryptography public key object, or None when it is not an ML-DSA key."""
    name = type(public).__name__
    return {"MLDSA44PublicKey": "ML-DSA-44", "MLDSA65PublicKey": "ML-DSA-65", "MLDSA87PublicKey": "ML-DSA-87"}.get(name)


def merge_expected_descendants(halt, expected):
    """The halt options with the relying party's expected descendant file added. `halt` is the halt options object or None and `expected`
    the content of --expected-descendants or None. A root that both name keeps the instances of both. A value of the wrong type is passed on
    so that the halt options check refuses it."""
    if expected is None:
        return halt
    if halt is None:
        return {"expected_descendants": expected}
    if not isinstance(halt, dict) or not isinstance(expected, dict):
        return {**halt, "expected_descendants": expected} if isinstance(halt, dict) else halt
    have = halt.get("expected_descendants")
    if isinstance(have, dict):
        expected = {**have, **{r: (have[r] + [x for x in v if x not in have[r]]) if r in have and isinstance(have[r], list) and isinstance(v, list)
                               else v for r, v in expected.items()}}
    return {**halt, "expected_descendants": expected}


DETERMINISTIC_SIGNING_MIN = 43  # cryptography major version that adds deterministic_signing to ec.ECDSA


def _crypto_major():
    import cryptography
    try:
        return int(cryptography.__version__.split(".")[0])
    except ValueError:
        return 0


def require_deterministic_signing():
    """Exits with a one-line message when the installed cryptography cannot sign ES256 deterministically. The vector generators call
    this first. Production signing never needs it, because only a key from from_seed asks for a deterministic nonce."""
    if _crypto_major() < DETERMINISTIC_SIGNING_MIN:
        import cryptography
        raise SystemExit(f"the vector generators need cryptography {DETERMINISTIC_SIGNING_MIN} or later, found {cryptography.__version__}")


def _ecdsa(key, hash_algorithm):
    """The ECDSA signature algorithm for a key. The deterministic keyword is passed only for a key from from_seed, so ordinary signing
    runs on every supported cryptography version."""
    from cryptography.hazmat.primitives.asymmetric import ec
    if getattr(key, "deterministic", False):
        require_deterministic_signing()
        return ec.ECDSA(hash_algorithm, deterministic_signing=True)
    return ec.ECDSA(hash_algorithm)


class Key:
    """An ES256 (P-256), Ed25519 or ML-DSA signing key, or a public key from a JWK. `alg` is the identifier the key signs
    under, which is ES256, the fully specified Ed25519 of RFC 9864 or ML-DSA-44, ML-DSA-65 or ML-DSA-87 of RFC 9964."""

    def __init__(self, private=None, public=None):
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        self.private = private
        self.public = public or private.public_key()
        if isinstance(self.public, ec.EllipticCurvePublicKey):
            if self.public.curve.name != "secp256r1":
                raise VTRError("only the P-256 curve is allowed")
            self.alg = "ES256"
        elif isinstance(self.public, ed25519.Ed25519PublicKey):
            self.alg = "Ed25519"
        elif _pq_alg_of(self.public):
            self.alg = _pq_alg_of(self.public)
        else:
            raise VTRError("only P-256, Ed25519 and ML-DSA keys are allowed")

    @classmethod
    def load(cls, path):
        from cryptography.hazmat.primitives import serialization
        return cls(private=serialization.load_pem_private_key(Path(path).read_bytes(), password=None))

    @classmethod
    def generate(cls, alg="ES256"):
        """A fresh key for ES256, for Ed25519 when alg is Ed25519 or the older name EdDSA, or for an ML-DSA parameter set."""
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        if alg in PQ_ALGS:
            return cls(private=_mldsa_class(alg, "PrivateKey").generate())
        if alg not in ALGS:
            raise VTRError(f"alg {alg} is not allowed")
        return cls(private=ec.generate_private_key(ec.SECP256R1()) if alg == "ES256" else ed25519.Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, label, alg="ES256"):
        """A test key derived from a fixed label, so a generator that signs with it writes the same bytes on every run. An ES256 key
        made this way also signs with the deterministic nonce of RFC 6979. Never use one for a real receipt."""
        import hashlib
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        if alg not in ALGS:
            raise VTRError(f"alg {alg} is not allowed")
        seed = hashlib.sha256(f"trp test key seed v1:{alg}:{label}".encode()).digest()
        if alg == "ES256":
            scalar = int.from_bytes(seed, "big") % (P256_ORDER - 1) + 1
            key = cls(private=ec.derive_private_key(scalar, ec.SECP256R1()))
            key.deterministic = True
            return key
        return cls(private=ed25519.Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def from_jwk(cls, jwk):
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        check_key_canonical(jwk)
        if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
            x, y = (int.from_bytes(unb64u(jwk[k]), "big") for k in ("x", "y"))
            return cls(public=ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key())
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            return cls(public=ed25519.Ed25519PublicKey.from_public_bytes(unb64u(jwk["x"])))
        if jwk.get("kty") == "AKP":  # the Algorithm Key Pair of RFC 9964, whose `alg` names the parameter set
            alg = jwk.get("alg")
            if alg not in PQ_ALGS:
                raise VTRError("an AKP key must carry an alg of ML-DSA-44, ML-DSA-65 or ML-DSA-87")
            if "priv" in jwk:
                raise VTRError("a public key set must not carry a private key")
            raw = unb64u(jwk["pub"]) if isinstance(jwk.get("pub"), str) else None
            if raw is None or len(raw) != PQ_PUBLIC_SIZES[alg]:
                raise VTRError("the ML-DSA public key has the wrong size")
            return cls(public=_mldsa_class(alg, "PublicKey").from_public_bytes(raw))
        raise VTRError("the key set holds a key type VTR does not allow")

    def jwk(self, nbf=None, exp=None):
        """The public JWK. `nbf` and `exp` are the optional validity window in Unix seconds, the registered JWK members
        `nbf` and `exp`, which a verifier applies to each receipt's iat."""
        from cryptography.hazmat.primitives import serialization
        if self.alg == "ES256":
            n = self.public.public_numbers()
            j = {"crv": "P-256", "kty": "EC", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
        elif self.alg in PQ_ALGS:  # RFC 9964 Section 3, with alg a required member that the thumbprint covers
            j = {"alg": self.alg, "kty": "AKP",
                 "pub": b64u(self.public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))}
        else:
            raw = self.public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            j = {"crv": "Ed25519", "kty": "OKP", "x": b64u(raw)}
        out = dict(j, kid=thumbprint(j), use="sig") if self.alg in PQ_ALGS else dict(j, kid=thumbprint(j), alg=self.alg, use="sig")
        for name, value in (("nbf", nbf), ("exp", exp)):
            if value is not None:
                out[name] = value
        return out

    def jwks(self, nbf=None, exp=None):
        return {"keys": [self.jwk(nbf, exp)]}

    def pem(self):
        from cryptography.hazmat.primitives import serialization
        return self.private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()).decode()

    def sign_der(self, data):
        """An ES256 signature in the DER form that DSSE and other envelopes carry. A key from from_seed signs deterministically."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        return self.private.sign(data, _ecdsa(self, hashes.SHA256()))

    def sign(self, data):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        if self.alg == "ES256":
            r, s = decode_dss_signature(self.private.sign(data, _ecdsa(self, hashes.SHA256())))
            s = min(s, P256_ORDER - s)  # issuers sign in the low-S form, and verifiers accept either form (vtr/spec.md)
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")  # RFC 7518 section 3.4, R then S
        return self.private.sign(data)  # Ed25519, or ML-DSA with the empty context string of RFC 9964 Section 5

    def check(self, data, sig):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        try:
            if self.alg == "ES256":
                if len(sig) != 64:
                    return False
                der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
                self.public.verify(der, data, ec.ECDSA(hashes.SHA256()))
            else:
                self.public.verify(sig, data)  # Ed25519, or ML-DSA with the empty context string
            return True
        except InvalidSignature:
            return False


def check_jwk(jwk, alg):
    """Refuses a key whose own `alg`, `use` or `key_ops` member rules out verifying an ES256, Ed25519 or ML-DSA signature."""
    allowed = ("ES256",) if alg == "ES256" else (alg,) if alg in PQ_ALGS else ("Ed25519", "EdDSA")
    if "alg" in jwk and jwk["alg"] not in allowed:
        raise VTRError("the key's alg does not match its key type")
    if "use" in jwk and jwk["use"] != "sig":
        raise VTRError("the key's use must be sig")
    ops = jwk.get("key_ops")
    if "key_ops" in jwk and not (isinstance(ops, list) and "verify" in ops):
        raise VTRError("the key's key_ops must include verify")


NOT_CANONICAL = "the key is not in canonical form"
WEAK_ED25519 = "the key is a small-order Ed25519 point"
_COORDINATE_SIZES = {"P-256": 32, "P-384": 48}
_ED25519_P = 2 ** 255 - 19
# The encodings of the eight points of small order on edwards25519, with the sign bit cleared. A signature under such a key
# verifies for many messages at once (the identity point with R the identity and S zero verifies every message), so a key
# that is one of them can never bind a receipt to its content. The list matches the small-order list libsodium refuses.
_ED25519_SMALL_ORDER = frozenset(bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
))


def check_ed25519_bytes(raw):
    """Refuses a 32-byte Ed25519 public key whose y coordinate is not below the field prime, or that is a point of small
    order. Either case raises VTRError."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        raise VTRError(NOT_CANONICAL)
    masked = bytes(raw[:31]) + bytes([raw[31] & 0x7F])
    if int.from_bytes(masked, "little") >= _ED25519_P:
        raise VTRError(NOT_CANONICAL)
    if masked in _ED25519_SMALL_ORDER:
        raise VTRError(WEAK_ED25519)


def check_key_canonical(jwk):
    """Refuses a public JWK that has a second text form, so one key has one thumbprint. Every coordinate is unpadded base64url that
    re-encodes to the same text. A P-256 or P-384 point has coordinates of the full size and lies on the curve, and an Ed25519 key is
    32 bytes below the field prime that are not a point of small order. Every key load and every thumbprint calls it."""
    if not isinstance(jwk, dict):
        raise VTRError(NOT_CANONICAL)
    kty, crv = jwk.get("kty"), jwk.get("crv")
    try:
        if kty == "EC" and isinstance(crv, str) and crv in _COORDINATE_SIZES:
            size = _COORDINATE_SIZES[crv]
            x, y = unb64u(jwk.get("x")), unb64u(jwk.get("y"))
            if len(x) != size or len(y) != size:
                raise VTRError(NOT_CANONICAL)
            from cryptography.hazmat.primitives.asymmetric import ec
            ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                          ec.SECP256R1() if crv == "P-256" else ec.SECP384R1()).public_key()
        elif kty == "OKP" and crv == "Ed25519":
            raw = unb64u(jwk.get("x"))
            if len(raw) != 32:
                raise VTRError(NOT_CANONICAL)
        elif kty == "AKP" and isinstance(jwk.get("pub"), str):
            unb64u(jwk["pub"])
    except (VTRError, ValueError, TypeError):
        raise VTRError(NOT_CANONICAL) from None
    if kty == "OKP" and crv == "Ed25519":
        check_ed25519_bytes(raw)


def public_bytes(jwk):
    """The public key as text of its type and bytes, for a comparison that no member text can disguise."""
    check_key_canonical(jwk)
    if jwk.get("kty") == "EC":
        return f"EC:{jwk['crv']}:{unb64u(jwk['x']).hex()}:{unb64u(jwk['y']).hex()}"
    if jwk.get("kty") == "AKP":
        return f"AKP:{jwk.get('alg')}:{unb64u(jwk['pub']).hex()}"
    return f"OKP:{jwk.get('crv')}:{unb64u(jwk['x']).hex()}"


def thumbprint(jwk):
    """RFC 7638 thumbprint: the required members in lexicographic order with no whitespace, SHA-256, base64url."""
    check_key_canonical(jwk)
    kty = jwk.get("kty")
    req = ("crv", "kty", "x", "y") if kty == "EC" else ("alg", "kty", "pub") if kty == "AKP" else ("crv", "kty", "x")
    if kty == "AKP" and not all(isinstance(jwk.get(k), str) for k in req):
        raise VTRError("an AKP key must carry alg and pub as text")  # RFC 9964 Section 6 names kty, alg and pub
    return b64u(hashlib.sha256(json.dumps({k: jwk[k] for k in req if k in jwk}, separators=(",", ":"), sort_keys=True).encode()).digest())


def _find_key(jwks, kid):
    """The key of a key set with this kid, or None. A key set or an entry of another JSON type holds no key."""
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not isinstance(kid, str):
        return None
    return next((k for k in keys if isinstance(k, dict) and k.get("kid") == kid), None)


def _jws(payload, key, typ):
    header = {"alg": key.alg, "kid": key.jwk()["kid"], "typ": typ}
    signing_input = b64u(canonical(header).encode()) + "." + b64u(canonical(payload).encode())
    return signing_input + "." + b64u(key.sign(signing_input.encode("ascii")))


def _new(claims, key=None, pq=False):
    """Checks claims an issuer is about to sign. `key` is the signing key, and `pq` says that a signature of ML-DSA
    accompanies the receipt, which makes version 0.7 legal without a `grant_digest` claim."""
    check_claims(claims)
    if claims["vtr_version"] not in NEW_VERSIONS:
        raise VTRError("a new receipt must be VTR " + " or ".join(NEW_VERSIONS))
    pq = pq or (key is not None and key.alg in PQ_ALGS)
    if key is not None and key.alg in PQ_ALGS:
        if key.alg != PQ_EMIT_ALG:
            raise VTRError(f"an issuer signs with {PQ_EMIT_ALG} only")
        if claims["vtr_version"] != PQ_VERSION:
            raise VTRError(f"a receipt with an ML-DSA signature must be VTR {PQ_VERSION}")
    if claims["vtr_version"] == DELEGATION_VERSION and not any(k in claims for k in VERSION_CLAIMS) and not pq:
        raise VTRError(f"a receipt without a grant_digest claim must be VTR {VTR_VERSION}")


def sign(claims, key):
    """A compact JWS of the claims, signed with key under ES256, Ed25519 or ML-DSA-65. An ML-DSA receipt is VTR 0.7."""
    _new(claims, key)
    return _jws(claims, key, TYP)


def sign_hybrid(claims, classical_key, pq_key):
    """A hybrid receipt, one JWS in the General JSON Serialization of RFC 7515 Section 7.2.1 with two signatures over the
    same payload, the first by an ES256 or Ed25519 key and the second by an ML-DSA-65 key. Each signature has its own
    protected header, so a JOSE library that verifies one signature at a time verifies each of them. The claims are
    VTR 0.7."""
    if classical_key.alg not in ("ES256", "Ed25519"):
        raise VTRError("the classical key of a hybrid receipt must be ES256 or Ed25519")
    if pq_key.alg not in PQ_ALGS:
        raise VTRError("the post-quantum key of a hybrid receipt must be ML-DSA")
    _new(claims, pq_key)
    payload = b64u(canonical(claims).encode())
    signatures = []
    for key in (classical_key, pq_key):
        protected = b64u(canonical({"alg": key.alg, "kid": key.jwk()["kid"], "typ": TYP}).encode())
        signatures.append({"protected": protected, "signature": b64u(key.sign((protected + "." + payload).encode("ascii")))})
    return {"payload": payload, "signatures": signatures}


def _pq_version(typ, payload):
    """Refuses an ML-DSA signature on a receipt or batch statement that is not VTR 0.7. Tree heads, key status lists,
    admission statements and delegation grants take an ML-DSA signature in every version of their own."""
    if typ in (TYP, BATCH_TYP) and (not isinstance(payload, dict) or payload.get("vtr_version") != PQ_VERSION):
        raise VTRError(f"ML-DSA is allowed only on a VTR {PQ_VERSION} receipt")


def _open(jws, jwks, typ, allow_eddsa):
    parts = jws.split(".") if isinstance(jws, str) else []
    if len(parts) != 3:
        raise VTRError("not a compact JWS")
    try:
        header = trp.parse_json_nested(unb64u(parts[0]).decode("utf-8"))  # strict UTF-8, no repeated member name, bounded depth
        payload = trp.parse_json_nested(unb64u(parts[1]).decode("utf-8"))
        sig = unb64u(parts[2])
    except VTRError:
        raise
    except (ValueError, TypeError) as err:
        raise VTRError(f"malformed JWS ({err})") from None
    if not isinstance(header, dict) or set(header) != {"alg", "kid", "typ"}:
        raise VTRError("the protected header must carry exactly alg, kid and typ")
    if header["typ"] != typ:
        raise VTRError(f"typ must be {typ}")
    if not isinstance(header["alg"], str):
        raise VTRError("alg must be a string")
    if header["alg"] not in ALGS and header["alg"] not in PQ_ALGS:
        raise VTRError(f"alg {header['alg']} is not allowed")
    if header["alg"] == "EdDSA" and (not isinstance(payload, dict) or payload.get("vtr_version") != LEGACY_EDDSA_VERSION):
        raise VTRError(f"EdDSA is allowed only on a VTR {LEGACY_EDDSA_VERSION} receipt")  # RFC 9864 deprecates it
    if header["alg"] in PQ_ALGS:
        _pq_version(typ, payload)
    elif header["alg"] != "ES256" and not allow_eddsa:
        raise VTRError(f"{header['alg']} receipts are refused unless the verifier allows Ed25519")
    jwk = _find_key(jwks, header["kid"])
    if jwk is None:
        raise VTRError("no key in the key set has this kid")
    if thumbprint(jwk) != header["kid"]:
        raise VTRError("kid is not the RFC 7638 thumbprint of its key")
    key = Key.from_jwk(jwk)
    check_jwk(jwk, key.alg)
    if key.alg != ("Ed25519" if header["alg"] == "EdDSA" else header["alg"]):  # EdDSA on VTR 0.5 is an Ed25519 signature
        raise VTRError("alg does not match the key type")
    if not key.check((parts[0] + "." + parts[1]).encode("ascii"), sig):
        raise VTRError("bad signature")
    if parts[0] != b64u(canonical(header).encode()) or parts[1] != b64u(canonical(payload).encode()):
        raise VTRError("header or payload is not in RFC 8785 canonical form")
    return header, payload, sig, jwk


# ---------------------------------------------------------------- delegated trust and delegation chains
#
# Two optional mechanisms that extend accepted sources and receipt sets. An admission statement lets a trust anchor named
# in required_standing.trust_anchors admit further issuers, and a delegation grant lets an intermediary hand a narrower
# scope of the profile to a delegate whose receipt names the grant in its `grant_digest` claim. TRP Section 16.3 and
# vtr/spec.md, Delegated Trust, are normative. A profile or receipt set that uses neither verifies exactly as before.

ADMISSION_TYP = "vtr-admission+jwt"
GRANT_TYP = "vtr-delegation+jwt"
MAX_CHAIN_DEPTH = 8  # the greatest max_depth of an admission statement and depth_limit of a delegation grant
_DIGEST_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
_ADMISSION_REQUIRED = {"vtr_version", "iss", "iat", "admits"}
_ADMISSION_OPTIONAL = {"parent", "limits"}
_CONSTRAINT_MEMBERS = {"subjects", "modes", "not_before", "not_after", "max_depth"}
_GRANT_REQUIRED = {"vtr_version", "iss", "iat", "exp", "sub", "delegate", "trp_ref", "clauses", "depth_limit"}
_GRANT_OPTIONAL = {"delegate_key", "parent"}
_ADMISSION_MALFORMED = "the admission statement is malformed"
_GRANT_MALFORMED = "the delegation grant is malformed"


class _NoAdmission(VTRError):
    """No admission statement the verifier has admits the issuer, which is a failure of the flat list's kind."""


def _is_digest(v):
    return isinstance(v, str) and bool(_DIGEST_PATTERN.fullmatch(v))


def _non_empty_strings(v, unique=True):
    return isinstance(v, list) and bool(v) and all(isinstance(x, str) and x for x in v) and (not unique or len(set(v)) == len(v))


def _peek_statement(jws):
    """The payload of a compact JWS read before any check, or None when it is not a JSON object with a text `iss`."""
    try:
        if not isinstance(jws, str) or jws.count(".") != 2:
            return None
        payload = trp.parse_json_nested(unb64u(jws.split(".")[1]).decode("utf-8"))
    except (VTRError, ValueError, TypeError, IndexError, KeyError):
        return None
    return payload if isinstance(payload, dict) and isinstance(payload.get("iss"), str) else None


def statement_index(items, what):
    """{digest: (compact JWS, payload)} for admission statements or delegation grants given as an array of compact JWS.

    A text that cannot be read is left out, because nothing can name it. Raises VTRError when `items` is not an array of
    text. The digest is the one of Canonical Form And Digests over the payload, so a `parent` or `grant_digest` claim names a
    statement by it.
    """
    if items is None:
        return {}
    if isinstance(items, dict):
        return items
    if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
        raise VTRError(f"{what} must be an array of compact JWS")
    out = {}
    for jws in items:
        payload = _peek_statement(jws)
        if payload is None:
            continue
        try:
            out[digest(payload)] = (jws, payload)
        except VTRError:
            continue
    return out


def _check_signer(jwks, kid, iss, at, checks, label, allow_eddsa=False):
    """Applies the key validity window and the key status list of Relying Party Checks to the key that signed an
    admission statement or a delegation grant, evaluated at `at`, the iat of the receipt. `checks` is None or
    {"key_status": {iss: compact JWS}, "now": Unix seconds}. A key without a window and an issuer without a list pass."""
    jwk = _find_key(jwks, kid)
    if jwk is None:
        return
    try:
        check_key_window(jwk, at, f"the signing key of {label}")
    except VTRError as err:
        raise VTRError(str(err).replace(" at iat ", " at the receipt iat ").replace(", iat ", ", receipt iat ")) from None
    listed = ((checks or {}).get("key_status") or {}).get(iss)
    if listed is None:
        return
    now = (checks or {}).get("now")
    try:
        check_key_status(listed, jwks, iss, kid, at, int(time.time()) if now is None else now, allow_eddsa)
    except VTRError as err:
        m = re.match(r"the signing key was revoked at (\d+) and iat \d+ is not before that time$", str(err))
        if m:
            raise VTRError(f"the signing key of {label} was revoked at {m.group(1)} and the receipt iat {at} is not before that time") from None
        raise


def _open_statement(jws, typ, issuer_keys, allow_eddsa, label, who, at=None, checks=None):
    """(signing kid, payload) of a statement whose signature verifies under the key set kept for its `iss`.
    With `at`, the receipt iat, the key must also pass its validity window and key status list at that time."""
    payload = _peek_statement(jws)
    jwks = (issuer_keys or {}).get(payload["iss"]) if payload is not None else None
    if not isinstance(jwks, dict):
        raise VTRError(f"no key set is known for the {who}")
    try:
        header, claims, _, _ = _open(jws, jwks, typ, allow_eddsa)
    except VTRError as err:
        raise VTRError(f"{label} is invalid ({err})") from None
    if at is not None:
        _check_signer(jwks, header["kid"], claims["iss"], at, checks, label, allow_eddsa)
    return header["kid"], claims


def _admits_entry_ok(entry):
    return (isinstance(entry, dict) and set(entry) <= {"issuer", "keys"} and isinstance(entry.get("issuer"), str)
            and bool(entry["issuer"])
            and ("keys" not in entry or (_non_empty_strings(entry["keys"]) and all(_DIGEST_PATTERN.fullmatch(k) for k in entry["keys"])))
            and ("keys" in entry or entry["issuer"].startswith("https://")))


def _pattern_ok(p):
    return isinstance(p, str) and bool(p) and p.count("*") <= (1 if p.endswith("*") else 0)


def _constraints_ok(k):
    if not isinstance(k, dict) or set(k) - _CONSTRAINT_MEMBERS:
        return False
    if "subjects" in k and not (_non_empty_strings(k["subjects"]) and all(_pattern_ok(p) for p in k["subjects"])):
        return False
    if "modes" in k and not (_non_empty_strings(k["modes"]) and all(m in MODES for m in k["modes"])):
        return False
    for name in ("not_before", "not_after"):
        if name in k and not _is_time(k[name]):
            return False
    if "not_before" in k and "not_after" in k and k["not_before"] > k["not_after"]:
        return False
    d = k.get("max_depth", 0)
    return isinstance(d, int) and not isinstance(d, bool) and 0 <= d <= MAX_CHAIN_DEPTH


def _check_admission(c):
    ok = (isinstance(c, dict) and _ADMISSION_REQUIRED <= set(c) <= _ADMISSION_REQUIRED | _ADMISSION_OPTIONAL
          and c["vtr_version"] == DELEGATION_VERSION and isinstance(c["iss"], str) and bool(c["iss"]) and _is_time(c["iat"])
          and isinstance(c["admits"], list) and bool(c["admits"]) and all(_admits_entry_ok(e) for e in c["admits"])
          and ("parent" not in c or _is_digest(c["parent"])) and ("limits" not in c or _constraints_ok(c["limits"])))
    if not ok:
        raise VTRError(_ADMISSION_MALFORMED)


def _check_grant(g):
    ok = (isinstance(g, dict) and _GRANT_REQUIRED <= set(g) <= _GRANT_REQUIRED | _GRANT_OPTIONAL
          and g["vtr_version"] == DELEGATION_VERSION and all(isinstance(g[k], str) and g[k] for k in ("iss", "sub", "delegate"))
          and _is_time(g["iat"]) and _is_time(g["exp"]) and g["iat"] < g["exp"]
          and isinstance(g["trp_ref"], dict) and set(g["trp_ref"]) == {"id", "version", "digest"}
          and all(isinstance(v, str) and v for v in g["trp_ref"].values())
          and _non_empty_strings(g["clauses"]) and g["clauses"] == sorted(g["clauses"], key=_utf16)
          and isinstance(g["depth_limit"], int) and not isinstance(g["depth_limit"], bool)
          and 0 <= g["depth_limit"] <= MAX_CHAIN_DEPTH
          and ("delegate_key" not in g or _is_digest(g["delegate_key"])) and ("parent" not in g or _is_digest(g["parent"])))
    if not ok:
        raise VTRError(_GRANT_MALFORMED)


def sign_admission(claims, key):
    """A compact JWS of an admission statement. `claims` carries iss, iat and admits, and may carry parent and limits."""
    c = dict(claims, vtr_version=DELEGATION_VERSION)
    _check_admission(c)
    return _jws(c, key, ADMISSION_TYP)


def sign_grant(claims, key):
    """A compact JWS of a delegation grant. `claims` carries iss, iat, exp, sub, delegate, trp_ref, clauses and depth_limit, and
    may carry delegate_key and parent."""
    g = dict(claims, vtr_version=DELEGATION_VERSION)
    _check_grant(g)
    return _jws(g, key, GRANT_TYP)


def statement_digest(jws):
    """The digest a `parent` or `grant_digest` member uses to name an admission statement or a delegation grant."""
    payload = _peek_statement(jws)
    if payload is None:
        raise VTRError("not a compact JWS with a payload that is a JSON object")
    return digest(payload)


def _pattern_covers(wide, narrow):
    return narrow == wide or (wide.endswith("*") and narrow.startswith(wide[:-1]))


def _pattern_matches(sub, pattern):
    return sub.startswith(pattern[:-1]) if pattern.endswith("*") else sub == pattern


def _admission_widens(child, parent):
    c, p = child.get("limits") or {}, parent.get("limits") or {}
    if "subjects" in p and ("subjects" not in c or not all(any(_pattern_covers(x, y) for x in p["subjects"]) for y in c["subjects"])):
        return True
    if "modes" in p and ("modes" not in c or not set(c["modes"]) <= set(p["modes"])):
        return True
    if "not_before" in p and ("not_before" not in c or c["not_before"] < p["not_before"]):
        return True
    if "not_after" in p and ("not_after" not in c or c["not_after"] > p["not_after"]):
        return True
    return c.get("max_depth", 0) > p.get("max_depth", 0) - 1


def _admission_walk(top, index, claims, kid, anchors, issuer_keys, allow_eddsa, checks=None):
    chain, seen, cur = [], set(), top
    while True:
        if cur in seen:
            raise VTRError("the admission chain repeats a statement")
        seen.add(cur)
        chain.append(cur)
        parent = index[cur][1].get("parent")
        if parent is None:
            break
        if not isinstance(parent, str) or parent not in index:
            raise VTRError("the admission statement names a parent that was not supplied")
        cur = parent
    chain.reverse()
    steps = []
    for i, dig in enumerate(chain):
        skid, c = _open_statement(index[dig][0], ADMISSION_TYP, issuer_keys, allow_eddsa, "the admission statement",
                                  "issuer of an admission statement", claims["iat"], checks)
        _check_admission(c)
        if i == 0:
            if not any(isinstance(a, dict) and a.get("issuer") == c["iss"] and a.get("key") == skid for a in anchors):
                raise VTRError("the admission statement is not signed by a pinned trust anchor key")
        else:
            above = steps[-1][0]
            entries = [e for e in above["admits"] if e["issuer"] == c["iss"]]
            if not entries:
                raise VTRError("the issuer of an admission statement is not admitted by the statement above it")
            if not any("keys" not in e or skid in e["keys"] for e in entries):
                raise VTRError("the signing key of an admission statement is not admitted by the statement above it")
            if (above.get("limits") or {}).get("max_depth", 0) < 1:
                raise VTRError("the admission chain is deeper than the maximum depth of the statement above it")
            if _admission_widens(c, above):
                raise VTRError("an admission statement widens a constraint of the statement above it")
        steps.append((c, skid))
    last = steps[-1][0]
    if not any(e["issuer"] == claims["iss"] and ("keys" not in e or kid in e["keys"]) for e in last["admits"]):
        raise VTRError("the signing key is not admitted for this issuer")
    for c, _ in steps:
        k = c.get("limits") or {}
        if "subjects" in k and not any(_pattern_matches(claims["sub"], p) for p in k["subjects"]):
            raise VTRError("the receipt subject is outside the admission constraints")
        if "modes" in k and claims["mode"] not in k["modes"]:
            raise VTRError("the receipt mode is outside the admission constraints")
        if "not_before" in k and claims["iat"] < k["not_before"]:
            raise VTRError(f"the receipt iat {claims['iat']} is before the admission window opens at {k['not_before']}")
        if "not_after" in k and claims["iat"] > k["not_after"]:
            raise VTRError(f"the receipt iat {claims['iat']} is after the admission window closes at {k['not_after']}")


def check_admitted(claims, kid, anchors, admissions, issuer_keys, allow_eddsa=False, checks=None):
    """Returns when a chain of admission statements from a pinned trust anchor admits the issuer and key of a receipt.

    `anchors` is required_standing.trust_anchors, `admissions` the statements as an array of compact JWS and
    `issuer_keys` {iss: JWKS} the key set kept for each issuer, the anchors' and the admitted issuers' included. The
    candidates are the statements that name the issuer in `admits`, tried in ascending order of their digest. The
    first whose chain passes every check admits the receipt, and when none does the reason is the first candidate's.
    Raises VTRError, and its subclass _NoAdmission when no statement names the issuer.
    """
    index = statement_index(admissions, "admissions")
    candidates = sorted(d for d, (_, c) in index.items()
                        if isinstance(c.get("admits"), list) and any(isinstance(e, dict) and e.get("issuer") == claims["iss"] for e in c["admits"]))
    if not candidates:
        raise _NoAdmission("no admission statement admits this issuer")
    first = None
    for top in candidates:
        try:
            _admission_walk(top, index, claims, kid, anchors, issuer_keys, allow_eddsa, checks)
            return
        except VTRError as err:
            first = first or err
    raise first


def check_source(claims, profile_raw, kid, admissions=None, issuer_keys=None, allow_eddsa=False, checks=None):
    """Refuses a receipt from an issuer or key the profile does not accept.

    A profile that lists neither required_standing.accepted_sources nor required_standing.trust_anchors accepts any issuer.
    The flat list passes first. When it fails or is absent and the profile lists trust anchors, a chain of admission
    statements from an anchor can admit the issuer, as check_admitted states, and a receipt that no statement names fails
    with the reason of the flat list.
    """
    profile_raw = resolved(profile_raw)
    req = profile_raw.get("required_standing") if isinstance(profile_raw, dict) else None
    sources = req.get("accepted_sources") if isinstance(req, dict) else None
    anchors = req.get("trust_anchors") if isinstance(req, dict) else None
    if not sources and not anchors:
        return
    flat = VTRError("the issuer is not an accepted source for this profile")
    if sources:
        matches = [src for src in sources if src.get("issuer") == claims["iss"]]
        if matches and not (all("keys" in src for src in matches) and not any(kid in src["keys"] for src in matches)):
            return
        if matches:
            flat = VTRError("the signing key is not an accepted key for this issuer")
    if not anchors:
        raise flat
    try:
        check_admitted(claims, kid, anchors, admissions, issuer_keys, allow_eddsa, checks)
    except _NoAdmission:
        raise flat from None


def profile_clauses(profile_raw):
    """The clauses a receipt for the profile reports a result for, `signal:` and `rule:` followed by each name."""
    profile_raw = resolved(profile_raw)
    out = set()
    for key, prefix, member in (("scored_signals", "signal:", "signal"), ("hard_rules", "rule:", "rule")):
        for item in profile_raw.get(key) or []:
            if isinstance(item, dict) and isinstance(item.get(member), str):
                out.add(prefix + item[member])
    return out


def check_delegation(claims, kid, profile_raw, grants, issuer_keys, required_parties=(), admissions=None, allow_eddsa=False,
                     checks=None):
    """Checks the delegation chain a receipt names in its `grant_digest` claim and returns `{chain, root, scope}`.

    `chain` lists the digests of the grants from the first to the one that names the receipt's issuer, `root` is the issuer
    that signed the first grant and `scope` the clauses the last grant passes on. `grants` is an array of compact JWS,
    `issuer_keys` maps each grantor and the delegate to a key set, and `required_parties` lists the party objects whose
    issuers can start a chain when the profile lists no accepted sources and no trust anchors. Raises VTRError with the
    exact reason of vtr/spec.md, Delegated Trust, at the first check that fails.
    """
    profile_raw = resolved(profile_raw)
    ref = trp_ref(profile_raw)
    index = statement_index(grants, "grants")
    cur, chain, seen = claims["grant_digest"], [], set()
    if cur not in index:
        raise VTRError("the receipt names a delegation grant that was not supplied")
    while True:
        if cur in seen:
            raise VTRError("the delegation chain repeats a grant")
        seen.add(cur)
        chain.append(cur)
        parent = index[cur][1].get("parent")
        if parent is None:
            break
        if not isinstance(parent, str) or parent not in index:
            raise VTRError("the delegation grant names a parent that was not supplied")
        cur = parent
    chain.reverse()
    clauses = profile_clauses(profile_raw)
    steps = []
    for i, dig in enumerate(chain):
        gkid, g = _open_statement(index[dig][0], GRANT_TYP, issuer_keys, allow_eddsa, "the delegation grant", "grantor of a delegation grant",
                                  claims["iat"], checks)
        _check_grant(g)
        if canonical(g["trp_ref"]) != canonical(ref):
            raise VTRError("a delegation grant names another profile")
        if g["sub"] != claims["sub"]:
            raise VTRError("a delegation grant is for another subject")
        if i == 0:
            req = profile_raw.get("required_standing") or {}
            if req.get("accepted_sources") or req.get("trust_anchors"):
                try:
                    check_source({"iss": g["iss"], "sub": claims["sub"], "mode": claims["mode"], "iat": claims["iat"]},
                                 profile_raw, gkid, admissions, issuer_keys, allow_eddsa, checks)
                except VTRError:
                    raise VTRError("the first grantor of the delegation is not an issuer this profile accepts") from None
            elif not any(g["iss"] in p["issuers"] for p in required_parties):
                raise VTRError("the first grantor of the delegation is not an issuer this profile accepts")
            if not set(g["clauses"]) <= clauses:
                raise VTRError("the first delegation grant names a clause the profile does not have")
        else:
            above = steps[-1][0]
            if g["iss"] != above["delegate"]:
                raise VTRError("a grantor is not the delegate of the grant above it")
            if "delegate_key" in above and above["delegate_key"] != gkid:
                raise VTRError("a grantor key is not the key the grant above it names")
            if above["depth_limit"] < 1:
                raise VTRError("the delegation chain is deeper than the depth limit of the grant above it")
            if g["depth_limit"] > above["depth_limit"] - 1:
                raise VTRError("a delegation grant widens the depth limit of the grant above it")
            if not set(g["clauses"]) <= set(above["clauses"]):
                raise VTRError("a delegation grant widens the scope of the grant above it")
            if g["iat"] < above["iat"] or g["exp"] > above["exp"]:
                raise VTRError("the validity of a delegation grant extends beyond the grant above it")
        steps.append((g, gkid))
    for g, _ in steps:
        if claims["iat"] < g["iat"]:
            raise VTRError(f"a delegation grant was not yet valid at iat (grant iat {g['iat']}, iat {claims['iat']})")
        if claims["iat"] > g["exp"]:
            raise VTRError(f"a delegation grant had expired at iat (exp {g['exp']}, iat {claims['iat']})")
    last = steps[-1][0]
    if last["delegate"] != claims["iss"]:
        raise VTRError("the delegation grant names another delegate")
    if "delegate_key" in last and last["delegate_key"] != kid:
        raise VTRError("the delegation grant names another key for the delegate")
    if "results" in claims:  # a chain checked before its receipt exists, as check_grants does, has no results to cover the scope
        outcomes = {r["clause"]: r["outcome"] for r in claims["results"]}
        for clause in last["clauses"]:
            if outcomes.get(clause, "inconclusive") == "inconclusive":
                raise VTRError(f"the receipt does not cover the delegated scope, {clause} has no outcome")
    return {"chain": chain, "root": steps[0][0]["iss"], "scope": list(last["clauses"])}


def check_grants(grants, profile_raw, delegate, delegate_kid, sub, iat, issuer_keys, mode="enforced", required_parties=None,
                 admissions=None, allow_eddsa=False, checks=None):
    """Checks a chain of delegation grants before the delegate's receipt exists and returns `{chain, root, scope}`.

    It runs the code of check_delegation for a receipt that `delegate` will sign with the key `delegate_kid` about `sub` at
    `iat`, and leaves out only the coverage of the scope, which needs the receipt's results. `grants` is an array of
    compact JWS, root first or in any order, since the chain follows `parent` from the last grant, which is the one that
    names `delegate`. Raises VTRError with the exact reason of vtr/spec.md, Delegated Trust.
    """
    profile_raw = resolved(profile_raw)
    if not isinstance(profile_raw, dict):
        raise VTRError("the profile must be a JSON object")
    index = statement_index(grants, "grants")
    tops = sorted(d for d, (_, g) in index.items() if g.get("delegate") == delegate and not any(h.get("parent") == d for _, h in index.values()))
    if not tops:
        raise VTRError("no delegation grant names this delegate as the end of a chain")
    claims = {"iss": delegate, "sub": sub, "iat": iat, "mode": mode, "grant_digest": tops[0]}
    keys = dict(issuer_keys or {})
    return check_delegation(claims, delegate_kid, profile_raw, grants, keys, _set_parties(profile_raw, required_parties),
                            admissions, allow_eddsa, checks)


def check_accepted(claims, profile_raw, kid, jwks=None, allow_eddsa=False, admissions=None, grants=None, issuer_keys=None,
                   required_parties=None, checks=None):
    """The check of Verification step 6 for one receipt. A receipt with a `grant_digest` claim is checked as a delegation
    chain and any other receipt against the profile's accepted sources and trust anchors. A verifier without the profile
    checks neither."""
    profile_raw = resolved(profile_raw)
    if not isinstance(profile_raw, dict):
        return None
    keys = dict(issuer_keys or {})
    if jwks is not None:
        keys.setdefault(claims["iss"], jwks)
    if claims.get("grant_digest") is not None:
        return check_delegation(claims, kid, profile_raw, grants, keys, _set_parties(profile_raw, required_parties),
                                admissions, allow_eddsa, checks)
    check_source(claims, profile_raw, kid, admissions, keys, allow_eddsa, checks)
    return None


def check_against(claims, profile_raw=None, evidence=None):
    """Re-derives what a verifier can from the profile and evidence it was given."""
    profile_raw = resolved(profile_raw)
    if profile_raw is not None and claims["trp_ref"] != trp_ref(profile_raw):
        raise VTRError("trp_ref does not match the supplied profile")
    if evidence is not None and claims["evidence_digest"] != digest(evidence):
        raise VTRError("evidence_digest does not match the supplied evidence")
    if profile_raw is not None and evidence is not None:
        d = determination(profile_raw, evidence)
        if claims["result_digest"] != d["result_digest"]:
            raise VTRError("result_digest does not match a re-run of the evaluation")
        if claims["standing"] != d["standing"]:
            raise VTRError("standing does not match a re-run of the evaluation")
        if claims["results"] != d["results"]:
            raise VTRError("results do not match a re-run of the evaluation")
        if claims["coverage"] != d["coverage"]:
            raise VTRError("coverage does not match a re-run of the evaluation")


# ---------------------------------------------------------------- mode attestation
#
# A receipt states a mode, and an issuer declares `enforced` itself. A mode attestation is a statement that a second party,
# the attester, signs about the receipt issuer, so a relying party can tell an issuer whose platform blocks a violation from
# one that only logs it. A receipt names an attestation in its optional `mode_attestation` claim, which only a version 0.7
# receipt may carry, and a relying party that requires attested mode counts an `enforced` receipt only when a valid
# attestation from an accepted attester covers it. vtr/spec.md, Mode Attestation, is normative. The evidence digest of an
# attestation binds the attester's claim to outside evidence, and checking that evidence is the attester's job.

MODE_ATTESTATION_TYP = "vtr-mode-attestation+jwt"
ATTESTATION_METHODS = ("audit", "test-harness", "hardware-attestation")
EVIDENCE_TYPES = ("eat", "report")  # an Entity Attestation Token or an audit or test report, each named by digest only
_MODE_ATTESTATION_REQUIRED = {"vtr_version", "iss", "receipt_issuer", "profiles", "enforcement_point", "mode", "method", "nbf", "exp"}
_MODE_ATTESTATION_OPTIONAL = {"evidence"}
MODE_ATTESTATION_CLAIM = "mode_attestation must be an object with jws, or with digest and an https location"
_MODE_ATTESTATION_MALFORMED = "the mode attestation is malformed"
UNATTESTED = "the enforced mode is unattested ({})"


def _mode_attestation_ref_ok(ref):
    """True for the `mode_attestation` claim of a receipt, either {jws} with a compact JWS or {digest, location}."""
    if not isinstance(ref, dict):
        return False
    if set(ref) == {"jws"}:
        return isinstance(ref["jws"], str) and ref["jws"].count(".") == 2
    return (set(ref) == {"digest", "location"} and _is_digest(ref["digest"]) and isinstance(ref["location"], str)
            and ref["location"].startswith("https://") and len(ref["location"]) > len("https://"))


def _check_mode_attestation(c):
    ok = (isinstance(c, dict) and _MODE_ATTESTATION_REQUIRED <= set(c) <= _MODE_ATTESTATION_REQUIRED | _MODE_ATTESTATION_OPTIONAL
          and c["vtr_version"] == DELEGATION_VERSION and all(isinstance(c[k], str) and c[k] for k in ("iss", "receipt_issuer", "enforcement_point"))
          and c["mode"] == "enforced" and c["method"] in ATTESTATION_METHODS and _is_time(c["nbf"]) and _is_time(c["exp"])
          and c["nbf"] < c["exp"] and isinstance(c["profiles"], list) and bool(c["profiles"])
          and all(_is_digest(d) for d in c["profiles"]) and c["profiles"] == sorted(set(c["profiles"])))
    if ok and "evidence" in c:
        ev = c["evidence"]
        ok = (isinstance(ev, list) and bool(ev) and all(isinstance(e, dict) and set(e) == {"type", "digest"} and e["type"] in EVIDENCE_TYPES
                                                        and _is_digest(e["digest"]) for e in ev)
              and len({canonical(e) for e in ev}) == len(ev))
    if not ok:
        raise VTRError(_MODE_ATTESTATION_MALFORMED)


def sign_mode_attestation(claims, key):
    """A compact JWS of a mode attestation. `claims` carries iss (the attester), receipt_issuer, profiles (the sorted digests
    of the profiles it covers), enforcement_point, mode (`enforced`), method, nbf and exp, and may carry evidence, an array
    of {type, digest} that names outside evidence by digest."""
    c = dict(claims, vtr_version=DELEGATION_VERSION)
    _check_mode_attestation(c)
    return _jws(c, key, MODE_ATTESTATION_TYP)


def check_mode_attestation(claims, attesters, attestations=None, allow_eddsa=False, now=None):
    """Checks the mode attestation that the receipt `claims` names and returns its claims. Raises VTRError with the detail
    that follows `the enforced mode is unattested` in vtr/spec.md, Mode Attestation, at the first check that fails.

    `attesters` maps each accepted attester to its key set, `{"keys": [...]}` with an optional `key_status` member that carries
    the compact JWS of its signed key status list. `attestations` is an array of compact JWS that a receipt names by digest.
    """
    ref = claims.get("mode_attestation")
    if ref is None:
        raise VTRError("the receipt carries no mode attestation")
    if "jws" in ref:
        jws = ref["jws"]
    else:
        index = statement_index(attestations, "mode attestations")
        if ref["digest"] not in index:
            raise VTRError("the receipt names a mode attestation that was not supplied")
        jws = index[ref["digest"]][0]
    peek = _peek_statement(jws)
    if peek is None:
        raise VTRError(_MODE_ATTESTATION_MALFORMED)
    if peek["iss"] == claims["iss"]:
        raise VTRError("the attester is the receipt issuer")
    jwks = attesters.get(peek["iss"]) if isinstance(attesters, dict) else None
    if not isinstance(jwks, dict):
        raise VTRError("the attester is not an accepted attester")
    try:
        header, c, _, _ = _open(jws, jwks, MODE_ATTESTATION_TYP, allow_eddsa)
    except VTRError as err:
        if str(err) == PQ_UNAVAILABLE:
            raise
        raise VTRError(f"the mode attestation is invalid ({err})") from None
    _check_mode_attestation(c)
    listed = jwks.get("key_status")
    _check_signer(jwks, header["kid"], c["iss"], claims["iat"], {"key_status": {c["iss"]: listed} if listed is not None else None, "now": now},
                  "the mode attestation", allow_eddsa)
    if c["receipt_issuer"] != claims["iss"]:
        raise VTRError("the mode attestation covers another receipt issuer")
    if claims["trp_ref"]["digest"] not in c["profiles"]:
        raise VTRError("the mode attestation does not cover the profile of the receipt")
    if claims["iat"] < c["nbf"]:
        raise VTRError(f"the mode attestation was not yet valid at the receipt iat (nbf {c['nbf']}, receipt iat {claims['iat']})")
    if claims["iat"] >= c["exp"]:
        raise VTRError(f"the mode attestation had expired at the receipt iat (exp {c['exp']}, receipt iat {claims['iat']})")
    return c


def attested_mode_problem(claims, attesters, attestations=None, allow_eddsa=False, now=None):
    """None when the receipt needs no attestation (its mode is not `enforced`) or a valid mode attestation covers it, else the
    reason `the enforced mode is unattested ({detail})`. The reason of a missing ML-DSA library is returned as it is."""
    if claims["mode"] != "enforced":
        return None
    try:
        check_mode_attestation(claims, attesters, attestations, allow_eddsa, now)
    except VTRError as err:
        return str(err) if str(err) == PQ_UNAVAILABLE else UNATTESTED.format(err)
    return None


# ---------------------------------------------------------------- optional checks for a relying party
#
# Key validity windows, a signed key status list, an RFC 3161 time stamp token and receipt freshness. Each is optional
# and a receipt that uses none of them verifies exactly as before. vtr/spec.md, Relying Party Checks, is normative.

KEY_STATUS_TYP = "vtr-key-status+jwt"
KEY_STATUS_PATH = "/.well-known/vtr-key-status.jwt"  # provisional, not yet registered under RFC 8615
TIMESTAMP_METHOD = "rfc3161"
DEFAULT_CLOCK_SKEW = 60  # seconds a relying party tolerates between its clock and an issuer or time-stamping authority

_TS_MALFORMED = "the time stamp token is malformed"
_TS_ALGORITHM = "the time stamp token uses an unsupported algorithm"


def _is_time(v):
    return isinstance(v, int) and not isinstance(v, bool) and abs(v) < 2 ** 53


def check_key_window(jwk, signed_at, what="the signing key"):
    """Refuses a key used before its `nbf` or at or after its `exp`, the registered JWK members of
    https://www.iana.org/assignments/jose/jose.xhtml that RFC 7519 section 4.1 defines. Both are optional."""
    for name in ("nbf", "exp"):
        if name in jwk and not _is_time(jwk[name]):
            raise VTRError(f"the key's {name} must be an integer Unix time")
    if "nbf" in jwk and "exp" in jwk and jwk["nbf"] >= jwk["exp"]:
        raise VTRError("the key's nbf must be before its exp")
    if "nbf" in jwk and signed_at < jwk["nbf"]:
        raise VTRError(f"{what} was not yet valid at iat (nbf {jwk['nbf']}, iat {signed_at})")
    if "exp" in jwk and signed_at >= jwk["exp"]:
        raise VTRError(f"{what} had expired at iat (exp {jwk['exp']}, iat {signed_at})")


def sign_key_status(revoked, key, iss, iat=None, exp=None, ttl=7 * 24 * 3600):
    """A signed key status list. `revoked` is a list of {"kid", "revoked_at", "reason"} where reason is optional.

    The list is a compact JWS with typ vtr-key-status+jwt over the claims {iss, iat, exp, revoked_keys}, in the same
    canonical form and under the same algorithm rules as a receipt. An issuer publishes it at KEY_STATUS_PATH.
    """
    iat = int(time.time()) if iat is None else iat
    entries = []
    for r in sorted(revoked, key=lambda r: _utf16(r["kid"])):
        body = {"revoked_at": r["revoked_at"]}
        if r.get("reason") is not None:
            body["reason"] = r["reason"]
        entries.append({"kid": r["kid"], "revoked": body})
    claims = {"iss": iss, "iat": iat, "exp": iat + ttl if exp is None else exp, "revoked_keys": entries}
    _check_status_claims(claims)
    return _jws(claims, key, KEY_STATUS_TYP)


def _check_status_claims(c):
    def bad():
        raise VTRError("the claims are malformed")
    if not isinstance(c, dict) or set(c) != {"iss", "iat", "exp", "revoked_keys"}:
        bad()
    if not isinstance(c["iss"], str) or not c["iss"] or not _is_time(c["iat"]) or not _is_time(c["exp"]) or not isinstance(c["revoked_keys"], list):
        bad()
    seen = set()
    for e in c["revoked_keys"]:
        if not isinstance(e, dict) or set(e) != {"kid", "revoked"} or not isinstance(e["kid"], str) or e["kid"] in seen:
            bad()
        seen.add(e["kid"])
        r = e["revoked"]
        if not isinstance(r, dict) or "revoked_at" not in r or not set(r) <= {"revoked_at", "reason"} or not _is_time(r["revoked_at"]):
            bad()
        if "reason" in r and not isinstance(r["reason"], str):
            bad()


def check_key_status(status_jws, jwks, iss, kid, signed_at, now, allow_eddsa=False):
    """Checks a key status list against the key set and returns the time the key `kid` was revoked, or None.

    Raises VTRError when the list is invalid, is for another issuer, has expired, is signed by a key it lists as
    revoked or by a key outside its own validity window, or lists `kid` as revoked at or before `signed_at`.
    """
    try:
        header, c, _, signer = _open(status_jws, jwks, KEY_STATUS_TYP, allow_eddsa)
        _check_status_claims(c)
    except VTRError as err:
        raise VTRError(f"the key status list is invalid ({err})") from None
    if c["iss"] != iss:
        raise VTRError("the key status list is for another issuer")
    if now >= c["exp"]:
        raise VTRError(f"the key status list expired at {c['exp']} (now {now})")
    check_key_window(signer, c["iat"], "the key status list signing key")
    revoked = {e["kid"]: e["revoked"]["revoked_at"] for e in c["revoked_keys"]}
    if header["kid"] in revoked and revoked[header["kid"]] <= c["iat"]:
        raise VTRError("the key status list is signed by a key it lists as revoked")
    at = revoked.get(kid)
    if at is not None and at <= signed_at:
        raise VTRError(f"the signing key was revoked at {at} and iat {signed_at} is not before that time")
    return at


# ---- RFC 3161 time stamp tokens, read with a small DER reader so Python and Node.js apply the same rules

class _Der:
    """One DER element, with the offsets of its whole encoding and of its content."""
    __slots__ = ("buf", "tag", "start", "cs", "end")

    def __init__(self, buf, off=0):
        try:
            tag, n = buf[off], buf[off + 1]
        except IndexError:
            raise VTRError(_TS_MALFORMED) from None
        pos = off + 2
        if tag & 0x1F == 0x1F:
            raise VTRError(_TS_MALFORMED)
        if n & 0x80:
            k = n & 0x7F
            if k == 0 or k > 4 or pos + k > len(buf):
                raise VTRError(_TS_MALFORMED)
            n, pos = int.from_bytes(buf[pos:pos + k], "big"), pos + k
        if pos + n > len(buf):
            raise VTRError(_TS_MALFORMED)
        self.buf, self.tag, self.start, self.cs, self.end = buf, tag, off, pos, pos + n

    @property
    def raw(self):
        return self.buf[self.start:self.end]

    @property
    def content(self):
        return self.buf[self.cs:self.end]

    def kids(self):
        out, pos = [], self.cs
        while pos < self.end:
            k = _Der(self.buf, pos)
            if k.end > self.end:
                raise VTRError(_TS_MALFORMED)
            out.append(k)
            pos = k.end
        return out


def _der_root(buf):
    node = _Der(buf, 0)
    if node.end != len(buf):
        raise VTRError(_TS_MALFORMED)
    return node


def _oid(node):
    if node.tag != 0x06 or not node.content:
        raise VTRError(_TS_MALFORMED)
    c = node.content
    arcs, v = [], 0
    for b in c:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(v)
            v = 0
    if c[-1] & 0x80:
        raise VTRError(_TS_MALFORMED)
    first = arcs[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(map(str, head + arcs[1:]))


def _der_time(node):
    """Seconds since the Unix epoch of a UTCTime or GeneralizedTime in the Z form, with fractions dropped."""
    import calendar
    text = node.content.decode("ascii", "replace")
    if node.tag == 0x17:
        m = re.fullmatch(r"(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z", text)
        year = int(m.group(1)) + (1900 if int(m.group(1)) >= 50 else 2000) if m else 0
    elif node.tag == 0x18:
        m = re.fullmatch(r"(\d\d\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z", text)
        year = int(m.group(1)) if m else 0
    else:
        raise VTRError(_TS_MALFORMED)
    if not m:
        raise VTRError(_TS_MALFORMED)
    mo, d, h, mi, s = (int(m.group(i)) for i in range(2, 7))
    if not (1 <= mo <= 12 and 1 <= d <= 31 and h < 24 and mi < 60 and s < 61):
        raise VTRError(_TS_MALFORMED)
    return calendar.timegm((year, mo, d, h, mi, s))


_HASHES = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
_SIG_ALGS = {  # signature algorithm OID to (key type, hash or None for the SignerInfo digest algorithm)
    "1.2.840.113549.1.1.1": ("rsa", None), "1.2.840.113549.1.1.11": ("rsa", "sha256"),
    "1.2.840.113549.1.1.12": ("rsa", "sha384"), "1.2.840.113549.1.1.13": ("rsa", "sha512"),
    "1.2.840.10045.4.3.2": ("ec", "sha256"), "1.2.840.10045.4.3.3": ("ec", "sha384"), "1.2.840.10045.4.3.4": ("ec", "sha512"),
}
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_EKU = "2.5.29.37"
OID_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"


def _der_len(n):
    return bytes([n]) if n < 0x80 else bytes([0x80 | (len(b := n.to_bytes((n.bit_length() + 7) // 8, "big")))]) + b


def _der_enc(tag, content):
    return bytes([tag]) + _der_len(len(content)) + content


def _public_check(public, sig_oid, digest_hash, data, sig):
    """True when `sig` is a valid signature over `data` under an RSA PKCS #1 v1.5 or ECDSA signature algorithm."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    kind, name = _SIG_ALGS[sig_oid]
    h = getattr(hashes, (name or digest_hash).upper())()
    try:
        if kind == "rsa" and isinstance(public, rsa.RSAPublicKey):
            public.verify(sig, data, padding.PKCS1v15(), h)
        elif kind == "ec" and isinstance(public, ec.EllipticCurvePublicKey):
            public.verify(sig, data, ec.ECDSA(h))
        else:
            return False
        return True
    except Exception:  # InvalidSignature, or a malformed DER signature
        return False


class _Cert:
    """The parts of an X.509 certificate that a time stamp check reads, taken from its DER."""

    def __init__(self, der):
        from cryptography import x509
        self.der = bytes(der)
        top = _der_root(self.der)
        parts = top.kids()
        if top.tag != 0x30 or len(parts) != 3 or parts[0].tag != 0x30 or parts[1].tag != 0x30 or parts[2].tag != 0x03:
            raise VTRError(_TS_MALFORMED)
        self.tbs = parts[0]
        self.sig_oid = _oid(parts[1].kids()[0])
        self.signature = parts[2].content[1:]
        f = self.tbs.kids()
        i = 1 if f and f[0].tag == 0xA0 else 0
        if len(f) < i + 6:
            raise VTRError(_TS_MALFORMED)
        self.serial, self.issuer, self.subject = f[i].content, f[i + 2].raw, f[i + 4].raw
        validity = f[i + 3].kids()
        self.not_before, self.not_after = _der_time(validity[0]), _der_time(validity[1])
        self.eku = None  # (critical, [oids]) when the extension is present
        for k in f[i + 6:]:
            if k.tag == 0xA3:
                for ext in k.kids()[0].kids():
                    e = ext.kids()
                    if _oid(e[0]) == OID_EKU:
                        critical = e[1].content == b"\xff" if len(e) == 3 else False
                        self.eku = (critical, [_oid(o) for o in _Der(e[-1].content).kids()])
        try:
            self.public = x509.load_der_x509_certificate(self.der).public_key()
        except Exception:
            raise VTRError(_TS_MALFORMED) from None

    def issued(self, other):
        """True when `other` signed this certificate."""
        return (self.issuer == other.subject and self.sig_oid in _SIG_ALGS
                and _public_check(other.public, self.sig_oid, None, self.tbs.raw, self.signature))


def load_certificates(data):
    """The DER certificates in `data`, which is PEM text with one or more certificates or one DER certificate."""
    if isinstance(data, str):
        data = data.encode()
    if b"-----BEGIN CERTIFICATE-----" in data:
        return [base64.b64decode(m.group(1)) for m in re.finditer(
            rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", data, re.S)]
    return [bytes(data)]


def verify_timestamp(token, signature, trusted):
    """The time, in Unix seconds, that an RFC 3161 time stamp token attests for `signature`, or a VTRError.

    `token` is the base64url text of the DER TimeStampToken, `signature` is the raw octets of the JWS signature
    and `trusted` lists the DER certificates of the time-stamping authorities the relying party trusts, each the
    signer's own certificate or the certificate of the authority that issued it. The checks run in the order the
    specification gives, and every parse failure gives the same reason.
    """
    try:
        return _verify_timestamp(token, signature, trusted)
    except VTRError:
        raise
    except (IndexError, KeyError, TypeError, ValueError, AttributeError):
        raise VTRError(_TS_MALFORMED) from None


def _verify_timestamp(token, signature, trusted):
    if not trusted:
        raise VTRError("the verifier has no trusted time-stamping authority certificate to check the time stamp token against")
    try:
        der = unb64u(token)
    except VTRError:
        raise VTRError(_TS_MALFORMED) from None
    roots = [_Cert(c) for c in trusted]
    ci = _der_root(der).kids()
    if len(ci) != 2 or _oid(ci[0]) != OID_SIGNED_DATA or ci[1].tag != 0xA0 or len(ci[1].kids()) != 1:
        raise VTRError(_TS_MALFORMED)
    sd = ci[1].kids()[0].kids()
    if len(sd) < 4 or sd[0].tag != 0x02:
        raise VTRError(_TS_MALFORMED)
    encap = sd[2].kids()
    if _oid(encap[0]) != OID_TSTINFO or len(encap) != 2 or encap[1].tag != 0xA0:
        raise VTRError(_TS_MALFORMED)
    econtent = encap[1].kids()[0]
    if econtent.tag != 0x04:
        raise VTRError(_TS_MALFORMED)
    certs = [_Cert(c.raw) for c in next((x for x in sd[3:-1] if x.tag == 0xA0), _Empty).kids()]
    signers = sd[-1]
    if signers.tag != 0x31 or len(signers.kids()) != 1:
        raise VTRError(_TS_MALFORMED)
    si = signers.kids()[0].kids()
    if len(si) < 5:
        raise VTRError(_TS_MALFORMED)
    sid, digest_alg = si[1], _oid(si[2].kids()[0])
    attrs = next((x for x in si[3:] if x.tag == 0xA0), None)
    rest = [x for x in si[3:] if x.tag != 0xA0 and x.tag != 0xA1]
    if attrs is None or len(rest) != 2 or rest[1].tag != 0x04:
        raise VTRError(_TS_MALFORMED)
    sig_oid, cms_sig = _oid(rest[0].kids()[0]), rest[1].content
    tst = _der_root(econtent.content).kids()
    if len(tst) < 5 or tst[0].tag != 0x02 or tst[2].tag != 0x30 or tst[4].tag != 0x18:
        raise VTRError(_TS_MALFORMED)
    imprint = tst[2].kids()
    if len(imprint) != 2 or imprint[1].tag != 0x04:
        raise VTRError(_TS_MALFORMED)
    imprint_alg = _HASHES.get(_oid(imprint[0].kids()[0]))
    if imprint_alg is None or digest_alg not in _HASHES or sig_oid not in _SIG_ALGS:
        raise VTRError(_TS_ALGORITHM)
    gen_time = _der_time(tst[4])
    if imprint[1].content != hashlib.new(imprint_alg, signature).digest():
        raise VTRError("the time stamp message imprint does not match the receipt signature")
    signer = None
    for c in certs:
        if sid.tag == 0x30:
            parts = sid.kids()
            if len(parts) == 2 and parts[0].raw == c.issuer and parts[1].content == c.serial:
                signer = c
        elif sid.tag == 0x80:
            signer = signer or (c if _ski(c) == sid.content else None)
    if signer is None:
        raise VTRError("the time stamp token carries no certificate for its signer")
    trusted_by = next((r for r in roots if r.der == signer.der or signer.issued(r)), None)
    if trusted_by is None:
        raise VTRError("the time stamp signer is not a trusted time-stamping authority")
    if signer.eku != (True, [OID_TIME_STAMPING]):
        raise VTRError("the time stamp signer certificate lacks the critical time-stamping extended key usage")
    signed_attrs = b"\x31" + attrs.raw[1:]  # the signature covers the attributes as a SET, not as the [0] tag
    digest = next((a.kids()[1].kids()[0].content for a in attrs.kids() if _oid(a.kids()[0]) == OID_MESSAGE_DIGEST), None)
    if digest is None or digest != hashlib.new(_HASHES[digest_alg], econtent.content).digest() \
            or not _public_check(signer.public, sig_oid, _HASHES[digest_alg], signed_attrs, cms_sig):
        raise VTRError("the time stamp token signature is invalid")
    for c in {id(c): c for c in (signer, trusted_by)}.values():
        if not c.not_before <= gen_time <= c.not_after:
            raise VTRError("the time stamp signer certificate was not valid at the time stamp time")
    return gen_time


def _ski(cert):
    """The subject key identifier of a certificate, from its extensions, or None."""
    f = cert.tbs.kids()
    i = 1 if f and f[0].tag == 0xA0 else 0
    for k in f[i + 6:]:
        if k.tag == 0xA3:
            for ext in k.kids()[0].kids():
                e = ext.kids()
                if _oid(e[0]) == "2.5.29.14":
                    return _Der(e[-1].content).content
    return None


class _EmptyNode:
    def kids(self):
        return []


_Empty = _EmptyNode()


def timestamp_request(signature, nonce=None):
    """The DER TimeStampReq of RFC 3161 section 2.4.1 for a signature, to post to a time-stamping authority with the
    content type application/timestamp-query. It asks for the signer's certificate (certReq) and uses SHA-256."""
    sha256 = _der_enc(0x30, _der_enc(0x06, bytes.fromhex("608648016503040201")) + b"\x05\x00")
    body = b"\x02\x01\x01" + _der_enc(0x30, sha256 + _der_enc(0x04, hashlib.sha256(signature).digest()))
    if nonce is not None:
        raw = nonce.to_bytes(nonce.bit_length() // 8 + 1, "big")
        body += _der_enc(0x02, raw)
    return _der_enc(0x30, body + b"\x01\x01\xff")


def timestamp_from_response(response):
    """The base64url TimeStampToken inside a DER TimeStampResp of RFC 3161 section 2.4.2, when the authority granted it."""
    try:
        top = _der_root(bytes(response)).kids()
        status = top[0].kids()
        if top[0].tag != 0x30 or status[0].tag != 0x02:
            raise VTRError("malformed")
        code = int.from_bytes(status[0].content, "big")
    except (VTRError, IndexError):
        raise VTRError("the time-stamping response is malformed") from None
    if code not in (0, 1) or len(top) != 2:
        raise VTRError(f"the time-stamping authority did not grant a token (status {code})")
    return b64u(top[1].raw)


def signature_of(receipt):
    """The raw signature octets a time stamp covers, which for a batched receipt are the batch statement's."""
    if isinstance(receipt, dict):
        receipt = receipt["proof"]["batch"]
    if _is_cose(receipt):
        return _cose_parts(_cose_bytes(receipt))[4]
    return unb64u(receipt.split(".")[2])


def wrap_timestamped(receipt, token):
    """The timestamped receipt, a JSON object that carries a receipt unchanged beside its time stamp token."""
    return {"receipt": receipt, "timestamp": {"method": TIMESTAMP_METHOD, "token": token}}


def unwrap_timestamped(obj):
    """(receipt, token) from a timestamped receipt."""
    if not isinstance(obj, dict) or set(obj) != {"receipt", "timestamp"}:
        raise VTRError("a timestamped receipt carries exactly receipt and timestamp")
    t = obj["timestamp"]
    if not isinstance(t, dict) or set(t) != {"method", "token"} or not isinstance(t["token"], str):
        raise VTRError("the timestamp member must carry exactly method and token")
    if t["method"] != TIMESTAMP_METHOD:
        raise VTRError(f"the timestamp method must be {TIMESTAMP_METHOD}")
    return obj["receipt"], t["token"]


def relying_party_checks(claims, signer, signed_at, signature, jwks, *, allow_eddsa=False, now=None, max_age=None,
                         clock_skew=DEFAULT_CLOCK_SKEW, require_nonce=False, expect_nonce=None, key_status=None,
                         timestamp=None, tsa_certs=None, require_timestamp=False, require_pq=False,
                         require_attested_mode=False, attesters=None, mode_attestations=None):
    """Steps 10 to 13 of Verification, in this order, each skipped when no member or option asks for it. Step 10
    begins with the post-quantum requirement, which `require_pq` turns on. Step 13 ends with the mode attestation
    that `require_attested_mode` asks for, checked against `attesters` and `mode_attestations`.

    `signed_at` is the iat of the signed object (a batch statement's, for a batched receipt), `signature` its raw
    octets, `signer` the key's JWK, `now` the relying party's time in Unix seconds, `key_status` the compact JWS of
    a key status list, `timestamp` the base64url token, and `tsa_certs` the DER certificates it trusts.
    """
    now = int(time.time()) if now is None else now
    if require_pq and signer.get("kty") != "AKP":
        raise VTRError(PQ_REQUIRED)
    check_key_window(signer, signed_at)
    revoked_at = None
    if key_status is not None:
        revoked_at = check_key_status(key_status, jwks, claims["iss"], signer["kid"], signed_at, now, allow_eddsa)
    if timestamp is None and require_timestamp:
        raise VTRError("the receipt carries no time stamp token and the relying party requires one")
    if timestamp is not None:
        stamped = verify_timestamp(timestamp, signature, tsa_certs)
        if signed_at > stamped + clock_skew:
            raise VTRError(f"iat {signed_at} is later than the time stamp time {stamped}")
        if revoked_at is not None and revoked_at <= stamped:
            raise VTRError(f"the signing key was revoked at {revoked_at} and the time stamp time {stamped} is not before that time")
    if max_age is not None:
        if claims["iat"] > now + clock_skew:
            raise VTRError(f"the receipt iat {claims['iat']} is in the future (now {now})")
        if now - claims["iat"] > max_age:
            raise VTRError(f"the receipt is stale, its age of {now - claims['iat']} seconds exceeds the maximum of {max_age} seconds")
    if require_nonce or expect_nonce is not None:
        if not isinstance(claims.get("nonce"), str) or not claims["nonce"]:
            raise VTRError("the receipt carries no nonce and the relying party requires one")
        if expect_nonce is not None and claims["nonce"] != expect_nonce:
            raise VTRError("the receipt nonce does not match the nonce the relying party issued")
    if require_attested_mode and (why := attested_mode_problem(claims, attesters, mode_attestations, allow_eddsa, now)):
        raise VTRError(why)


def verify(jws, jwks, profile=None, evidence=None, allow_eddsa=False, **relying_party):
    """(True, "valid") or (False, the first reason the receipt fails).

    allow_eddsa lets the verifier accept Ed25519 signatures, named Ed25519 on any receipt or EdDSA on a VTR 0.5 receipt.
    `relying_party` takes the optional checks of relying_party_checks, which are now, max_age, clock_skew,
    require_nonce, expect_nonce, key_status, timestamp, tsa_certs and require_timestamp. It also takes `admissions`
    and `grants`, arrays of compact JWS, `issuer_keys`, {iss: JWKS} for the anchors, grantors and delegates, and
    `required_parties`, which check_accepted reads.
    """
    sources = {k: relying_party.pop(k, None) for k in ("admissions", "grants", "issuer_keys", "required_parties", "checks")}
    try:
        header, claims, sig, jwk = _open_receipt(jws, jwks, allow_eddsa)
        check_claims(claims)
        check_accepted(claims, profile, header["kid"], jwks, allow_eddsa, **sources)
        check_against(claims, profile, evidence)
        relying_party_checks(claims, jwk, claims["iat"], sig, jwks, allow_eddsa=allow_eddsa, **relying_party)
        return True, "valid"
    except VTRError as err:
        return False, str(err)


# ---------------------------------------------------------------- hybrid receipts (one classical and one ML-DSA signature)

HYBRID_REFUSED = "a hybrid receipt has no timestamped, logged or batched form"


def is_hybrid(receipt):
    """True when `receipt` is a JSON object that carries a `signatures` member, the form of a hybrid receipt."""
    return isinstance(receipt, dict) and "signatures" in receipt


def hybrid_signatures(receipt):
    """The compact JWS of each signature of a hybrid receipt, in the order the receipt lists them.

    A hybrid receipt is a JWS in the General JSON Serialization of RFC 7515 Section 7.2.1 with exactly the members
    `payload` and `signatures`, and two signatures that each carry exactly `protected` and `signature`. Each signature
    covers its own protected header and the shared payload, so `protected.payload.signature` is an ordinary compact JWS.
    """
    if not isinstance(receipt, dict) or set(receipt) != HYBRID_MEMBERS:
        raise VTRError("a hybrid receipt carries exactly payload and signatures")
    sigs = receipt["signatures"]
    if not isinstance(receipt["payload"], str) or not isinstance(sigs, list) or len(sigs) != 2 or any(
            not isinstance(s, dict) or set(s) != {"protected", "signature"}
            or not isinstance(s["protected"], str) or not isinstance(s["signature"], str) for s in sigs):
        raise VTRError("a hybrid receipt carries exactly two signatures, each with protected and signature")
    return [f"{s['protected']}.{receipt['payload']}.{s['signature']}" for s in sigs]


def hybrid_pairing(headers):
    """Raises VTRError unless the verified headers of a hybrid receipt are one classical signature and one ML-DSA signature."""
    algs = [h["alg"] for h in headers]
    if sorted(a in PQ_ALGS for a in algs) != [False, True]:
        raise VTRError("a hybrid receipt carries one classical signature and one ML-DSA signature")


def verify_hybrid(receipt, jwks, profile=None, evidence=None, allow_eddsa=False, **relying_party):
    """(True, "valid") or (False, reason) for a hybrid receipt.

    Checks 1 to 5 of Verification apply to each signature in the order the receipt lists them, and the first failure
    is the reason. The receipt then needs one classical and one ML-DSA signature, which also meets `require_pq`. The
    checks that name a signing key, which are 6 and 10 to 13, apply to the key of each signature, and checks 7 to 9
    apply once to the shared claims.
    """
    sources = {k: relying_party.pop(k, None) for k in ("admissions", "grants", "issuer_keys", "required_parties", "checks")}
    relying_party.pop("require_pq", None)
    try:
        claims, signers = _verified(receipt, jwks, allow_eddsa)
        for kid, _, _, _ in signers:
            check_accepted(claims, profile, kid, jwks, allow_eddsa, **sources)
        check_against(claims, profile, evidence)
        for _, jwk, signed_at, sig in signers:
            relying_party_checks(claims, jwk, signed_at, sig, jwks, allow_eddsa=allow_eddsa, **relying_party)
        return True, "valid"
    except VTRError as err:
        return False, str(err)


# ---------------------------------------------------------------- batches under one signature (RFC 9162 Merkle tree)

def _leaf(d):
    return hashlib.sha256(b"\x00" + d).digest()


def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node(_root(leaves[:k]), _root(leaves[k:]))


def _path(index, leaves):
    if len(leaves) == 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return _path(index, leaves[:k]) + [_root(leaves[k:])]
    return _path(index - k, leaves[k:]) + [_root(leaves[:k])]


def sign_batch(claims_list, key, iss, iat=None):
    """Signs a batch once over the Merkle root of its receipts' digests. Returns one batched receipt per claims object."""
    for c in claims_list:
        _new(c, key)
    versions = {c["vtr_version"] for c in claims_list}
    if len(versions) > 1:
        raise VTRError("a batch carries receipts of one vtr_version")
    version = versions.pop() if versions else VTR_VERSION
    digests = [unb64u(digest(c)) for c in claims_list]
    leaves = [_leaf(d) for d in digests]
    root = _root(leaves)
    batch = _jws({"vtr_version": version, "iss": iss, "iat": int(iat if iat is not None else time.time()),
                  "tree_size": len(leaves), "root": b64u(root)}, key, BATCH_TYP)
    return [{"claims": c, "proof": {"leaf_index": i, "tree_size": len(leaves), "path": [b64u(h) for h in _path(i, leaves)],
                                    "batch": batch}} for i, c in enumerate(claims_list)]


def _root_from_path(index, size, leaf_hash, path):
    """RFC 9162 section 2.1.3.2: recomputes the root from an inclusion proof, or None when the proof is malformed."""
    if any(not isinstance(n, int) or isinstance(n, bool) for n in (index, size)) or not 0 <= index < size:
        return None
    fn, sn, r = index, size - 1, leaf_hash
    for p in path:
        if sn == 0:
            return None
        if fn % 2 == 1 or fn == sn:
            r = _node(p, r)
            if fn % 2 == 0:
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def _open_batched(claims, proof, jwks, allow_eddsa):
    """(batch header, batch statement, signature, jwk) of a batched receipt whose proof leads to the signed root. The JSON type
    of each member is checked before the member is used."""
    if not isinstance(proof, dict):
        raise VTRError("proof must be an object")
    header, batch, sig, jwk = _open(proof.get("batch"), jwks, BATCH_TYP, allow_eddsa)
    if not isinstance(batch, dict) or set(batch) != {"vtr_version", "iss", "iat", "tree_size", "root"} \
            or batch["vtr_version"] != claims["vtr_version"] or not _is_time(batch["iat"]):
        raise VTRError("the batch statement is malformed")
    if batch["iss"] != claims["iss"]:
        raise VTRError("the batch was signed by another issuer")
    if "tree_size" in proof and not _is_time(proof["tree_size"]):
        raise VTRError("tree_size must be an integer")
    if proof.get("tree_size") != batch["tree_size"]:
        raise VTRError("tree_size does not match the signed batch")
    path = proof.get("path")
    if not isinstance(path, list) or not all(isinstance(h, str) for h in path):
        raise VTRError("path must be an array of strings")
    if "leaf_index" in proof and not _is_time(proof["leaf_index"]):
        raise VTRError("leaf_index must be an integer")
    hashes = [unb64u(h) for h in path]
    try:
        leaf = _leaf(unb64u(digest(claims)))
    except RecursionError:
        raise VTRError("the claims are nested too deeply") from None
    root = _root_from_path(proof.get("leaf_index"), proof["tree_size"], leaf, hashes)
    if root is None or b64u(root) != batch["root"]:
        raise VTRError("the inclusion proof does not lead to the signed root")
    return header, batch, sig, jwk


def verify_batched(receipt, jwks, profile=None, evidence=None, allow_eddsa=False, **relying_party):
    """(True, "valid") or (False, reason) for one receipt from a signed batch.

    The key checks and the time stamp apply to the batch statement, which is what the issuer's key signed, and the
    freshness checks apply to the receipt's own claims.
    """
    sources = {k: relying_party.pop(k, None) for k in ("admissions", "grants", "issuer_keys", "required_parties", "checks")}
    try:
        if not isinstance(receipt, dict) or set(receipt) != {"claims", "proof"}:
            raise VTRError("a batched receipt carries exactly claims and proof")
        claims, proof = receipt["claims"], receipt["proof"]
        check_claims(claims)
        batch_header, batch, batch_sig, batch_jwk = _open_batched(claims, proof, jwks, allow_eddsa)
        check_accepted(claims, profile, batch_header["kid"], jwks, allow_eddsa, **sources)
        check_against(claims, profile, evidence)
        relying_party_checks(claims, batch_jwk, batch["iat"], batch_sig, jwks, allow_eddsa=allow_eddsa, **relying_party)
        return True, "valid"
    except VTRError as err:
        return False, str(err)
    except (KeyError, TypeError) as err:
        return False, f"malformed batched receipt ({err})"




# ---------------------------------------------------------------- CBOR and COSE_Sign1 (RFC 8949, RFC 9052)
#
# A small codec for the CBOR subset a COSE_Sign1 message needs, with no dependency. It reads only the deterministic
# encoding of RFC 8949 section 4.2.1 (shortest integer heads, definite lengths, map keys in bytewise order of their
# encodings) and writes the same, so a message has one byte form. Floating point numbers, simple values other than
# false, true and null, and tags other than 18 are refused because no VTR message uses them.

COSE_TAG = 18  # RFC 9052 section 4.2, COSE_Sign1
COSE_ALGS = {-9: "ES256", -19: "Ed25519", -48: "ML-DSA-44", -49: "ML-DSA-65", -50: "ML-DSA-87"}  # RFC 9864 and RFC 9964
COSE_ALG_OF = {"ES256": -9, "Ed25519": -19, "ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50}
COSE_ALG, COSE_CTYPE, COSE_KID, COSE_CWT = 1, 3, 4, 15
COSE_RECEIPTS, COSE_VDS, COSE_VDP = 394, 395, 396  # RFC 9942
CWT_ISS, CWT_SUB = 1, 2
RECEIPT_CTYPE = "application/json"
TREE_HEAD_CTYPE = "application/vtr-tree-head+json"  # not registered with IANA
VDS_RFC9162_SHA256 = 1
_CBOR_MALFORMED = "the CBOR is malformed"
_CBOR_NOT_DETERMINISTIC = "the CBOR is not in deterministic form"
_CBOR_MAX_INT = 2 ** 53


class Tag:
    """A CBOR tagged value. Only tag 18 is read or written."""

    def __init__(self, tag, value):
        self.tag, self.value = tag, value


def _cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    raise VTRError(_CBOR_MALFORMED)


def cbor_encode(v):
    """The deterministic CBOR encoding of an int, str, bytes, list, dict, None, bool or Tag."""
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        if abs(v) > _CBOR_MAX_INT:
            raise VTRError(_CBOR_MALFORMED)
        return _cbor_head(0, v) if v >= 0 else _cbor_head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return _cbor_head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        raw = v.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(v, list):
        return _cbor_head(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    if isinstance(v, dict):
        pairs = sorted((cbor_encode(k), cbor_encode(x)) for k, x in v.items())
        return _cbor_head(5, len(pairs)) + b"".join(k + x for k, x in pairs)
    if isinstance(v, Tag):
        return _cbor_head(6, v.tag) + cbor_encode(v.value)
    raise VTRError(_CBOR_MALFORMED)


def _cbor_item(data, pos, depth):
    if depth > 8 or pos >= len(data):
        raise VTRError(_CBOR_MALFORMED)
    major, info = data[pos] >> 5, data[pos] & 31
    pos += 1
    if info < 24:
        n = info
    elif info < 28:
        size = 1 << (info - 24)
        if pos + size > len(data):
            raise VTRError(_CBOR_MALFORMED)
        n = int.from_bytes(data[pos:pos + size], "big")
        pos += size
        if major == 7:
            raise VTRError(_CBOR_MALFORMED)
        if n < (24, 256, 65536, 2 ** 32)[info - 24]:
            raise VTRError(_CBOR_NOT_DETERMINISTIC)
    else:
        raise VTRError(_CBOR_MALFORMED)  # reserved values and indefinite lengths
    if major == 0:
        if n > _CBOR_MAX_INT:
            raise VTRError(_CBOR_MALFORMED)
        return n, pos
    if major == 1:
        if n >= _CBOR_MAX_INT:
            raise VTRError(_CBOR_MALFORMED)
        return -1 - n, pos
    if major in (2, 3):
        if pos + n > len(data):
            raise VTRError(_CBOR_MALFORMED)
        raw = bytes(data[pos:pos + n])
        if major == 2:
            return raw, pos + n
        try:
            return raw.decode("utf-8"), pos + n
        except UnicodeDecodeError:
            raise VTRError(_CBOR_MALFORMED) from None
    if major == 4:
        if n > len(data) - pos:
            raise VTRError(_CBOR_MALFORMED)
        out = []
        for _ in range(n):
            item, pos = _cbor_item(data, pos, depth + 1)
            out.append(item)
        return out, pos
    if major == 5:
        if n > len(data) - pos:
            raise VTRError(_CBOR_MALFORMED)
        out, last = {}, None
        for _ in range(n):
            start = pos
            key, pos = _cbor_item(data, pos, depth + 1)
            if isinstance(key, bool) or not isinstance(key, (int, str)):
                raise VTRError(_CBOR_MALFORMED)
            encoded = bytes(data[start:pos])
            if last is not None and encoded <= last:
                raise VTRError(_CBOR_NOT_DETERMINISTIC)  # unsorted or repeated key
            last = encoded
            out[key], pos = _cbor_item(data, pos, depth + 1)
        return out, pos
    if major == 6:
        if n != COSE_TAG:
            raise VTRError(_CBOR_MALFORMED)
        item, pos = _cbor_item(data, pos, depth + 1)
        return Tag(n, item), pos
    if n == 20:
        return False, pos
    if n == 21:
        return True, pos
    if n == 22:
        return None, pos
    raise VTRError(_CBOR_MALFORMED)


def cbor_decode(data):
    """The value of one deterministic CBOR item, or a VTRError. Trailing bytes are refused."""
    item, pos = _cbor_item(bytes(data), 0, 0)
    if pos != len(data):
        raise VTRError(_CBOR_MALFORMED)
    return item


def _is_cose(receipt):
    """A COSE_Sign1 receipt is bytes or the base64url text of bytes, and a compact JWS always has two dots."""
    return isinstance(receipt, (bytes, bytearray)) or (isinstance(receipt, str) and "." not in receipt)


def _cose_bytes(receipt):
    if isinstance(receipt, (bytes, bytearray)):
        return bytes(receipt)
    try:
        return unb64u(receipt)
    except VTRError as err:  # text with no dot that is not base64url was never a compact JWS either
        raise VTRError(f"not a compact JWS or a COSE_Sign1 message ({err})") from None


def _sig_structure(protected, payload):
    """RFC 9052 section 4.4 for a COSE_Sign1 with no external data."""
    return cbor_encode(["Signature1", protected, b"", payload])


def cose_sign1(payload, key, protected_map, unprotected=None):
    """A tagged COSE_Sign1 over `payload` under `protected_map`, with `alg` and `kid` filled from `key`."""
    protected = cbor_encode({**protected_map, COSE_ALG: COSE_ALG_OF[key.alg], COSE_KID: unb64u(key.jwk()["kid"])})
    return cbor_encode(Tag(COSE_TAG, [protected, unprotected or {}, payload, key.sign(_sig_structure(protected, payload))]))


def sign_cose(claims, key):
    """The COSE_Sign1 serialization of a receipt. The payload is the canonical claims, the bytes a JWS carries as its
    payload, and the protected header follows the SCITT And COSE Profile of vtr/spec.md."""
    _new(claims, key)
    return cose_sign1(canonical(claims).encode("utf-8"), key,
                      {COSE_CTYPE: RECEIPT_CTYPE, COSE_CWT: {CWT_ISS: claims["iss"], CWT_SUB: claims["sub"]}})


def _cose_parts(data):
    """(protected bytes, protected map, unprotected map, payload or None, signature) of a tagged COSE_Sign1."""
    msg = cbor_decode(data)
    if not isinstance(msg, Tag) or not isinstance(msg.value, list) or len(msg.value) != 4:
        raise VTRError("not a COSE_Sign1 message")
    protected, unprotected, payload, sig = msg.value
    if not isinstance(protected, bytes) or not isinstance(unprotected, dict) or not isinstance(sig, bytes) \
            or not (payload is None or isinstance(payload, bytes)):
        raise VTRError("not a COSE_Sign1 message")
    pmap = cbor_decode(protected)
    if not isinstance(pmap, dict):
        raise VTRError("the protected header is not a map")
    return protected, pmap, unprotected, payload, sig


def _cose_signer(pmap, jwks, allow_eddsa):
    """The JWK, its Key and the kid text for a COSE protected header, with the checks Envelope makes for a JWS."""
    alg = pmap.get(COSE_ALG)
    if isinstance(alg, bool) or not isinstance(alg, (int, str)):
        raise VTRError("alg must be an integer")
    if alg not in COSE_ALGS:
        raise VTRError(f"alg {alg} is not allowed")
    if COSE_ALGS[alg] not in PQ_ALGS and COSE_ALGS[alg] != "ES256" and not allow_eddsa:
        raise VTRError(f"{COSE_ALGS[alg]} receipts are refused unless the verifier allows Ed25519")
    if not isinstance(pmap.get(COSE_KID), bytes):
        raise VTRError("kid must be a byte string")
    kid = b64u(pmap[COSE_KID])
    jwk = _find_key(jwks, kid)
    if jwk is None:
        raise VTRError("no key in the key set has this kid")
    if thumbprint(jwk) != kid:
        raise VTRError("kid is not the RFC 7638 thumbprint of its key")
    key = Key.from_jwk(jwk)
    check_jwk(jwk, key.alg)
    if key.alg != COSE_ALGS[alg]:
        raise VTRError("alg does not match the key type")
    return jwk, key, kid


def _cose_cwt(pmap):
    cwt = pmap.get(COSE_CWT)
    if not isinstance(cwt, dict) or set(cwt) != {CWT_ISS, CWT_SUB} or not all(isinstance(v, str) for v in cwt.values()):
        raise VTRError("the CWT claims must carry exactly iss and sub as text")
    return cwt


def _cose_statement(data, jwks, allow_eddsa, ctype):
    """The checks a signed statement needs, which are the header, the key and the signature. Returns the parts,
    the protected map, the JWK and the kid."""
    protected, pmap, unprotected, payload, sig = _cose_parts(data)
    if set(pmap) != {COSE_ALG, COSE_CTYPE, COSE_KID, COSE_CWT}:
        raise VTRError("the protected header must carry exactly alg, content type, kid and CWT claims")
    if pmap[COSE_CTYPE] != ctype:
        raise VTRError(f"the content type must be {ctype}")
    _cose_cwt(pmap)
    if payload is None:
        raise VTRError("the payload must not be detached")
    jwk, key, kid = _cose_signer(pmap, jwks, allow_eddsa)
    if not key.check(_sig_structure(protected, payload), sig):
        raise VTRError("bad signature")
    return pmap, payload, sig, unprotected, jwk, kid


def _open_cose_receipt(receipt, jwks, allow_eddsa):
    """(header, claims, signature, jwk) of a COSE_Sign1 receipt, in the shape _open returns for a JWS."""
    pmap, payload, sig, unprotected, jwk, kid = _cose_statement(_cose_bytes(receipt), jwks, allow_eddsa, RECEIPT_CTYPE)
    if unprotected:
        raise VTRError("the unprotected header must be empty")
    try:
        claims = trp.parse_json_nested(payload.decode("utf-8"))
    except VTRError:
        raise
    except (ValueError, TypeError) as err:
        raise VTRError(f"malformed payload ({err})") from None
    if payload != canonical(claims).encode("utf-8"):
        raise VTRError("header or payload is not in RFC 8785 canonical form")
    if COSE_ALGS[pmap[COSE_ALG]] in PQ_ALGS:
        _pq_version(TYP, claims)
    cwt = pmap[COSE_CWT]
    if not isinstance(claims, dict) or cwt[CWT_ISS] != claims.get("iss") or cwt[CWT_SUB] != claims.get("sub"):
        raise VTRError("the CWT claims do not equal the receipt's iss and sub")
    return {"alg": COSE_ALGS[pmap[COSE_ALG]], "kid": kid, "typ": TYP}, claims, sig, jwk


def _open_receipt(receipt, jwks, allow_eddsa):
    if _is_cose(receipt):
        return _open_cose_receipt(receipt, jwks, allow_eddsa)
    return _open(receipt, jwks, TYP, allow_eddsa)


# ---------------------------------------------------------------- issuer log (RFC 9162 Merkle tree over every receipt)
#
# An append-only log of every receipt an issuer emits, across all subjects. The leaves are receipt digests, the tree
# follows RFC 9162 section 2.1, and the issuer signs tree heads (size, root, time) with its receipt key under its own
# typ. A receipt MAY travel with its leaf index, an inclusion proof and a tree head in a logged receipt. vtr/spec.md,
# Issuer Log, is normative.

TREE_HEAD_TYP = "vtr-tree-head+jwt"
HEAD_MEMBERS = {"vtr_version", "iss", "iat", "tree_size", "root"}
LOG_MEMBERS = {"leaf_index", "tree_size", "path", "tree_head"}
ANCHOR_METHODS = ("rfc3161", "scitt")
LOG_MALFORMED = "the log member must carry leaf_index, tree_size, path and tree_head and may carry anchors"


def _subproof(m, leaves, complete):
    """RFC 9162 section 2.1.4.1, SUBPROOF(m, D_n, b)."""
    n = len(leaves)
    if m == n:
        return [] if complete else [_root(leaves)]
    k = _split(n)
    if m <= k:
        return _subproof(m, leaves[:k], complete) + [_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [_root(leaves[:k])]


def _consistent(first, second, path, first_hash, second_hash):
    """RFC 9162 section 2.1.4.2. True when `path` proves the tree of `first` entries is a prefix of the tree of
    `second` entries with these two roots."""
    if not path or not 0 < first < second:
        return False
    path = list(path)
    if first & (first - 1) == 0:
        path.insert(0, first_hash)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _node(c, fr), _node(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = _node(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_hash and sr == second_hash and sn == 0


class IssuerLog:
    """The issuer side of the log, held in memory. A production log persists `digests` and never rewrites an entry."""

    def __init__(self, iss, key, digests=()):
        self.iss, self.key = iss, key
        self.digests = list(digests)
        self._leaves = [_leaf(unb64u(d)) for d in self.digests]

    def __len__(self):
        return len(self._leaves)

    def append(self, claims):
        """Adds a receipt by its claims digest and returns its leaf index."""
        _new(claims, pq=True)  # the log may hold receipts of a hybrid issuer, whose version 0.7 needs no grant_digest claim
        if claims["iss"] != self.iss:
            raise VTRError("the receipt was issued by another issuer")
        self.digests.append(digest(claims))
        self._leaves.append(_leaf(unb64u(self.digests[-1])))
        return len(self._leaves) - 1

    def _size(self, size):
        size = len(self) if size is None else size
        if not 1 <= size <= len(self):
            raise VTRError("tree size is outside the log")
        return size

    def root(self, size=None):
        return _root(self._leaves[:self._size(size)])

    def tree_head(self, size=None, iat=None):
        """The signed tree head, a compact JWS with typ vtr-tree-head+jwt."""
        size = self._size(size)
        return _jws({"vtr_version": VTR_VERSION, "iss": self.iss, "iat": int(iat if iat is not None else time.time()),
                     "tree_size": size, "root": b64u(self.root(size))}, self.key, TREE_HEAD_TYP)

    def inclusion_proof(self, index, size=None):
        size = self._size(size)
        if not 0 <= index < size:
            raise VTRError("leaf index is outside the tree")
        return {"leaf_index": index, "tree_size": size, "path": [b64u(h) for h in _path(index, self._leaves[:size])]}

    def consistency_proof(self, first, second=None):
        """The RFC 9162 consistency proof between the tree of `first` entries and the tree of `second` entries."""
        second = self._size(second)
        if not 0 < first <= second:
            raise VTRError("the first tree size must be from 1 to the second")
        return [] if first == second else [b64u(h) for h in _subproof(first, self._leaves[:second], True)]

    def logged(self, receipt, index, size=None, iat=None):
        """A logged receipt, the JSON object that carries a receipt beside its inclusion proof and a tree head."""
        return {"receipt": receipt, "log": dict(self.inclusion_proof(index, size), tree_head=self.tree_head(size, iat))}


def _check_head(head):
    if not isinstance(head, dict) or set(head) != HEAD_MEMBERS or not isinstance(head["root"], str) \
            or not _is_time(head["iat"]) or head["vtr_version"] not in VERSIONS or not isinstance(head["iss"], str) \
            or not isinstance(head["tree_size"], int) or isinstance(head["tree_size"], bool) or not 1 <= head["tree_size"] < 2 ** 53:
        raise VTRError("the tree head is malformed")
    try:
        if len(unb64u(head["root"])) != 32:
            raise VTRError("the tree head is malformed")
    except VTRError:
        raise VTRError("the tree head is malformed") from None


def open_tree_head(head_jws, jwks, allow_eddsa=False, label="the tree head"):
    """(claims, signature, jwk) of a signed tree head, or a VTRError whose text starts with `label`."""
    try:
        _, head, sig, jwk = _open(head_jws, jwks, TREE_HEAD_TYP, allow_eddsa)
    except VTRError as err:
        raise VTRError(f"{label} is invalid ({err})") from None
    try:
        _check_head(head)
    except VTRError:
        raise VTRError(f"{label} is malformed") from None
    check_key_window(jwk, head["iat"], f"{label} signing key")
    return head, sig, jwk


def _hashes(items, what):
    if not isinstance(items, list):
        raise VTRError(f"{what} is malformed")
    try:
        out = [unb64u(h) for h in items]
    except VTRError:
        raise VTRError(f"{what} is malformed") from None
    if any(len(h) != 32 for h in out):
        raise VTRError(f"{what} is malformed")
    return out


def check_inclusion(claims, log, jwks, *, allow_eddsa=False, tsa_certs=None, transparency_keys=None,
                    clock_skew=DEFAULT_CLOCK_SKEW):
    """Checks the log member of a logged receipt against the claims it travels with. Raises a VTRError."""
    if not isinstance(log, dict) or not (LOG_MEMBERS <= set(log) <= LOG_MEMBERS | {"anchors"}):
        raise VTRError(LOG_MALFORMED)
    head, head_sig, _ = open_tree_head(log["tree_head"], jwks, allow_eddsa)
    if head["iss"] != claims["iss"]:
        raise VTRError("the tree head was signed by another issuer")
    if not _is_time(log["tree_size"]):
        raise VTRError("tree_size must be an integer")
    if log["tree_size"] != head["tree_size"]:
        raise VTRError("tree_size does not match the signed tree head")
    path = _hashes(log["path"], "the inclusion proof")
    if not _is_time(log["leaf_index"]):
        raise VTRError("leaf_index must be an integer")
    root = _root_from_path(log["leaf_index"], log["tree_size"], _leaf(unb64u(digest(claims))), path)
    if root is None or b64u(root) != head["root"]:
        raise VTRError("the inclusion proof does not lead to the signed root")
    if "anchors" in log:
        check_anchors(log["tree_head"], head, head_sig, log["anchors"], jwks, allow_eddsa=allow_eddsa,
                      tsa_certs=tsa_certs, transparency_keys=transparency_keys, clock_skew=clock_skew)


def check_consistency(statement, jwks, allow_eddsa=False):
    """Checks a consistency statement `{first, second, proof}`, two signed tree heads and the RFC 9162 proof between
    them. Raises a VTRError."""
    if not isinstance(statement, dict) or set(statement) != {"first", "second", "proof"}:
        raise VTRError("a consistency statement carries exactly first, second and proof")
    one, _, _ = open_tree_head(statement["first"], jwks, allow_eddsa, "the first tree head")
    two, _, _ = open_tree_head(statement["second"], jwks, allow_eddsa, "the second tree head")
    if one["iss"] != two["iss"]:
        raise VTRError("the tree heads are from different issuers")
    path = _hashes(statement["proof"], "the consistency proof")
    n1, n2 = one["tree_size"], two["tree_size"]
    if n1 > n2:
        raise VTRError("the first tree head is larger than the second")
    if n1 == n2:
        if path:
            raise VTRError("the consistency proof is malformed")
        if one["root"] != two["root"]:
            raise VTRError("the tree heads have the same size and different roots")
        return
    if not _consistent(n1, n2, path, unb64u(one["root"]), unb64u(two["root"])):
        raise VTRError("the consistency proof does not lead to both signed roots")


def audit_log(dump, jwks, allow_eddsa=False):
    """Checks a published copy of a log, `{tree_head, entries}` with an optional `must_contain` list of receipt
    digests, against the signed tree head. `must_contain` is how a relying party shows that a receipt it holds was
    left out. Raises a VTRError."""
    if not isinstance(dump, dict) or not ({"tree_head", "entries"} <= set(dump) <= {"tree_head", "entries", "must_contain"}):
        raise VTRError("a log copy carries tree_head and entries and may carry must_contain")
    head, _, _ = open_tree_head(dump["tree_head"], jwks, allow_eddsa)
    entries = _hashes(dump["entries"], "the log entries")
    if len(entries) != head["tree_size"]:
        raise VTRError(f"the log has {len(entries)} entries and the tree head names {head['tree_size']}")
    if not entries or b64u(_root([_leaf(e) for e in entries])) != head["root"]:
        raise VTRError("the log entries do not lead to the signed root")
    wanted = dump.get("must_contain", [])
    if not isinstance(wanted, list) or not all(isinstance(d, str) for d in wanted):
        raise VTRError("must_contain must be an array of strings")
    for d in wanted:
        if d not in dump["entries"]:
            raise VTRError(f"the log does not contain the receipt {d}")


# ---------------------------------------------------------------- anchoring a tree head

def sign_scitt_statement(head_jws, key):
    """The SCITT signed statement for a tree head, a COSE_Sign1 whose payload is the canonical form of the head's
    claims, the same bytes the head's JWS carries as its payload."""
    payload = unb64u(head_jws.split(".")[1])
    head = trp.parse_json_nested(payload.decode("utf-8"))
    return cose_sign1(payload, key, {COSE_CTYPE: TREE_HEAD_CTYPE, COSE_CWT: {CWT_ISS: head["iss"], CWT_SUB: log_subject(head["iss"])}})


def log_subject(iss):
    """The CWT `sub` of the SCITT statements for an issuer's log."""
    return f"{iss}#vtr-log"


def _receipt_checked(receipt_bytes, statement, transparency_keys):
    """One COSE Receipt of RFC 9942 for RFC9162_SHA256 against the statement it covers."""
    protected, pmap, unprotected, payload, sig = _cose_parts(receipt_bytes)
    if set(pmap) != {COSE_ALG, COSE_VDS, COSE_KID}:
        raise VTRError("the receipt protected header must carry exactly alg, vds and kid")
    if pmap[COSE_VDS] != VDS_RFC9162_SHA256:
        raise VTRError("the receipt does not use the RFC9162_SHA256 verifiable data structure")
    if payload is not None:
        raise VTRError("the receipt payload must be detached")
    vdp = unprotected.get(COSE_VDP) if set(unprotected) == {COSE_VDP} else None
    proofs = vdp.get(-1) if isinstance(vdp, dict) and set(vdp) == {-1} else None
    if not isinstance(proofs, list) or not proofs or not all(isinstance(p, bytes) for p in proofs):
        raise VTRError("the receipt carries no inclusion proof")
    content = cbor_decode(proofs[0])
    if not (isinstance(content, list) and len(content) == 3 and all(isinstance(n, int) and not isinstance(n, bool) for n in content[:2])
            and isinstance(content[2], list) and content[2] and all(isinstance(h, bytes) and len(h) == 32 for h in content[2])):
        raise VTRError("the receipt inclusion proof is malformed")
    size, index, path = content
    root = _root_from_path(index, size, _leaf(statement), path)
    if root is None:
        raise VTRError("the receipt inclusion proof does not lead to a root")
    jwk, key, _ = _cose_signer(pmap, transparency_keys, allow_eddsa=True)
    if not key.check(_sig_structure(protected, root), sig):
        raise VTRError("the receipt signature is invalid")


def check_scitt_anchor(statement_b64u, head_jws, head, jwks, transparency_keys, allow_eddsa=False):
    """A transparent statement for a tree head. The issuer's signature, the payload and at least one receipt from a
    trusted transparency service must check out. Raises a VTRError."""
    data = _cose_bytes(statement_b64u)
    pmap, payload, _, unprotected, _, _ = _cose_statement(data, jwks, allow_eddsa, TREE_HEAD_CTYPE)
    if payload != unb64u(head_jws.split(".")[1]):
        raise VTRError("the SCITT statement does not carry this tree head")
    cwt = pmap[COSE_CWT]
    if cwt[CWT_ISS] != head["iss"] or cwt[CWT_SUB] != log_subject(head["iss"]):
        raise VTRError("the SCITT statement CWT claims do not match the tree head")
    if set(unprotected) - {COSE_RECEIPTS} or not isinstance(unprotected.get(COSE_RECEIPTS), list) or not unprotected[COSE_RECEIPTS]:
        raise VTRError("the SCITT statement carries no receipt")
    if not transparency_keys:
        raise VTRError("the verifier has no trusted transparency service key to check the SCITT anchor against")
    registered = _cose_bytes_statement_without_receipts(data)
    first = None
    for r in unprotected[COSE_RECEIPTS]:
        try:
            if not isinstance(r, bytes):
                raise VTRError("the receipt is malformed")
            _receipt_checked(r, registered, transparency_keys)
            return
        except VTRError as err:
            first = first or err
    raise first


def _cose_bytes_statement_without_receipts(data):
    """The signed statement as a transparency service registers it, which has an empty unprotected header."""
    protected, _, _, payload, sig = _cose_parts(data)
    return cbor_encode(Tag(COSE_TAG, [protected, {}, payload, sig]))


def check_anchors(head_jws, head, head_sig, anchors, jwks, *, allow_eddsa=False, tsa_certs=None, transparency_keys=None,
                  clock_skew=DEFAULT_CLOCK_SKEW):
    """Verifies each anchor of a tree head, in order. Raises a VTRError at the first that fails."""
    if not isinstance(anchors, list) or not anchors:
        raise VTRError("anchors must be a non-empty array")
    for a in anchors:
        method = a.get("method") if isinstance(a, dict) else None
        if method not in ANCHOR_METHODS:
            raise VTRError("the anchor method must be rfc3161 or scitt")
        member = "token" if method == "rfc3161" else "statement"
        if set(a) != {"method", member} or not isinstance(a[member], str):
            raise VTRError(f"an anchor with method {method} must carry exactly method and {member}")
        if method == "rfc3161":
            stamped = verify_timestamp(a["token"], head_sig, tsa_certs)
            if head["iat"] > stamped + clock_skew:
                raise VTRError(f"the tree head iat {head['iat']} is later than the anchor time {stamped}")
        else:
            check_scitt_anchor(a["statement"], head_jws, head, jwks, transparency_keys, allow_eddsa)


# ---------------------------------------------------------------- one entry point

def unwrap_container(obj):
    """(receipt, time stamp token or None, log or None) from a timestamped or logged receipt."""
    if not isinstance(obj, dict) or "log" not in obj:
        receipt, token = unwrap_timestamped(obj)
        return receipt, token, None
    if set(obj) - {"receipt", "timestamp", "log"} or "receipt" not in obj:
        raise VTRError("a logged receipt carries only receipt, log and timestamp")
    if obj["log"] is None:
        raise VTRError(LOG_MALFORMED)
    token = unwrap_timestamped({"receipt": obj["receipt"], "timestamp": obj["timestamp"]})[1] if "timestamp" in obj else None
    return obj["receipt"], token, obj["log"]


def _claims_of(receipt):
    """The claims of a receipt that already verified, for the checks that follow."""
    if isinstance(receipt, dict):
        return receipt["claims"]
    if _is_cose(receipt):
        return trp.parse_json_nested(_cose_parts(_cose_bytes(receipt))[3].decode("utf-8"))
    return trp.parse_json_nested(unb64u(receipt.split(".")[1]).decode("utf-8"))


# ---------------------------------------------------------------- nonce consumption store
#
# A relying party that must accept each receipt once keeps a store of the receipts it accepted. The store records the issuer,
# the signing key, the nonce (or the digest of the claims when the receipt has none) and the time at which the receipt stops
# being fresh, and it refuses a second presentation of the same receipt until that time and the clock skew have passed.
# vtr/spec.md, Replay Store, is normative. The file store serves one host. A relying party with several hosts supplies a shared
# store that implements NonceStore.

REPLAYED = "the receipt was already presented to this relying party"
NONCE_STORE_NEEDS_AGE = "the nonce store needs a maximum receipt age"
NONCE_STORE_MALFORMED = "the nonce store file is malformed"
NONCE_STORE_LOCK = "the nonce store lock could not be taken"
NONCE_STORE_LOCK_TIMEOUT = 10.0  # seconds a process waits for the lock file of the file store


def receipt_identifier(claims):
    """The name a nonce store records for a receipt, `nonce:` and the nonce when the receipt carries one and `digest:` and the
    digest of its claims otherwise."""
    nonce = claims.get("nonce")
    return "nonce:" + nonce if isinstance(nonce, str) and nonce else "digest:" + digest(claims)


class NonceStore:
    """The interface of a nonce consumption store. `consume` returns True and records the receipt when it is new, and returns
    False when the store has an unexpired entry for the same issuer and identifier. It MUST check and record as one atomic
    step, so two verifiers that race on the same receipt see exactly one True. An entry is unexpired until `expiry` plus the
    clock skew has passed, and the store prunes older entries."""

    def consume(self, issuer, kid, ident, expiry, now):
        raise NotImplementedError

    def peek(self, issuer, ident, now):
        """True when the store has an unexpired entry for the issuer and the identifier. It records nothing, and a receipt set
        uses it to check each receipt before it records any of them."""
        raise NotImplementedError


class MemoryNonceStore(NonceStore):
    """A store in the memory of one process, for tests and for a verifier that lives as long as its relying party."""

    def __init__(self, clock_skew=DEFAULT_CLOCK_SKEW):
        self.clock_skew = clock_skew
        self._seen = {}
        self._lock = threading.Lock()

    def consume(self, issuer, kid, ident, expiry, now):
        with self._lock:
            self._seen = {k: v for k, v in self._seen.items() if v[1] + self.clock_skew >= now}
            if (issuer, ident) in self._seen:
                return False
            self._seen[(issuer, ident)] = (kid, expiry)
            return True

    def peek(self, issuer, ident, now):
        with self._lock:
            return (issuer, ident) in self._seen and self._seen[(issuer, ident)][1] + self.clock_skew >= now


class FileNonceStore(NonceStore):
    """A store in one file of JSON lines, `{"exp", "id", "iss", "kid"}` on each line, shared by the processes of one host.

    A process takes the lock by creating `PATH.lock` with O_EXCL, reads the file, prunes entries past their expiry plus the
    clock skew, appends the new entry, writes a temporary file beside the store and renames it over the store, then removes the
    lock. A process that finds the lock waits up to `lock_timeout` seconds and then raises VTRError. A process that dies
    while it owns the lock leaves the file behind, and an operator removes it. The store works on one host and one local file
    system. The Node.js verifier reads and writes the same file format and takes the same lock."""

    def __init__(self, path, clock_skew=DEFAULT_CLOCK_SKEW, lock_timeout=NONCE_STORE_LOCK_TIMEOUT):
        self.path = os.fspath(path)
        self.clock_skew = clock_skew
        self.lock_timeout = lock_timeout

    @contextlib.contextmanager
    def _locked(self):
        lock = self.path + ".lock"
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        deadline = time.monotonic() + self.lock_timeout
        while True:
            try:
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                break
            except FileExistsError:
                if time.monotonic() > deadline:
                    raise VTRError(NONCE_STORE_LOCK) from None
                time.sleep(0.005)
        try:
            os.write(fd, str(os.getpid()).encode("ascii"))
            os.close(fd)
            yield
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(lock)

    def _read(self):
        try:
            text = Path(self.path).read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        out = []
        for line in text.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                raise VTRError(NONCE_STORE_MALFORMED) from None
            if not isinstance(e, dict) or set(e) != {"exp", "id", "iss", "kid"} or not _is_time(e["exp"]) \
                    or not all(isinstance(e[k], str) for k in ("id", "iss", "kid")):
                raise VTRError(NONCE_STORE_MALFORMED)
            out.append(e)
        return out

    def _write(self, entries):
        tmp = f"{self.path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for e in entries:
                f.write(json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def consume(self, issuer, kid, ident, expiry, now):
        with self._locked():
            kept = [e for e in self._read() if e["exp"] + self.clock_skew >= now]
            fresh = not any(e["iss"] == issuer and e["id"] == ident for e in kept)
            if fresh:
                kept.append({"exp": expiry, "id": ident, "iss": issuer, "kid": kid})
            self._write(kept)
            return fresh

    def peek(self, issuer, ident, now):
        with self._locked():
            return any(e["iss"] == issuer and e["id"] == ident and e["exp"] + self.clock_skew >= now for e in self._read())


def _consume(store, claims, kid, max_age, now):
    """True when `store` accepts the receipt once. The entry expires when the receipt stops being fresh."""
    return store.consume(claims["iss"], kid, receipt_identifier(claims), claims["iat"] + max_age, now)


def _halt():
    """The halt module (Section 17.5 of the specification), imported when a profile declares a halt feed."""
    if (__package__ or "").split(".")[0] == "trust_requirements_profile":
        from . import halt
    else:
        import halt
    return halt


def verify_any(receipt, jwks, **kw):
    """The check of _verify_any_replay followed by the halt check. `halt` is None or the halt options of halt.prepare, which a profile that declares a halt feed
    needs, and a receipt issued at or after an effective halt notice in scope is refused with the reason `halted`."""
    opts = kw.pop("halt", None)
    ok, reason = _verify_any_replay(receipt, jwks, **kw)
    return _halt().gate(ok, reason, receipt, jwks, kw.get("profile"), opts, kw.get("now"), kw.get("allow_eddsa", False), kw.get("tsa_certs"))


def _verify_any_replay(receipt, jwks, **kw):
    """The check of whatever `receipt` is, with the reason it fails. `nonce_store` is a NonceStore that records each receipt
    that passes every check and refuses a second presentation with the reason REPLAYED. It needs `max_age`, because the entry
    of a receipt expires when the receipt stops being fresh. Without it the check is as before.
    """
    store = kw.pop("nonce_store", None)
    if store is None:
        return _verify_any(receipt, jwks, **kw)
    if kw.get("max_age") is None:
        return False, NONCE_STORE_NEEDS_AGE
    ok, reason = _verify_any(receipt, jwks, **kw)
    if not ok or (isinstance(receipt, dict) and ("entries" in receipt or ("proof" in receipt and "first" in receipt))):
        return ok, reason
    try:
        inner = unwrap_container(receipt)[0] if isinstance(receipt, dict) and "receipt" in receipt else receipt
        claims, signers = _verified(inner, jwks, kw.get("allow_eddsa", False))
        now = kw.get("now")
        if not _consume(store, claims, "+".join(k for k, _, _, _ in signers), kw["max_age"], int(time.time()) if now is None else now):
            return False, REPLAYED
    except VTRError as err:
        return False, str(err)
    return True, "valid"


def _verify_any(receipt, jwks, **kw):
    """The check of whatever `receipt` is, with the reason it fails.

    `receipt` is a compact JWS, a COSE_Sign1 message (bytes or base64url text), a batched receipt `{claims, proof}`,
    a timestamped receipt `{receipt, timestamp}`, a logged receipt `{receipt, log, timestamp?}`, a consistency
    statement `{first, second, proof}` or a log copy `{tree_head, entries}`. Besides the options of
    relying_party_checks, `require_inclusion` refuses a receipt with no log member and `transparency_keys` is the key
    set of the SCITT transparency services the relying party trusts.
    """
    require_inclusion = kw.pop("require_inclusion", False)
    transparency_keys = kw.pop("transparency_keys", None)
    allow_eddsa = kw.get("allow_eddsa", False)
    try:
        if isinstance(receipt, dict) and "proof" in receipt and "first" in receipt:
            check_consistency(receipt, jwks, allow_eddsa)
            return True, "valid"
        if isinstance(receipt, dict) and "entries" in receipt:
            audit_log(receipt, jwks, allow_eddsa)
            return True, "valid"
        log = None
        if isinstance(receipt, dict) and "receipt" in receipt:
            receipt, kw["timestamp"], log = unwrap_container(receipt)
            if is_hybrid(receipt):
                return False, HYBRID_REFUSED
    except VTRError as err:
        return False, str(err)
    if is_hybrid(receipt):
        ok, reason = verify_hybrid(receipt, jwks, **kw)
        if ok and require_inclusion:
            return False, "the receipt carries no log inclusion proof and the relying party requires one"
        return ok, reason
    ok, reason = (verify(receipt, jwks, **kw) if isinstance(receipt, (str, bytes, bytearray)) else verify_batched(receipt, jwks, **kw))
    if not ok:
        return ok, reason
    try:
        if log is None:
            if require_inclusion:
                raise VTRError("the receipt carries no log inclusion proof and the relying party requires one")
        else:
            check_inclusion(_claims_of(receipt), log, jwks, allow_eddsa=allow_eddsa, tsa_certs=kw.get("tsa_certs"),
                            transparency_keys=transparency_keys, clock_skew=kw.get("clock_skew", DEFAULT_CLOCK_SKEW))
        return True, "valid"
    except (VTRError, KeyError, TypeError) as err:
        return False, str(err) if isinstance(err, VTRError) else f"malformed logged receipt ({err})"


# ---------------------------------------------------------------- receipt sets (TRP Section 16.2)

SET_RESULTS = ("meets", "does_not_meet", "incomplete")
PARTY_CLASSES = ("urn:trp:class:receipt-issuer", "urn:trp:class:intermediary")
DEFAULT_PARTY_CLASS = PARTY_CLASSES[0]
FUTURE_SKEW = 300  # seconds a receipt's iat may lie after the verification time before it counts as issued in the future
_WORST = {"meets": 0, "incomplete": 1, "does_not_meet": 2}
_PARTY_STATUS = {"meets": "satisfied", "incomplete": "incomplete", "does_not_meet": "does_not_meet"}


def _peek_claims(receipt):
    """The claims a receipt carries, read before any check, or None when they cannot be read."""
    try:
        if is_hybrid(receipt):
            claims = trp.parse_json_nested(unb64u(receipt["payload"]).decode("utf-8"))
        elif isinstance(receipt, dict):
            claims = receipt.get("claims")
        elif _is_cose(receipt):
            claims = _claims_of(receipt)
        elif isinstance(receipt, str) and receipt.count(".") == 2:
            claims = trp.parse_json_nested(unb64u(receipt.split(".")[1]).decode("utf-8"))
        else:
            return None
    except (VTRError, ValueError, TypeError, IndexError, KeyError):
        return None
    return claims if isinstance(claims, dict) and isinstance(claims.get("iss"), str) else None


def _verified(receipt, jwks, allow_eddsa):
    """(claims, signers) of a receipt that passes Verification checks 1 to 5, where each signer is (signing kid, signing
    key, signed_at, signature).

    signed_at is the iat of the signed object, which is a batch statement's for a batched receipt, and signature is
    its raw octets, the two values the relying party checks of Verification steps 10 to 12 read. A hybrid receipt has
    two signers, each verified as a compact JWS, and every other receipt has one."""
    if is_hybrid(receipt):
        signers, claims, headers = [], None, []
        for jws in hybrid_signatures(receipt):
            header, c, sig, jwk = _open_receipt(jws, jwks, allow_eddsa)
            check_claims(c)
            claims = c
            headers.append(header)
            signers.append((header["kid"], jwk, c["iat"], sig))
        hybrid_pairing(headers)
        return claims, signers
    if isinstance(receipt, (str, bytes, bytearray)):
        header, claims, sig, jwk = _open_receipt(receipt, jwks, allow_eddsa)
        check_claims(claims)
        return claims, [(header["kid"], jwk, claims["iat"], sig)]
    try:
        if not isinstance(receipt, dict) or set(receipt) != {"claims", "proof"}:
            raise VTRError("a batched receipt carries exactly claims and proof")
        claims, proof = receipt["claims"], receipt["proof"]
        check_claims(claims)
        batch_header, batch, batch_sig, batch_jwk = _open_batched(claims, proof, jwks, allow_eddsa)
        return claims, [(batch_header["kid"], batch_jwk, batch["iat"], batch_sig)]
    except (KeyError, TypeError, AttributeError):
        raise VTRError("malformed batched receipt") from None


def _inclusion_problem(claims, log, jwks, required, allow_eddsa, tsa_certs, transparency_keys, clock_skew):
    """None when the log member of a set receipt passes Verification step 14, else the reason it fails."""
    if log is None:
        return "the receipt carries no log inclusion proof and the relying party requires one" if required else None
    try:
        check_inclusion(claims, log, jwks, allow_eddsa=allow_eddsa, tsa_certs=tsa_certs,
                        transparency_keys=transparency_keys, clock_skew=clock_skew)
    except (VTRError, KeyError, TypeError) as err:
        return str(err) if isinstance(err, VTRError) else f"malformed logged receipt ({err})"
    return None


def _is_count(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < trp.SAFE_INTEGER


def _set_parties(profile_raw, extra):
    """The required parties of TRP Section 16.2, the profile's first and the relying party's after."""
    req = profile_raw.get("required_standing") or {}
    parties, labels = [], set()
    for origin, items in (("profile", req.get("required_parties") or []), ("relying_party", extra or [])):
        if not isinstance(items, list):
            raise VTRError("required_parties must be an array")
        for p in items:
            if not isinstance(p, dict) or not isinstance(p.get("party"), str) or not p["party"]:
                raise VTRError("each required party needs a party label")
            issuers = p.get("issuers")
            if not isinstance(issuers, list) or not issuers or not all(isinstance(x, str) and x for x in issuers):
                raise VTRError(f"required party {p['party']} needs a non-empty issuers array")
            if p["party"] in labels:
                raise VTRError(f"the required party label {p['party']} is used twice")
            cls = p.get("class", DEFAULT_PARTY_CLASS)
            if cls not in PARTY_CLASSES:
                raise VTRError(f"required party {p['party']} names an unknown class")
            labels.add(p["party"])
            parties.append({"party": p["party"], "class": cls, "issuers": list(issuers), "source": origin})
    return parties


def _chain_problem(items):
    """None when one issuer's accepted receipts form a single prev chain, else the reason they do not.

    Each item is (index, claims, digest). A receipt's predecessor is the receipt whose digest its prev names. The set
    forms one chain when exactly one receipt has no predecessor in the set and no two receipts name the same one.
    """
    if len(items) < 2:
        return None
    digests = {d for _, _, d in items}
    prevs = [(i, p if isinstance(p, str) else None) for i, p in ((i, c.get("prev")) for i, c, _ in items)]
    roots = [i for i, p in prevs if p not in digests]
    named = [p for _, p in prevs if p in digests]
    if len(roots) != 1 or len(named) != len(set(named)):
        return "the receipts from this issuer do not form one prev chain"
    return None


def verify_set(receipts, issuer_keys, profile, subject, now=None, max_receipt_age=None, required_parties=None,
               modes=("enforced",), period=None, allow_eddsa=False, key_status=None, tsa_certs=None,
               require_timestamp=False, require_inclusion=False, transparency_keys=None, clock_skew=None,
               admissions=None, grants=None, require_pq=False, require_attested_mode=False, attesters=None,
               mode_attestations=None, nonce_store=None, halt=None):
    """Verifies a receipt set against one owner profile under TRP Section 16.2.

    receipts       compact JWS receipts and batched receipts, in any order
    issuer_keys    {iss: JWKS} with the key set the relying party keeps for each issuer
    profile        the owner profile, resolved or with `extends`
    subject        the sub every counted receipt must carry
    now            the verification time in Unix seconds, default the current time
    max_receipt_age, required_parties, modes, period
                   the relying party's own limits, which add to the profile's and never relax them
    key_status     {iss: compact JWS of that issuer's key status list}, applied to each receipt of that issuer
    tsa_certs, require_timestamp, require_inclusion, transparency_keys, clock_skew
                   the options of relying_party_checks and verify_any, applied to every receipt of the set. clock_skew
                   also replaces FUTURE_SKEW when given
    admissions     admission statements, an array of compact JWS, that chain from the profile's trust anchors to further
                   issuers (TRP Section 16.3). issuer_keys must carry a key set for each anchor and each admitted issuer
    grants         delegation grants, an array of compact JWS, that the receipts naming a `grant_digest` refer to. issuer_keys
                   must carry a key set for each grantor and each delegate
    require_pq     refuses a receipt that carries no valid ML-DSA signature. A hybrid receipt carries one, and every
                   signature of a hybrid receipt must verify and pass the key checks
    require_attested_mode, attesters, mode_attestations
                   count an `enforced` receipt only when a valid mode attestation from an accepted attester covers it
                   (vtr/spec.md, Mode Attestation). `attesters` maps each attester to its key set, with an optional
                   `key_status` member, and `mode_attestations` is an array of compact JWS that receipts name by digest.
                   A receipt that fails the check has the status `mode_not_accepted`
    halt           the halt options of halt.prepare. A profile that declares a halt feed refuses every receipt issued at or after an
                   effective halt notice in scope, as `refused` with the reason `halted`, and the result carries the feed state in `halt`
    nonce_store    a NonceStore that records each receipt the set accepts and refuses a second presentation as `refused`
                   with the reason REPLAYED. It needs an effective maximum receipt age

    Returns a dict whose `result` is meets only when every required party returned an accepted receipt whose standing
    is meets, and every receipt in the set was accepted or repeats an accepted one. Raises VTRError when the inputs
    other than the receipts are malformed.
    """
    profile = resolved(profile)
    if not isinstance(profile, dict):
        raise VTRError("the profile must be a JSON object")
    if not isinstance(subject, str) or not subject:
        raise VTRError("the subject must be a non-empty string")
    now = int(time.time()) if now is None else now
    if not _is_count(now):
        raise VTRError("now must be integer Unix seconds")
    if not isinstance(receipts, list):
        raise VTRError("the receipts must be an array")
    if not isinstance(issuer_keys, dict):
        raise VTRError("the issuer keys must map each issuer to a key set")
    if not isinstance(modes, (list, tuple)) or not modes or not all(isinstance(m, str) and m in MODES for m in modes):
        raise VTRError("modes must list receipt modes")
    req = profile.get("required_standing") or {}
    ages = [a for a in (req.get("max_receipt_age"), max_receipt_age) if a is not None]
    if not all(_is_count(a) and a >= 1 for a in ages):
        raise VTRError("max_receipt_age must be an integer of at least 1")
    limit = min(ages) if ages else None
    period = period or {}
    if not isinstance(period, dict) or set(period) - {"not_before", "not_after"} or not all(_is_count(v) for v in period.values()):
        raise VTRError("period may carry not_before and not_after as integer Unix seconds")
    if key_status is not None and not (isinstance(key_status, dict) and all(isinstance(v, str) for v in key_status.values())):
        raise VTRError("key_status must map each issuer to a compact JWS")
    if clock_skew is not None and not _is_count(clock_skew):
        raise VTRError("clock_skew must be integer seconds")
    parties = _set_parties(profile, required_parties)
    ref = trp_ref(profile)
    for what, items in (("admissions", admissions), ("grants", grants)):
        if isinstance(items, dict):
            raise VTRError(f"{what} must be an array of compact JWS")
    admission_index, grant_index = statement_index(admissions, "admissions"), statement_index(grants, "grants")
    attestation_index = None
    if require_attested_mode:
        if attesters is not None and not (isinstance(attesters, dict) and all(isinstance(v, dict) for v in attesters.values())):
            raise VTRError("attesters must map each attester to a key set")
        if isinstance(mode_attestations, dict):
            raise VTRError("mode attestations must be an array of compact JWS")
        attestation_index = statement_index(mode_attestations, "mode attestations")
    if nonce_store is not None and limit is None:
        raise VTRError(NONCE_STORE_NEEDS_AGE)

    halt_state = _halt().prepare(profile, halt, now, issuer_keys, allow_eddsa, subject)
    signer_checks = {"key_status": key_status, "now": now}  # applied to the keys of grants and admission statements
    entries, accepted, delegated, seen = [], [], [], {}
    pending = []  # accepted receipts the store has not recorded yet
    for i, r in enumerate(receipts):
        e = {"index": i, "iss": None, "digest": None, "status": "accepted", "reason": None}
        entries.append(e)
        token = log = None
        if isinstance(r, dict) and "receipt" in r:
            try:
                r, token, log = unwrap_container(r)
            except VTRError as err:
                e.update(status="refused", reason=str(err))
                continue
        if is_hybrid(r) and (token is not None or log is not None):
            e.update(status="refused", reason=HYBRID_REFUSED)
            continue
        peek = _peek_claims(r)
        if peek is None:
            e.update(status="refused", reason="the receipt cannot be read")
            continue
        e["iss"] = peek["iss"]
        jwks = issuer_keys.get(peek["iss"])
        if not isinstance(jwks, dict):
            e.update(status="refused", reason="no key set is known for this issuer")
            continue
        try:
            claims, signers = _verified(r, jwks, allow_eddsa)
        except VTRError as err:
            e.update(status="refused", reason=str(err))
            continue
        d = digest(claims)
        e["digest"] = d
        iat = claims["iat"]
        if canonical(claims["trp_ref"]) != canonical(ref):
            e.update(status="inconsistent", reason="the receipt names another profile or another profile digest")
            continue
        deleg = None
        try:
            for kid, jwk, signed_at, sig in signers:  # every key that signed the receipt passes the same checks
                if claims.get("grant_digest") is not None:
                    deleg = check_delegation(claims, kid, profile, grant_index, issuer_keys, parties, admission_index, allow_eddsa,
                                            signer_checks)
                else:
                    check_source(claims, profile, kid, admission_index, issuer_keys, allow_eddsa, signer_checks)
                relying_party_checks(claims, jwk, signed_at, sig, jwks, allow_eddsa=allow_eddsa, now=now,
                                     key_status=(key_status or {}).get(claims["iss"]), timestamp=token, tsa_certs=tsa_certs,
                                     require_timestamp=require_timestamp, require_pq=require_pq and len(signers) == 1,
                                     clock_skew=DEFAULT_CLOCK_SKEW if clock_skew is None else clock_skew)
        except VTRError as err:
            e.update(status="refused", reason=str(err))
            continue
        if deleg:
            e["delegation"] = deleg
        if claims["sub"] != subject:
            e.update(status="other_subject", reason="the receipt is about another subject")
        elif claims["mode"] not in modes:
            e.update(status="mode_not_accepted", reason=f"the receipt has mode {claims['mode']}, which is not accepted")
        elif require_attested_mode and (why := attested_mode_problem(claims, attesters, attestation_index, allow_eddsa, now)):
            e.update(status="refused" if why == PQ_UNAVAILABLE else "mode_not_accepted", reason=why)
        elif iat > now + (FUTURE_SKEW if clock_skew is None else clock_skew):
            e.update(status="future", reason="the receipt is issued after the verification time")
        elif limit is not None and now - iat > limit:
            e.update(status="stale", reason=f"the receipt is {now - iat} seconds old, over the limit of {limit}")
        elif (why := _inclusion_problem(claims, log, jwks, require_inclusion, allow_eddsa, tsa_certs, transparency_keys,
                                        DEFAULT_CLOCK_SKEW if clock_skew is None else clock_skew)):
            e.update(status="refused", reason=why)
        elif ("not_before" in period and iat < period["not_before"]) or ("not_after" in period and iat > period["not_after"]):
            e.update(status="outside_period", reason="the receipt is issued outside the period")
        elif halt_state is not None and (why := _halt().refusal(
                halt_state, dict(claims, x_chain=(deleg or {}).get("chain")),
                lambda: _halt().proven_time(r, token, log, jwks, allow_eddsa, tsa_certs))):
            e.update(status="refused", reason=why)
        elif d in seen:
            e.update(status="duplicate", reason=f"the receipt repeats receipt {seen[d]}")
        elif nonce_store is not None and nonce_store.peek(claims["iss"], receipt_identifier(claims), now):
            e.update(status="refused", reason=REPLAYED)
        else:
            seen[d] = i
            pending.append((i, claims, "+".join(k for k, _, _, _ in signers)))
            (delegated if deleg else accepted).append((i, claims, d) + ((deleg,) if deleg else ()))

    if not parties:  # no party is named, so each issuer that returned a receipt is required
        for e in entries:
            if e["iss"] is not None and "delegation" not in e and e["iss"] not in [p["issuers"][0] for p in parties]:
                parties.append({"party": e["iss"], "class": DEFAULT_PARTY_CLASS, "issuers": [e["iss"]], "source": "set"})

    by_issuer = {}
    for item in accepted:
        by_issuer.setdefault(item[1]["iss"], []).append(item)
    gaps = {iss: why for iss, items in by_issuer.items() if (why := _chain_problem(items))}
    by_delegate = {}
    for item in delegated:
        by_delegate.setdefault(item[1]["iss"], []).append(item[:3])
    delegate_gap = any(_chain_problem(items) for items in by_delegate.values())
    delegate_violation = any(r["outcome"] == "violated" for _, c, _, dg in delegated for r in c["results"]
                             if r["clause"] in dg["scope"])

    party_out = []
    for p in parties:
        mine = [item for item in accepted if item[1]["iss"] in p["issuers"]]
        presented = [e for e in entries if e["iss"] in p["issuers"]]
        if any(iss in gaps for iss in p["issuers"]):
            status = "chain_gap"
        elif not presented:
            status = "missing"
        elif not mine:
            status = "stale" if all(e["status"] in ("stale", "future") for e in presented) else "refused"
        else:
            status = _PARTY_STATUS[max((c["standing"]["result"] for _, c, _ in mine), key=_WORST.get)]
        out = dict(p, status=status, receipts=[i for i, _, _ in mine])
        under = [i for i, _, _, dg in delegated if dg["root"] in p["issuers"]]
        if under:
            out["delegates"] = under
        party_out.append(out)

    complete = bool(party_out) and all(p["status"] not in ("missing", "refused", "chain_gap") for p in party_out) \
        and not delegate_gap
    consistent = all(e["status"] != "inconsistent" for e in entries)
    fresh = all(e["status"] not in ("stale", "future") for e in entries)
    if any(p["status"] == "does_not_meet" for p in party_out) or delegate_violation:
        result = "does_not_meet"
    elif complete and all(p["status"] == "satisfied" for p in party_out) \
            and all(e["status"] in ("accepted", "duplicate") for e in entries):
        result = "meets"
    else:
        result = "incomplete"
    if result == "meets" and nonce_store is not None:  # the set records its receipts only when it meets
        for i, claims, kid in pending:
            if not _consume(nonce_store, claims, kid, limit, now):  # another process recorded it after the check
                entries[i].update(status="refused", reason=REPLAYED)
                result = "incomplete"  # a refused receipt prevents meets (TRP Section 16.2, step 7)
                break
    out = {"result": result, "complete": complete, "consistent": consistent, "fresh": fresh,
           "profile": ref, "subject": subject, "verified_at": now, "max_receipt_age": limit,
           "parties": party_out, "receipts": entries}
    if halt_state is not None:
        out["halt"] = halt_state.report()
    return out
