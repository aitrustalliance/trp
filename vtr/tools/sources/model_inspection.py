# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""The evidence source type model-inspection (Section 17.9 of the specification), the Python reference.

A model inspection statement is an in-toto Statement v1 in a DSSE envelope whose predicate type is
https://aitrustalliance.com/predicates/model-inspection/v1. A party that can inspect a model signs one measurement of that
model, made with a named method and a named probe set. The statement names the weights root digest of the inspected model,
the metric, the score, the baseline the score is read against, what the method cannot show, the time of the inspection,
an optional nonce and the key that signed it.

This module checks the signature against the keys the profile lists, the freshness of the stated time, and whether the
inspected weights digest is covered by a verified model-signing source of the same profile. It does not repeat the
inspection and it cannot say whether the method measures what it claims to measure. Every field it exposes is an
experimental field (Section 17.10). Python and JavaScript (sources/model_inspection.js) return the same view and the same
refusal reasons.
"""
from __future__ import annotations

import math
import re
from typing import Any

INSPECTION_TYPE = "https://aitrustalliance.com/predicates/model-inspection/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE_MEMBERS = ("model", "probe_set_digest", "method_digest", "metric", "score", "baseline", "limits", "inspected_at", "inspector")
OPTIONAL_MEMBERS = ("nonce",)
BASELINE_MEMBERS = ("null_mean", "null_stddev", "threshold")
NONCE = re.compile(r"[A-Za-z0-9_-]{8,88}")


def _h64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _tp(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 43 and all(c.isascii() and (c.isalnum() or c in "_-") for c in v)


def _number(v: Any) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v)


def _text(v: Any) -> bool:
    return isinstance(v, str) and v != ""


def _extra(o: dict, allowed: tuple, h, what: str) -> None:
    unknown = sorted((k for k in o if k not in allowed and not k.startswith("x_")), key=h.vtr._utf16)
    if unknown:
        raise h.SourceError(f"{what} has the unknown member {unknown[0]}")


def _baseline(b: Any, h) -> dict:
    b = h._obj(b, "the baseline")
    unknown = sorted((k for k in b if k not in BASELINE_MEMBERS), key=h.vtr._utf16)
    if unknown:
        raise h.SourceError(f"the baseline has the unknown member {unknown[0]}")
    has_null = "null_mean" in b or "null_stddev" in b
    if has_null and not ("null_mean" in b and "null_stddev" in b):
        raise h.SourceError("the baseline needs null_mean and null_stddev together")
    if not has_null and "threshold" not in b:
        raise h.SourceError("the baseline needs null_mean and null_stddev, or threshold")
    if not all(_number(b[k]) for k in b):
        raise h.SourceError("the baseline members must be finite numbers")
    if has_null and not b["null_stddev"] > 0:
        raise h.SourceError("null_stddev must be greater than 0")
    return b


def _open(env: Any, keys: list, h) -> tuple[dict, set]:
    """The statement of a verified envelope and the thumbprints of the accepted keys whose signature verifies."""
    env = h._obj(env, "a DSSE envelope")
    if not isinstance(env.get("payload"), str) or env.get("payloadType") != PAYLOAD_TYPE \
            or not isinstance(env.get("signatures"), list) or not env["signatures"] or set(env) - {"payload", "payloadType", "signatures"}:
        raise h.SourceError("an inspection is a DSSE envelope with a payload, the payloadType of an in-toto JSON statement and signatures")
    body = h._b64_strict(env["payload"])
    ptype = PAYLOAD_TYPE.encode("utf-8")
    pae = b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype + b" " + str(len(body)).encode() + b" " + body
    sigs = []
    for s in env["signatures"]:
        if not isinstance(s, dict):
            raise h.SourceError("a DSSE signature must be a JSON object")
        sigs.append(h._b64_strict(s.get("sig")))
    signers = {h.vtr.thumbprint(k) for k in keys
               if any(h._check_sig(k, a, pae, sig, der_allowed=True) for sig in sigs for a in ("ES256", "Ed25519"))}
    if not signers:
        raise h.SourceError("no signature of the inspection verifies under an accepted key")
    try:
        st = h.trp.parse_json_bounded(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise h.SourceError("the statement is not strict JSON") from None
    return h._obj(st, "the statement"), signers


def _level_key(nonce: str, signer: str) -> str:
    return nonce + " " + signer


def model_inspection(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None, context: dict, h):
    keys = h._keys_for(issuer_keys.get(entry["issuer"]), entry["keys"])
    st, signers = _open(data, keys, h)
    if st.get("_type") != STATEMENT_TYPE or st.get("predicateType") != INSPECTION_TYPE:
        raise h.SourceError("the statement is not an in-toto Statement v1 with the model inspection v1 predicate")
    p = h._obj(st.get("predicate"), "the predicate")
    _extra(p, PREDICATE_MEMBERS + OPTIONAL_MEMBERS, h, "the predicate")
    for k in PREDICATE_MEMBERS:
        if k not in p:
            raise h.SourceError(f"the predicate lacks {k}")
    for k in ("model", "probe_set_digest", "method_digest"):
        if not _h64(p[k]):
            raise h.SourceError(f"{k} must be 64 lower-case hexadecimal characters")
    subj = st.get("subject")
    if not isinstance(subj, list) or len(subj) != 1 or not isinstance(subj[0], dict) or not isinstance(subj[0].get("digest"), dict) \
            or set(subj[0]["digest"]) != {"sha256"} or subj[0]["digest"]["sha256"] != p["model"]:
        raise h.SourceError("the statement needs one subject whose sha256 digest is the inspected model")
    for k in ("metric", "limits"):
        if not _text(p[k]):
            raise h.SourceError(f"{k} must be a non-empty string")
    if not _number(p["score"]):
        raise h.SourceError("score must be a finite number")
    baseline = _baseline(p["baseline"], h)
    t = h._seconds(p["inspected_at"])
    if t is None:
        raise h.SourceError("inspected_at must be an RFC 3339 date-time")
    if "nonce" in p and not (isinstance(p["nonce"], str) and NONCE.fullmatch(p["nonce"])):
        raise h.SourceError("the nonce is not 8 to 88 characters of A-Z, a-z, 0-9, hyphen and underscore")
    if not _tp(p["inspector"]):
        raise h.SourceError("inspector must be an RFC 7638 key thumbprint")
    if p["inspector"] not in signers:
        raise h.SourceError("the inspector is not the key that signed the statement")
    h._fresh(t, entry, now)
    view: dict = {"model_inspection_verified": True, "model_inspection_metric": p["metric"], "model_inspection_score": p["score"],
                  "model_inspection_weights_bound": subject is not None and p["model"] == context["loaded"] and p["model"] in context["signed_weights"],
                  "model_inspection_assurance_level": context["tee_levels"].get(_level_key(p["nonce"], p["inspector"]), 1)
                  if "nonce" in p and p["nonce"] == context["nonce"] else 1,
                  "model": p["model"]}
    if "null_mean" in baseline:
        z = (p["score"] - baseline["null_mean"]) / baseline["null_stddev"]
        if not math.isfinite(z):
            raise h.SourceError("the z score is not a finite number")
        view["model_inspection_baseline_z"] = z
    return view, h.vtr.digest(data)


def prepare(sources: list, objects: dict, issuer_keys: dict, now: int, nonce: str | None, derived: dict | None,
            signed_weights: list, tee_attestation, role_conflict: bool, loaded: Any = None) -> dict:
    """What a model-inspection entry reads from the other sources of its profile. signed_weights holds the subject digests of the
    model-signing sources that passed every check. tee_levels maps the nonce and the signer thumbprint of each tee-attestation source
    that passed every check and carries the claim trp_signer_thumbprint to the assurance level the verifier computed for the
    evaluation (Section 17.1.4), which is 2 or 3. A token without that claim backs no level for an inspection. nonce is the explicit
    nonce input of the evaluation, which every tee-attestation source must carry as its eat_nonce. loaded is the digest of the
    weights the enforcement point loaded, which the evidence provider writes in loaded_weights_root_digest_sha256 and which the
    lineage source compares with the signed digests in the same way."""
    levels: dict = {}
    if derived is not None and not role_conflict:
        for e in sources:
            if e["type"] == "tee-attestation" and e["source"] in objects:
                try:
                    view = tee_attestation(objects[e["source"]], e, issuer_keys, now, nonce)[0]
                except Exception:  # noqa: BLE001 - a source that does not verify backs no level
                    continue
                if "trp_signer_thumbprint" in view:
                    levels[_level_key(view["eat_nonce"], view["trp_signer_thumbprint"])] = derived["assurance_level"]
    return {"signed_weights": sorted(set(signed_weights)), "tee_levels": levels, "nonce": nonce, "loaded": loaded if isinstance(loaded, str) else None}
