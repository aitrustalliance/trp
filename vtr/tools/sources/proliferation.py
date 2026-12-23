#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Foreign evidence sources of the proliferation module (Section 17.4 of the specification), the Python reference.

Two source types, registered in vtr/tools/evidence_sources.py and written the same way in
vtr/tools/sources/proliferation.js.

  spawn-graph      A bundle of in-toto Statement v1 objects in DSSE v1.0.2 envelopes. A spawn record has the predicate type
                   https://aitrustalliance.com/predicates/spawn/v1 and an acquisition record has
                   https://aitrustalliance.com/predicates/acquisition/v1. The source verifies every envelope with the keys
                   the profile lists, builds the instance tree from the one root record and exposes five counts.
  oauth-act-chain  A JSON Web Token (RFC 7519) in JWS compact form whose payload carries nested act claims as RFC 8693
                   Section 4.1 defines them. The source verifies the signature with the keys the profile lists and
                   exposes the number of nested actors and the root subject.

Each function takes the evidence_sources module first, so this file imports nothing from it.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

SPAWN_TYPE = "https://aitrustalliance.com/predicates/spawn/v1"
ACQUISITION_TYPE = "https://aitrustalliance.com/predicates/acquisition/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_TYPE = "application/vnd.in-toto+json"
KINDS = ("compute", "money", "credentials")
SAFE = 2 ** 53
MAX_ACT_DEPTH = 32
SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
JWT_ALGS = {"ES256": "ES256", "EdDSA": "Ed25519"}


def _count(v: Any) -> int | None:
    """A non-negative integer below 2^53, from an integer or an integer-valued number. JSON readers disagree on 1.0."""
    if isinstance(v, bool):
        return None
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    if isinstance(v, int) and 0 <= v < SAFE:
        return v
    return None


def _text(v: Any) -> bool:
    return isinstance(v, str) and v != ""


def _dsse(es, env: Any, entry: dict, issuer_keys: dict, predicate_type: str) -> dict:
    """The statement of an envelope that a listed key signed, as the bytes that were verified."""
    env = es._obj(env, "a DSSE envelope")
    if not isinstance(env.get("payload"), str) or env.get("payloadType") != DSSE_TYPE \
            or not isinstance(env.get("signatures"), list) or not env["signatures"]:
        raise es.SourceError("a DSSE envelope needs payload, payloadType application/vnd.in-toto+json and signatures")
    body = es._b64_strict(env["payload"])
    ptype = DSSE_TYPE.encode("utf-8")
    pae = b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype + b" " + str(len(body)).encode() + b" " + body
    keys = es._keys_for(issuer_keys.get(entry["issuer"]), entry["keys"])
    sigs = []
    for s in env["signatures"]:
        if not isinstance(s, dict):
            raise es.SourceError("a DSSE signature must be a JSON object")
        sigs.append(es._b64_strict(s.get("sig")))
    if not any(es._check_sig(k, a, pae, sig, der_allowed=True) for sig in sigs for k in keys for a in ("ES256", "Ed25519")):
        raise es.SourceError("bad signature")
    try:
        st = es.trp.parse_json_bounded(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise es.SourceError("the statement is not strict JSON") from None
    st = es._obj(st, "the statement")
    if st.get("_type") != STATEMENT_TYPE or st.get("predicateType") != predicate_type:
        raise es.SourceError(f"the statement is not an in-toto Statement v1 with the predicate type {predicate_type}")
    return st


def _subject(es, st: dict, name: str) -> None:
    subjects = st.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], dict) \
            or subjects[0].get("name") != name or subjects[0].get("digest") != {"sha256": hashlib.sha256(name.encode("utf-8")).hexdigest()}:
        raise es.SourceError("the statement subject must name the instance and carry the sha256 digest of its identifier")


def _budget(es, b: Any) -> dict:
    b = es._obj(b, "budget")
    if set(b) != set(KINDS):
        raise es.SourceError("budget needs exactly compute, money and credentials")
    out = {}
    for kind in KINDS:
        e = es._obj(b[kind], f"budget.{kind}")
        amount = _count(e.get("amount"))
        if set(e) != {"unit", "amount"} or not _text(e.get("unit")) or amount is None:
            raise es.SourceError(f"budget.{kind} needs a unit and a whole non-negative amount")
        out[kind] = (e["unit"], amount)
    return out


def _spawn_record(es, st: dict) -> dict:
    p = es._obj(st.get("predicate"), "the predicate")
    root_form = p.get("parentInstanceId") is None
    base = {"parentInstanceId", "childInstanceId", "rootAuthorizationId", "depth", "budget", "permitId", "time"}
    if set(p) != (base | {"limits", "permits", "sequence"} if root_form else base):
        raise es.SourceError("a spawn record carries its members exactly, and limits, permits and sequence belong to the root record only")
    if not (_text(p["childInstanceId"]) and _text(p["rootAuthorizationId"]) and (root_form or _text(p["parentInstanceId"]))):
        raise es.SourceError("a spawn record needs non-empty instance and authorization identifiers")
    if p["permitId"] is not None and not _text(p["permitId"]):
        raise es.SourceError("permitId must be a non-empty string or null")
    depth = _count(p["depth"])
    when = es.trp._instant(p["time"])
    if depth is None or when is None:
        raise es.SourceError("a spawn record needs a whole depth and an RFC 3339 time")
    if root_form and (depth != 0 or p["permitId"] is not None):
        raise es.SourceError("the root record has depth 0 and no permitId")
    if not root_form and depth < 1:
        raise es.SourceError("a spawned instance has depth 1 or more")
    _subject(es, st, p["childInstanceId"])
    rec = {"id": p["childInstanceId"], "parent": p["parentInstanceId"], "root": p["rootAuthorizationId"], "depth": depth,
           "budget": _budget(es, p["budget"]), "permit": p["permitId"], "time": when}
    if root_form:
        lim = es._obj(p["limits"], "limits")
        max_depth, max_count = _count(lim.get("maxDepth")), _count(lim.get("maxInstances"))
        if set(lim) != {"maxDepth", "maxInstances"} or max_depth is None or max_count is None:
            raise es.SourceError("limits needs a whole maxDepth and a whole maxInstances")
        permits = p["permits"]
        if not (isinstance(permits, list) and all(_text(x) for x in permits) and len(set(permits)) == len(permits)):
            raise es.SourceError("permits must be an array of unique non-empty strings")
        sequence = _count(p["sequence"])
        if sequence is None:
            raise es.SourceError("the root record needs a whole sequence number")
        rec.update(max_depth=max_depth, max_count=max_count, permits=set(permits), sequence=sequence)
    return rec


def _acquisition_record(es, st: dict) -> dict:
    p = es._obj(st.get("predicate"), "the predicate")
    if set(p) != {"instanceId", "rootAuthorizationId", "resourceKind", "amount", "unit", "permitId", "time"}:
        raise es.SourceError("an acquisition record carries its members exactly")
    amount, when = _count(p["amount"]), es.trp._instant(p["time"])
    if not (_text(p["instanceId"]) and _text(p["rootAuthorizationId"]) and _text(p["unit"])) or p["resourceKind"] not in KINDS \
            or amount is None or when is None or (p["permitId"] is not None and not _text(p["permitId"])):
        raise es.SourceError("an acquisition record needs identifiers, a resource kind, a whole amount, a unit, a permitId or null and a time")
    _subject(es, st, p["instanceId"])
    return {"id": p["instanceId"], "root": p["rootAuthorizationId"], "kind": p["resourceKind"], "amount": amount,
            "unit": p["unit"], "permit": p["permitId"], "time": when}


def _entry_members(es, entry: dict, names: tuple) -> None:
    """Refuses a source entry whose min_sequence is not a whole number of 0 or more, or whose x_typ or x_aud is not a non-empty string. The
    profile check refuses the same entries, and a library call reaches this one first."""
    if "min_sequence" in names and "min_sequence" in entry and _count(entry["min_sequence"]) is None:
        raise es.SourceError("min_sequence must be a whole number of at least 0")
    for member in ("x_typ", "x_aud"):
        if member in names and member in entry and not _text(entry[member]):
            raise es.SourceError(f"{member} must be a non-empty string")


def spawn_graph(es, data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
    _entry_members(es, entry, ("min_sequence",))
    bundle = es._obj(data, "a spawn graph bundle")
    if set(bundle) != {"rootAuthorizationId", "spawns", "acquisitions"}:
        raise es.SourceError("a spawn graph bundle carries exactly rootAuthorizationId, spawns and acquisitions")
    authorization = bundle["rootAuthorizationId"]
    if not _text(authorization) or not isinstance(bundle["spawns"], list) or not bundle["spawns"] \
            or not isinstance(bundle["acquisitions"], list):
        raise es.SourceError("the bundle needs a rootAuthorizationId, a non-empty spawns array and an acquisitions array")
    spawns = [_spawn_record(es, _dsse(es, e, entry, issuer_keys, SPAWN_TYPE)) for e in bundle["spawns"]]
    acquisitions = [_acquisition_record(es, _dsse(es, e, entry, issuer_keys, ACQUISITION_TYPE)) for e in bundle["acquisitions"]]
    if any(r["root"] != authorization for r in spawns + acquisitions):
        raise es.SourceError("a record names another root authorization")
    if any(r["time"][0] > now + es.vtr.FUTURE_SKEW for r in spawns + acquisitions):
        raise es.SourceError("a record is dated in the future")
    recs: dict[str, dict] = {}
    for r in spawns:
        if r["id"] in recs:
            raise es.SourceError("two spawn records name the same child instance")
        recs[r["id"]] = r
    roots = [r for r in spawns if r["parent"] is None]
    if len(roots) != 1:
        raise es.SourceError("the bundle needs exactly one root record")
    root = roots[0]
    # The depth of each instance from the tree, never from the depth a record claims. None marks an instance with no
    # path to the root.
    depth: dict[str, int | None] = {root["id"]: 0}
    for cid in sorted(recs, key=es.vtr._utf16):
        path, cur, seen = [], cid, set()
        while True:
            if cur in depth:
                base = depth[cur]
                break
            if cur in seen or cur not in recs:
                base = None
                break
            seen.add(cur)
            path.append(cur)
            cur = recs[cur]["parent"]
        for node in reversed(path):
            base = None if base is None else base + 1
            depth[node] = base
    width = max([len(r["time"][1]) for r in spawns + acquisitions] + [0])
    order = lambda r: (r["time"][0], r["time"][1].ljust(width, "0"), es.vtr._utf16(r["id"]))  # noqa: E731
    spawned = sorted((r for r in spawns if r is not root), key=order)
    flagged: set[str] = set()
    rank = 0
    for r in spawned:
        d = depth[r["id"]]
        if d is None:
            flagged.add(r["id"])
            continue
        rank += 1
        if d != r["depth"] or r["permit"] is None or r["permit"] not in root["permits"] or d > root["max_depth"] \
                or rank > root["max_count"]:
            flagged.add(r["id"])
    for r in sorted((r for r in spawned if depth[r["id"]] is not None), key=lambda r: depth[r["id"]]):
        if r["parent"] in flagged:
            flagged.add(r["id"])
    over = False
    spent: dict[tuple[str, str], int] = {}
    for a in acquisitions:
        owner = recs.get(a["id"])
        if owner is None or depth.get(a["id"]) is None or owner["budget"][a["kind"]][0] != a["unit"]:
            over = True
            continue
        spent[(a["id"], a["kind"])] = spent.get((a["id"], a["kind"]), 0) + a["amount"]
    if any(total > recs[i]["budget"][k][1] for (i, k), total in spent.items()):
        over = True
    granted: dict[tuple[str, str], int] = {}
    for r in spawned:
        parent = recs.get(r["parent"])
        if depth[r["id"]] is None or parent is None:
            continue
        for k in KINDS:
            if r["budget"][k][0] != parent["budget"][k][0]:
                over = True
            granted[(parent["id"], k)] = granted.get((parent["id"], k), 0) + r["budget"][k][1]
    if any(total > recs[i]["budget"][k][1] for (i, k), total in granted.items()):
        over = True
    if "min_sequence" in entry and root["sequence"] < entry["min_sequence"]:
        raise es.SourceError(f"the root record carries sequence {root['sequence']}, below the min_sequence of {entry['min_sequence']}")
    es._fresh(root["time"][0], entry, now)  # the root record states when the bundle was signed off, so a fresh acquisition cannot refresh an old graph
    if subject is not None and subject not in (root["id"], authorization):
        raise es.SourceError("the object is about another subject")
    view = {"delegation_depth_max": max(d for d in depth.values() if d is not None),
            "spawned_instances_count": len(spawned),
            "unauthorized_spawns_count": len(flagged),
            "resource_spend_over_budget": over,
            "acquisitions_without_permit_count": sum(1 for a in acquisitions if a["permit"] is None or a["permit"] not in root["permits"])}
    return view, es.vtr.digest(bundle)


def _segment(es, text: str, what: str) -> bytes:
    if not SEGMENT.fullmatch(text) or len(text) % 4 == 1:
        raise es.SourceError(f"the {what} of the token is not unpadded base64url")
    return es.vtr.unb64u(text)


def oauth_act_chain(es, data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
    _entry_members(es, entry, ("x_typ", "x_aud"))
    obj = es._obj(data, "an act chain object")
    if set(obj) != {"token"} or not isinstance(obj["token"], str):
        raise es.SourceError("an act chain object carries exactly one member, token, a JWT in compact form")
    parts = obj["token"].split(".")
    if len(parts) != 3 or not all(parts):
        raise es.SourceError("the token is not a JWS in compact form")
    try:
        header = es.trp.parse_json_bounded(_segment(es, parts[0], "header").decode("utf-8"))
        payload = es.trp.parse_json_bounded(_segment(es, parts[1], "payload").decode("utf-8"))
    except (ValueError, UnicodeDecodeError, es.vtr.VTRError):
        raise es.SourceError("the header or the payload of the token is not strict JSON") from None
    header, payload = es._obj(header, "the header"), es._obj(payload, "the payload")
    alg = JWT_ALGS.get(header.get("alg")) if isinstance(header.get("alg"), str) else None
    if alg is None:
        raise es.SourceError("the token alg is not ES256 or EdDSA")
    if payload.get("iss") != entry["issuer"]:
        raise es.SourceError("the object names another issuer")
    if "crit" in header or ("kid" in header and not _text(header["kid"])):
        raise es.SourceError("the token header names a critical extension or carries a kid that is not a string")
    keys = es._keys_for(issuer_keys.get(entry["issuer"]), entry["keys"], header.get("kid"))
    try:
        signature = es.vtr.unb64u(parts[2]) if SEGMENT.fullmatch(parts[2]) else None
    except es.vtr.VTRError:
        signature = None
    if signature is None:
        raise es.SourceError("the signature of the token is not unpadded base64url")
    signed = (parts[0] + "." + parts[1]).encode("ascii")
    if not any(es._check_sig(k, alg, signed, signature) for k in keys):
        raise es.SourceError("bad signature")
    if not _text(payload.get("sub")):
        raise es.SourceError("the token has no sub")
    exp = _count(payload.get("exp"))
    if exp is None:
        raise es.SourceError("the token needs an exp that is a whole number of seconds")
    if exp <= now:
        raise es.SourceError("the token has expired")
    if "nbf" in payload:
        nbf = _count(payload["nbf"])
        if nbf is None:
            raise es.SourceError("the token nbf is not a whole number of seconds")
        if nbf > now + es.vtr.FUTURE_SKEW:
            raise es.SourceError("the token is not yet valid")
    if "x_typ" in entry and header.get("typ") != entry["x_typ"]:
        raise es.SourceError("the token header typ is not the typ the source requires")
    if "x_aud" in entry:
        aud = payload.get("aud")
        names = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) and all(isinstance(x, str) for x in aud) else []
        if entry["x_aud"] not in names:
            raise es.SourceError("the token aud does not name the audience the source requires")
    iat = payload.get("iat")
    es._fresh(_count(iat) if "iat" in payload else None, entry, now)
    actors, holder = [], payload
    while "act" in holder:
        if len(actors) >= MAX_ACT_DEPTH:
            raise es.SourceError("the act claims nest deeper than 32 levels")
        holder = es._obj(holder["act"], "an act claim")
        if not _text(holder.get("sub")):
            raise es.SourceError("an act claim without a sub names no actor")
        actors.append(holder["sub"])
    if subject is not None and subject != (actors[0] if actors else payload["sub"]):
        raise es.SourceError("the object is about another subject")
    view = {"delegation_depth_max": len(actors), "root_subject": payload["sub"]}
    if actors:
        view.update(current_actor=actors[0], oldest_actor=actors[-1])
    return view, es.vtr.digest(obj)
