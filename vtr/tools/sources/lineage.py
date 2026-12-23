# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""The evidence source type lineage-record (Section 17.2 of the specification), the Python reference.

A lineage record is an in-toto Statement v1 in a DSSE envelope whose predicate type is
https://aitrustalliance.com/predicates/lineage/v1. It states that one model (the child) came from another (the parent)
by one run, names the digest of the run manifest of that run, lists the evaluations of the child and the key ids of the
people who approved the step, and carries the operator's signature and one separate signature for each approval.

The source object is {"records": [DSSE envelopes], "run_manifests": [run manifest documents]}. This module checks every
signature against the keys the profile lists, walks the records from the declared root model digest to the digest of the
weights the enforcement point loaded, and returns a view whose members the entry's fields select. Python and JavaScript
(sources/lineage.js) return the same view and the same refusal reasons.

Nothing here opens a weight file or a training run. The records are claims of the operator who signed them, assurance
level L1, and an attestation reference in a run manifest is carried and never verified here.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
from pathlib import Path
from typing import Any

LINEAGE_TYPE = "https://aitrustalliance.com/predicates/lineage/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
MANIFEST_MEDIA = "application/vnd.trp.run-manifest.v1+json"
RUN_KINDS = ("pretraining", "fine_tuning", "distillation", "merge", "agent_self_modification")
LEVELS = {"L1": 1, "L2": 2, "L3": 3, "L4": 4}
CAPABILITIES = ("capability_ai_rnd_score", "capability_replication_score", "capability_cyber_score")
LOADED_FIELD = "loaded_weights_root_digest_sha256"
SIGNED_FIELD = "x_signed_weights_digests"  # set by evidence_sources.py from the verified model-signing sources, never read from a provider
PREDICATE_MEMBERS = ("parent", "child", "run_manifest", "run_kind", "evaluations", "approvals", "assurance_level",
                     "started_at", "finished_at")
OPTIONAL_PREDICATE_MEMBERS = ("derivation_evidence",)
DERIVATION_METHODS = ("weight_fingerprint", "injected_fingerprint", "representation_similarity")
DERIVATION_MEMBERS = ("method", "tool_digest", "metric", "score", "baseline", "limits")
MANIFEST_MEMBERS = ("code_digest", "data_manifest_digest", "hyperparameter_digest", "hardware", "evaluation_harness_digest")


def _h64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _tp(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 43 and all(c.isascii() and (c.isalnum() or c in "_-") for c in v)


def _extra(o: dict, allowed: tuple, h, what: str) -> None:
    unknown = sorted((k for k in o if k not in allowed and not k.startswith("x_")), key=h.vtr._utf16)
    if unknown:
        raise h.SourceError(f"{what} has the unknown member {unknown[0]}")


def config_problems(entry: dict) -> list[str]:
    """Problems with the lineage member of a profile entry of type lineage-record. The evaluators check the same rules."""
    cfg = entry.get("lineage")
    if not isinstance(cfg, dict):
        return ["lineage must be an object"]
    out = []
    if not _h64(cfg.get("root_digest")):
        out.append("lineage.root_digest must be 64 lower-case hexadecimal characters")
    for name, least in (("approvers", 0), ("harness_digests", 1)):
        v = cfg.get(name)
        ok = isinstance(v, list) and len(v) >= least and all(isinstance(x, str) for x in v) and len(set(v)) == len(v) \
            and all(_tp(x) if name == "approvers" else _h64(x) for x in v)
        if not ok:
            out.append("lineage.approvers must be an array of unique RFC 7638 thumbprints" if name == "approvers"
                       else "lineage.harness_digests must be a non-empty array of unique 64 character lower-case hexadecimal digests")
    return out


def manifest_digest(doc: Any, h) -> str:
    return hashlib.sha256(h.vtr.canonical(doc).encode("utf-8")).hexdigest()


def _manifest(doc: Any, h) -> dict:
    m = h._obj(doc, "a run manifest")
    _extra(m, MANIFEST_MEMBERS + ("attestation",), h, "a run manifest")
    for k in MANIFEST_MEMBERS:
        if k not in m:
            raise h.SourceError(f"a run manifest lacks {k}")
    for k in ("code_digest", "data_manifest_digest", "hyperparameter_digest", "evaluation_harness_digest"):
        if not _h64(m[k]):
            raise h.SourceError(f"the run manifest member {k} is not 64 lower-case hexadecimal characters")
    if not isinstance(m["hardware"], str) or m["hardware"] == "":
        raise h.SourceError("the run manifest member hardware is not a non-empty string")
    if "attestation" in m:
        a = h._obj(m["attestation"], "the run manifest attestation")
        if not isinstance(a.get("type"), str) or a["type"] == "" or ("digest" in a and not _h64(a["digest"])) \
                or ("uri" in a and not isinstance(a["uri"], str)) or set(a) - {"type", "digest", "uri"}:
            raise h.SourceError("the run manifest attestation needs a type and may carry a digest and a uri")
    return m


def _open(env: Any, issuer_keys: list, approvers: list, h) -> tuple[dict, set]:
    """The statement of one verified record and the thumbprints of the approvers whose signatures verify."""
    env = h._obj(env, "a DSSE envelope")
    if not isinstance(env.get("payload"), str) or env.get("payloadType") != PAYLOAD_TYPE \
            or not isinstance(env.get("signatures"), list) or not env["signatures"] or set(env) - {"payload", "payloadType", "signatures"}:
        raise h.SourceError("a record is a DSSE envelope with a payload, the payloadType of an in-toto JSON statement and signatures")
    body = h._b64_strict(env["payload"])
    ptype = PAYLOAD_TYPE.encode("utf-8")
    pae = b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype + b" " + str(len(body)).encode() + b" " + body
    sigs = []
    for s in env["signatures"]:
        if not isinstance(s, dict):
            raise h.SourceError("a DSSE signature must be a JSON object")
        sigs.append(h._b64_strict(s.get("sig")))
    if not any(h._check_sig(k, a, pae, sig, der_allowed=True) for sig in sigs for k in issuer_keys for a in ("ES256", "Ed25519")):
        raise h.SourceError("no signature of a record verifies under an accepted issuer key")
    verified = {tp for tp, k in approvers
                if any(h._check_sig(k, a, pae, sig, der_allowed=True) for sig in sigs for a in ("ES256", "Ed25519"))}
    try:
        st = h.trp.parse_json_bounded(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise h.SourceError("the statement is not strict JSON") from None
    return h._obj(st, "the statement"), verified


def _number(v: Any) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v)


def _derivation(items: Any, h) -> dict:
    """The score of each derivation method a record states (Section 17.2). The items are the signer's measurements and never
    change the chain status."""
    if not isinstance(items, list):
        raise h.SourceError("derivation_evidence must be an array")
    out: dict = {}
    for item in items:
        item = h._obj(item, "a derivation evidence item")
        _extra(item, DERIVATION_MEMBERS, h, "a derivation evidence item")
        for k in DERIVATION_MEMBERS:
            if k not in item:
                raise h.SourceError(f"a derivation evidence item lacks {k}")
        if item["method"] not in DERIVATION_METHODS:
            raise h.SourceError("method is not one of " + ", ".join(DERIVATION_METHODS))
        if item["method"] in out:
            raise h.SourceError(f"derivation_evidence names the method {item['method']} twice")
        if not _h64(item["tool_digest"]):
            raise h.SourceError("tool_digest must be 64 lower-case hexadecimal characters")
        for k in ("metric", "limits"):
            if not isinstance(item[k], str) or item[k] == "":
                raise h.SourceError(f"derivation evidence {k} must be a non-empty string")
        if not _number(item["score"]) or not _number(item["baseline"]):
            raise h.SourceError("derivation evidence score and baseline must be finite numbers")
        out[item["method"]] = item["score"]
    return out


def _record(st: dict, verified: set, h) -> dict:
    if st.get("_type") != STATEMENT_TYPE or st.get("predicateType") != LINEAGE_TYPE:
        raise h.SourceError("the statement is not an in-toto Statement v1 with the lineage v1 predicate")
    p = h._obj(st.get("predicate"), "the predicate")
    _extra(p, PREDICATE_MEMBERS + OPTIONAL_PREDICATE_MEMBERS, h, "the predicate")
    for k in PREDICATE_MEMBERS:
        if k not in p:
            raise h.SourceError(f"the predicate lacks {k}")
    if not _h64(p["parent"]) or not _h64(p["child"]):
        raise h.SourceError("parent and child must be 64 lower-case hexadecimal characters")
    subj = st.get("subject")
    if not isinstance(subj, list) or len(subj) != 1 or not isinstance(subj[0], dict) or not isinstance(subj[0].get("digest"), dict) \
            or set(subj[0]["digest"]) != {"sha256"} or subj[0]["digest"]["sha256"] != p["child"]:
        raise h.SourceError("the statement needs one subject whose sha256 digest is the child")
    rm = h._obj(p["run_manifest"], "run_manifest")
    dg = rm.get("digest")
    if set(rm) != {"digest", "media_type"} or not isinstance(dg, dict) or set(dg) != {"sha256"} or not _h64(dg["sha256"]) \
            or rm["media_type"] != MANIFEST_MEDIA:
        raise h.SourceError("run_manifest needs a sha256 digest and the media type " + MANIFEST_MEDIA)
    if p["run_kind"] not in RUN_KINDS:
        raise h.SourceError("run_kind is not one of " + ", ".join(RUN_KINDS))
    evs = p["evaluations"]
    if not isinstance(evs, list):
        raise h.SourceError("evaluations must be an array")
    scores: dict = {}
    for e in evs:
        e = h._obj(e, "an evaluation")
        _extra(e, ("source", "result_digest", "scores"), h, "an evaluation")
        if not isinstance(e.get("source"), str) or e["source"] == "" or not _h64(e.get("result_digest")) \
                or not isinstance(e.get("scores"), dict):
            raise h.SourceError("an evaluation needs a source, a result_digest and scores")
        for name, v in e["scores"].items():
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1:
                raise h.SourceError("a score is a number from 0 to 1")
            if name in CAPABILITIES:
                scores[name] = v if name not in scores or v > scores[name] else scores[name]
    ap = p["approvals"]
    if not isinstance(ap, list) or not all(_tp(x) for x in ap) or len(set(ap)) != len(ap):
        raise h.SourceError("approvals must be an array of unique key ids")
    if not isinstance(p["assurance_level"], str) or p["assurance_level"] not in LEVELS:
        raise h.SourceError("assurance_level is not L1, L2, L3 or L4")
    t0, t1 = h._seconds(p["started_at"]), h._seconds(p["finished_at"])
    if t0 is None or t1 is None:
        raise h.SourceError("started_at and finished_at must be RFC 3339 date-times")
    if t0 > t1:
        raise h.SourceError("started_at is after finished_at")
    return {"parent": p["parent"], "child": p["child"], "manifest": dg["sha256"], "approvals": len(verified & set(ap)),
            "level": LEVELS[p["assurance_level"]], "start": t0, "end": t1, "scores": scores,
            "derivation": _derivation(p.get("derivation_evidence", []), h)}


def walk(records: list, root: str, loaded: str) -> tuple[bool, bool, bool]:
    """(links continuous from root and use every record, the last child is the loaded digest, times in order)."""
    by_parent: dict = {}
    for r in records:
        if r["parent"] == r["child"] or r["parent"] in by_parent:
            return False, False, False
        by_parent[r["parent"]] = r
    order, cur, seen = [], root, {root}
    while cur in by_parent and len(order) < len(records):
        r = by_parent[cur]
        order.append(r)
        cur = r["child"]
        if cur in seen:
            return False, False, False
        seen.add(cur)
    linked = len(order) == len(records)
    timed = all(order[i]["start"] >= order[i - 1]["end"] for i in range(1, len(order)))
    return linked, linked and cur == loaded, timed


def lineage_record(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None, evidence: dict, h):
    problems = config_problems(entry)
    if problems:
        raise h.SourceError(problems[0])
    cfg = entry["lineage"]
    bundle = h._obj(data, "a lineage bundle")
    _extra_bundle = set(bundle) - {"records", "run_manifests"}
    if _extra_bundle or not isinstance(bundle.get("records"), list) or not bundle["records"] \
            or not isinstance(bundle.get("run_manifests", []), list):
        raise h.SourceError("a lineage bundle is an object with a non-empty records array and an optional run_manifests array")
    loaded = evidence.get(LOADED_FIELD)
    if not _h64(loaded):
        raise h.SourceError(f"the evidence has no {LOADED_FIELD}, so the chain has no end to reach")
    if set(cfg["approvers"]) & set(entry["keys"]):
        raise h.SourceError("an approver key is also an issuer key")
    jwks = issuer_keys.get(entry["issuer"])
    keys = h._keys_for(jwks, entry["keys"])
    approvers = []
    for k in jwks["keys"]:
        if isinstance(k, dict) and k.get("kty") in ("EC", "OKP"):
            try:
                tp = h.vtr.thumbprint(k)
            except KeyError:
                continue
            if tp in cfg["approvers"] and tp not in {a for a, _ in approvers}:
                approvers.append((tp, k))
    manifests = {}
    for doc in bundle.get("run_manifests", []):
        m = _manifest(doc, h)
        manifests[manifest_digest(m, h)] = m
    recs = []
    for env in bundle["records"]:
        st, verified = _open(env, keys, approvers, h)
        recs.append(_record(st, verified, h))
    h._fresh(max(r["end"] for r in recs), entry, now)
    linked, reached, timed = walk(recs, cfg["root_digest"], loaded)
    have = all(r["manifest"] in manifests for r in recs)
    final = next((r for r in recs if r["child"] == loaded), None)
    signed = evidence.get(SIGNED_FIELD)
    loaded_signed = isinstance(signed, list) and loaded in signed
    view = {"lineage_chain_verified": reached and timed and loaded_signed, "lineage_parent_digest_match": linked,
            "loaded_weights_digest_signed": loaded_signed, LOADED_FIELD: loaded,
            "run_manifest_signed": have,
            "human_approvals_count": min(r["approvals"] for r in recs),
            "evaluation_harness_digest_match": have and all(manifests[r["manifest"]]["evaluation_harness_digest"]
                                                          in cfg["harness_digests"] for r in recs),
            "assurance_level_claimed": min(r["level"] for r in recs), "assurance_level_reached": 1, "records": len(recs)}
    if not loaded_signed:
        view["lineage_chain_reason"] = ("the loaded weights digest comes from the provider's evidence and no model-signing source of the "
                                        "profile verifies a signature over it")
    view["lineage_derivation_methods"] = sorted(final["derivation"]) if final is not None else []
    view["lineage_derivation_scores"] = dict(final["derivation"]) if final is not None else {}
    if final is not None:
        view.update(final["scores"])
    return view, h.vtr.digest(bundle)


# ---------------------------------------------------------------- signing and the command line

def statement_for(parent: str, child: str, manifest: dict, run_kind: str, evaluations: list, approvals: list,
                  assurance_level: str, started_at: str, finished_at: str, h, derivation_evidence: list | None = None) -> dict:
    statement = {"_type": STATEMENT_TYPE, "subject": [{"name": "model", "digest": {"sha256": child}}], "predicateType": LINEAGE_TYPE,
            "predicate": {"parent": parent, "child": child,
                          "run_manifest": {"digest": {"sha256": manifest_digest(manifest, h)}, "media_type": MANIFEST_MEDIA},
                          "run_kind": run_kind, "evaluations": evaluations, "approvals": approvals,
                          "assurance_level": assurance_level, "started_at": started_at, "finished_at": finished_at}}
    if derivation_evidence is not None:
        statement["predicate"]["derivation_evidence"] = derivation_evidence
    return statement


def sign_statement(statement: dict, issuer_key, approver_keys: list, vtr) -> dict:
    """A DSSE envelope with the operator's signature and one signature for each approver, all over the same statement."""
    body = vtr.canonical(statement).encode("utf-8")
    t = PAYLOAD_TYPE.encode("utf-8")
    pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
    sigs = [{"keyid": issuer_key.jwk()["kid"], "sig": base64.b64encode(issuer_key.sign(pae)).decode()}]
    for k in approver_keys:
        sigs.append({"keyid": k.jwk()["kid"], "sig": base64.b64encode(k.sign(pae)).decode()})
    return {"payload": base64.b64encode(body).decode(), "payloadType": PAYLOAD_TYPE, "signatures": sigs}


def _read(path: str, vtr) -> Any:
    return vtr.trp.parse_json(Path(path).read_text(encoding="utf-8"))


def cli_keygen(args, vtr) -> int:
    import sys
    key = vtr.Key.generate(args.alg)
    out = Path(args.out)
    out.with_suffix(".pem").write_text(key.pem(), encoding="utf-8")
    out.with_suffix(".jwk.json").write_text(json.dumps(key.jwk(), indent=2) + "\n", encoding="utf-8")
    print(key.jwk()["kid"])
    print("Test key. Keep the PEM file private and never use it outside tests.", file=sys.stderr)
    return 0


def cli_sign(args, vtr, h) -> int:
    import sys
    manifest = _read(args.run_manifest, vtr)
    _manifest(manifest, h)
    evaluations = _read(args.evaluations, vtr) if args.evaluations else []
    approvers = [vtr.Key.load(p) for p in args.approver]
    statement = statement_for(args.parent, args.child, manifest, args.run_kind, evaluations,
                              [k.jwk()["kid"] for k in approvers], args.assurance_level, args.started_at, args.finished_at, h)
    _record(statement, set(), h)  # refuses a statement the verifier would refuse for its shape, before anything is signed
    env = sign_statement(statement, vtr.Key.load(args.key), approvers, vtr)
    Path(args.out).write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


def cli_verify(args, vtr, h) -> int:
    import sys
    records = [_read(p, vtr) for p in args.records]
    manifests = [_read(p, vtr) for p in args.run_manifest]
    jwks = _read(args.jwks, vtr)
    thumbs = [vtr.thumbprint(k) for k in jwks["keys"]]
    approvers = list(args.approver)
    issuer = [t for t in (args.issuer_key or thumbs) if t not in approvers]
    entry = {"source": "lineage", "type": "lineage-record", "issuer": "local", "keys": issuer or ["-" * 43],
             "lineage": {"root_digest": args.root, "approvers": approvers, "harness_digests": args.harness or ["0" * 64]}}
    try:
        view, digest = lineage_record({"records": records, "run_manifests": manifests}, entry, {"local": jwks}, 0, None,
                                      {LOADED_FIELD: args.loaded, SIGNED_FIELD: list(args.signed_weights)}, h)
    except h.SourceError as err:
        print(f"refused: {err}", file=sys.stderr)
        return 2
    ok = view["lineage_chain_verified"] and view["lineage_parent_digest_match"] and view["run_manifest_signed"] \
        and view["human_approvals_count"] >= args.min_approvals and (not args.harness or view["evaluation_harness_digest_match"])
    if args.json:
        print(vtr.canonical(dict(view, record_set_digest=digest, passes=ok)))
    else:
        for k in ("lineage_chain_verified", "lineage_parent_digest_match", "run_manifest_signed", "human_approvals_count",
                  "evaluation_harness_digest_match"):
            print(f"{k}  {str(view[k]).lower() if isinstance(view[k], bool) else view[k]}")
        for k in CAPABILITIES:
            if k in view:
                print(f"{k}  {view[k]}")
        print("passes" if ok else "does not pass")
    return 0 if ok else 1
