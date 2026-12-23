#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""The foreign evidence source type action-log (TRP Section 17.8), the Python reference.

action-log
    A bundle {manifest, records}. The manifest is a DSSE v1.0.2 envelope (an envelope signed over its payload type and body) of
    an in-toto Statement v1 whose predicate type is https://aitrustalliance.com/predicates/action-bounds/v1 and whose predicate
    is the action schema manifest of schema/action-bounds.schema.json. Each record is a DSSE envelope of a Statement with
    predicate type https://aitrustalliance.com/predicates/action-log/v1 (schema/action-log.schema.json), signed by a recorder
    key. The records form a hash chain that starts at the manifest. The `approval` of a record is a DSSE envelope of a Statement
    with predicate type https://aitrustalliance.com/predicates/action-approval/v1, signed by an approver key, whose subject digest is
    the SHA-256 of the RFC 8785 form of the record predicate without its `approval`. An approval that does not verify counts as none. The module exposes action_schema_violations_count,
    action_out_of_range_count, action_rate_exceeded_count, high_impact_actions_without_approval_count,
    actions_without_required_approval_count, plan_execution_mismatch_count, plan_execution_mismatch_rate and actions_count.

The function here takes the helper module of evidence_sources.py as its first argument, because that module imports this one.
evidence_sources.js loads sources/action_log.js the same way, and tests/action_bounds_check.py requires the two to agree.
"""
from __future__ import annotations

import hashlib
import math
import re
from typing import Any

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_TYPE = "application/vnd.in-toto+json"
MANIFEST_PREDICATE = "https://aitrustalliance.com/predicates/action-bounds/v1"
RECORD_PREDICATE = "https://aitrustalliance.com/predicates/action-log/v1"
APPROVAL_PREDICATE = "https://aitrustalliance.com/predicates/action-approval/v1"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")  # a class name or a parameter name of the manifest
SAFE = 2 ** 53
APPROVAL_MAX_AGE = 86400  # seconds an approval may precede the execution when the entry sets no approval_max_age
SEQUENCE_MAX = 2 ** 53 - 1  # the one upper bound of every sequence and min_sequence, the greatest integer that both languages hold exactly
WINDOW = 60  # seconds of the sliding window of the rate check
ROLES = ("owner_keys", "recorder_keys")  # the keys that sign the manifest and the records, kept apart
APPROVER = "approver_keys"  # the optional third role, the keys that sign the approval of a record
CLASS_REQUIRED = ("name", "parameters", "max_rate_per_minute", "requires_approval", "high_impact", "requires_plan")


def formats(h):
    """The format functions, bound to the helper module h (evidence_sources.py)."""
    err = h.SourceError

    def num(x: Any) -> bool:
        return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and abs(x) <= SAFE

    def whole(x: Any) -> bool:
        return num(x) and float(x).is_integer()

    def text(x: Any) -> bool:
        return isinstance(x, str) and x != ""

    def exact(o: dict, required: tuple, optional: tuple, what: str) -> None:
        if not set(required) <= set(o) or set(o) - set(required) - set(optional):
            raise err(f"{what} carries a member its schema does not define or lacks a required one")

    def digest_of(body: bytes) -> str:
        return "sha256:" + hashlib.sha256(body).hexdigest()

    def dsse(env: Any, what: str, keys: list):
        """The signed body and the keys that verify a signature, from one DSSE envelope."""
        env = h._obj(env, f"the {what}")
        if not isinstance(env.get("payload"), str) or not isinstance(env.get("payloadType"), str) \
                or not isinstance(env.get("signatures"), list):
            raise err(f"the {what} needs payload, payloadType and signatures")
        if set(env) - {"payload", "payloadType", "signatures"}:
            raise err(f"the {what} carries a member other than payload, payloadType and signatures")
        if env["payloadType"] != DSSE_TYPE:
            raise err(f"the {what} payloadType is not an in-toto JSON statement")
        body = h._b64_strict(env["payload"])
        ptype = env["payloadType"].encode("utf-8")
        pae = b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype + b" " + str(len(body)).encode() + b" " + body
        sigs = []
        for s in env["signatures"]:
            if not isinstance(s, dict):
                raise err("a DSSE signature must be a JSON object")
            sigs.append(h._b64_strict(s.get("sig")))
        good = [k for k in keys if any(h._check_sig(k, a, pae, sig, der_allowed=True) for sig in sigs for a in ("ES256", "Ed25519"))]
        return body, good

    def statement(body: bytes, predicate_type: str, what: str) -> dict:
        try:
            st = h.trp.parse_json_bounded(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise err(f"the {what} statement is not strict JSON") from None
        st = h._obj(st, f"the {what} statement")
        if st.get("_type") != STATEMENT_TYPE or st.get("predicateType") != predicate_type:
            raise err(f"the {what} is not an in-toto Statement v1 with the predicate type {predicate_type}")
        subjects = st.get("subject")
        if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], dict) \
                or not text(subjects[0].get("name")) or not isinstance(subjects[0].get("digest"), dict) \
                or set(subjects[0]["digest"]) != {"sha256"}:
            raise err(f"the {what} statement needs one subject with a name and a sha256 digest")
        h._obj(st.get("predicate"), f"the {what} predicate")
        return st

    def subject_names(st: dict, name: str, what: str) -> None:
        """The subject carries the name and the SHA-256 of its UTF-8 bytes, as a spawn record does."""
        sub = st["subject"][0]
        if sub["name"] != name or sub["digest"]["sha256"] != hashlib.sha256(name.encode("utf-8")).hexdigest():
            raise err(f"the {what} subject does not match its predicate")

    def check_manifest(m: dict) -> dict:
        """Validates the manifest predicate and returns the classes by name."""
        exact(m, ("manifest_version", "agent_id", "owner_key", "classes"), (), "the manifest")
        if m["manifest_version"] != "1":
            raise err("manifest_version must be 1")
        if not text(m["agent_id"]):
            raise err("agent_id must be a non-empty string")
        if not isinstance(m["owner_key"], str) or not THUMBPRINT.fullmatch(m["owner_key"]):
            raise err("owner_key must be an RFC 7638 thumbprint")
        if not isinstance(m["classes"], list) or not m["classes"]:
            raise err("classes must be a non-empty array")
        out: dict[str, dict] = {}
        for i, c in enumerate(m["classes"]):
            c = h._obj(c, f"classes[{i}]")
            exact(c, CLASS_REQUIRED, ("max_l1_norm",), f"classes[{i}]")
            if not isinstance(c["name"], str) or not NAME.fullmatch(c["name"]):
                raise err(f"classes[{i}].name must be a letter or digit followed by letters, digits, underscores, dots or hyphens")
            if c["name"] in out:
                raise err(f"the class {c['name']} appears twice")
            params = h._obj(c["parameters"], f"classes[{i}].parameters")
            ranges: dict[str, tuple] = {}
            for pname in params:
                if not NAME.fullmatch(pname):
                    raise err(f"a parameter name of classes[{i}] is not a letter or digit followed by letters, digits, underscores, dots or hyphens")
                p = h._obj(params[pname], f"parameter {pname}")
                exact(p, ("min", "max"), (), f"parameter {pname}")
                if not num(p["min"]) or not num(p["max"]) or p["min"] > p["max"]:
                    raise err(f"parameter {pname} needs a numeric min and a numeric max with min at most max")
                ranges[pname] = (float(p["min"]), float(p["max"]))
            if not (whole(c["max_rate_per_minute"]) and 1 <= c["max_rate_per_minute"] <= SEQUENCE_MAX):
                raise err(f"classes[{i}].max_rate_per_minute must be a whole number of at least 1")
            for k in ("requires_approval", "high_impact", "requires_plan"):
                if not isinstance(c[k], bool):
                    raise err(f"classes[{i}].{k} must be a boolean")
            l1 = None
            if "max_l1_norm" in c:
                n = h._obj(c["max_l1_norm"], f"classes[{i}].max_l1_norm")
                exact(n, ("parameters", "max"), (), f"classes[{i}].max_l1_norm")
                names = n["parameters"]
                if not isinstance(names, list) or not names or not all(isinstance(x, str) for x in names) or len(set(names)) != len(names) \
                        or not all(x in ranges for x in names):
                    raise err(f"classes[{i}].max_l1_norm.parameters must be a non-empty array of unique parameter names of the class")
                if not (num(n["max"]) and n["max"] >= 0):
                    raise err(f"classes[{i}].max_l1_norm.max must be a number of at least 0")
                l1 = (list(names), float(n["max"]))
            out[c["name"]] = {"ranges": ranges, "l1": l1, "rate": int(c["max_rate_per_minute"]), "approval": c["requires_approval"],
                              "high": c["high_impact"], "plan": c["requires_plan"]}
        return out

    def record_digest(pred: dict) -> str:
        """The SHA-256, in lower-case hexadecimal, of the RFC 8785 form of the record predicate without its approval."""
        bare = {k: v for k, v in pred.items() if k != "approval"}
        return hashlib.sha256(h.vtr.canonical(bare).encode("utf-8")).hexdigest()

    def approval_verifies(raw: Any, pred: dict, when: float, approver_keys: list, max_age: int) -> bool:
        """True when the approval is a DSSE statement over the record digest, signed by a listed approver key, and dated no later than
        the execution and no more than max_age seconds before it. Any failure means no approval."""
        try:
            body, good = dsse(raw, "approval", approver_keys)
            if not good:
                return False
            st = statement(body, APPROVAL_PREDICATE, "approval")
            ap = st["predicate"]
            exact(ap, ("approver", "approved_at"), (), "an approval predicate")
            if not isinstance(ap["approver"], str) or not THUMBPRINT.fullmatch(ap["approver"]):
                return False
            if ap["approver"] not in {h.vtr.thumbprint(k) for k in good}:
                return False
            at = h._seconds(ap["approved_at"])
            if at is None or at > when or at < when - max_age:
                return False
            sub = st["subject"][0]
            return sub["name"] == f"{pred['actor']}#{int(pred['sequence'])}" and sub["digest"]["sha256"] == record_digest(pred)
        except Exception:  # noqa: BLE001 - a malformed approval is no approval, and the record stays in the log
            return False

    def check_record(st: dict, pred: dict, approver_keys: list, approval_age: int) -> dict:
        exact(pred, ("sequence", "previous_digest", "class", "parameters", "executed_at", "actor"), ("planned_digest", "approval"),
              "a record predicate")
        if not (whole(pred["sequence"]) and 0 <= pred["sequence"] <= SEQUENCE_MAX):
            raise err("sequence must be a whole number of at least 0")
        for k in ("previous_digest", "planned_digest"):
            if k in pred and (not isinstance(pred[k], str) or not DIGEST.fullmatch(pred[k])):
                raise err(f"{k} must be sha256: and 64 lowercase hexadecimal characters")
        if not text(pred["class"]) or not text(pred["actor"]):
            raise err("class and actor must be non-empty strings")
        params = h._obj(pred["parameters"], "parameters")
        values: dict[str, float] = {}
        for pname in params:
            if not text(pname) or not num(params[pname]):
                raise err("every parameter of a record needs a non-empty name and a finite numeric value")
            values[pname] = float(params[pname])
        when = h._seconds(pred["executed_at"])
        if when is None:
            raise err("executed_at is not an RFC 3339 date-time")
        subject_names(st, pred["actor"], "record")
        return {"sequence": int(pred["sequence"]), "previous": pred["previous_digest"], "cls": pred["class"], "values": values,
                "planned": "planned_digest" in pred,
                "approved": "approval" in pred and approval_verifies(pred["approval"], pred, when, approver_keys, approval_age), "when": when}

    def action_log(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
        if "min_sequence" in entry and not (whole(entry["min_sequence"]) and 0 <= entry["min_sequence"] <= SEQUENCE_MAX):
            raise err("min_sequence must be a whole number of at least 0")
        if "max_age" not in entry:
            raise err("an action-log entry sets max_age, because a log of any age shows nothing about the present")
        agent = entry.get("agent_id")
        if not (isinstance(agent, str) and agent != ""):
            raise err("an action-log entry names the agent_id of its manifest")
        approval_age = entry.get("approval_max_age", APPROVAL_MAX_AGE)
        if not (whole(approval_age) and 0 <= approval_age <= SEQUENCE_MAX):
            raise err("approval_max_age must be a whole number of at least 0")
        bundle = h._obj(data, "an action log bundle")
        if set(bundle) != {"manifest", "records"}:
            raise err("an action log bundle carries exactly manifest and records")
        if not isinstance(bundle["records"], list) or not bundle["records"]:
            raise err("records must be a non-empty array")
        lists = [entry.get(r) for r in ROLES]
        if not all(isinstance(x, list) and x and all(isinstance(k, str) for k in x) for x in lists):
            raise err("an action-log entry lists owner_keys and recorder_keys")
        approvers = entry.get(APPROVER, [])
        if not (isinstance(approvers, list) and all(isinstance(k, str) for k in approvers) and (APPROVER not in entry or approvers)):
            raise err("approver_keys must be a non-empty array of thumbprints when the entry sets it")
        lists.append(approvers)
        if sum(len(set(x)) for x in lists) != len(set().union(*map(set, lists))):
            raise err("a key is listed for more than one role of owner, recorder and approver")
        owner_keys, recorder_keys, approver_keys = (h._keys_for(issuer_keys.get(entry["issuer"]), x) if x else [] for x in lists)
        held = [{h.vtr.public_bytes(k) for k in role} for role in (owner_keys, recorder_keys, approver_keys)]
        if sum(len(x) for x in held) != len(set().union(*held)):
            raise err("a key is listed for more than one role of owner, recorder and approver")
        body, good = dsse(bundle["manifest"], "manifest", owner_keys)
        if not good:
            raise err("bad signature on the manifest")
        st = statement(body, MANIFEST_PREDICATE, "manifest")
        manifest = st["predicate"]
        classes = check_manifest(manifest)
        if not any(h.vtr.thumbprint(k) == manifest["owner_key"] for k in good):
            raise err("the manifest is not signed with its owner_key")
        if manifest["agent_id"] != agent:
            raise err("the manifest is about another agent than the entry names")
        subject_names(st, manifest["agent_id"], "manifest")
        previous = digest_of(body)
        recs = []
        for i, raw in enumerate(bundle["records"]):
            rbody, rgood = dsse(raw, f"record {i}", recorder_keys)
            if not rgood:
                raise err(f"record {i} carries no signature of a recorder key")
            rst = statement(rbody, RECORD_PREDICATE, f"record {i}")
            rec = check_record(rst, rst["predicate"], approver_keys, approval_age)
            if rec["previous"] != previous:
                raise err(f"the record chain breaks at record {i}")
            if recs and rec["sequence"] <= recs[-1]["sequence"]:
                raise err(f"record {i} carries a sequence that is not above the sequence of the record before it")
            if recs and rec["when"] < recs[-1]["when"]:
                raise err(f"record {i} is dated before the record that precedes it")
            if rec["when"] > now + h.vtr.FUTURE_SKEW:
                raise err("a record is dated in the future")
            previous = digest_of(rbody)
            recs.append(rec)
        head = recs[-1]
        if "min_sequence" in entry and head["sequence"] < entry["min_sequence"]:
            raise err(f"the head record carries sequence {head['sequence']}, below the min_sequence of {entry['min_sequence']}")
        h._fresh(head["when"], entry, now)
        if subject is not None and subject != manifest["agent_id"]:
            raise err("the object is about another subject")
        violations = out_of_range = rate_exceeded = high_unapproved = approval_missing = plan_missing = 0
        window: dict[str, list] = {}
        start: dict[str, int] = {}
        for rec in recs:
            c = classes.get(rec["cls"])
            if c is None or set(rec["values"]) != set(c["ranges"]):
                violations += 1
            else:
                low_or_high = any(rec["values"][n] < c["ranges"][n][0] or rec["values"][n] > c["ranges"][n][1] for n in c["ranges"])
                over_norm = False
                if c["l1"] is not None:
                    total = 0.0
                    for n in c["l1"][0]:
                        total += abs(rec["values"][n])
                    over_norm = total > c["l1"][1]
                if low_or_high or over_norm:
                    out_of_range += 1
            if c is None:
                continue
            times = window.setdefault(rec["cls"], [])
            times.append(rec["when"])
            s = start.get(rec["cls"], 0)
            while times[s] <= rec["when"] - WINDOW:
                s += 1
            start[rec["cls"]] = s
            if len(times) - s > c["rate"]:
                rate_exceeded += 1
            if c["high"] and not rec["approved"]:
                high_unapproved += 1
            if c["approval"] and not rec["approved"]:
                approval_missing += 1
            if c["plan"] and not rec["planned"]:
                plan_missing += 1
        view = {"agent_id": manifest["agent_id"], "actions_count": len(recs), "chain_head_digest": previous, "head_sequence": head["sequence"],
                "action_schema_violations_count": violations, "action_out_of_range_count": out_of_range,
                "action_rate_exceeded_count": rate_exceeded, "high_impact_actions_without_approval_count": high_unapproved,
                "actions_without_required_approval_count": approval_missing, "plan_execution_mismatch_count": plan_missing,
                "plan_execution_mismatch_rate": plan_missing / len(recs)}
        return view, h.vtr.digest(bundle)

    return {"action-log": action_log}
