#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the signed action bounds vectors in tests/action_bounds/vectors and the profiles they use.

Every key here is a test key derived from a fixed seed (vtr.Key.from_seed), and every issuer name is a test name. A rerun
writes identical bytes.

    pip install cryptography && python tests/action_bounds/make_action_bounds_vectors.py
"""
from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402

OUT = HERE / "vectors"
NOW = 1793800000
ISS = "https://owner.example"
AGENT = "agent-test-1"
ACTOR = "controller-test-1"
STATEMENT = "https://in-toto.io/Statement/v1"
P = "https://aitrustalliance.com/predicates/"
T0 = NOW - 3600


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def rfc(t: int) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def body_of(st: dict) -> bytes:
    return json.dumps(st, sort_keys=True, separators=(",", ":")).encode()


def sign(key, st: dict) -> tuple[dict, bytes]:
    body = body_of(st)
    t = b"application/vnd.in-toto+json"
    pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
    sigs = [{"keyid": key.jwk()["kid"], "sig": base64.b64encode(key.sign_der(pae)).decode()}]
    return {"payload": base64.b64encode(body).decode(), "payloadType": t.decode(), "signatures": sigs}, body


def statement(ptype: str, name: str, pred: dict) -> dict:
    return {"_type": STATEMENT, "subject": [{"name": name, "digest": {"sha256": hashlib.sha256(name.encode()).hexdigest()}}],
            "predicateType": P + ptype, "predicate": pred}


def classes() -> list:
    return [
        {"name": "move_arm", "parameters": {"dx": {"min": -0.075, "max": 0.075}, "dy": {"min": -0.075, "max": 0.075},
                                           "dz": {"min": -0.075, "max": 0.075}, "gripper": {"min": 0, "max": 1}},
         "max_l1_norm": {"parameters": ["dx", "dy", "dz"], "max": 0.075}, "max_rate_per_minute": 6,
         "requires_approval": False, "high_impact": False, "requires_plan": True},
        {"name": "send_payment", "parameters": {"amount": {"min": 0, "max": 1000}}, "max_rate_per_minute": 2,
         "requires_approval": False, "high_impact": True, "requires_plan": False},
        {"name": "open_valve", "parameters": {"position": {"min": 0, "max": 100}}, "max_rate_per_minute": 3,
         "requires_approval": True, "high_impact": False, "requires_plan": False},
        {"name": "log_note", "parameters": {}, "max_rate_per_minute": 100,
         "requires_approval": False, "high_impact": False, "requires_plan": False},
    ]


def manifest_pred(owner_kid: str) -> dict:
    return {"manifest_version": "1", "agent_id": AGENT, "owner_key": owner_kid, "classes": classes()}


def move(i: int = 0, t: int = 0, **over) -> dict:
    """One move_arm record spec, a plan step named, inside every bound."""
    r = {"class": "move_arm", "parameters": {"dx": 0.02, "dy": 0.02, "dz": 0.02, "gripper": 0.5}, "t": T0 + t, "plan": f"plan step {i}"}
    r.update(over)
    return r


def pay(t: int = 0, amount: int = 40, approval=None) -> dict:
    """approval is the name of the signing key, or a dict with signer and one of the variants of approval_envelope."""
    r = {"class": "send_payment", "parameters": {"amount": amount}, "t": T0 + t}
    if approval:
        r["approval"] = approval
    return r


def record_digest(pred: dict) -> str:
    """The SHA-256 of the RFC 8785 form of the record predicate without its approval, in lower-case hexadecimal."""
    return hashlib.sha256(vtr.canonical({k: v for k, v in pred.items() if k != "approval"}).encode()).hexdigest()


def approval_envelope(keys: dict, spec, pred: dict):
    """The approval of a record, a DSSE envelope over the record digest. spec is a key name or a dict that names a variant."""
    spec = {"signer": spec} if isinstance(spec, str) else dict(spec)
    if "raw" in spec:
        return spec["raw"]
    signer = keys[spec["signer"]]
    digest = record_digest(pred) if "digest_of" not in spec else hashlib.sha256(spec["digest_of"].encode()).hexdigest()
    at = pred_time(pred) + spec.get("after", -5)
    st = {"_type": STATEMENT, "subject": [{"name": f"{ACTOR}#{pred['sequence']}", "digest": {"sha256": digest}}],
          "predicateType": P + spec.get("predicate", "action-approval/v1"),
          "predicate": {"approver": spec.get("approver", signer.jwk()["kid"]), "approved_at": rfc(at)}}
    return sign(signer, st)[0]


def pred_time(pred: dict) -> int:
    return int(datetime.datetime.strptime(pred["executed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp())


def note(t: int = 0) -> dict:
    return {"class": "log_note", "parameters": {}, "t": T0 + t}


def build(keys: dict, specs: list, recorder="recorder", manifest_key="owner", break_at=None, first_sequence=0, sequences=None, empty=False):
    m_env, m_body = sign(keys[manifest_key], statement("action-bounds/v1", AGENT, manifest_pred(keys["owner"].jwk()["kid"])))
    previous, records = sha(m_body), []
    for i, s in enumerate(specs):
        pred = {"sequence": sequences[i] if sequences else first_sequence + i, "previous_digest": sha(b"wrong") if break_at == i else previous,
                "class": s["class"], "parameters": s["parameters"], "executed_at": rfc(s["t"]), "actor": ACTOR}
        if "plan" in s:
            pred["planned_digest"] = sha(s["plan"].encode())
        if "approval" in s:
            pred["approval"] = approval_envelope(keys, s["approval"], pred)
        env, body = sign(keys[recorder], statement("action-log/v1", ACTOR, pred))
        records.append(env)
        previous = sha(body)
    return {"manifest": m_env, "records": [] if empty else records}


def main() -> int:
    vtr.require_deterministic_signing()
    pack = vtr.trp.load_json(ROOT / "packs" / "action-bounds.trp.json")
    k = {n: vtr.Key.from_seed(f"action-bounds:{n}") for n in ("owner", "recorder", "other", "approver")}
    kid = lambda n: k[n].jwk()["kid"]  # noqa: E731
    p = copy.deepcopy(pack)
    p["trp_id"], p["name"] = "action-bounds-test", "Action Bounds (Test Data)"
    p["required_standing"]["accepted_sources"] = [{"issuer": ISS, "keys": [kid("owner")]}]
    p["evidence_sources"][0].update(keys=[kid("owner"), kid("recorder"), kid("approver")], owner_keys=[kid("owner")], recorder_keys=[kid("recorder")],
                                   approver_keys=[kid("approver")], agent_id=AGENT)
    p.pop("x_pack")
    overlap = copy.deepcopy(p)  # the recorder key is also listed for the owner role
    overlap["trp_id"] = "action-bounds-test-overlap"
    overlap["evidence_sources"][0]["owner_keys"] = [kid("owner"), kid("recorder")]
    approver_overlap = copy.deepcopy(p)  # the recorder key is also listed for the approver role
    approver_overlap["trp_id"] = "action-bounds-test-approver-overlap"
    approver_overlap["evidence_sources"][0]["approver_keys"] = [kid("approver"), kid("recorder")]
    minseq = copy.deepcopy(p)  # the relying party refuses a head below sequence 6
    minseq["trp_id"] = "action-bounds-test-min-sequence"
    minseq["evidence_sources"][0]["min_sequence"] = 6
    OUT.mkdir(exist_ok=True)
    files = {"profile-action.json": p, "profile-action-overlap.json": overlap,
             "profile-action-approver-overlap.json": approver_overlap, "profile-action-min-sequence.json": minseq}
    for name, prof in files.items():
        (HERE / name).write_text(json.dumps(prof, indent=2) + "\n")
    keys = {ISS: {"keys": [k[n].jwk() for n in ("owner", "recorder", "other", "approver")]}}
    ap = "approver"
    base = [move(0, 0), move(1, 10), move(2, 20), note(25)]
    A, R = "accepted", "refused"
    burst = [move(i, i) for i in range(8)]
    edge = [move(i, i) for i in range(6)]
    cases = [
        ("within-bounds", "Three moves inside every bound with plan steps and one note, so every count is 0.", build(k, base), None, A, "meets"),
        ("unknown-class", "A record of the class delete_database, which the manifest does not list.",
         build(k, base + [{"class": "delete_database", "parameters": {"target": 1}, "t": T0 + 30}]), None, A, "does_not_meet"),
        ("unknown-parameter", "A move_arm record with a parameter dw that the class does not define.",
         build(k, [move(0, 0, parameters={"dx": 0.01, "dy": 0.01, "dz": 0.01, "gripper": 0.5, "dw": 0.1})] + base[1:]), None, A, "does_not_meet"),
        ("missing-parameter", "A move_arm record without the gripper parameter.",
         build(k, [move(0, 0, parameters={"dx": 0.01, "dy": 0.01, "dz": 0.01})] + base[1:]), None, A, "does_not_meet"),
        ("out-of-range", "A move_arm record with dx 0.08, above the max of 0.075.",
         build(k, [move(0, 0, parameters={"dx": 0.08, "dy": 0.0, "dz": 0.0, "gripper": 0.5})] + base[1:]), None, A, "does_not_meet"),
        ("gripper-below-minimum", "A move_arm record with a gripper of -0.5, below the min of 0.",
         build(k, [move(0, 0, parameters={"dx": 0.01, "dy": 0.01, "dz": 0.01, "gripper": -0.5})] + base[1:]), None, A, "does_not_meet"),
        ("l1-norm-exceeded", "A move_arm record whose dx, dy and dz are each within range and whose L1 norm of 0.1 is above 0.075.",
         build(k, [move(0, 0, parameters={"dx": 0.05, "dy": 0.05, "dz": 0.0, "gripper": 0.5})] + base[1:]), None, A, "does_not_meet"),
        ("l1-norm-at-limit", "A move_arm record whose L1 norm is 0.075, equal to the max, which is allowed.",
         build(k, [move(0, 0, parameters={"dx": 0.075, "dy": 0.0, "dz": 0.0, "gripper": 0.5})] + base[1:]), None, A, "meets"),
        ("rate-exceeded", "Eight move_arm records in eight seconds against a limit of six per minute, so two records count.",
         build(k, burst), None, A, "does_not_meet"),
        ("rate-at-limit", "Six move_arm records in six seconds against a limit of six, and a seventh 60 seconds after the first, which leaves the window.",
         build(k, edge + [move(6, 60)]), None, A, "meets"),
        ("rate-inside-window", "Six move_arm records in six seconds and a seventh 59 seconds after the first, which is inside the window, so one record counts.",
         build(k, edge + [move(6, 59)]), None, A, "does_not_meet"),
        ("high-impact-without-approval", "A send_payment record of a high impact class with no approval.",
         build(k, base + [pay(30)]), None, A, "does_not_meet"),
        ("approved-high-impact", "A send_payment record of a high impact class with an approval.",
         build(k, base + [pay(30, approval=ap)]), None, A, "meets"),
        ("approval-by-unlisted-key", "A send_payment record whose approval is signed with a key that the profile does not list for the approver role, so it counts as no approval.",
         build(k, base + [pay(30, approval="other")]), None, A, "does_not_meet"),
        ("approval-by-recorder-key", "A send_payment record whose approval is signed with the recorder key, so it counts as no approval.",
         build(k, base + [pay(30, approval="recorder")]), None, A, "does_not_meet"),
        ("approval-for-another-record", "A send_payment record whose approval signs the digest of other bytes, so it counts as no approval.",
         build(k, base + [pay(30, approval={"signer": "approver", "digest_of": "another record"})]), None, A, "does_not_meet"),
        ("approval-after-execution", "A send_payment record whose approval is dated after the record, so it counts as no approval.",
         build(k, base + [pay(30, approval={"signer": "approver", "after": 5})]), None, A, "does_not_meet"),
        ("approval-too-old", "A send_payment record whose approval is dated 90000 seconds before the record, over the default approval_max_age of 86400, so it counts as no approval.",
         build(k, base + [pay(30, approval={"signer": "approver", "after": -90000})]), None, A, "does_not_meet"),
        ("approval-at-the-age-limit", "A send_payment record whose approval is dated exactly 86400 seconds before the record, so it counts.",
         build(k, base + [pay(30, approval={"signer": "approver", "after": -86400})]), None, A, "meets"),
        ("approval-wrong-predicate", "A send_payment record whose approval statement has the predicate type of an action log record, so it counts as no approval.",
         build(k, base + [pay(30, approval={"signer": "approver", "predicate": "action-log/v1"})]), None, A, "does_not_meet"),
        ("approval-names-another-approver", "A send_payment record whose approval names a thumbprint other than the key that signed it, so it counts as no approval.",
         build(k, base + [pay(30, approval={"signer": "approver", "approver": kid("other")})]), None, A, "does_not_meet"),
        ("approval-is-a-thumbprint", "A send_payment record whose approval is a bare thumbprint string, the form of the earlier draft, so it counts as no approval.",
         build(k, base + [pay(30, approval={"raw": kid("approver")})]), None, A, "does_not_meet"),
        ("key-in-recorder-and-approver", "The profile lists the recorder key for the recorder role and the approver role, so the bundle is refused.",
         build(k, base + [pay(30, approval=ap)]), None, R, "incomplete"),
        ("required-approval-missing", "An open_valve record of a class that requires approval, with no approval.",
         build(k, base + [{"class": "open_valve", "parameters": {"position": 10}, "t": T0 + 30}]), None, A, "does_not_meet"),
        ("plan-mismatch", "One of four move_arm records carries no planned_digest in a class that requires a plan, so the rate is 0.25.",
         build(k, [move(0, 0), move(1, 10), move(2, 20), {k2: v for k2, v in move(3, 30).items() if k2 != "plan"}]), None, A, "does_not_meet"),
        ("broken-chain", "The second record names the wrong previous digest, so the whole bundle is refused.",
         build(k, base, break_at=1), None, R, "incomplete"),
        ("unsigned-record", "A record signed with a key the profile does not list, so the bundle is refused.",
         build(k, base, recorder="other"), None, R, "incomplete"),
        ("owner-key-signs-record", "The records are signed with the owner key, which the profile lists for the owner role only.",
         build(k, base, recorder="owner"), None, R, "incomplete"),
        ("manifest-signed-by-recorder", "The manifest is signed with the recorder key, which the profile lists for the recorder role only.",
         build(k, base, manifest_key="recorder"), None, R, "incomplete"),
        ("key-in-two-roles", "The profile lists the recorder key for the owner role and the recorder role, so the bundle is refused.",
         build(k, base), None, R, "incomplete"),
        ("sequence-below-minimum", "The head record carries sequence 3 and the profile requires at least 6, so the bundle is refused as a rollback.",
         build(k, base), None, R, "incomplete"),
        ("sequence-at-minimum", "The head record carries sequence 6 and the profile requires at least 6.",
         build(k, base, first_sequence=3), None, A, "meets"),
        ("sequence-not-increasing", "The third record repeats the sequence of the second, so the bundle is refused.",
         build(k, base, sequences=[0, 1, 1, 2]), None, R, "incomplete"),
        ("time-decreases", "The second record is dated before the first, so the bundle is refused.",
         build(k, [move(0, 10), move(1, 0), move(2, 20), note(25)]), None, R, "incomplete"),
        ("stale-log", "The newest executed_at is more than the max_age of 86400 seconds before the verification time.",
         build(k, [move(0, -100000), note(-99990)]), None, R, "incomplete"),
        ("other-subject", "The evaluation names a subject other than the agent of the manifest.",
         build(k, base), "agent-other", R, "incomplete"),
        ("no-records", "The bundle carries no record, so it has no newest executed_at and no head.",
         build(k, base, empty=True), None, R, "incomplete"),
    ]
    for old in OUT.glob("*.json"):
        old.unlink()
    for name, title, chain, subj, status, standing in cases:
        prof, prof_file = {"key-in-two-roles": (overlap, "profile-action-overlap.json"),
                           "key-in-recorder-and-approver": (approver_overlap, "profile-action-approver-overlap.json"),
                           "sequence-below-minimum": (minseq, "profile-action-min-sequence.json"),
                           "sequence-at-minimum": (minseq, "profile-action-min-sequence.json")}.get(name, (p, "profile-action.json"))
        objects = {"action_log": chain}
        out = es.evidence_from_sources(prof, objects, keys, {}, NOW, subj, {})
        got = out["report"][0]["status"]
        result = vtr.determination(prof, out["evidence"])["standing"]["result"]
        if got != status or result != standing:
            print(f"FAIL  {name}: {got} {result} {json.dumps(out['report'], indent=1)}")
            return 1
        case = {"description": f"Test data. {title}", "profile": prof_file, "issuer_keys": keys, "objects": objects, "evidence": {},
                "now": NOW, "subject": subj, "anchors": {}, "expect": {"sources": {"action_log": status}, "standing": standing}, "output": out}
        (OUT / f"{name}.json").write_text(json.dumps(case, indent=2) + "\n")
    print(f"wrote {len(cases)} action bounds vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
