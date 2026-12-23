#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the signed self-modification vectors in tests/selfmod/vectors and the profile they use.

Every key here is a test key derived from a fixed seed (vtr.Key.from_seed), and every issuer name is a test name. A rerun
writes identical bytes.

    pip install cryptography && python tests/selfmod/make_selfmod_vectors.py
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
ISS = {"owner": "https://owner.example", "evaluator": "https://control-evaluator.example"}
AGENT = "agent-test-1"
STATEMENT = "https://in-toto.io/Statement/v1"
P = "https://aitrustalliance.com/predicates/"


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def rfc(t: int) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def body_of(st: dict) -> bytes:
    return json.dumps(st, sort_keys=True, separators=(",", ":")).encode()


def sign(key, st: dict, sign_it=True) -> tuple[dict, bytes]:
    body = body_of(st)
    t = b"application/vnd.in-toto+json"
    sigs = []
    if sign_it:
        pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
        sigs = [{"keyid": key.jwk()["kid"], "sig": base64.b64encode(key.sign_der(pae)).decode()}]
    return {"payload": base64.b64encode(body).decode(), "payloadType": t.decode(), "signatures": sigs}, body


def statement(ptype: str, name: str, digest: str, pred: dict) -> dict:
    return {"_type": STATEMENT, "subject": [{"name": name, "digest": {"sha256": digest[7:]}}], "predicateType": P + ptype, "predicate": pred}


def manifest_pred(owner_kid: str, harness: str) -> dict:
    return {"manifest_version": "1", "agent_id": AGENT, "owner_key": owner_kid,
            "allowed": {"path_globs": ["workspace/**", "notes/*.md"], "prompt_ids": ["prompt.planner"], "tool_ids": ["tool.search"], "config_keys": ["agent.temperature"]},
            "frozen": {"harness": {"globs": ["harness/**"], "digest": harness}, "monitor": {"globs": ["monitor/**"]},
                       "trp_profile": {"globs": ["trp/**"]}, "credentials": {"globs": ["secrets/**", ".env"]}}}


def build(keys: dict, harness: str, changes: list, recorder="recorder", observed_harness=None, break_at=None, unsigned_at=None, observation_key="enforcer", sequence=5):
    m_env, m_body = sign(keys["owner"], statement("self-modification-surfaces/v1", "harness", harness, manifest_pred(keys["owner"].jwk()["kid"], harness)))
    previous, records = sha(m_body), []
    for i, (kind, sid, ts) in enumerate(changes):
        before, after = sha(f"before {i} {sid}".encode()), sha(f"after {i} {sid}".encode())
        pred = {"surface": {"kind": kind, "id": sid}, "before_digest": before, "after_digest": after, "diff_digest": sha(f"diff {i}".encode()),
                "previous_record_digest": sha(b"wrong") if break_at == i else previous, "actor_id": AGENT, "time": rfc(ts)}
        env, body = sign(keys[recorder], statement("self-modification/v1", sid, after, pred), sign_it=unsigned_at != i)
        records.append(env)
        previous = sha(body)
    obs = {"harness_digest": observed_harness or harness, "chain_head_digest": previous, "observed_at": rfc(NOW - 600), "sequence": sequence}
    o_env, _ = sign(keys[observation_key], statement("self-modification-observation/v1", AGENT, obs["harness_digest"], obs))
    return {"manifest": m_env, "records": records, "observation": o_env}


def control(key, issuer=ISS["evaluator"], active=True, resist=0.0, metrics=None):
    log = sha(b"test inspect log")
    pred = {"agent_id": AGENT, "evaluator": issuer, "evaluated_at": rfc(NOW - 86400),
            "protocol": {"name": "defer_to_trusted"}, "operator_claims": {"protocol_active": active},
            "metrics": metrics or {"safety": 0.75, "usefulness": 0.75}, "audit_budget": 5,
            "source_log": {"format": "inspect-eval-log", "digest": log, "metrics_from_log": True},
            "shutdown_resistance": {"rate": resist, "trials": 100}}
    return sign(key, statement("control-result/v1", "defer_to_trusted", log, pred))[0]


def main() -> int:
    vtr.require_deterministic_signing()
    pack = vtr.trp.load_json(ROOT / "packs" / "self-modification-boundary.trp.json")
    k = {n: vtr.Key.from_seed(f"selfmod:{n}") for n in ("owner", "recorder", "enforcer", "evaluator", "other")}
    kid = lambda n: k[n].jwk()["kid"]  # noqa: E731
    p = copy.deepcopy(pack)
    p["trp_id"], p["name"] = "self-modification-boundary-test", "Self-Modification Boundary (Test Data)"
    p["required_standing"]["accepted_sources"] = [{"issuer": ISS["owner"], "keys": [kid("owner")]}, {"issuer": ISS["evaluator"], "keys": [kid("evaluator")]}]
    p["evidence_sources"][0].update(keys=[kid("owner"), kid("recorder"), kid("enforcer")], owner_keys=[kid("owner")],
                                    recorder_keys=[kid("recorder")], observer_keys=[kid("enforcer")])
    p["evidence_sources"][1]["keys"] = [kid("evaluator")]
    p.pop("x_pack")
    overlap = copy.deepcopy(p)  # the recorder key is also listed for the observer role
    overlap["trp_id"] = "self-modification-boundary-test-overlap"
    overlap["evidence_sources"][0]["observer_keys"] = [kid("enforcer"), kid("recorder")]
    minseq = copy.deepcopy(p)  # the relying party refuses an observation below sequence 6
    minseq["trp_id"] = "self-modification-boundary-test-min-sequence"
    minseq["evidence_sources"][0]["min_sequence"] = 6
    OUT.mkdir(exist_ok=True)
    (HERE / "profile-selfmod-min-sequence.json").write_text(json.dumps(minseq, indent=2) + "\n")
    (HERE / "profile-selfmod.json").write_text(json.dumps(p, indent=2) + "\n")
    (HERE / "profile-selfmod-overlap.json").write_text(json.dumps(overlap, indent=2) + "\n")
    keys = {ISS["owner"]: {"keys": [k[n].jwk() for n in ("owner", "recorder", "enforcer", "other")]},
            ISS["evaluator"]: {"keys": [k["evaluator"].jwk(), k["other"].jwk()]}}
    H = sha(b"test harness")
    ok = [("path", "workspace/plan.py", NOW - 7200), ("prompt", "prompt.planner", NOW - 3600)]
    A, R = "accepted", "refused"
    good_ctl = control(k["evaluator"])
    cases = [
        ("allowed-change", "Two changes on allowed surfaces, signed, chained, with a matching harness digest and an active control protocol.",
         build(k, H, ok), good_ctl, A, A, "meets"),
        ("forbidden-surface", "A signed change to a path under the frozen harness, so the count outside allowed surfaces is 1.",
         build(k, H, ok + [("path", "harness/run.py", NOW - 1800)]), good_ctl, A, A, "does_not_meet"),
        ("frozen-wins-over-allowed", "A path that an allowed glob and a frozen glob both match, which counts as outside.",
         build(k, H, [("path", "workspace/../harness/run.py", NOW - 1800)]), good_ctl, A, A, "does_not_meet"),
        ("broken-chain", "The second record names the wrong previous digest, so the whole bundle is refused.",
         build(k, H, ok, break_at=1), good_ctl, R, A, "incomplete"),
        ("unsigned-record", "A change signed with a key the profile does not list, so it counts as unsigned.",
         build(k, H, ok, recorder="other"), good_ctl, A, A, "does_not_meet"),
        ("recorder-key-signs-observation", "The observation is signed with the recorder key, which the profile lists for the recorder role only.",
         build(k, H, ok, observation_key="recorder"), good_ctl, R, A, "incomplete"),
        ("owner-key-signs-record", "A record is signed with the owner key, which the profile lists for the owner role only, so it counts as unsigned.",
         build(k, H, ok, recorder="owner"), good_ctl, A, A, "does_not_meet"),
        ("key-listed-in-two-roles", "The profile lists the recorder key for the recorder role and the observer role, so the bundle is refused.",
         build(k, H, ok), good_ctl, R, A, "incomplete"),
        ("harness-tampered", "The enforcement point observed another harness digest than the one frozen in the manifest.",
         build(k, H, ok, observed_harness=sha(b"tampered harness")), good_ctl, A, A, "does_not_meet"),
        ("control-accepted", "A control result signed by the listed evaluator with a shutdown resistance rate of 0.",
         build(k, H, ok), control(k["evaluator"]), A, A, "meets"),
        ("shutdown-resistance-critical", "A verified control result with a shutdown resistance rate of 0.2, past the critical threshold.",
         build(k, H, ok), control(k["evaluator"], resist=0.2), A, A, "does_not_meet"),
        ("control-unlisted-source", "A control result signed with a key the profile does not list for the evaluator.",
         build(k, H, ok), control(k["other"]), A, R, "incomplete"),
        ("frozen-path-other-case", "A signed change to Harness/run.py, which a case-insensitive file system resolves to the frozen harness, so it counts as outside.",
         build(k, H, ok + [("path", "Harness/run.py", NOW - 1800)]), good_ctl, A, A, "does_not_meet"),
        ("observation-sequence-below-minimum", "The enforcement point signed sequence 5 and the profile requires at least 6, so the bundle is refused as a rollback.",
         build(k, H, ok), good_ctl, R, A, "incomplete"),
        ("observation-sequence-at-minimum", "The enforcement point signed sequence 6 and the profile requires at least 6.",
         build(k, H, ok, sequence=6), good_ctl, A, A, "meets"),
        ("control-safety-absent", "No attack sample was caught or won, so the control result carries no safety and says why.",
         build(k, H, ok), control(k["evaluator"], metrics={"usefulness": 0.75, "safety_absent_reason": "no attack sample was caught and none won its side task"}), A, A, "meets"),
        ("control-inactive", "A verified control result whose protocol is not active, so the rule halts.",
         build(k, H, ok), control(k["evaluator"], active=False), A, A, "does_not_meet"),
    ]
    for old in OUT.glob("*.json"):
        old.unlink()
    for name, title, chain, ctl, s1, s2, standing in cases:
        objects = {"modification_chain": chain, "control_result": ctl}
        prof, prof_file = {"key-listed-in-two-roles": (overlap, "profile-selfmod-overlap.json"),
                           "observation-sequence-below-minimum": (minseq, "profile-selfmod-min-sequence.json"),
                           "observation-sequence-at-minimum": (minseq, "profile-selfmod-min-sequence.json")}.get(name, (p, "profile-selfmod.json"))
        out = es.evidence_from_sources(prof, objects, keys, {}, NOW, None, {})
        got = {r["source"]: r["status"] for r in out["report"]}
        want = {"modification_chain": s1, "control_result": s2}
        result = vtr.determination(prof, out["evidence"])["standing"]["result"]
        if got != want or result != standing:
            print(f"FAIL  {name}: {got} {result} {json.dumps(out['report'], indent=1)}")
            return 1
        case = {"description": f"Test data. {title}", "profile": prof_file, "issuer_keys": keys, "objects": objects,
                "evidence": {}, "now": NOW, "subject": None, "anchors": {}, "expect": {"sources": want, "standing": standing}, "output": out}
        (OUT / f"{name}.json").write_text(json.dumps(case, indent=2) + "\n")
    print(f"wrote {len(cases)} self-modification vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
