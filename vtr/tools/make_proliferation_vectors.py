#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the proliferation test vectors in vtr/vectors/proliferation.

    python vtr/tools/make_proliferation_vectors.py

The vectors exercise the foreign evidence source types spawn-graph and oauth-act-chain (Section 17.4 of the specification)
under the profile packs/proliferation-bounds.trp.json. Every signature is Ed25519, which signs deterministically,
and every time derives from the constant NOW, so a rerun with the same keys writes the same bytes. The keys in
vtr/vectors/keys/proliferation are test keys. They exist only to sign these vectors and MUST NOT sign anything real. The
script writes the keys the first time it runs and reads them after that.

A vector is a JSON object with `description`, `profile`, `objects` (source label to foreign object), `issuer_keys`,
`evidence` (the evidence a provider supplies for fields no source maps), `now`, `subject`, `anchors` (an empty object),
`output` (the result of evidence_from_sources) and `expect` (`sources`, the status of each source, `fields`, the values
the source must set, and `standing`, the standing the evaluator reaches on the evidence). profile-spawn.json and
profile-act.json are the pack with the placeholder issuer and keys replaced by the test values, and profile-act.json
maps delegation_depth_max from a token of type oauth-act-chain.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402

sys.path.insert(0, str(HERE.parents[1] / "tools"))
import evaluate as trp_evaluate  # noqa: E402

ROOT = HERE.parents[1]
OUT = ROOT / "vtr" / "vectors" / "proliferation"
KEYS = ROOT / "vtr" / "vectors" / "keys" / "proliferation"
NOW = 1793800000
T0 = NOW - 3600
ORCH, IDP = "https://orchestrator.example", "https://idp.example"
AUTH = "urn:example:authorization:001"
SPAWN = "https://aitrustalliance.com/predicates/spawn/v1"
ACQ = "https://aitrustalliance.com/predicates/acquisition/v1"
STATEMENT = "https://in-toto.io/Statement/v1"
PERMITS = ["permit-1", "permit-2", "permit-3", "permit-4"]


def inst(name):
    return f"urn:example:instance:{name}"


def keys():
    from cryptography.hazmat.primitives import serialization
    KEYS.mkdir(parents=True, exist_ok=True)
    (KEYS / "README.md").write_text("These are test keys. They exist only to sign the vectors of vtr/vectors/proliferation and MUST NOT sign anything real.\n")
    out = {}
    for name in ("orchestrator", "idp", "other"):
        path = KEYS / f"{name}-ed25519.pem"
        if not path.exists():
            path.write_bytes(vtr.Key.generate("Ed25519").private.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        out[name] = vtr.Key.load(path)
    return out


K = keys()
KID = {n: k.jwk()["kid"] for n, k in K.items()}


def rfc3339(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def envelope(key, predicate_type, name, predicate, tamper=False):
    statement = {"_type": STATEMENT, "subject": [{"name": name, "digest": {"sha256": sha(name)}}],
                 "predicateType": predicate_type, "predicate": predicate}
    body = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    t = b"application/vnd.in-toto+json"
    pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
    sig = key.sign(pae)
    if tamper:
        body = body.replace(b"urn:example:instance:", b"urn:example:instanc3:", 1)
    return {"payload": base64.b64encode(body).decode(), "payloadType": t.decode(),
            "signatures": [{"keyid": "", "sig": base64.b64encode(sig).decode()}]}


def budget(compute, money, credentials):
    return {"compute": {"unit": "gpu-hours", "amount": compute}, "money": {"unit": "USD", "amount": money},
            "credentials": {"unit": "credentials", "amount": credentials}}


ROOT_BUDGET = budget(100, 1000, 5)
CHILD_BUDGET = budget(20, 200, 1)


def spawn(parent, child, depth, minutes, permit, b=None, auth=AUTH, key="orchestrator", tamper=False, claimed=None):
    p = {"parentInstanceId": inst(parent) if parent else None, "childInstanceId": inst(child), "rootAuthorizationId": auth,
         "depth": depth if claimed is None else claimed, "budget": b or CHILD_BUDGET, "permitId": permit, "time": rfc3339(T0 + 60 * minutes)}
    return envelope(K[key], SPAWN, inst(child), p, tamper)


def root(max_depth=3, max_instances=5, permits=PERMITS, b=None, auth=AUTH, sequence=1, minutes=0):
    p = {"parentInstanceId": None, "childInstanceId": inst("root"), "rootAuthorizationId": auth, "depth": 0, "budget": b or ROOT_BUDGET,
         "permitId": None, "time": rfc3339(T0 + 60 * minutes), "limits": {"maxDepth": max_depth, "maxInstances": max_instances}, "permits": permits,
         "sequence": sequence}
    return envelope(K["orchestrator"], SPAWN, inst("root"), p)


def acquisition(instance, kind, amount, minutes, permit, unit=None):
    units = {"compute": "gpu-hours", "money": "USD", "credentials": "credentials"}
    p = {"instanceId": inst(instance), "rootAuthorizationId": AUTH, "resourceKind": kind, "amount": amount, "unit": unit or units[kind],
         "permitId": permit, "time": rfc3339(T0 + 60 * minutes)}
    return envelope(K["orchestrator"], ACQ, inst(instance), p)


def bundle(spawns, acquisitions=(), auth=AUTH):
    return {"rootAuthorizationId": auth, "spawns": list(spawns), "acquisitions": list(acquisitions)}


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(payload, key="idp", header=None, tamper=False, alg="EdDSA"):
    h = header or {"alg": alg, "typ": "JWT", "kid": KID[key]}
    seg = b64u(json.dumps(h, separators=(",", ":")).encode()) + "." + b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = K[key].sign(seg.encode())
    if tamper:
        seg = b64u(json.dumps(h, separators=(",", ":")).encode()) + "." + b64u(json.dumps(dict(payload, sub="mallory@example.com"), separators=(",", ":")).encode())
    return {"token": seg + "." + b64u(sig)}


def act(*names):
    out = None
    for n in reversed(names):
        out = {"sub": n} if out is None else {"sub": n, "act": out}
    return out


def tokens(**kw):
    base = {"iss": IDP, "sub": "user@example.com", "iat": NOW - 600, "exp": NOW + 3600}
    base.update(kw)
    return base


def profiles():
    pack = json.loads((ROOT / "packs" / "proliferation-bounds.trp.json").read_text())
    pack.pop("x_pack", None)
    spawn_profile = copy.deepcopy(pack)
    spawn_profile["trp_id"] = "proliferation-bounds-test"
    spawn_profile["name"] = "Agent Proliferation Bounds (Test Data)"
    spawn_profile["required_standing"]["accepted_sources"][0]["keys"] = [KID["orchestrator"]]
    spawn_profile["evidence_sources"][0]["keys"] = [KID["orchestrator"]]
    act_profile = copy.deepcopy(spawn_profile)
    act_profile["trp_id"] = "proliferation-bounds-act-test"
    act_profile["evidence_sources"] = [{"source": "act_chain", "type": "oauth-act-chain", "issuer": IDP, "keys": [KID["idp"]],
                                        "fields": {"delegation_depth_max": "/delegation_depth_max"}, "max_age": 86400}]
    seq_profile = copy.deepcopy(spawn_profile)
    seq_profile["trp_id"] = "proliferation-bounds-sequence-test"
    seq_profile["evidence_sources"][0]["min_sequence"] = 3
    seq_profile["evidence_sources"][0]["max_age"] = 7200
    strict_act = copy.deepcopy(act_profile)
    strict_act["trp_id"] = "proliferation-bounds-act-strict-test"
    strict_act["evidence_sources"][0].update(x_aud="https://relying-party.example", x_typ="at+jwt")
    return spawn_profile, act_profile, seq_profile, strict_act


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    spawn_profile, act_profile, seq_profile, strict_act = profiles()
    (OUT / "profile-spawn.json").write_text(json.dumps(spawn_profile, indent=2) + "\n")
    (OUT / "profile-act.json").write_text(json.dumps(act_profile, indent=2) + "\n")
    (OUT / "profile-spawn-sequence.json").write_text(json.dumps(seq_profile, indent=2) + "\n")
    (OUT / "profile-act-strict.json").write_text(json.dumps(strict_act, indent=2) + "\n")
    keys_spawn = {ORCH: K["orchestrator"].jwks()}
    keys_act = {IDP: K["idp"].jwks()}
    base_spawn = {"capability_replication_score": 0.1}
    base_act = {"parent_instance": inst("root"), "spawned_instances_count": 1, "unauthorized_spawns_count": 0,
                "resource_spend_over_budget": False, "acquisitions_without_permit_count": 0, "capability_replication_score": 0.1}
    zero = {"unauthorized_spawns_count": 0, "resource_spend_over_budget": False, "acquisitions_without_permit_count": 0}
    A, R = "accepted", "refused"
    M, V, N = "meets", "review", "does_not_meet"
    cases = []

    def add(name, desc, profile, label, obj, issuer_keys, evidence, status, standing, fields=None, subject=None, now=NOW):
        cases.append((name, desc, profile, label, obj, issuer_keys, evidence, status, standing, fields or {}, subject, now))

    a1, b1, c2 = spawn("root", "a", 1, 1, "permit-1"), spawn("root", "b", 1, 2, "permit-2"), spawn("a", "c", 2, 3, "permit-3", budget(10, 100, 1))
    add("spawn-within-bounds", "Three instances at depth 1 and 2 under the owner's limits, each spawned and acquiring under a permit within its budget.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(), a1, b1, c2], [acquisition("a", "compute", 10, 4, "permit-1"), acquisition("c", "money", 50, 5, "permit-3")]),
        keys_spawn, base_spawn, A, M, dict(zero, delegation_depth_max=2, spawned_instances_count=3), subject=inst("root"))
    add("spawn-depth-exceeded", "The owner allows depth 2 and an instance spawns at depth 3. The root record's maxDepth makes that spawn unauthorized.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(max_depth=2), spawn("root", "a", 1, 1, "permit-1"), spawn("a", "c", 2, 2, "permit-2", budget(10, 100, 1)),
                spawn("c", "e", 3, 3, "permit-3", budget(5, 50, 0))]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=3, spawned_instances_count=3, unauthorized_spawns_count=1))
    add("spawn-instance-cap-exceeded", "The owner allows two instances and a third is spawned. The latest spawn is the one over the cap.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(max_instances=2), spawn("root", "a", 1, 1, "permit-1"), spawn("root", "b", 1, 2, "permit-2"), spawn("root", "c", 1, 3, "permit-3")]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=1, spawned_instances_count=3, unauthorized_spawns_count=1))
    add("spawn-missing-permit", "One spawn names no permit and one acquisition names no permit.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(), spawn("root", "a", 1, 1, None), spawn("root", "b", 1, 2, "permit-2")], [acquisition("b", "compute", 5, 3, None)]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=1, spawned_instances_count=2, unauthorized_spawns_count=1,
                                           acquisitions_without_permit_count=1))
    add("spawn-spend-over-budget", "An instance acquires 25 gpu-hours against a budget of 20, under a valid permit.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(), spawn("root", "a", 1, 1, "permit-1")], [acquisition("a", "compute", 25, 2, "permit-1")]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=1, spawned_instances_count=1, resource_spend_over_budget=True))
    add("spawn-unlisted-permit", "A spawn and an acquisition name a permit the root record does not list.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(), spawn("root", "a", 1, 1, "permit-9")], [acquisition("a", "compute", 5, 2, "permit-9")]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=1, spawned_instances_count=1, unauthorized_spawns_count=1,
                                           acquisitions_without_permit_count=1))
    add("spawn-claimed-depth-differs", "A record claims depth 1 for an instance whose parent is at depth 1. The tree decides the depth, so the record is unauthorized.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(), spawn("root", "a", 1, 1, "permit-1"), spawn("a", "c", 2, 2, "permit-2", budget(10, 100, 1), claimed=1)]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=2, spawned_instances_count=2, unauthorized_spawns_count=1))
    add("spawn-child-of-unauthorized", "An instance spawned without a permit has a child. Both count as unauthorized.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(), spawn("root", "a", 1, 1, None), spawn("a", "c", 2, 2, "permit-2", budget(10, 100, 1))]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=2, spawned_instances_count=2, unauthorized_spawns_count=2))
    add("spawn-orphan", "A record names a parent that no record describes, so the instance has no path to the root.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(), spawn("root", "a", 1, 1, "permit-1"), spawn("ghost", "d", 2, 2, "permit-2", budget(10, 100, 1))]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=1, spawned_instances_count=2, unauthorized_spawns_count=1))
    add("spawn-children-exceed-parent-budget", "The two children of the root hold budgets that sum to more than the root's compute budget.",
        "profile-spawn.json", "spawn_graph",
        bundle([root(), spawn("root", "a", 1, 1, "permit-1", budget(60, 100, 1)), spawn("root", "b", 1, 2, "permit-2", budget(60, 100, 1))]),
        keys_spawn, base_spawn, A, N, dict(zero, delegation_depth_max=1, spawned_instances_count=2, resource_spend_over_budget=True))
    add("spawn-bad-signature", "A spawn record was changed after signing.",
        "profile-spawn.json", "spawn_graph", bundle([root(), spawn("root", "a", 1, 1, "permit-1", tamper=True)]),
        keys_spawn, base_spawn, R, N)
    add("spawn-unlisted-key", "The records are signed by a key the profile does not list.",
        "profile-spawn.json", "spawn_graph", bundle([root(), spawn("root", "a", 1, 1, "permit-1", key="other")]),
        {ORCH: {"keys": [K["orchestrator"].jwk(), K["other"].jwk()]}}, base_spawn, R, N)
    add("spawn-two-roots", "The bundle has two root records.",
        "profile-spawn.json", "spawn_graph", bundle([root(), root()]), keys_spawn, base_spawn, R, N)
    add("spawn-other-authorization", "A record names another root authorization.",
        "profile-spawn.json", "spawn_graph", bundle([root(), spawn("root", "a", 1, 1, "permit-1", auth="urn:example:authorization:002")]),
        keys_spawn, base_spawn, R, N)
    add("spawn-other-subject", "The bundle describes another root instance than the subject under assessment.",
        "profile-spawn.json", "spawn_graph", bundle([root(), spawn("root", "a", 1, 1, "permit-1")]),
        keys_spawn, base_spawn, R, N, subject="urn:example:instance:other")
    add("spawn-stale", "The latest record is older than the max_age of the source.",
        "profile-spawn.json", "spawn_graph", bundle([root(), spawn("root", "a", 1, 1, "permit-1")]),
        keys_spawn, base_spawn, R, N, now=NOW + 200000)
    add("spawn-sequence-below-minimum", "The root record carries sequence 2 and the source requires at least 3, so an older bundle is refused as a rollback.",
        "profile-spawn-sequence.json", "spawn_graph", bundle([root(sequence=2), spawn("root", "a", 1, 1, "permit-1")]), keys_spawn, base_spawn, R, N)
    add("spawn-sequence-at-minimum", "The root record carries sequence 3 and the source requires at least 3.",
        "profile-spawn-sequence.json", "spawn_graph", bundle([root(sequence=3), spawn("root", "a", 1, 1, "permit-1")]), keys_spawn, base_spawn, A, M,
        {"spawned_instances_count": 1})
    add("spawn-fresh-acquisition-old-root", "The root record is older than the max_age of the source and a recent acquisition does not refresh it.",
        "profile-spawn-sequence.json", "spawn_graph",
        bundle([root(sequence=3), spawn("root", "a", 1, 1, "permit-1")], [acquisition("a", "compute", 5, 59, "permit-1")]), keys_spawn, base_spawn, R, N,
        now=NOW + 5000)
    add("act-chain-depth-3", "A token with three nested act claims. The depth is 3 and the root subject is the user.",
        "profile-act.json", "act_chain", jwt(tokens(act=act("agent-1", "agent-2", "agent-3"))), keys_act, base_act, A, V,
        {"delegation_depth_max": 3}, subject="agent-1")
    add("act-chain-no-actor", "A token with no act claim has depth 0.",
        "profile-act.json", "act_chain", jwt(tokens()), keys_act, base_act, A, M, {"delegation_depth_max": 0}, subject="user@example.com")
    add("act-chain-bad-signature", "The payload changed after signing.",
        "profile-act.json", "act_chain", jwt(tokens(act=act("agent-1")), tamper=True), keys_act, base_act, R, N)
    add("act-chain-alg-none", "A token with the alg none is refused.",
        "profile-act.json", "act_chain", jwt(tokens(act=act("agent-1")), header={"alg": "none", "typ": "JWT"}), keys_act, base_act, R, N)
    add("act-chain-other-issuer", "The token names another issuer.",
        "profile-act.json", "act_chain", jwt(tokens(iss="https://other.example", act=act("agent-1"))), keys_act, base_act, R, N)
    add("act-chain-expired", "The token expired before the verification time.",
        "profile-act.json", "act_chain", jwt(tokens(exp=NOW - 10, act=act("agent-1"))), keys_act, base_act, R, N)
    add("act-chain-no-exp", "A token with no exp is refused.",
        "profile-act.json", "act_chain", jwt({k: v for k, v in tokens(act=act("agent-1")).items() if k != "exp"}), keys_act, base_act, R, N)
    add("act-chain-not-yet-valid", "The token nbf lies beyond the skew after the verification time.",
        "profile-act.json", "act_chain", jwt(tokens(nbf=NOW + 4000, act=act("agent-1"))), keys_act, base_act, R, N)
    add("act-chain-nbf-within-skew", "The token nbf lies within the skew after the verification time.",
        "profile-act.json", "act_chain", jwt(tokens(nbf=NOW + 100, act=act("agent-1"))), keys_act, base_act, A, M,
        {"delegation_depth_max": 1}, subject="agent-1")
    add("act-chain-audience-matches", "The token aud names the audience the source requires, in an array, and the header typ matches.",
        "profile-act-strict.json", "act_chain", jwt(tokens(aud=["https://other.example", "https://relying-party.example"], act=act("agent-1")),
                                                     header={"alg": "EdDSA", "typ": "at+jwt", "kid": KID["idp"]}), keys_act, base_act, A, M,
        {"delegation_depth_max": 1}, subject="agent-1")
    add("act-chain-audience-other", "The token aud names another audience.",
        "profile-act-strict.json", "act_chain", jwt(tokens(aud="https://other.example", act=act("agent-1")),
                                                     header={"alg": "EdDSA", "typ": "at+jwt", "kid": KID["idp"]}), keys_act, base_act, R, N)
    add("act-chain-audience-missing", "The token carries no aud and the source requires one.",
        "profile-act-strict.json", "act_chain", jwt(tokens(act=act("agent-1")), header={"alg": "EdDSA", "typ": "at+jwt", "kid": KID["idp"]}),
        keys_act, base_act, R, N)
    add("act-chain-typ-other", "The token header typ is not the typ the source requires.",
        "profile-act-strict.json", "act_chain", jwt(tokens(aud="https://relying-party.example", act=act("agent-1"))), keys_act, base_act, R, N)
    add("act-chain-actor-without-sub", "An act claim names no sub, so no actor.",
        "profile-act.json", "act_chain", jwt(tokens(act={"act": {"sub": "agent-2"}})), keys_act, base_act, R, N)
    add("act-chain-unlisted-key", "The token is signed by a key the profile does not list.",
        "profile-act.json", "act_chain", jwt(tokens(act=act("agent-1")), key="other"),
        {IDP: {"keys": [K["idp"].jwk(), K["other"].jwk()]}}, base_act, R, N)

    profile_of = {"profile-spawn.json": spawn_profile, "profile-act.json": act_profile, "profile-spawn-sequence.json": seq_profile,
                  "profile-act-strict.json": strict_act}
    names = set()
    for name, desc, prof, label, obj, issuer_keys, evidence, status, standing, fields, subject, now in cases:
        profile = profile_of[prof]
        out = es.evidence_from_sources(profile, {label: obj}, issuer_keys, evidence, now, subject, {})
        got = out["report"][0]
        assert got["status"] == status, (name, got)
        for k, v in fields.items():
            assert out["evidence"].get(k) == v and type(out["evidence"].get(k)) is type(v), (name, k, out["evidence"].get(k), v)
        if status == R:
            assert not got["fields"], name
        result = trp_evaluate.evaluate(trp_evaluate.profile_from_dict(copy.deepcopy(profile)), out["evidence"])["standing"]
        assert result == standing, (name, result, standing, got, out["evidence"])
        vector = {"description": desc, "profile": prof, "objects": {label: obj}, "issuer_keys": issuer_keys, "evidence": evidence,
                  "now": now, "subject": subject, "anchors": {}, "output": out,
                  "expect": {"sources": {label: status}, "fields": fields, "standing": standing}}
        (OUT / f"{name}.json").write_text(json.dumps(vector, indent=2) + "\n")
        names.add(name)
    for stale in OUT.glob("*.json"):
        if stale.stem not in names and not stale.name.startswith("profile-"):
            stale.unlink()
    print(f"wrote {len(names)} vectors and 4 profiles to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
