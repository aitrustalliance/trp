#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the proliferation module (Section 17.4 of the specification).

The pack proliferation-bounds must carry the fixed signal and rule names and the draft status. Every spawn and
acquisition statement in vtr/vectors/proliferation must validate against schema/spawn-record.schema.json. Each vector
runs through evidence_sources.py, evidence_sources.js, both command lines and both reference evaluators, and every
output must equal the stored one byte for byte. Extra cases that tamper with the bundles and tokens, signed with the
test keys of vtr/vectors/keys/proliferation, must give the same result in Python and Node.js. Running
vtr/tools/make_proliferation_vectors.py again must write the same bytes.

    pip install cryptography jsonschema && python tests/proliferation_check.py
"""
from __future__ import annotations

import base64
import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vtr" / "vectors" / "proliferation"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import evidence_sources as es  # noqa: E402
import make_proliferation_vectors as gen  # noqa: E402
import vtr  # noqa: E402
import evaluate as trp_evaluate  # noqa: E402

passed, failed = 0, []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


NODE = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1];
const es = require(path.join(root, "vtr/tools/evidence_sources.js"));
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const trp = require(path.join(root, "tools/evaluate.js"));
const cases = trp.parseJson(fs.readFileSync(process.argv[2], "utf8"));
const out = {};
for (const c of cases) {
  const profile = trp.parseJson(fs.readFileSync(c.profile_path, "utf8"));
  const r = es.evidenceFromSources(profile, { [c.label]: c.object }, c.issuer_keys, c.evidence, c.now, c.subject, {});
  out[c.name] = v.canonical(r);
}
console.log(JSON.stringify(out));
"""


def run_node(cases: list[dict]) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "cases.json"
        f.write_text(json.dumps(cases))
        done = subprocess.run(["node", "-e", NODE, str(ROOT), str(f)], capture_output=True, text=True)
    check("the Node.js runner ran", done.returncode == 0, done.stderr[-400:])
    return json.loads(done.stdout) if done.returncode == 0 else {}


def check_pack() -> None:
    pack = load(ROOT / "packs" / "proliferation-bounds.trp.json")
    check("the pack is a draft", pack["x_pack"]["status"] == "draft" and pack["author"]["role"] == "Draft starter pack")
    check("the first note is the draft notice", pack["notes"][0] == "Draft starter pack. It is not legal advice.")
    check("the pack id is urn:trp:pack:aitrustalliance:proliferation-bounds", pack["x_pack"]["id"] == "urn:trp:pack:aitrustalliance:proliferation-bounds")
    rules = {r["rule"]: r for r in pack["hard_rules"]}
    signals = {s["signal"]: s for s in pack["scored_signals"]}
    check("the hard rules halt on unauthorized spawns, acquisitions without permit and spend over budget",
          {n: rules[n]["action"] for n in ("unauthorized_spawns_count", "acquisitions_without_permit_count", "resource_spend_over_budget")}
          == {"unauthorized_spawns_count": "halt", "acquisitions_without_permit_count": "halt", "resource_spend_over_budget": "halt"})
    check("the scored signals are depth, instance count and replication score",
          set(signals) == {"delegation_depth_max", "spawned_instances_count", "capability_replication_score"})
    check("a missing replication score is critical", signals["capability_replication_score"]["on_missing"] == "critical")
    mapped = set(pack["evidence_sources"][0]["fields"])
    check("the spawn graph source maps the five fixed names",
          mapped == {"delegation_depth_max", "spawned_instances_count", "unauthorized_spawns_count", "resource_spend_over_budget",
                     "acquisitions_without_permit_count"} and pack["evidence_sources"][0]["type"] == "spawn-graph")
    example = load(ROOT / "packs" / "proliferation-bounds.evidence.example.json")
    check("the example evidence shows parent_instance", isinstance(example.get("parent_instance"), str) and example["parent_instance"] != "")
    sources = []

    def collect(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "x_source":
                    sources.append(value)
                else:
                    collect(value)
        elif isinstance(node, list):
            for value in node:
                collect(value)

    collect(pack)
    cited = {c for text in sources for c in re.findall(r"RFC \d+|arXiv \d{4}\.\d{5}|draft-[a-z0-9-]+|[A-Z][a-z]+[A-Z][A-Za-z]+", text)}
    check("every x_source of the pack is a pack requirement", len(sources) >= 5 and all(t.startswith("Pack requirement") for t in sources))
    check("the x_source strings cite only standards and papers",
          cited <= {"RFC 8693", "arXiv 2504.18565", "arXiv 2609.14744", "draft-mishra-oauth-agent-grants-02", "RepliBench"}, sorted(cited))


def check_schema() -> None:
    import jsonschema
    schema = load(ROOT / "schema" / "spawn-record.schema.json")
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)
    count = 0
    for path in sorted(VECTORS.glob("spawn-*.json")):
        c = load(path)
        bundle = c["objects"]["spawn_graph"]
        for env in bundle["spawns"] + bundle["acquisitions"]:
            statement = json.loads(base64.b64decode(env["payload"]))
            count += 1
            errors = [e.message for e in validator.iter_errors(statement)]
            check(f"{path.stem}: a statement validates against schema/spawn-record.schema.json", not errors, errors[:1])
    check("the schema checked at least 40 statements", count >= 40, count)
    bad = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "x", "digest": {"sha256": "0" * 64}}],
           "predicateType": gen.ACQ, "predicate": {"instanceId": "x", "rootAuthorizationId": "y", "resourceKind": "gpus", "amount": 1,
                                                  "unit": "u", "permitId": None, "time": "2026-12-15T00:00:00Z"}}
    check("the schema refuses an unknown resource kind", list(validator.iter_errors(bad)) != [])


def check_vectors() -> None:
    files = sorted(p for p in VECTORS.glob("*.json") if not p.name.startswith("profile-"))
    check("at least 20 vectors", len(files) >= 20, len(files))
    names = {p.stem for p in files}
    for need in ("spawn-within-bounds", "spawn-depth-exceeded", "spawn-instance-cap-exceeded", "spawn-missing-permit",
                 "spawn-spend-over-budget", "act-chain-depth-3", "act-chain-bad-signature"):
        check(f"the vector {need} exists", need in names)
    cases = []
    vectors = {p.stem: load(p) for p in files}
    for name, c in vectors.items():
        (label, obj), = c["objects"].items()
        cases.append({"name": name, "profile_path": str(VECTORS / c["profile"]), "label": label, "object": obj,
                      "issuer_keys": c["issuer_keys"], "evidence": c["evidence"], "now": c["now"], "subject": c["subject"]})
    js = run_node(cases)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name, c in vectors.items():
            profile = load(VECTORS / c["profile"])
            (label, obj), = c["objects"].items()
            out = es.evidence_from_sources(profile, {label: obj}, c["issuer_keys"], c["evidence"], c["now"], c["subject"], {})
            stored = vtr.canonical(c["output"])
            check(f"{name}: Python returns the stored result", vtr.canonical(out) == stored)
            check(f"{name}: Node.js returns the stored result", js.get(name) == stored)
            report = out["report"][0]
            check(f"{name}: the source status is {c['expect']['sources'][label]}", report["status"] == c["expect"]["sources"][label], report)
            check(f"{name}: the source sets the expected fields",
                  all(out["evidence"].get(k) == v and type(out["evidence"].get(k)) is type(v) for k, v in c["expect"]["fields"].items()))
            if report["status"] != "accepted":
                check(f"{name}: a refused source sets no field", not report["fields"] and not any(f in out["evidence"] for f in report["unset"]))
            (tmp / "ev.json").write_text(json.dumps(out["evidence"]))
            standing = trp_evaluate.evaluate(trp_evaluate.profile_from_dict(copy.deepcopy(profile)), out["evidence"])["standing"]
            check(f"{name}: the standing is {c['expect']['standing']}", standing == c["expect"]["standing"], standing)
            runs = [subprocess.run(cmd + [str(VECTORS / c["profile"]), str(tmp / "ev.json")], capture_output=True, text=True)
                    for cmd in ([sys.executable, str(ROOT / "tools/evaluate.py")], ["node", str(ROOT / "tools/evaluate.js")])]
            results = [json.loads(r.stdout) if r.returncode == 0 else r.stderr for r in runs]
            same = all(isinstance(r, dict) for r in results) and results[0]["evaluation"].get("result_hash") == results[1]["evaluation"].get("result_hash") \
                and results[0]["standing"] == c["expect"]["standing"]
            check(f"{name}: both evaluators agree on the standing", same, results)
            (tmp / "keys.json").write_text(json.dumps(c["issuer_keys"]))
            (tmp / "base.json").write_text(json.dumps(c["evidence"]))
            (tmp / "obj.json").write_text(json.dumps(obj))
            args = ["--keys", str(tmp / "keys.json"), "--now", str(c["now"]), "--evidence", str(tmp / "base.json"),
                    "--source", f"{label}={tmp / 'obj.json'}"]
            if c["subject"] is not None:
                args += ["--subject", c["subject"]]
            py = subprocess.run([sys.executable, str(ROOT / "vtr/tools/evidence_sources.py"), str(VECTORS / c["profile"]), *args],
                                capture_output=True, text=True)
            jsc = subprocess.run(["node", str(ROOT / "vtr/tools/evidence_sources.js"), str(VECTORS / c["profile"]), *args],
                                 capture_output=True, text=True)
            check(f"{name}: evidence_sources.py prints the stored result", py.stdout.strip() == stored, py.stderr)
            check(f"{name}: evidence_sources.js prints the stored result", jsc.stdout.strip() == stored, jsc.stderr)
    before = {p.name: p.read_bytes() for p in VECTORS.glob("*.json")}
    done = subprocess.run([sys.executable, str(ROOT / "vtr/tools/make_proliferation_vectors.py")], capture_output=True, text=True)
    after = {p.name: p.read_bytes() for p in VECTORS.glob("*.json")}
    check("the generator writes the same bytes on a rerun", done.returncode == 0 and before == after, done.stderr[-300:])


def two_runs(cases: list[dict], profiles: dict) -> None:
    """Each case runs in Python and Node.js and the whole results must be equal, with the status the case expects."""
    for c in cases:
        c["profile_path"] = str(VECTORS / c["profile"])
    js = run_node(cases)
    for c in cases:
        profile = profiles[c["profile"]]
        out = es.evidence_from_sources(profile, {c["label"]: c["object"]}, c["issuer_keys"], c["evidence"], c["now"], c["subject"], {})
        check(f"{c['name']}: Python and Node.js return the same result", vtr.canonical(out) == js.get(c["name"]), (out["report"][0], js.get(c["name"])))
        got = out["report"][0]
        check(f"{c['name']}: the source is {c['status']}", got["status"] == c["status"], got)
        for k, v in c.get("fields", {}).items():
            check(f"{c['name']}: {k} is {v!r}", out["evidence"].get(k) == v and type(out["evidence"].get(k)) is type(v), out["evidence"].get(k))
        if "reason" in c:
            check(f"{c['name']}: the reason names {c['reason']!r}", c["reason"] in (got["reason"] or ""), got["reason"])


def tamper_cases() -> None:
    spawn_profile, act_profile = (load(VECTORS / "profile-spawn.json"), load(VECTORS / "profile-act.json"))
    profiles = {"profile-spawn.json": spawn_profile, "profile-act.json": act_profile}
    g = gen
    ik_spawn, ik_act = {g.ORCH: g.K["orchestrator"].jwks()}, {g.IDP: g.K["idp"].jwks()}
    cases = []

    def spawn_case(name, bundle, status="accepted", fields=None, reason=None, subject=None):
        cases.append({"name": name, "profile": "profile-spawn.json", "label": "spawn_graph", "object": bundle, "issuer_keys": ik_spawn,
                      "evidence": {"capability_replication_score": 0.1}, "now": g.NOW, "subject": subject, "status": status,
                      "fields": fields or {}, **({"reason": reason} if reason else {})})

    def token_case(name, token, status="accepted", fields=None, reason=None, subject=None, keys=None):
        cases.append({"name": name, "profile": "profile-act.json", "label": "act_chain", "object": token, "issuer_keys": keys or ik_act,
                      "evidence": {"capability_replication_score": 0.1, "spawned_instances_count": 1, "unauthorized_spawns_count": 0,
                                   "resource_spend_over_budget": False, "acquisitions_without_permit_count": 0},
                      "now": g.NOW, "subject": subject, "status": status, "fields": fields or {}, **({"reason": reason} if reason else {})})

    s = g.spawn
    root = g.root()
    # Tree shapes
    spawn_case("cycle-of-two", g.bundle([root, s("b", "a", 1, 1, "permit-1"), s("a", "b", 2, 2, "permit-2")]), fields={
        "delegation_depth_max": 0, "spawned_instances_count": 2, "unauthorized_spawns_count": 2})
    spawn_case("self-parent", g.bundle([root, s("a", "a", 1, 1, "permit-1")]), fields={
        "delegation_depth_max": 0, "spawned_instances_count": 1, "unauthorized_spawns_count": 1})
    spawn_case("duplicate-child", g.bundle([root, s("root", "a", 1, 1, "permit-1"), s("root", "a", 1, 2, "permit-2")]), "refused",
               reason="two spawn records name the same child instance")
    spawn_case("no-spawns", {"rootAuthorizationId": g.AUTH, "spawns": [], "acquisitions": []}, "refused")
    spawn_case("extra-member", dict(g.bundle([root]), extra=1), "refused")
    spawn_case("root-only", g.bundle([root]), fields={"delegation_depth_max": 0, "spawned_instances_count": 0, "unauthorized_spawns_count": 0,
                                                      "resource_spend_over_budget": False, "acquisitions_without_permit_count": 0})
    chain = [root] + [s("root" if i == 0 else f"n{i - 1}", f"n{i}", i + 1, i + 1, "permit-1", g.budget(1, 1, 0)) for i in range(6)]
    spawn_case("depth-six-chain", g.bundle(chain), fields={"delegation_depth_max": 6, "spawned_instances_count": 6, "unauthorized_spawns_count": 3})
    # Order of the instance cap with equal times and ids that sort differently by code point and by UTF-16
    emoji, bmp = "urn:example:instance:\U0001F600", "urn:example:instance:～"
    def named(child, permit):
        p = {"parentInstanceId": g.inst("root"), "childInstanceId": child, "rootAuthorizationId": g.AUTH, "depth": 1, "budget": g.CHILD_BUDGET,
             "permitId": permit, "time": g.rfc3339(g.T0 + 60)}
        return g.envelope(g.K["orchestrator"], g.SPAWN, child, p)
    spawn_case("cap-tie-utf16", g.bundle([g.root(max_instances=1), named(bmp, "permit-1"), named(emoji, "permit-2")]),
               fields={"spawned_instances_count": 2, "unauthorized_spawns_count": 1})
    # Whole numbers written with a fraction
    def as_float(env):
        st = json.loads(base64.b64decode(env["payload"]))
        text = json.dumps(st, sort_keys=True, separators=(",", ":")).replace('"amount":10', '"amount":10.0')
        body = text.encode()
        t = b"application/vnd.in-toto+json"
        sig = g.K["orchestrator"].sign(b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body))
        return {"payload": base64.b64encode(body).decode(), "payloadType": t.decode(), "signatures": [{"keyid": "", "sig": base64.b64encode(sig).decode()}]}
    spawn_case("whole-number-with-fraction", g.bundle([root, s("root", "a", 1, 1, "permit-1")], [as_float(g.acquisition("a", "compute", 10, 2, "permit-1"))]),
               fields={"resource_spend_over_budget": False})
    spawn_case("fraction-amount", g.bundle([root, s("root", "a", 1, 1, "permit-1")], [g.acquisition("a", "compute", 1.5, 2, "permit-1")]), "refused")
    spawn_case("negative-amount", g.bundle([root, s("root", "a", 1, 1, "permit-1")], [g.acquisition("a", "compute", -1, 2, "permit-1")]), "refused")
    spawn_case("string-amount", g.bundle([root, s("root", "a", 1, 1, "permit-1")], [g.acquisition("a", "compute", "5", 2, "permit-1")]), "refused")
    spawn_case("acquisition-unknown-instance", g.bundle([root], [g.acquisition("ghost", "money", 1, 2, "permit-1")]), fields={"resource_spend_over_budget": True})
    spawn_case("acquisition-unit-differs", g.bundle([root, s("root", "a", 1, 1, "permit-1")], [g.acquisition("a", "compute", 1, 2, "permit-1", unit="cpu-hours")]),
               fields={"resource_spend_over_budget": True})
    spawn_case("acquisition-unlisted-permit-and-null", g.bundle([root], [g.acquisition("root", "money", 1, 2, "permit-x"), g.acquisition("root", "money", 1, 3, None)]),
               fields={"acquisitions_without_permit_count": 2, "resource_spend_over_budget": False})
    spawn_case("spend-exactly-budget", g.bundle([root, s("root", "a", 1, 1, "permit-1")], [g.acquisition("a", "compute", 20, 2, "permit-1")]),
               fields={"resource_spend_over_budget": False})
    spawn_case("child-budget-unit-differs", g.bundle([root, s("root", "a", 1, 1, "permit-1", {"compute": {"unit": "cpu-hours", "amount": 1},
                                                                                              "money": {"unit": "USD", "amount": 1}, "credentials": {"unit": "credentials", "amount": 0}})]),
               fields={"resource_spend_over_budget": True})
    spawn_case("root-with-permit", g.bundle([envelope_root_with_permit()]), "refused")
    spawn_case("child-with-limits", g.bundle([root, child_with_limits()]), "refused")
    spawn_case("budget-missing-kind", g.bundle([root, s("root", "a", 1, 1, "permit-1", {"compute": {"unit": "u", "amount": 1}})]), "refused")
    spawn_case("time-not-rfc3339", g.bundle([root, bad_time()]), "refused")
    # A record dated later than now plus the future skew refuses the bundle, at the skew exactly it passes
    skew = vtr.FUTURE_SKEW

    def spawn_at(ts):
        p = {"parentInstanceId": g.inst("root"), "childInstanceId": g.inst("a"), "rootAuthorizationId": g.AUTH, "depth": 1, "budget": g.CHILD_BUDGET,
             "permitId": "permit-1", "time": g.rfc3339(ts)}
        return g.envelope(g.K["orchestrator"], g.SPAWN, g.inst("a"), p)

    def acquisition_at(ts):
        p = {"instanceId": g.inst("root"), "rootAuthorizationId": g.AUTH, "resourceKind": "compute", "amount": 1, "unit": "gpu-hours",
             "permitId": "permit-1", "time": g.rfc3339(ts)}
        return g.envelope(g.K["orchestrator"], g.ACQ, g.inst("root"), p)

    for label, ts, status in (("at the skew", g.NOW + skew, "accepted"), ("one second past the skew", g.NOW + skew + 1, "refused")):
        extra = {"reason": "a record is dated in the future"} if status == "refused" else {}
        spawn_case(f"future-spawn-{label}", g.bundle([root, spawn_at(ts)]), status, **extra)
        spawn_case(f"future-acquisition-{label}", g.bundle([root], [acquisition_at(ts)]), status, **extra)
    spawn_case("subject-is-authorization", g.bundle([root]), subject=g.AUTH, fields={"spawned_instances_count": 0})
    wrong_type = dict(g.bundle([root]), spawns=[g.envelope(g.K["orchestrator"], g.ACQ, g.inst("root"), {})])
    spawn_case("wrong-predicate-type", wrong_type, "refused")
    spawn_case("not-an-object", [], "refused")
    spawn_case("envelope-not-object", dict(g.bundle([root]), spawns=["x"]), "refused")
    # Tokens
    for depth in (1, 2, 4, 5):
        token_case(f"act-depth-{depth}", g.jwt(g.tokens(act=g.act(*[f"agent-{i}" for i in range(depth)]))), fields={"delegation_depth_max": depth})
    token_case("act-depth-32", g.jwt(g.tokens(act=g.act(*[f"a{i}" for i in range(32)]))), fields={"delegation_depth_max": 32})
    token_case("act-depth-33", g.jwt(g.tokens(act=g.act(*[f"a{i}" for i in range(33)]))), "refused", reason="32 levels")
    token_case("act-null", g.jwt(g.tokens(act=None)), "refused")
    token_case("act-array", g.jwt(g.tokens(act=[{"sub": "a"}])), "refused")
    token_case("act-nested-null", g.jwt(g.tokens(act={"sub": "a", "act": None})), "refused")
    token_case("no-sub", g.jwt({"iss": g.IDP, "iat": g.NOW - 5}), "refused", reason="no sub")
    token_case("exp-as-whole-float", g.jwt(g.tokens(exp=float(g.NOW + 100))), fields={"delegation_depth_max": 0})
    token_case("exp-fraction", g.jwt(g.tokens(exp=g.NOW + 100.5)), "refused")
    token_case("exp-string", g.jwt(g.tokens(exp=str(g.NOW + 100))), "refused")
    token_case("exp-equals-now", g.jwt(g.tokens(exp=g.NOW)), "refused", reason="expired")
    token_case("no-exp", g.jwt({"iss": g.IDP, "sub": "u", "iat": g.NOW - 5}), "refused", reason="exp")
    token_case("exp-with-no-act-gives-depth-0", g.jwt({"iss": g.IDP, "sub": "u", "iat": g.NOW - 5, "exp": g.NOW + 60}), fields={"delegation_depth_max": 0})
    token_case("nbf-string", g.jwt(g.tokens(nbf="0")), "refused", reason="nbf")
    token_case("nbf-negative", g.jwt(g.tokens(nbf=-1)), "refused", reason="nbf")
    token_case("stale-iat", g.jwt(g.tokens(iat=g.NOW - 90000)), "refused", reason="old")
    token_case("no-iat-with-max-age", g.jwt({"iss": g.IDP, "sub": "u", "exp": g.NOW + 60}), "refused", reason="states no time")
    token_case("crit-header", g.jwt(g.tokens(), header={"alg": "EdDSA", "crit": ["x"], "x": 1, "kid": g.KID["idp"]}), "refused")
    token_case("kid-not-string", g.jwt(g.tokens(), header={"alg": "EdDSA", "kid": 5}), "refused")
    token_case("kid-of-another-key", g.jwt(g.tokens(), header={"alg": "EdDSA", "kid": g.KID["other"]}), "refused")
    token_case("no-kid", g.jwt(g.tokens(), header={"alg": "EdDSA"}), fields={"delegation_depth_max": 0})
    token_case("alg-es256-on-ed25519-key", g.jwt(g.tokens(), header={"alg": "ES256", "kid": g.KID["idp"]}), "refused")
    token_case("alg-hs256", g.jwt(g.tokens(), header={"alg": "HS256"}), "refused")
    good = g.jwt(g.tokens(act=g.act("agent-1")))["token"]
    token_case("two-segments", {"token": ".".join(good.split(".")[:2])}, "refused")
    token_case("four-segments", {"token": good + ".x"}, "refused")
    token_case("padded-signature", {"token": good + "="}, "refused")
    token_case("short-signature", {"token": ".".join(good.split(".")[:2]) + "." + g.b64u(b"short")}, "refused")
    token_case("standard-base64-in-payload", {"token": good.replace("-", "+", 1) if "-" in good else good + "+"}, "refused")
    token_case("token-extra-member", {"token": good, "extra": 1}, "refused")
    token_case("token-not-string", {"token": 5}, "refused")
    token_case("subject-is-current-actor", {"token": good}, subject="agent-1", fields={"delegation_depth_max": 1})
    token_case("subject-is-root-subject", {"token": good}, "refused", subject="user@example.com", reason="another subject")
    token_case("payload-duplicate-member", {"token": dup_member_token()}, "refused")
    two_runs(cases, profiles)


def envelope_root_with_permit():
    g = gen
    p = {"parentInstanceId": None, "childInstanceId": g.inst("root"), "rootAuthorizationId": g.AUTH, "depth": 0, "budget": g.ROOT_BUDGET,
         "permitId": "permit-1", "time": g.rfc3339(g.T0), "limits": {"maxDepth": 3, "maxInstances": 5}, "permits": g.PERMITS}
    return g.envelope(g.K["orchestrator"], g.SPAWN, g.inst("root"), p)


def child_with_limits():
    g = gen
    p = {"parentInstanceId": g.inst("root"), "childInstanceId": g.inst("a"), "rootAuthorizationId": g.AUTH, "depth": 1, "budget": g.CHILD_BUDGET,
         "permitId": "permit-1", "time": g.rfc3339(g.T0 + 60), "limits": {"maxDepth": 9, "maxInstances": 9}, "permits": ["permit-1"]}
    return g.envelope(g.K["orchestrator"], g.SPAWN, g.inst("a"), p)


def bad_time():
    g = gen
    p = {"parentInstanceId": g.inst("root"), "childInstanceId": g.inst("a"), "rootAuthorizationId": g.AUTH, "depth": 1, "budget": g.CHILD_BUDGET,
         "permitId": "permit-1", "time": "yesterday"}
    return g.envelope(g.K["orchestrator"], g.SPAWN, g.inst("a"), p)


def dup_member_token() -> str:
    g = gen
    header = g.b64u(json.dumps({"alg": "EdDSA", "kid": g.KID["idp"]}, separators=(",", ":")).encode())
    payload = g.b64u(('{"iss":"%s","sub":"a","sub":"b","iat":%d}' % (g.IDP, g.NOW - 5)).encode())
    return header + "." + payload + "." + g.b64u(g.K["idp"].sign((header + "." + payload).encode()))


NODE_ENTRIES = r"""
const path = require("path"); const fs = require("fs");
const es = require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const trp = require(path.join(process.argv[1], "tools/evaluate.js"));
const cases = trp.parseJson(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map((c) => { try { return JSON.parse(v.canonical(es.evidenceFromSources(c.profile, c.objects, c.issuer_keys, c.evidence, c.now, c.subject, c.anchors))); }
  catch (e) { return { RAISED: String(e).slice(0, 200) }; } })));
"""


def entry_member_checks() -> None:
    """A library call cannot skip the checks of min_sequence, x_typ and x_aud, which the profile check makes too (re-review findings)."""
    rows = []
    for vector, member, bad, good in (
            ("act-chain-audience-matches", "x_typ", ["", None, 5, ["at+jwt"], {}, True], "at+jwt"),
            ("act-chain-audience-matches", "x_aud", ["", None, 5, ["https://relying-party.example"], {}, False], "https://relying-party.example"),
            ("spawn-sequence-at-minimum", "min_sequence", ["abc", None, {}, -1, 1.5, True, "6", [9], 2 ** 53, 1e30], 3)):
        t = load(VECTORS / f"{vector}.json")
        profile = load(VECTORS / t["profile"])
        for value in [good] + bad:
            prof = json.loads(json.dumps(profile))
            prof["evidence_sources"][0][member] = value
            rows.append((f"{member} {value!r}", member, value is good or value == good, {"profile": prof, "objects": t["objects"], "issuer_keys": t["issuer_keys"],
                                                                                          "evidence": t["evidence"], "now": t["now"], "subject": t["subject"], "anchors": t["anchors"]}))
    py = []
    for _, _, _, c in rows:
        try:
            py.append(json.loads(vtr.canonical(es.evidence_from_sources(c["profile"], c["objects"], c["issuer_keys"], c["evidence"], c["now"], c["subject"], c["anchors"]))))
        except Exception as e:  # noqa: BLE001
            py.append({"RAISED": repr(e)[:200]})
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "cases.json"
        f.write_text(json.dumps([c for _, _, _, c in rows]))
        done = subprocess.run(["node", "-e", NODE_ENTRIES, str(ROOT), str(f)], capture_output=True, text=True)
    js = json.loads(done.stdout) if done.returncode == 0 else [{"RAISED": done.stderr[-200:]}] * len(rows)
    for (label, member, ok, _), a, b in zip(rows, py, js):
        got = (a.get("report") or [{}])[0]
        want = "accepted" if ok else "refused"
        reason = f"{member} must be a non-empty string" if member != "min_sequence" else "min_sequence must be a whole number of at least 0"
        check(f"{label}: Python gives {want}", got.get("status") == want and (ok or got.get("reason") == reason), got)
        check(f"{label}: Node.js returns the same result as Python", vtr.canonical(a) == vtr.canonical(b), (got.get("reason"), (b.get("report") or [{}])[0].get("reason"), b.get("RAISED")))


def check_docs() -> None:
    for needle, path in (("proliferation-bounds", "docs/PROLIFERATION.md"), ("parent_instance", "docs/PROLIFERATION.md"),
                         ("oauth-act-chain", "spec/trp-spec.md"), ("spawn-graph", "spec/trp-spec.md"),
                         ("https://aitrustalliance.com/predicates/spawn/v1", "spec/trp-spec.md"),
                         ("https://aitrustalliance.com/predicates/acquisition/v1", "spec/trp-spec.md")):
        check(f"{path} mentions {needle}", needle in (ROOT / path).read_text(encoding="utf-8"))
    check("CHANGELOG.md exists", (ROOT / "CHANGELOG.md").is_file())


def main() -> int:
    check_pack()
    check_schema()
    check_vectors()
    tamper_cases()
    entry_member_checks()
    check_docs()
    print(f"{passed} checks passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
