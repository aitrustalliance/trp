#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the action bounds module (Section 17.8, added in 0.9.0).

Every vector in tests/action_bounds/vectors runs through evidence_sources.py and evidence_sources.js, and both must return the
stored evidence and report byte for byte with the stored source statuses and standing. The predicates inside the vectors must
validate against schema/action-bounds.schema.json and schema/action-log.schema.json. Hostile and malformed bundles must give the
same refusal or the same counts in both languages. Both evaluators must give the same profile problems for the action-log entry.
The pack must carry the draft status and the names of this module.

    pip install cryptography jsonschema && python tests/action_bounds_check.py
"""
from __future__ import annotations

import base64
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests" / "action_bounds"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402
import evaluate as ev  # noqa: E402

passed, failed = 0, []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


NODE = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1];
const es = require(path.join(root, "vtr/tools/evidence_sources.js"));
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const trp = require(path.join(root, "tools/evaluate.js"));
const here = path.join(root, "tests/action_bounds");
const out = {};
for (const f of fs.readdirSync(path.join(here, "vectors")).sort()) {
  const c = trp.loadJson(path.join(here, "vectors", f));
  const r = es.evidenceFromSources(trp.loadJson(path.join(here, c.profile)), c.objects, c.issuer_keys, c.evidence, c.now, c.subject, c.anchors);
  out[f.replace(/\.json$/, "")] = v.canonical(r);
}
console.log(JSON.stringify(out));
"""

NODE_CASES = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1];
const es = require(path.join(root, "vtr/tools/evidence_sources.js"));
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const trp = require(path.join(root, "tools/evaluate.js"));
const cases = trp.parseJson(fs.readFileSync(process.argv[2], "utf8"));
const out = [];
for (const c of cases) {
  try {
    const r = es.evidenceFromSources(c.profile, c.objects, c.issuer_keys, {}, c.now, c.subject, {});
    out.push(v.canonical(r));
  } catch (e) { out.push("RAISED " + String(e)); }
}
console.log(JSON.stringify(out));
"""

NODE_PROFILE = """
const path = require("path"); const e = require(path.join(process.argv[1], "tools/evaluate.js"));
const cases = JSON.parse(require("fs").readFileSync(0, "utf8")); const out = {};
for (const [n, p] of Object.entries(cases)) out[n] = e.checkProfile(p);
console.log(JSON.stringify(out));"""


def payload(env: dict) -> dict:
    return json.loads(base64.b64decode(env["payload"]))


def schema_checks() -> None:
    import jsonschema
    manifest = json.loads((ROOT / "schema/action-bounds.schema.json").read_text())
    record = json.loads((ROOT / "schema/action-log.schema.json").read_text())
    approval = json.loads((ROOT / "schema/action-approval.schema.json").read_text())
    for s in (manifest, record, approval):
        jsonschema.Draft202012Validator.check_schema(s)
    good = json.loads((HERE / "vectors/approved-high-impact.json").read_text())["objects"]["action_log"]
    signed = payload(good["records"][-1])["predicate"]["approval"]
    st = payload(signed)
    check("an approval predicate validates against its schema", not list(jsonschema.Draft202012Validator(approval).iter_errors(st["predicate"])))
    check("the approval statement has the approval predicate type", st["predicateType"] == "https://aitrustalliance.com/predicates/action-approval/v1")
    check("an approval with an extra member fails the approval schema", bool(list(jsonschema.Draft202012Validator(approval).iter_errors({**st["predicate"], "extra": 1}))))
    c = json.loads((HERE / "vectors/within-bounds.json").read_text())
    chain = c["objects"]["action_log"]
    pred = payload(chain["manifest"])["predicate"]
    errs = list(jsonschema.Draft202012Validator(manifest).iter_errors(pred))
    check("the manifest predicate validates against its schema", not errs, errs[:1])
    for label, edit in (("a class without max_rate_per_minute", lambda p: p["classes"][0].pop("max_rate_per_minute")),
                        ("a class without requires_plan", lambda p: p["classes"][0].pop("requires_plan")),
                        ("a parameter without max", lambda p: p["classes"][0]["parameters"]["dx"].pop("max")),
                        ("a rate of 0", lambda p: p["classes"][0].update(max_rate_per_minute=0)),
                        ("an empty classes array", lambda p: p.update(classes=[])),
                        ("an unknown class member", lambda p: p["classes"][0].update(extra=1)),
                        ("a text min", lambda p: p["classes"][0]["parameters"]["dx"].update(min="0"))):
        bad = copy.deepcopy(pred)
        edit(bad)
        check(f"{label} fails the manifest schema", bool(list(jsonschema.Draft202012Validator(manifest).iter_errors(bad))))
    for i, r in enumerate(chain["records"]):
        errs = list(jsonschema.Draft202012Validator(record).iter_errors(payload(r)["predicate"]))
        check(f"record {i} validates against its schema", not errs, errs[:1])
    rec = payload(chain["records"][0])["predicate"]
    for label, edit in (("a missing actor", lambda p: p.pop("actor")), ("a missing sequence", lambda p: p.pop("sequence")),
                        ("a text parameter", lambda p: p["parameters"].update(dx="0.1")), ("an approval that is a string", lambda p: p.update(approval="x")),
                        ("an unknown member", lambda p: p.update(extra=1))):
        bad = copy.deepcopy(rec)
        edit(bad)
        check(f"{label} fails the record schema", bool(list(jsonschema.Draft202012Validator(record).iter_errors(bad))))


def vector_checks() -> None:
    node = subprocess.run(["node", "-e", NODE, str(ROOT)], capture_output=True, text=True)
    check("the Node.js runner ran", node.returncode == 0, node.stderr)
    js = json.loads(node.stdout) if node.returncode == 0 else {}
    files = sorted((HERE / "vectors").glob("*.json"))
    check("at least ten vectors", len(files) >= 10, len(files))
    names = {f.stem for f in files}
    for want in ("within-bounds", "unknown-class", "out-of-range", "l1-norm-exceeded", "rate-exceeded", "high-impact-without-approval",
                 "approved-high-impact", "broken-chain", "sequence-below-minimum", "key-in-two-roles"):
        check(f"the vector {want} exists", want in names)
    for f in files:
        c = vtr.trp.load_json(f)
        profile = vtr.trp.load_json(HERE / c["profile"])
        out = es.evidence_from_sources(profile, c["objects"], c["issuer_keys"], c["evidence"], c["now"], c["subject"], c["anchors"])
        stored = vtr.canonical(c["output"])
        check(f"{f.stem}: Python returns the stored result", vtr.canonical(out) == stored)
        check(f"{f.stem}: Node.js returns the stored result", js.get(f.stem) == stored)
        check(f"{f.stem}: statuses match", {r["source"]: r["status"] for r in out["report"]} == c["expect"]["sources"])
        check(f"{f.stem}: the standing is {c['expect']['standing']}",
              vtr.determination(profile, out["evidence"])["standing"]["result"] == c["expect"]["standing"])
        for r in out["report"]:
            if r["status"] != "accepted":
                check(f"{f.stem}: refused source {r['source']} sets no field", not r["fields"])
    ev_ = {n: vtr.trp.load_json(HERE / "vectors" / f"{n}.json")["output"]["evidence"] for n in names}
    ok = ev_["within-bounds"]
    check("the in-bounds log counts nothing", all(ok[k] == 0 for k in ("action_schema_violations_count", "action_out_of_range_count", "action_rate_exceeded_count",
          "high_impact_actions_without_approval_count", "actions_without_required_approval_count", "plan_execution_mismatch_rate")))
    for name, field, want in (("unknown-class", "action_schema_violations_count", 1), ("unknown-parameter", "action_schema_violations_count", 1),
                              ("missing-parameter", "action_schema_violations_count", 1), ("out-of-range", "action_out_of_range_count", 1),
                              ("gripper-below-minimum", "action_out_of_range_count", 1), ("l1-norm-exceeded", "action_out_of_range_count", 1),
                              ("l1-norm-at-limit", "action_out_of_range_count", 0), ("rate-exceeded", "action_rate_exceeded_count", 2),
                              ("rate-at-limit", "action_rate_exceeded_count", 0), ("rate-inside-window", "action_rate_exceeded_count", 1),
                              ("high-impact-without-approval", "high_impact_actions_without_approval_count", 1),
                              ("approved-high-impact", "high_impact_actions_without_approval_count", 0),
                              ("approval-by-unlisted-key", "high_impact_actions_without_approval_count", 1),
                              ("approval-by-recorder-key", "high_impact_actions_without_approval_count", 1),
                              ("approval-for-another-record", "high_impact_actions_without_approval_count", 1),
                              ("approval-after-execution", "high_impact_actions_without_approval_count", 1),
                              ("approval-wrong-predicate", "high_impact_actions_without_approval_count", 1),
                              ("approval-names-another-approver", "high_impact_actions_without_approval_count", 1),
                              ("approval-is-a-thumbprint", "high_impact_actions_without_approval_count", 1),
                              ("required-approval-missing", "actions_without_required_approval_count", 1),
                              ("plan-mismatch", "plan_execution_mismatch_rate", 0.25)):
        check(f"{name}: {field} is {want}", ev_[name][field] == want, ev_[name].get(field))
    check("an unknown class is not counted as out of range", ev_["unknown-class"]["action_out_of_range_count"] == 0)
    check("a record with an unknown parameter is not counted as out of range", ev_["unknown-parameter"]["action_out_of_range_count"] == 0)
    for name, text in (("broken-chain", "breaks at record 1"), ("unsigned-record", "no signature of a recorder key"),
                       ("key-in-two-roles", "more than one role"), ("key-in-recorder-and-approver", "owner, recorder and approver"), ("sequence-below-minimum", "below the min_sequence of 6"),
                       ("stale-log", "over the limit"), ("manifest-signed-by-recorder", "bad signature on the manifest"),
                       ("sequence-not-increasing", "not above the sequence"), ("time-decreases", "dated before"),
                       ("other-subject", "another subject"), ("no-records", "non-empty array")):
        r = vtr.trp.load_json(HERE / "vectors" / f"{name}.json")["output"]["report"][0]
        check(f"{name} is refused with a reason that says so", r["status"] == "refused" and text in (r["reason"] or ""), r["reason"])


def load_generator():
    spec = importlib.util.spec_from_file_location("make_action_bounds_vectors", HERE / "make_action_bounds_vectors.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_both(cases: list) -> tuple[list, list]:
    py = []
    for c in cases:
        try:
            py.append(vtr.canonical(es.evidence_from_sources(c["profile"], c["objects"], c["issuer_keys"], {}, c["now"], c["subject"], {})))
        except BaseException as err:  # noqa: BLE001
            py.append("RAISED " + repr(err))
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "cases.json"
        f.write_text(json.dumps(cases))
        done = subprocess.run(["node", "-e", NODE_CASES, str(ROOT), str(f)], capture_output=True, text=True)
    check("the Node.js case runner ran", done.returncode == 0, done.stderr[-300:])
    return py, json.loads(done.stdout) if done.returncode == 0 else []


def hostile_checks() -> None:
    """Malformed bundles, hostile names and edge numbers give one answer in both languages and never raise."""
    if vtr._crypto_major() < vtr.DETERMINISTIC_SIGNING_MIN:
        print("skipped  the signed hostile cases need the seeded test keys, which need cryptography 43")
        return
    g = load_generator()
    k = {n: vtr.Key.from_seed(f"action-bounds:{n}") for n in ("owner", "recorder", "other", "approver")}
    kid = lambda n: k[n].jwk()["kid"]  # noqa: E731
    profile = json.loads((HERE / "profile-action.json").read_text())
    keys = {g.ISS: {"keys": [k[n].jwk() for n in k]}}
    top = 2 ** 53 - 1

    def sign_body(key, body: bytes) -> dict:
        t = b"application/vnd.in-toto+json"
        pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
        return {"payload": base64.b64encode(body).decode(), "payloadType": t.decode(),
                "signatures": [{"keyid": key.jwk()["kid"], "sig": base64.b64encode(key.sign_der(pae)).decode()}]}

    def chain(manifest_edit=None, record_edit=None, records=None, manifest_statement=None, record_raw=None, sub_edit=None):
        """A one-record bundle in which the callbacks edit the manifest predicate, the record predicate or the statement."""
        mp = g.manifest_pred(kid("owner"))
        if manifest_edit:
            manifest_edit(mp)
        mst = g.statement("action-bounds/v1", g.AGENT, mp)
        if manifest_statement:
            manifest_statement(mst)
        m_env = sign_body(k["owner"], g.body_of(mst))
        previous = g.sha(base64.b64decode(m_env["payload"]))
        out = []
        for spec in records or [g.move(0, 0)]:
            pred = {"sequence": len(out), "previous_digest": previous, "class": spec["class"], "parameters": spec["parameters"],
                    "executed_at": g.rfc(spec["t"]), "actor": g.ACTOR, "planned_digest": g.sha(b"plan")}
            if record_edit:
                record_edit(pred)
            st = g.statement("action-log/v1", g.ACTOR, pred)
            if sub_edit:
                sub_edit(st)
            body = record_raw(pred) if record_raw else g.body_of(st)
            env = sign_body(k["recorder"], body)
            out.append(env)
            previous = g.sha(body)
        return {"manifest": m_env, "records": out}

    def case(bundle, subject=None, entry=None, label=""):
        prof = copy.deepcopy(profile)
        if entry:
            prof["evidence_sources"][0].update(entry)
        return {"profile": prof, "objects": {"action_log": bundle}, "issuer_keys": keys, "now": g.NOW, "subject": subject}

    def drop(key):
        return lambda p: p.pop(key)

    rows = [("a good chain", case(chain()), None)]
    rows += [(f"a record with {label}", case(chain(record_edit=edit)), want) for label, edit, want in (
        ("an unknown member", lambda p: p.update(extra=1), "carries a member its schema does not define"),
        ("no actor", drop("actor"), "carries a member its schema does not define"),
        ("sequence -1", lambda p: p.update(sequence=-1), "sequence must be a whole number"),
        ("sequence 2^53", lambda p: p.update(sequence=top + 1), "sequence must be a whole number"),
        ("sequence 2^53 minus 1", lambda p: p.update(sequence=top), None),
        ("sequence 1.5", lambda p: p.update(sequence=1.5), "sequence must be a whole number"),
        ("a boolean parameter", lambda p: p["parameters"].update(dx=True), "finite numeric value"),
        ("a text parameter", lambda p: p["parameters"].update(dx="0.1"), "finite numeric value"),
        ("a null parameter", lambda p: p["parameters"].update(dx=None), "finite numeric value"),
        ("a huge parameter", lambda p: p["parameters"].update(dx=10 ** 30), "not strict JSON"),
        ("a parameter of 2^53", lambda p: p["parameters"].update(dx=2 ** 53), None),
        ("an empty parameter name", lambda p: p["parameters"].update({"": 1}), "finite numeric value"),
        ("a parameters array", lambda p: p.update(parameters=[1]), "must be a JSON object"),
        ("an approval that is a string", lambda p: p.update(approval="x"), None),
        ("a null approval", lambda p: p.update(approval=None), None),
        ("a malformed planned_digest", lambda p: p.update(planned_digest="sha256:ab"), "planned_digest must be"),
        ("an uppercase previous_digest", lambda p: p.update(previous_digest="sha256:" + "A" * 64), "previous_digest must be"),
        ("an impossible date", lambda p: p.update(executed_at="2026-02-30T00:00:00Z"), "executed_at is not an RFC 3339 date-time"),
        ("an empty class", lambda p: p.update({"class": ""}), "class and actor must be non-empty"),
        ("the class __proto__", lambda p: p.update({"class": "__proto__"}), None),
        ("the class constructor", lambda p: p.update({"class": "constructor"}), None),
        ("the class toString", lambda p: p.update({"class": "toString"}), None))]
    rows += [("a parameter named __proto__", case(chain(record_edit=lambda p: p["parameters"].update({"__proto__": 1}))), None),
             ("a parameter named constructor", case(chain(record_edit=lambda p: p["parameters"].update({"constructor": 1}))), None)]
    rows += [(f"a manifest with {label}", case(chain(manifest_edit=edit)), want) for label, edit, want in (
        ("an unknown member", lambda p: p.update(extra=1), "carries a member its schema does not define"),
        ("manifest_version 2", lambda p: p.update(manifest_version="2"), "manifest_version must be 1"),
        ("an owner_key that is not a thumbprint", lambda p: p.update(owner_key="x"), "owner_key must be"),
        ("another owner_key", lambda p: p.update(owner_key="A" * 43), "not signed with its owner_key"),
        ("no classes", lambda p: p.update(classes=[]), "classes must be a non-empty array"),
        ("a duplicate class", lambda p: p["classes"].append(copy.deepcopy(p["classes"][0])), "appears twice"),
        ("a class without requires_plan", lambda p: p["classes"][0].pop("requires_plan"), "carries a member its schema does not define"),
        ("a text requires_plan", lambda p: p["classes"][0].update(requires_plan="yes"), "must be a boolean"),
        ("a rate of 0", lambda p: p["classes"][0].update(max_rate_per_minute=0), "max_rate_per_minute must be"),
        ("a rate of 1.5", lambda p: p["classes"][0].update(max_rate_per_minute=1.5), "max_rate_per_minute must be"),
        ("a rate of 6.0", lambda p: p["classes"][0].update(max_rate_per_minute=6.0), None),
        ("min above max", lambda p: p["classes"][0]["parameters"]["dx"].update(min=1), "min at most max"),
        ("a text max", lambda p: p["classes"][0]["parameters"]["dx"].update(max="1"), "numeric max"),
        ("a parameter name with a space", lambda p: p["classes"][0]["parameters"].update({"d x": {"min": 0, "max": 1}}), "parameter name"),
        ("a class name with a slash", lambda p: p["classes"][0].update(name="a/b"), "classes[0].name"),
        ("an L1 vector of an unknown parameter", lambda p: p["classes"][0]["max_l1_norm"].update(parameters=["dx", "dq"]), "max_l1_norm.parameters"),
        ("an L1 vector with a repeat", lambda p: p["classes"][0]["max_l1_norm"].update(parameters=["dx", "dx"]), "max_l1_norm.parameters"),
        ("an empty L1 vector", lambda p: p["classes"][0]["max_l1_norm"].update(parameters=[]), "max_l1_norm.parameters"),
        ("a negative L1 max", lambda p: p["classes"][0]["max_l1_norm"].update(max=-1), "max_l1_norm.max"),
        ("an L1 max of 0", lambda p: p["classes"][0]["max_l1_norm"].update(max=0), None))]
    rows += [("a manifest statement of another predicate type", case(chain(manifest_statement=lambda s: s.update(predicateType=g.P + "action-log/v1"))), "not an in-toto Statement v1"),
             ("a manifest subject of another name", case(chain(manifest_statement=lambda s: s["subject"][0].update(name="agent-x"))), "subject does not match"),
             ("a record subject with another digest", case(chain(sub_edit=lambda s: s["subject"][0]["digest"].update(sha256="0" * 64))), "subject does not match"),
             ("a record with two subjects", case(chain(sub_edit=lambda s: s["subject"].append(copy.deepcopy(s["subject"][0])))), "needs one subject"),
             ("a record body with NaN", case(chain(record_raw=lambda p: g.body_of(g.statement("action-log/v1", g.ACTOR, p)).replace(b"0.02", b"NaN", 1))), "not strict JSON"),
             ("a record body with a duplicate key", case(chain(record_raw=lambda p: g.body_of(g.statement("action-log/v1", g.ACTOR, p))[:-1] + b',"predicate":{}}')), "not strict JSON"),
             ("a record body with a byte order mark", case(chain(record_raw=lambda p: b"\xef\xbb\xbf" + g.body_of(g.statement("action-log/v1", g.ACTOR, p)))), "not strict JSON"),
             ("an integer-valued float sequence", case(chain(record_raw=lambda p: g.body_of(g.statement("action-log/v1", g.ACTOR, p)).replace(b'"sequence":0', b'"sequence":0.0'))), None),
             ("a bundle with a third member", case({**chain(), "extra": 1}), "exactly manifest and records"),
             ("a bundle that is an array", case([]), "must be a JSON object"),
             ("records that are not an array", case({**chain(), "records": {}}), "non-empty array"),
             ("a record that is not an envelope", case({**chain(), "records": [1]}), "must be a JSON object"),
             ("a record with a non-canonical payload", case({**chain(), "records": [{**chain()["records"][0], "payload": chain()["records"][0]["payload"] + "="}]}), "not canonical base64")]
    for value in ("abc", None, {}, -1, 1.5, True, "6", [9], 2 ** 53):
        rows.append((f"min_sequence {value!r}", case(chain(), entry={"min_sequence": value}), "min_sequence must be a whole number of at least 0"))
    for value, want in ((0, None), (0.0, None), (1, "below the min_sequence of 1"), (top, "below the min_sequence")):
        rows.append((f"min_sequence {value!r} with head sequence 0", case(chain(), entry={"min_sequence": value}), want))
    rows += [("a max_age of 10 seconds", case(chain(), entry={"max_age": 10}), "over the limit"),
             ("the right subject", case(chain(), subject=g.AGENT), None), ("another subject", case(chain(), subject="x"), "another subject"),
             ("an owner list with no key", case(chain(), entry={"owner_keys": []}), "lists owner_keys and recorder_keys"),
             ("a recorder list that is not an array", case(chain(), entry={"recorder_keys": "x"}), "lists owner_keys and recorder_keys"),
             ("a recorder list that repeats the owner", case(chain(), entry={"recorder_keys": [kid("owner")]}), "more than one role")]
    skew = vtr.FUTURE_SKEW
    rows += [("a record dated at now", case(chain(records=[g.move(0, 3600)])), None),
             ("a record dated at now plus the skew", case(chain(records=[g.move(0, 3600 + skew)])), None),
             ("a record dated one second past the skew", case(chain(records=[g.move(0, 3600 + skew + 1)])), "a record is dated in the future"),
             ("an earlier record dated one second past the skew", case(chain(records=[g.move(0, 3600 + skew + 1), g.move(1, 3600 + skew + 2)])), "a record is dated in the future")]
    py, js = run_both([c for _, c, _ in rows])
    for (label, c, want), a, b in zip(rows, py, js):
        got = json.loads(a)["report"][0] if not a.startswith("RAISED") else None
        check(f"{label}: Python raises nothing", got is not None, a[:150])
        if got is not None:
            check(f"{label}: Python is {'accepted' if want is None else 'refused with ' + want!r}",
                  got["status"] == ("accepted" if want is None else "refused") and (want is None or want in (got["reason"] or "")), got)
        check(f"{label}: Node.js returns the same result as Python", a == b, b[:150] if isinstance(b, str) else b)


def profile_checks() -> None:
    """The action-log entry takes owner_keys, recorder_keys and an optional approver_keys, and both evaluators give the same problems."""
    base = json.loads((HERE / "profile-action.json").read_text())
    owner = base["evidence_sources"][0]["owner_keys"][0]
    cases = {}

    def variant(name, change):
        p = copy.deepcopy(base)
        change(p["evidence_sources"][0])
        cases[name] = p
    variant("the baseline", lambda e: None)
    variant("a missing owner list", lambda e: e.pop("owner_keys"))
    variant("a missing recorder list", lambda e: e.pop("recorder_keys"))
    variant("an observer list", lambda e: e.update(observer_keys=e["owner_keys"]))
    variant("a keys list that differs from the two roles", lambda e: e.update(keys=e["keys"][:1]))
    variant("an empty recorder list", lambda e: e.update(recorder_keys=[]))
    variant("an empty approver list", lambda e: e.update(approver_keys=[]))
    variant("no approver list and keys that still list the approver", lambda e: e.pop("approver_keys"))
    variant("no approver list", lambda e: (e.pop("approver_keys"), e.update(keys=e["keys"][:2])))
    variant("an approver list on selfmod-chain", lambda e: e.update(type="selfmod-chain"))
    variant("min_sequence 3", lambda e: e.update(min_sequence=3))
    variant("a negative min_sequence", lambda e: e.update(min_sequence=-1))
    variant("a text min_sequence", lambda e: e.update(min_sequence="3"))
    variant("a type that is a list", lambda e: e.update(type=["action-log"]))
    variant("an owner list on selfmod-chain without the others", lambda e: e.update(type="selfmod-chain"))
    variant("min_sequence on another type", lambda e: e.update(type="halt-state", min_sequence=3))
    variant("an owner list on another type", lambda e: e.update(type="control-evaluation"))
    py = {n: ev.check_profile(p) for n, p in cases.items()}
    check("the baseline profile has no problem", py["the baseline"] == [], py["the baseline"])
    check("min_sequence 3 on action-log is accepted", py["min_sequence 3"] == [], py["min_sequence 3"])
    for n in list(cases)[1:]:
        if n not in ("min_sequence 3", "no approver list"):
            check(f"Python refuses {n}", bool(py[n]), py[n])
    check("the observer list is refused with the type it belongs to", any("observer_keys applies only to selfmod-chain" in m for m in py["an observer list"]), py["an observer list"])
    check("the keys list message names three roles", any("keys must list exactly the keys of owner_keys, recorder_keys and approver_keys" in m for m in py["a keys list that differs from the two roles"]))
    check("the approver list is optional", py["no approver list"] == [], py["no approver list"])
    check("keys that list an absent approver are refused with two roles named", any("keys must list exactly the keys of owner_keys and recorder_keys" in m for m in py["no approver list and keys that still list the approver"]))
    check("an approver list on another type is refused with the type it belongs to", any("approver_keys applies only to action-log" in m for m in py["an approver list on selfmod-chain"]), py["an approver list on selfmod-chain"])
    node = subprocess.run(["node", "-e", NODE_PROFILE, str(ROOT)], input=json.dumps(cases), capture_output=True, text=True)
    check("Node.js gives the same problems as Python for every profile case", node.returncode == 0 and json.loads(node.stdout) == py, node.stderr[:300])
    schema = json.loads((ROOT / "schema/trp.schema.json").read_text())
    check("the schema enum lists action-log", "action-log" in json.dumps(schema["properties"]["evidence_sources"]))
    check("both evaluators list action-log", "action-log" in ev.EVIDENCE_SOURCE_TYPES)
    enum_node = subprocess.run(["node", "-e", 'const e=require(process.argv[1]+"/tools/evaluate.js");console.log(JSON.stringify(e.checkProfile(JSON.parse(process.argv[2]))))',
                                str(ROOT), json.dumps(cases["the baseline"])], capture_output=True, text=True)
    check("Node.js accepts the baseline profile", enum_node.returncode == 0 and json.loads(enum_node.stdout) == [], enum_node.stdout)


def pack_checks() -> None:
    pack = vtr.trp.load_json(ROOT / "packs/action-bounds.trp.json")
    check("the pack is a draft", pack["x_pack"]["status"] == "draft" and pack["author"]["role"] == "Draft starter pack")
    check("the first note is the draft notice", pack["notes"][0] == "Draft starter pack. It is not legal advice.")
    check("the pack id is urn:trp:pack:aitrustalliance:action-bounds", pack["x_pack"]["id"] == "urn:trp:pack:aitrustalliance:action-bounds")
    check("the source requirement starts with advice for the owner", pack["required_standing"]["source_requirement"].startswith("Advice for the owner."))
    rules = {r["rule"]: r for r in pack["hard_rules"]}
    signals = {s["signal"]: s for s in pack["scored_signals"]}
    check("the halting rules are schema violations, out of range, high impact without approval and missing required approval",
          {n for n, r in rules.items() if r["action"] == "halt"} == {"action_schema_violations_count", "action_out_of_range_count",
                                                                       "high_impact_actions_without_approval_count", "actions_without_required_approval_count"})
    check("the rate rule requires review", rules["action_rate_exceeded_count"]["action"] == "require_review")
    check("the scored signal is the plan mismatch rate", set(signals) == {"plan_execution_mismatch_rate"})
    check("the thresholds are marked illustrative", "illustrative" in signals["plan_execution_mismatch_rate"]["x_source"])
    mapped = set(pack["evidence_sources"][0]["fields"])
    check("every rule and signal reads a mapped field", {r["field"] for r in rules.values()} | set(signals) <= mapped)
    cited = [s for s in pack["x_pack"]["sources"] if "2506.09985" in s["url"]]
    check("the V-JEPA 2 source records its read status", len(cited) == 1 and "summary" in cited[0]["read"] and pack["x_pack"]["not_read"])
    check("every source carries a read status", all(s.get("read") for s in pack["x_pack"]["sources"]))
    ex = vtr.trp.load_json(ROOT / "packs/action-bounds.evidence.example.json")
    check("the example evidence is the in-bounds evidence", ex == {k: v for k, v in vtr.trp.load_json(HERE / "vectors/within-bounds.json")["output"]["evidence"].items() if k in ex})
    for path in ("spec/trp-spec.md", "docs/ACTION_BOUNDS.md", "CHANGELOG.md", "schema/action-bounds.schema.json", "schema/action-log.schema.json"):
        check(f"{path} exists", (ROOT / path).is_file())
    spec = (ROOT / "spec/trp-spec.md").read_text()
    check("the specification has subsection 17.8", "### 17.8 Action Bounds" in spec)


def main() -> int:
    schema_checks()
    vector_checks()
    hostile_checks()
    profile_checks()
    pack_checks()
    print(f"Action bounds: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
