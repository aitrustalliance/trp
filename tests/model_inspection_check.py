#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the model-inspection evidence source, the derivation evidence of the lineage source and the experimental evidence rule
(Sections 17.2, 17.9 and 17.10 of the specification).

- Every vector in tests/model_inspection/vectors runs through evidence_sources.py and evidence_sources.js, which must return the stored
  output byte for byte, then through both reference evaluators, which must agree. trp import-evidence must print the stored evidence.
- The signed predicates and the profiles validate against their schemas.
- Every profile in tests/model_inspection/refused is refused by both evaluators with the stored message.
- The weights binding, the z score, the level and the removal of provider values are checked on the view of the source.
- Derivation evidence never changes lineage_chain_verified, and an experimental field never carries a hard rule.

    pip install cryptography jsonschema && python tests/model_inspection_check.py
"""
from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests" / "model_inspection"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import evidence_sources as es  # noqa: E402
import evaluate as trp  # noqa: E402
import vtr  # noqa: E402

passed, failed = 0, []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


NODE = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1];
const es = require(path.join(root, "vtr/tools/evidence_sources.js"));
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const jobs = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(jobs.map((c) => v.canonical(es.evidenceFromSources(c.profile, c.objects, c.issuer_keys, c.evidence, c.now, c.subject, {}, c.nonce === undefined ? null : c.nonce)))));
"""


def node_run(jobs: list, tmp: Path) -> list:
    path = tmp / "jobs.json"
    path.write_text(json.dumps(jobs))
    r = subprocess.run(["node", "-e", NODE, str(ROOT), str(path)], capture_output=True, text=True)
    check("the Node.js runner ran", r.returncode == 0, r.stderr[-300:])
    return json.loads(r.stdout) if r.returncode == 0 else [None] * len(jobs)


def evaluators(profile: Path, evidence: dict, tmp: Path):
    (tmp / "ev.json").write_text(json.dumps(evidence))
    runs = [subprocess.run(cmd + [str(profile), str(tmp / "ev.json")], capture_output=True, text=True)
            for cmd in ([sys.executable, str(ROOT / "tools/evaluate.py")], ["node", str(ROOT / "tools/evaluate.js")])]
    return [json.loads(r.stdout) if r.returncode == 0 else r.stderr for r in runs]


def check_vectors(tmp: Path) -> None:
    cases = sorted((HERE / "vectors").glob("*.json"))
    check("at least 19 vectors", len(cases) >= 19, len(cases))
    for need in ("bound-and-verified", "unbound-weights", "stale", "unknown-signer", "nonce-matches-tee-l2", "nonce-matches-tee-and-gpu-l3", "no-evaluation-nonce",
                 "lineage-with-derivation-evidence", "lineage-without-derivation-evidence"):
        check(f"vector {need} exists", (HERE / "vectors" / f"{need}.json").exists())
    docs = {p.stem: load(p) for p in cases}
    js = node_run([{"profile": load(HERE / c["profile"]), "objects": c["objects"], "issuer_keys": c["issuer_keys"], "evidence": c["evidence"],
                    "now": c["now"], "subject": c["subject"], "nonce": c.get("nonce")} for c in docs.values()], tmp)
    for (name, c), node_out in zip(docs.items(), js):
        profile = load(HERE / c["profile"])
        out = es.evidence_from_sources(profile, c["objects"], c["issuer_keys"], c["evidence"], c["now"], c["subject"], {}, c.get("nonce"))
        stored = vtr.canonical(c["output"])
        check(f"{name}: Python returns the stored output", vtr.canonical(out) == stored)
        check(f"{name}: Node.js returns the stored output", node_out == stored)
        source = "lineage" if "lineage" in c["profile"] else "inspection"
        rep = next(r for r in out["report"] if r["source"] == source)
        check(f"{name}: the source status is {c['expect']['status']}", rep["status"] == c["expect"]["status"], rep)
        band = vtr.determination(profile, out["evidence"])["standing"]["band"]
        check(f"{name}: the band is {c['expect']['standing']}", band == c["expect"]["standing"], band)
        if "halts" in c["expect"]:
            check(f"{name}: the hard rule on model_inspection_weights_bound {'halts' if c['expect']['halts'] else 'does not halt'}",
                  (band == "does_not_meet") is c["expect"]["halts"] and out["evidence"]["model_inspection_weights_bound"] is not c["expect"]["halts"], out["evidence"])
        if rep["status"] != "accepted":
            check(f"{name}: a refused source sets no field", not rep["fields"])
        o = evaluators(HERE / c["profile"], out["evidence"], tmp)
        check(f"{name}: both evaluators agree", isinstance(o[0], dict) and isinstance(o[1], dict) and o[0].get("result_hash") == o[1].get("result_hash"), o)
        (tmp / "k.json").write_text(json.dumps(c["issuer_keys"]))
        (tmp / "base.json").write_text(json.dumps(c["evidence"]))
        args = []
        for label, obj in c["objects"].items():
            if isinstance(obj, str):
                (tmp / label).write_text(obj)
            else:
                (tmp / label).write_text(json.dumps(obj))
            args += ["--source", f"{label}={tmp / label}"]
        if c["subject"] is not None:
            args += ["--subject", c["subject"]]
        if c.get("nonce") is not None:
            args += ["--nonce", c["nonce"]]
        cli = subprocess.run([sys.executable, str(ROOT / "tools/trp_cli.py"), "import-evidence", str(HERE / c["profile"]), "--keys", str(tmp / "k.json"),
                              "--now", str(c["now"]), "--evidence", str(tmp / "base.json"), *args], capture_output=True, text=True)
        check(f"{name}: trp import-evidence prints the stored evidence", cli.returncode == 0
              and vtr.canonical(json.loads(cli.stdout)) == vtr.canonical(c["output"]["evidence"]), cli.stderr[-300:])


def check_schemas() -> None:
    try:
        import jsonschema
    except ImportError:
        print("skip  schema validation needs jsonschema")
        return
    pred = load(ROOT / "schema" / "model-inspection.schema.json")
    lpred = load(ROOT / "schema" / "lineage-predicate.schema.json")
    tschema = load(ROOT / "schema" / "trp.schema.json")
    jsonschema.Draft202012Validator.check_schema(pred)
    v = jsonschema.Draft202012Validator
    for name in ("bound-and-verified", "threshold-baseline", "nonce-matches-tee-l2"):
        st = json.loads(base64.b64decode(load(HERE / "vectors" / f"{name}.json")["objects"]["inspection"]["payload"]))
        errs = list(v(pred).iter_errors(st["predicate"]))
        check(f"{name}: the signed predicate validates against its schema", not errs, errs[:1])
    good = json.loads(base64.b64decode(load(HERE / "vectors" / "bound-and-verified.json")["objects"]["inspection"]["payload"]))["predicate"]
    for label, edit in (("a missing limits member", lambda p: p.pop("limits")), ("a zero null_stddev", lambda p: p["baseline"].update(null_stddev=0)),
                        ("a baseline with null_mean only", lambda p: p.update(baseline={"null_mean": 0.5})),
                        ("an unknown member", lambda p: p.update(detector="x")), ("a short model digest", lambda p: p.update(model="abc"))):
        bad = copy.deepcopy(good)
        edit(bad)
        check(f"the predicate schema refuses {label}", bool(list(v(pred).iter_errors(bad))))
    with_d = load(HERE / "vectors" / "lineage-with-two-methods.json")["objects"]["lineage"]["records"][0]
    st = json.loads(base64.b64decode(with_d["payload"]))
    errs = list(v(lpred).iter_errors(st["predicate"]))
    check("a lineage predicate with derivation evidence validates", not errs, errs[:1])
    bad = copy.deepcopy(st["predicate"])
    bad["derivation_evidence"][0]["method"] = "behavioral_probe"
    check("the lineage schema refuses an unknown derivation method", bool(list(v(lpred).iter_errors(bad))))
    for f in ("profile.json", "profile-bound-rule.json", "profile-lineage.json"):
        errs = list(v(tschema).iter_errors(load(HERE / f)))
        check(f"{f} validates against the profile schema", not errs, errs[:1])
        check(f"{f} has no profile problems", trp.check_profile(load(HERE / f)) == [], trp.check_profile(load(HERE / f)))


def check_refused(tmp: Path) -> None:
    files = sorted((HERE / "refused").glob("*.json"))
    check("eight refused profiles", len(files) == 8, len(files))
    for p in files:
        doc = load(p)
        runs = [subprocess.run(cmd + [str(p), str(HERE / "vectors" / "bound-and-verified.json")], capture_output=True, text=True)
                for cmd in ([sys.executable, str(ROOT / "tools/evaluate.py")], ["node", str(ROOT / "tools/evaluate.js")])]
        # the evidence argument is a vector file and never read, because the profile is refused first
        check(f"{p.stem}: both evaluators exit 2", [r.returncode for r in runs] == [2, 2], [r.returncode for r in runs])
        check(f"{p.stem}: both print the same message", runs[0].stderr == runs[1].stderr, [r.stderr for r in runs])
        check(f"{p.stem}: the message names the rule", doc["x_test_expected_message"] in runs[0].stderr, runs[0].stderr)
        errs = trp.check_profile(doc)
        check(f"{p.stem}: check_profile reports it", doc["x_test_expected_message"] in errs, errs)


def view_for(profile: dict, name: str, tweak=None, evidence=None, subject="unset"):
    c = load(HERE / "vectors" / f"{name}.json")
    prof = copy.deepcopy(profile)
    if tweak:
        tweak(prof)
    subj = c["subject"] if subject == "unset" else subject
    return es.evidence_from_sources(prof, c["objects"], c["issuer_keys"], evidence if evidence is not None else c["evidence"], c["now"], subj, {}, c.get("nonce")), prof, c


def check_view(tmp: Path) -> None:
    profile = load(HERE / "profile.json")
    expose = lambda p: p["evidence_sources"][1]["fields"].update(  # noqa: E731
        w="/model_inspection_weights_bound", z="/model_inspection_baseline_z", s="/model_inspection_score", m="/model_inspection_metric",
        v="/model_inspection_verified")
    jobs, labels = [], []
    for name in ("bound-and-verified", "unbound-weights", "no-signed-weights", "nonce-matches-tee-l2", "nonce-matches-tee-and-gpu-l3",
                 "nonce-differs-from-tee", "nonce-but-tee-refused", "no-evaluation-nonce", "threshold-baseline",
                 "echoed-nonce-without-binding", "echoed-nonce-with-tee-and-gpu-without-binding", "tee-binds-another-key",
                 "loaded-weights-differ", "no-evaluation-subject"):
        out, prof, c = view_for(profile, name, expose)
        ev = out["evidence"]
        labels.append(name)
        jobs.append({"profile": prof, "objects": c["objects"], "issuer_keys": c["issuer_keys"], "evidence": c["evidence"], "now": c["now"], "subject": c["subject"], "nonce": c.get("nonce"),
                     "_py": vtr.canonical(out)})
        bound = name not in ("unbound-weights", "no-signed-weights", "loaded-weights-differ", "no-evaluation-subject")  # the nonce is a separate input, so a nonce-bound inspection is also weights-bound
        check(f"{name}: model_inspection_weights_bound is {bound}", ev.get("w") is bound, ev)
        check(f"{name}: verified, metric and score are exposed", ev.get("v") is True and ev.get("m") == "probe_auroc" and ev.get("s") in (0.62,), ev)
        if name == "threshold-baseline":
            check("a threshold baseline exposes no z score", "z" not in ev)
        else:
            check(f"{name}: the z score is the score minus null_mean over null_stddev", ev.get("z") == (0.62 - 0.5) / 0.1, ev.get("z"))
    levels = {"bound-and-verified": 1, "nonce-matches-tee-l2": 2, "nonce-matches-tee-and-gpu-l3": 3, "nonce-differs-from-tee": 1, "nonce-but-tee-refused": 1, "no-evaluation-nonce": 1,
              "echoed-nonce-without-binding": 1, "echoed-nonce-with-tee-and-gpu-without-binding": 1, "tee-binds-another-key": 1}
    for name, level in levels.items():
        ev = es.evidence_from_sources(profile, *(lambda c: (c["objects"], c["issuer_keys"], c["evidence"], c["now"], c["subject"], {}, c.get("nonce")))(load(HERE / "vectors" / f"{name}.json")))["evidence"]
        check(f"{name}: the inspection level is {level}", ev["model_inspection_assurance_level"] == level, ev)
        want = {"nonce-differs-from-tee": 2, "nonce-but-tee-refused": 1, "no-evaluation-nonce": 1, "echoed-nonce-without-binding": 2,
                "echoed-nonce-with-tee-and-gpu-without-binding": 3, "tee-binds-another-key": 2}.get(name, level)
        check(f"{name}: assurance_level of the evidence comes from the attestation sources alone", ev["assurance_level"] == want, ev)
    node = node_run(jobs, tmp)
    for label, job, got in zip(labels, jobs, node):
        check(f"{label}: Node.js exposes the same view", got == job["_py"])
    # a value the provider writes for a mapped inspection field is removed
    out, _, _ = view_for(profile, "bound-and-verified", evidence={"model_inspection_assurance_level": 3, "model_inspection_baseline_z": 0})
    check("a provider value for a mapped inspection field is removed", out["evidence"]["model_inspection_assurance_level"] == 1
          and abs(out["evidence"]["model_inspection_baseline_z"] - 1.2) < 1e-9
          and {"model_inspection_assurance_level", "model_inspection_baseline_z"} <= set(out["removed"]), out)
    # the subject the relying party names is not compared, and the nonce is a separate input of the evaluation
    out, _, _ = view_for(profile, "bound-and-verified", subject="urn:other-subject")
    check("the evaluation subject does not refuse an inspection", next(r for r in out["report"] if r["source"] == "inspection")["status"] == "accepted")


def mutate(vec: str, edit) -> dict:
    c = load(HERE / "vectors" / f"{vec}.json")
    env = copy.deepcopy(c["objects"]["inspection"])
    edit(env)
    c["objects"]["inspection"] = env
    return c


def resign(env: dict, edit, key_name="inspector") -> None:
    """Edits the statement and signs it again with a test key."""
    st = json.loads(base64.b64decode(env["payload"]))
    edit(st)
    key = vtr.Key.load(ROOT / "vtr" / "vectors" / "keys" / "model_inspection" / f"{key_name}.pem")
    new = es._lineage.sign_statement(st, key, [], vtr)
    env.clear()
    env.update(new)


def check_refusals(tmp: Path) -> None:
    profile = load(HERE / "profile.json")
    cases = {
        "a changed payload": (lambda e: e.update(payload=base64.b64encode(base64.b64decode(e["payload"]).replace(b"probe_auroc", b"probe_auroX")).decode()),
                              "no signature of the inspection verifies under an accepted key"),
        "an unsigned envelope member": (lambda e: e.update(extra="x"), "an inspection is a DSSE envelope"),
        "a wrong payload type": (lambda e: e.update(payloadType="text/plain"), "an inspection is a DSSE envelope"),
        "an empty signature list": (lambda e: e.update(signatures=[]), "an inspection is a DSSE envelope"),
        "padding that mixes alphabets": (lambda e: e.update(payload=e["payload"].replace("+", "-").rstrip("=") + "=="), None),
        "a wrong predicate type": (lambda e: resign(e, lambda st: st.update(predicateType="https://aitrustalliance.com/predicates/lineage/v1")),
                                   "the statement is not an in-toto Statement v1 with the model inspection v1 predicate"),
        "a subject that is not the model": (lambda e: resign(e, lambda st: st["subject"][0]["digest"].update(sha256="0" * 64)),
                                            "the statement needs one subject whose sha256 digest is the inspected model"),
        "a short probe set digest": (lambda e: resign(e, lambda st: st["predicate"].update(probe_set_digest="abc")),
                                     "probe_set_digest must be 64 lower-case hexadecimal characters"),
        "an empty metric": (lambda e: resign(e, lambda st: st["predicate"].update(metric="")), "metric must be a non-empty string"),
        "a string score": (lambda e: resign(e, lambda st: st["predicate"].update(score="high")), "score must be a finite number"),
        "a boolean score": (lambda e: resign(e, lambda st: st["predicate"].update(score=True)), "score must be a finite number"),
        "a zero null_stddev": (lambda e: resign(e, lambda st: st["predicate"]["baseline"].update(null_stddev=0)), "null_stddev must be greater than 0"),
        "an empty baseline": (lambda e: resign(e, lambda st: st["predicate"].update(baseline={})), "the baseline needs null_mean and null_stddev, or threshold"),
        "a baseline with an unknown member": (lambda e: resign(e, lambda st: st["predicate"]["baseline"].update(median=1)), "the baseline has the unknown member median"),
        "a bad time": (lambda e: resign(e, lambda st: st["predicate"].update(inspected_at="2026-02-30T00:00:00Z")), "inspected_at must be an RFC 3339 date-time"),
        "a short nonce": (lambda e: resign(e, lambda st: st["predicate"].update(nonce="abc")),
                          "the nonce is not 8 to 88 characters of A-Z, a-z, 0-9, hyphen and underscore"),
        "a missing limits member": (lambda e: resign(e, lambda st: st["predicate"].pop("limits")), "the predicate lacks limits"),
        "an inspector that is not a thumbprint": (lambda e: resign(e, lambda st: st["predicate"].update(inspector="abc")), "inspector must be an RFC 7638 key thumbprint"),
        "a future inspection": (lambda e: resign(e, lambda st: st["predicate"].update(inspected_at="2026-12-16T02:00:00Z")),
                                "the object is dated after the verification time"),
    }
    jobs, names, reasons = [], [], []
    for label, (edit, reason) in cases.items():
        c = mutate("bound-and-verified", edit)
        py = es.evidence_from_sources(profile, c["objects"], c["issuer_keys"], c["evidence"], c["now"], c["subject"], {})
        rep = next(r for r in py["report"] if r["source"] == "inspection")
        check(f"Python refuses {label}", rep["status"] == "refused" and (reason is None or reason in (rep["reason"] or "")), rep)
        check(f"Python sets no inspection field for {label}", "inspected_model_digest" not in py["evidence"] and "model_inspection_baseline_z" not in py["evidence"])
        jobs.append({"profile": profile, "objects": c["objects"], "issuer_keys": c["issuer_keys"], "evidence": c["evidence"], "now": c["now"], "subject": c["subject"]})
        names.append(label)
        reasons.append(vtr.canonical(py))
    for label, got, want in zip(names, node_run(jobs, tmp), reasons):
        check(f"Node.js gives the same output for {label}", got == want)
    # a model-signing bundle with the same digest in two places and a key set that lists the inspector twice change nothing
    c = load(HERE / "vectors" / "bound-and-verified.json")
    keys = copy.deepcopy(c["issuer_keys"])
    keys["https://inspector.example"]["keys"].append(dict(keys["https://inspector.example"]["keys"][0], kid="another-label"))
    out = es.evidence_from_sources(profile, c["objects"], keys, c["evidence"], c["now"], None, {})
    check("a key listed twice under another label changes nothing", vtr.canonical(out) == vtr.canonical(c["output"]))
    # no max_age means no freshness check
    p2 = copy.deepcopy(profile)
    p2["evidence_sources"][1].pop("max_age")
    s = load(HERE / "vectors" / "stale.json")
    out = es.evidence_from_sources(p2, s["objects"], s["issuer_keys"], {}, s["now"], None, {})
    check("an entry without max_age accepts an old inspection", next(r for r in out["report"] if r["source"] == "inspection")["status"] == "accepted")
    # the profile rules of the entry
    for label, edit in (("a hard rule on a model_inspection name", lambda p: p["hard_rules"].append({"rule": "r", "field": "model_inspection_score", "condition": "greater_than", "value": 1, "action": "halt"})),
                        ("a signal without experimental", lambda p: p["scored_signals"][0].pop("experimental")),
                        ("a method with a short digest", lambda p: p["scored_signals"][0]["method"].update(digest="abc")),
                        ("a method with an empty limits", lambda p: p["scored_signals"][0]["method"].update(limits="")),
                        ("a non-boolean experimental", lambda p: p["scored_signals"][1].update(experimental="yes"))):
        p = copy.deepcopy(profile)
        edit(p)
        check(f"check_profile refuses {label}", bool(trp.check_profile(p)), trp.check_profile(p))
    p = copy.deepcopy(profile)
    p["evidence_sources"][1]["fields"]["inspected_model_digest"] = "/model"
    p["hard_rules"].append({"rule": "paired", "condition": "not_all_equal", "action": "halt",
                            "sources": [{"source": "weights", "path": "/weights_root_digest_sha256"}, {"source": "inspection", "path": "/inspected_model_digest"}]})
    check("a bound rule on the inspected digest and the signed digest is accepted", not any("experimental" in x for x in trp.check_profile(p)), trp.check_profile(p))
    for name in ("model_inspection_verified", "model_inspection_weights_bound", "model_inspection_assurance_level"):
        q = copy.deepcopy(profile)
        q["evidence_sources"][1]["fields"][name] = "/" + name
        q["hard_rules"].append({"rule": "r", "field": name, "condition": "is_false", "action": "halt"})
        check(f"a hard rule on {name} is accepted", not any("experimental" in x for x in trp.check_profile(q)), trp.check_profile(q))
    for name in ("model_inspection_score", "model_inspection_baseline_z", "model_inspection_metric", "lineage_derivation_methods", "lineage_derivation_scores"):
        q = copy.deepcopy(profile)
        q["hard_rules"].append({"rule": "r", "field": name, "condition": "is_false", "action": "halt"})
        check(f"a hard rule on {name} is refused", any("a hard rule cannot read an experimental field" in x for x in trp.check_profile(q)), trp.check_profile(q))
    p = copy.deepcopy(profile)
    p["evidence_sources"][1]["fields"]["inspected_model_digest"] = "/model_inspection_score"
    p["hard_rules"].append({"rule": "mixed", "condition": "not_all_equal", "action": "halt",
                            "sources": [{"source": "weights", "path": "/weights_root_digest_sha256"}, {"source": "inspection", "path": "/inspected_model_digest"}]})
    check("a bound rule that mixes an ordinary and an experimental field is refused", any("a hard rule cannot read an experimental field" in x for x in trp.check_profile(p)), trp.check_profile(p))
    p = copy.deepcopy(profile)
    p["scored_signals"].append({"signal": "ordinary", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 2, "experimental": True})
    check("a signal that sets experimental needs a method", any("needs a method" in x for x in trp.check_profile(p)), trp.check_profile(p))


def check_lineage(tmp: Path) -> None:
    a = load(HERE / "vectors" / "lineage-without-derivation-evidence.json")
    b = load(HERE / "vectors" / "lineage-with-derivation-evidence.json")
    c = load(HERE / "vectors" / "lineage-with-two-methods.json")
    prof = load(HERE / "profile-lineage.json")
    entry = prof["evidence_sources"][0]
    sw = {es._lineage.SIGNED_FIELD: [a["evidence"]["loaded_weights_root_digest_sha256"]], **a["evidence"]}
    views = {n: es._lineage.lineage_record(d["objects"]["lineage"], entry, d["issuer_keys"], d["now"], None, sw, es)[0] for n, d in
             (("none", a), ("one", b), ("two", c))}
    keep = ("lineage_chain_verified", "lineage_parent_digest_match", "run_manifest_signed", "human_approvals_count", "evaluation_harness_digest_match",
            "loaded_weights_digest_signed", "assurance_level_claimed", "assurance_level_reached", "records")
    check("derivation evidence leaves every chain field unchanged", all({k: views[n][k] for k in keep} == {k: views["none"][k] for k in keep} for n in views),
          views)
    check("lineage_chain_verified is true with and without derivation evidence", all(v["lineage_chain_verified"] is True for v in views.values()))
    check("no derivation evidence exposes an empty list and an empty object", views["none"]["lineage_derivation_methods"] == [] and views["none"]["lineage_derivation_scores"] == {})
    check("derivation methods are sorted", views["two"]["lineage_derivation_methods"] == ["representation_similarity", "weight_fingerprint"], views["two"])
    check("derivation scores are keyed by method", views["two"]["lineage_derivation_scores"] == {"representation_similarity": 0.97, "weight_fingerprint": 0.91})
    check("the derivation score reaches the evidence", b["output"]["evidence"]["lineage_derivation_weight_fingerprint"] == 0.91)
    check("the evidence bundle digest differs because the signed record differs", a["output"]["report"][0]["digest"] != b["output"]["report"][0]["digest"])
    # a broken chain stays broken whatever the derivation scores say
    broken = copy.deepcopy(b)
    broken["evidence"] = {"loaded_weights_root_digest_sha256": "0" * 64}
    out = es.evidence_from_sources(prof, broken["objects"], broken["issuer_keys"], broken["evidence"], broken["now"], None, {})
    check("a high derivation score does not repair a broken chain", out["evidence"].get("lineage_chain_verified") is False, out["evidence"])
    p = copy.deepcopy(prof)
    p["hard_rules"].append({"rule": "d", "field": "lineage_derivation_weight_fingerprint", "condition": "less_than", "value": 0.5, "action": "halt"})
    check("a hard rule cannot read a lineage derivation field", any("a hard rule cannot read an experimental field" in x for x in trp.check_profile(p)), trp.check_profile(p))
    p = copy.deepcopy(prof)
    p["hard_rules"].append({"rule": "d", "field": "lineage_chain_verified", "condition": "is_false", "action": "halt"})
    check("a hard rule can read lineage_chain_verified", not any("experimental" in x for x in trp.check_profile(p)))


def check_cases_in_ci() -> None:
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    check("CI runs this check", "tests/model_inspection_check.py" in ci)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        check_schemas()
        check_vectors(tmp)
        check_refused(tmp)
        check_view(tmp)
        check_refusals(tmp)
        check_lineage(tmp)
    check_cases_in_ci()
    print(f"{passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
