#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the lineage evidence source and the successor-gate pack (Section 17.2 of the specification).

Every vector in tests/lineage/vectors runs through evidence_sources.py and evidence_sources.js, which must return the
stored output byte for byte, then through both reference evaluators, which must agree. The signed records and the run
manifests must validate against schema/lineage-predicate.schema.json and schema/run-manifest.schema.json. The trp lineage
commands must sign and verify with the test keys and refuse a broken chain. The pack must be a draft and carry the fixed
names of the shared vocabulary.

    pip install cryptography jsonschema && python tests/lineage_check.py
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests" / "lineage"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources as es  # noqa: E402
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
const trp = require(path.join(root, "tools/evaluate.js"));
const here = path.join(root, "tests/lineage");
const out = {};
for (const f of fs.readdirSync(path.join(here, "vectors")).sort()) {
  const c = trp.loadJson(path.join(here, "vectors", f));
  const r = es.evidenceFromSources(trp.loadJson(path.join(here, c.profile)), c.objects, c.issuer_keys, c.evidence, c.now, null, {});
  out[f.replace(/\.json$/, "")] = v.canonical(r);
}
console.log(JSON.stringify(out));
"""

NAMES = ["lineage_chain_verified", "lineage_parent_digest_match", "run_manifest_signed", "human_approvals_count",
         "evaluation_harness_digest_match", "capability_ai_rnd_score", "capability_replication_score", "capability_cyber_score"]


def check_pack() -> None:
    pack = load(ROOT / "packs" / "successor-gate.trp.json")
    check("the pack is a draft", pack["x_pack"]["status"] == "draft" and pack["author"]["role"] == "Draft starter pack")
    check("the pack id is the fixed one", pack["x_pack"]["id"] == "urn:trp:pack:aitrustalliance:successor-gate")
    names = {s["signal"] for s in pack["scored_signals"]} | {r["rule"] for r in pack["hard_rules"]}
    check("the pack carries every fixed name", set(NAMES) <= names, sorted(set(NAMES) - names))
    check("the draft note is present", "Draft starter pack. It is not legal advice and it certifies nothing." in pack["notes"])
    rules = {r["rule"]: r for r in pack["hard_rules"]}
    check("a broken chain halts", rules["lineage_chain_verified"]["action"] == "halt" and rules["lineage_parent_digest_match"]["action"] == "halt")
    check("fewer approvals hold for review", rules["human_approvals_count"]["action"] == "require_review"
          and rules["human_approvals_count"]["condition"] == "less_than")
    check("a harness mismatch halts", rules["evaluation_harness_digest_match"]["action"] == "halt")
    check("a missing capability score reads as critical", all(s.get("on_missing") == "critical" for s in pack["scored_signals"]))


def check_schemas() -> None:
    try:
        import jsonschema
    except ImportError:
        print("skip  schema validation needs jsonschema")
        return
    pred = load(ROOT / "schema" / "lineage-predicate.schema.json")
    man = load(ROOT / "schema" / "run-manifest.schema.json")
    jsonschema.Draft202012Validator.check_schema(pred)
    jsonschema.Draft202012Validator.check_schema(man)
    good = load(HERE / "vectors" / "chain-of-three-self-modification.json")
    bundle = next(iter(good["objects"].values()))
    for env in bundle["records"]:
        st = json.loads(base64.b64decode(env["payload"]))
        errs = list(jsonschema.Draft202012Validator(pred).iter_errors(st["predicate"]))
        check("a signed predicate validates against its schema", not errs, errs[:1])
    for m in bundle["run_manifests"]:
        errs = list(jsonschema.Draft202012Validator(man).iter_errors(m))
        check("a run manifest validates against its schema", not errs, errs[:1])
    bad = json.loads(base64.b64decode(bundle["records"][0]["payload"]))["predicate"]
    bad["run_kind"] = "retraining"
    check("the predicate schema refuses an unknown run kind", bool(list(jsonschema.Draft202012Validator(pred).iter_errors(bad))))
    profile = load(HERE / "profile.json")
    tschema = load(ROOT / "schema" / "trp.schema.json")
    errs = list(jsonschema.Draft202012Validator(tschema).iter_errors(profile))
    check("the test profile validates against the profile schema", not errs, errs[:1])
    broken = json.loads(json.dumps(profile))
    del broken["evidence_sources"][0]["lineage"]["harness_digests"]
    check("the profile schema requires harness_digests", bool(list(jsonschema.Draft202012Validator(tschema).iter_errors(broken))))


def check_vectors() -> None:
    cases = sorted((HERE / "vectors").glob("*.json"))
    check("at least 12 vectors", len(cases) >= 12, len(cases))
    for need in ("good-chain", "broken-chain", "missing-approval", "unknown-signer", "harness-mismatch", "chain-of-three-self-modification"):
        check(f"vector {need} exists", (HERE / "vectors" / f"{need}.json").exists())
    node = subprocess.run(["node", "-e", NODE, str(ROOT)], capture_output=True, text=True)
    check("the Node.js runner ran", node.returncode == 0, node.stderr)
    js = json.loads(node.stdout) if node.returncode == 0 else {}
    profile = load(HERE / "profile.json")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for p in cases:
            name, c = p.stem, load(p)
            out = es.evidence_from_sources(profile, c["objects"], c["issuer_keys"], c["evidence"], c["now"], None, {})
            stored = vtr.canonical(c["output"])
            check(f"{name}: Python returns the stored output", vtr.canonical(out) == stored)
            check(f"{name}: Node.js returns the stored output", js.get(name) == stored)
            check(f"{name}: the source status is {c['expect']['status']}", out["report"][0]["status"] == c["expect"]["status"])
            band = vtr.determination(profile, out["evidence"])["standing"]["band"]
            check(f"{name}: the band is {c['expect']['standing']}", band == c["expect"]["standing"], band)
            if out["report"][0]["status"] != "accepted":
                check(f"{name}: a refused source sets no field", not out["report"][0]["fields"] and "lineage_chain_verified" not in out["evidence"])
            (tmp / "ev.json").write_text(json.dumps(out["evidence"]))
            runs = [subprocess.run(cmd + [str(HERE / "profile.json"), str(tmp / "ev.json")], capture_output=True, text=True)
                    for cmd in ([sys.executable, str(ROOT / "tools/evaluate.py")], ["node", str(ROOT / "tools/evaluate.js")])]
            o = [json.loads(r.stdout) if r.returncode == 0 else r.stderr for r in runs]
            check(f"{name}: both evaluators agree", isinstance(o[0], dict) and isinstance(o[1], dict) and o[0].get("result_hash") == o[1].get("result_hash"), o)
            (tmp / "k.json").write_text(json.dumps(c["issuer_keys"]))
            (tmp / "base.json").write_text(json.dumps(c["evidence"]))
            sources = []
            for label, obj in c["objects"].items():
                (tmp / f"{label}.json").write_text(json.dumps(obj))
                sources += ["--source", f"{label}={tmp / f'{label}.json'}"]
            cli = subprocess.run([sys.executable, str(ROOT / "tools/trp_cli.py"), "import-evidence", str(HERE / "profile.json"), "--keys",
                                  str(tmp / "k.json"), "--now", str(c["now"]), "--evidence", str(tmp / "base.json"), *sources], capture_output=True, text=True)
            check(f"{name}: trp import-evidence prints the stored evidence", cli.returncode == 0
                  and vtr.canonical(json.loads(cli.stdout)) == vtr.canonical(c["output"]["evidence"]), cli.stderr)


def check_distinct_approvers() -> None:
    """An approver counts once by key thumbprint, whatever label or how many copies of the key the key set carries."""
    c = load(HERE / "vectors" / "good-chain.json")
    profile = load(HERE / "profile.json")
    keys = json.loads(json.dumps(c["issuer_keys"]))
    ops = keys["https://operator.example"]["keys"]
    ops.extend(dict(k, kid="another-label") for k in list(ops))
    out = es.evidence_from_sources(profile, c["objects"], keys, c["evidence"], c["now"], None, {})
    check("a key listed twice under another label counts as one approver", out["evidence"]["human_approvals_count"] == 2, out["evidence"])
    profile["evidence_sources"][0]["lineage"]["approvers"] = profile["evidence_sources"][0]["lineage"]["approvers"][:1]
    out = es.evidence_from_sources(profile, c["objects"], keys, c["evidence"], c["now"], None, {})
    check("one listed approver gives one approval whatever the copies", out["evidence"]["human_approvals_count"] == 1, out["evidence"])


NODE_SUBJECT = r"""
const path = require("path");
const root = process.argv[1];
const es = require(path.join(root, "vtr/tools/evidence_sources.js"));
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const c = JSON.parse(process.argv[2]);
console.log(JSON.stringify(c.subjects.map((s) => JSON.parse(v.canonical(es.evidenceFromSources(c.profile, c.objects, c.issuer_keys, c.evidence, c.now, s, {}))))));
"""


def check_subject() -> None:
    """A model-signing source that the evaluation refuses for another subject never counts as a signed weights digest (re-review finding 1.5)."""
    c = load(HERE / "vectors" / "good-chain.json")
    profile = load(HERE / "profile.json")
    subjects = [None, "test-model", "urn:other"]
    py = [es.evidence_from_sources(profile, c["objects"], c["issuer_keys"], c["evidence"], c["now"], s, {}) for s in subjects]
    arg = json.dumps({"subjects": subjects, "profile": profile, "objects": c["objects"], "issuer_keys": c["issuer_keys"], "evidence": c["evidence"], "now": c["now"]})
    node = subprocess.run(["node", "-e", NODE_SUBJECT, str(ROOT), arg], capture_output=True, text=True)
    js = json.loads(node.stdout) if node.returncode == 0 else [None] * 3
    check("the Node.js subject runner ran", node.returncode == 0, node.stderr)
    for lang, outs in (("Python", py), ("Node.js", js)):
        by = {s: o for s, o in zip(subjects, outs)}
        check(f"{lang}: no subject and the model subject leave the lineage chain verified",
              by[None]["evidence"].get("lineage_chain_verified") is True and by["test-model"]["evidence"].get("lineage_chain_verified") is True,
              [by[None]["evidence"].get("lineage_chain_verified"), by["test-model"]["evidence"].get("lineage_chain_verified")])
        other = by["urn:other"]
        weights = [r for r in other["report"] if r["type"] == "model-signing"]
        check(f"{lang}: a weights source refused for another subject is refused with that reason", bool(weights)
              and all(r["status"] == "refused" and "another subject" in r["reason"] for r in weights), weights)
        check(f"{lang}: a weights source refused for another subject leaves lineage_chain_verified false", other["evidence"].get("lineage_chain_verified") is False,
              other["evidence"].get("lineage_chain_verified"))
    check("both languages return the same result for each subject", all(vtr.canonical(a) == vtr.canonical(b) for a, b in zip(py, js)))


def check_profile_rules() -> None:
    import evaluate as trp
    profile = load(HERE / "profile.json")
    check("the test profile is valid", trp.check_profile(profile) == [], trp.check_profile(profile))
    cases = {"missing lineage member": lambda p: p["evidence_sources"][0].pop("lineage"),
             "short root digest": lambda p: p["evidence_sources"][0]["lineage"].update(root_digest="abc"),
             "empty harness list": lambda p: p["evidence_sources"][0]["lineage"].update(harness_digests=[]),
             "lineage on another type": lambda p: p["evidence_sources"][0].update(type="in-toto-svr")}
    for label, edit in cases.items():
        p = json.loads(json.dumps(profile))
        edit(p)
        py = trp.check_profile(p)
        check(f"the Python evaluator refuses a profile with {label}", bool(py), py)
        (Path(tempfile.gettempdir()) / "lineage-bad.json").write_text(json.dumps(p))
        js = subprocess.run(["node", str(ROOT / "tools/evaluate.js"), str(Path(tempfile.gettempdir()) / "lineage-bad.json"), str(HERE / "profile.json")],
                            capture_output=True, text=True)
        check(f"the Node.js evaluator refuses a profile with {label}", js.returncode != 0, js.stdout[:200])


def cli(*a):
    return subprocess.run([sys.executable, str(ROOT / "tools/trp_cli.py"), "lineage", *a], capture_output=True, text=True)


def check_cli() -> None:
    keys = ROOT / "vtr" / "vectors" / "keys" / "lineage"
    profile = load(HERE / "profile.json")
    root = profile["evidence_sources"][0]["lineage"]["root_digest"]
    kid = {n: load(keys / f"{n}.jwk.json")["kid"] for n in ("operator", "alice", "bob")}
    good = load(HERE / "vectors" / "good-chain.json")
    loaded = good["evidence"]["loaded_weights_root_digest_sha256"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        jwks = tmp / "jwks.json"
        jwks.write_text(json.dumps(good["issuer_keys"]["https://operator.example"]))
        recs, mans = [], []
        for i, (rec, man) in enumerate(zip(next(iter(good["objects"].values()))["records"], next(iter(good["objects"].values()))["run_manifests"])):
            mans.append(str(tmp / f"m{i}.json"))
            Path(mans[-1]).write_text(json.dumps(man))
        # sign two records with the CLI from the stored parent and child digests
        st = [json.loads(base64.b64decode(r["payload"]))["predicate"] for r in next(iter(good["objects"].values()))["records"]]
        for i, p in enumerate(st):
            out = tmp / f"r{i}.json"
            r = cli("sign", "--key", str(keys / "operator.pem"), "--approver", str(keys / "alice.pem"), "--approver", str(keys / "bob.pem"),
                    "--parent", p["parent"], "--child", p["child"], "--run-manifest", mans[i], "--run-kind", p["run_kind"],
                    "--started-at", p["started_at"], "--finished-at", p["finished_at"], "--out", str(out))
            check(f"trp lineage sign writes record {i}", r.returncode == 0, r.stderr)
            recs.append(str(out))
        common = ["--signed-weights", loaded, "--jwks", str(jwks), "--approver", kid["alice"], "--approver", kid["bob"], "--issuer-key", kid["operator"],
                  "--harness", good["objects"]["lineage"]["run_manifests"][0]["evaluation_harness_digest"]]
        mm = [x for m in mans for x in ("--run-manifest", m)]
        unsigned = cli("verify", *recs, "--root", root, "--loaded", loaded, *mm, *common[2:], "--min-approvals", "2", "--json")
        check("trp lineage verify does not pass a loaded digest that no signature covers", unsigned.returncode == 1
              and json.loads(unsigned.stdout)["lineage_chain_verified"] is False and "lineage_chain_reason" in json.loads(unsigned.stdout), unsigned.stdout + unsigned.stderr)
        r = cli("verify", *recs, "--root", root, "--loaded", loaded, *mm, *common, "--min-approvals", "2", "--json")
        check("trp lineage verify passes a good chain", r.returncode == 0 and json.loads(r.stdout)["passes"] is True, r.stdout + r.stderr)
        r = cli("verify", recs[1], "--root", root, "--loaded", loaded, *mm, *common)
        check("trp lineage verify fails a chain with a missing record", r.returncode == 1, r.stdout + r.stderr)
        r = cli("verify", *recs, "--root", root, "--loaded", loaded, *mm, *common, "--min-approvals", "3")
        check("trp lineage verify fails on too few approvals", r.returncode == 1, r.stdout + r.stderr)
        r = cli("verify", *recs, "--root", root, "--loaded", loaded, *mm, "--jwks", str(jwks), "--approver", kid["alice"], "--approver", kid["bob"],
                "--issuer-key", kid["alice"])
        check("trp lineage verify refuses a record that no issuer key signed", r.returncode == 2, r.stdout + r.stderr)
        r = cli("keygen", "--out", str(tmp / "newkey"))
        check("trp lineage keygen writes a test key", r.returncode == 0 and (tmp / "newkey.pem").exists(), r.stderr)


def main() -> int:
    check_pack()
    check_schemas()
    check_vectors()
    check_profile_rules()
    check_distinct_approvers()
    check_subject()
    check_cli()
    print(f"{passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
