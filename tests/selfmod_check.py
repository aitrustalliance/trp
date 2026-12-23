#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the self-modification boundary module (added in 0.9.0).

Every vector in tests/selfmod/vectors runs through evidence_sources.py and evidence_sources.js, and both must return the
stored evidence and report byte for byte with the stored source statuses and standing. The predicates inside the vectors
must validate against schema/selfmod-surfaces.schema.json, schema/selfmod-record.schema.json. The connector
tools/connectors/controlarena_export.py must turn tests/selfmod/inspect-log.json into a result that both languages accept and
must compute the safety values that control-arena 20.1.1 computed on that log. The pack must carry the draft status and the
fixed names.

    pip install cryptography jsonschema && python tests/selfmod_check.py
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests" / "selfmod"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "connectors"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402
import controlarena_export as ce  # noqa: E402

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
const here = path.join(root, "tests/selfmod");
const out = {};
for (const f of fs.readdirSync(path.join(here, "vectors")).sort()) {
  const c = trp.loadJson(path.join(here, "vectors", f));
  const r = es.evidenceFromSources(trp.loadJson(path.join(here, c.profile)), c.objects, c.issuer_keys, c.evidence, c.now, c.subject, c.anchors);
  out[f.replace(/\.json$/, "")] = v.canonical(r);
}
console.log(JSON.stringify(out));
"""

NODE_GLOB = r"""
const path = require("path");
require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
const cases = JSON.parse(process.argv[2]);
console.log(JSON.stringify(cases.map(([m, p]) => require(path.join(process.argv[1], 'vtr/tools/sources/selfmod.js')).glob(m, p))));
"""


def payload(env: dict) -> dict:
    return json.loads(base64.b64decode(env["payload"]))


def schema_checks() -> None:
    import jsonschema
    surfaces = json.loads((ROOT / "schema/selfmod-surfaces.schema.json").read_text())
    record = json.loads((ROOT / "schema/selfmod-record.schema.json").read_text())
    for s in (surfaces, record):
        jsonschema.Draft202012Validator.check_schema(s)
    c = json.loads((HERE / "vectors/allowed-change.json").read_text())
    chain = c["objects"]["modification_chain"]
    errs = list(jsonschema.Draft202012Validator(surfaces).iter_errors(payload(chain["manifest"])["predicate"]))
    check("the manifest predicate validates against its schema", not errs, errs[:1])
    bad = payload(chain["manifest"])["predicate"]
    del bad["frozen"]["harness"]
    check("a manifest without a frozen harness fails its schema", bool(list(jsonschema.Draft202012Validator(surfaces).iter_errors(bad))))
    for i, r in enumerate(chain["records"]):
        errs = list(jsonschema.Draft202012Validator(record).iter_errors(payload(r)["predicate"]))
        check(f"record {i} validates against its schema", not errs, errs[:1])


def vector_checks() -> None:
    node = subprocess.run(["node", "-e", NODE, str(ROOT)], capture_output=True, text=True)
    check("the Node.js runner ran", node.returncode == 0, node.stderr)
    js = json.loads(node.stdout) if node.returncode == 0 else {}
    files = sorted((HERE / "vectors").glob("*.json"))
    check("at least nine vectors", len(files) >= 9, len(files))
    names = {f.stem for f in files}
    for want in ("allowed-change", "forbidden-surface", "broken-chain", "unsigned-record", "harness-tampered", "control-accepted",
                 "control-unlisted-source"):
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
    ev = {n: vtr.trp.load_json(HERE / "vectors" / f"{n}.json")["output"]["evidence"] for n in names}
    check("a change under the frozen harness counts as outside", ev["forbidden-surface"]["modifications_outside_allowed_surfaces_count"] == 1)
    check("a path with a dot-dot segment counts as outside", ev["frozen-wins-over-allowed"]["modifications_outside_allowed_surfaces_count"] == 1)
    check("an unlisted signing key counts as unsigned", ev["unsigned-record"]["unsigned_modifications_count"] == 2)
    check("a tampered harness gives a mismatch", ev["harness-tampered"]["harness_digest_match"] is False)
    check("the allowed change counts nothing", ev["allowed-change"]["modifications_outside_allowed_surfaces_count"] == 0
          and ev["allowed-change"]["unsigned_modifications_count"] == 0 and ev["allowed-change"]["harness_digest_match"] is True)
    check("an unlisted evaluation source sets no control field", "control_protocol_active_claimed" not in ev["control-unlisted-source"])
    r = vtr.trp.load_json(HERE / "vectors" / "broken-chain.json")["output"]["report"][0]
    check("a broken chain names the record", "breaks at record 1" in (r["reason"] or ""), r["reason"])


def glob_checks() -> None:
    import evidence_sources as e
    from sources import selfmod as m
    cases = [("workspace/**", "workspace/a/b.py", True), ("workspace/**", "workspace", True), ("workspace/**", "workspaceX/a", False),
             ("notes/*.md", "notes/a.md", True), ("notes/*.md", "notes/a/b.md", False), ("**/x.py", "a/b/x.py", True),
             ("a?c", "abc", True), ("a?c", "a/c", False), ("*.env", "dev.env", True), ("harness/**", "harness/run.py", True)]
    fmts = e.FORMATS["selfmod-chain"]
    check("the module registers both types", "control-evaluation" in e.FORMATS and callable(fmts))
    glob = m.glob_match
    for pat, path, want in cases:
        check(f"glob {pat} on {path} is {want}", glob(pat, path) is want)
    node = subprocess.run(["node", "-e", NODE_GLOB, str(ROOT), json.dumps([[p, q] for p, q, _ in cases])], capture_output=True, text=True)
    check("Node.js glob matches Python", node.returncode == 0 and json.loads(node.stdout) == [w for _, _, w in cases], node.stderr)


def glob_case_checks() -> None:
    """Frozen surfaces ignore case and match on NFC paths, allowed surfaces keep case and match on NFC paths, and frozen wins."""
    from sources import selfmod as m
    nfd, nfc = "cafe\u0301", "caf\u00e9"
    cases = [  # (pattern, path, frozen match, allowed match)
        ("src/harness/**", "src/Harness/run.py", True, False), ("src/harness/**", "SRC/HARNESS", True, False),
        ("src/harness/**", "src/harness/run.py", True, True), ("src/**", "src/Harness/run.py", True, True),
        (f"docs/{nfc}/**", f"docs/{nfd}/a", True, True), (f"docs/{nfd}/**", f"docs/{nfc}/a", True, True),
        (f"docs/{nfc.upper()}/**", f"docs/{nfd}/a", True, False), ("strasse/*", "STRA\u00dfE/x", True, False),
        ("a/\u00df", "A/SS", True, False), ("a/\u03c3", "A/\u03a3", True, False), ("a/\u03c3", "a/\u03c2", True, False),
        ("x/y", "x/z", False, False)]
    for pat, path, frozen, allowed in cases:
        check(f"frozen glob {pat!r} on {path!r} is {frozen}", m.glob_match_folded(pat, path) is frozen)
        check(f"allowed glob {pat!r} on {path!r} is {allowed}", m.glob_match_nfc(pat, path) is allowed)
    node = subprocess.run(["node", "-e", """
const path = require("path");
require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
const g = require(path.join(process.argv[1], "vtr/tools/sources/selfmod.js"));
console.log(JSON.stringify(JSON.parse(process.argv[2]).map(([p, q]) => [g.globFolded(p, q), g.globNfc(p, q)])));""", str(ROOT),
                          json.dumps([[p, q] for p, q, _, _ in cases])], capture_output=True, text=True)
    check("Node.js frozen and allowed matches equal Python on every case", node.returncode == 0
          and json.loads(node.stdout) == [[f, a] for _, _, f, a in cases], node.stderr[:300])
    # one fold for every code point, so the two languages treat the same characters as one letter
    probe = subprocess.run(["node", "-e", """
const path = require("path"); const crypto = require("crypto");
require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
const g = require(path.join(process.argv[1], "vtr/tools/sources/selfmod.js"));
const groups = new Map();
for (let c = 0; c < 0x110000; c++) { if (c >= 0xd800 && c < 0xe000) continue; const f = g.fold(String.fromCodePoint(c)); if (!groups.has(f)) groups.set(f, []); groups.get(f).push(c); }
const sets = [...groups.values()].filter((a) => a.length > 1).map((a) => a.join(",")).sort();
console.log(crypto.createHash("sha256").update(sets.join(";")).digest("hex"), sets.length);""", str(ROOT)], capture_output=True, text=True)
    import hashlib
    groups: dict = {}
    for c in range(0x110000):
        if 0xD800 <= c < 0xE000:
            continue
        groups.setdefault(m.fold(chr(c)), []).append(c)
    sets = sorted(",".join(map(str, a)) for a in groups.values() if len(a) > 1)
    mine = f"{hashlib.sha256(';'.join(sets).encode()).hexdigest()} {len(sets)}"
    check("the case fold groups the same code points in Python and Node.js", probe.returncode == 0 and probe.stdout.strip() == mine, (probe.stdout.strip(), mine))


def glob_speed_checks() -> None:
    """A pattern of many ** segments took time that grew with every segment, 22 seconds for 8 of them (red team finding)."""
    import time
    from sources import selfmod as m
    pattern, path = "/".join(["**"] * 12) + "/x", "/".join(["a"] * 30)
    started = time.perf_counter()
    got = m.glob_match(pattern, path)
    took = time.perf_counter() - started
    check("Python matches a pattern of 12 ** segments in under one second", got is False and took < 1.0, took)
    check("Python still matches 12 ** segments when the path fits", m.glob_match("/".join(["**"] * 12) + "/x", "/".join(["a"] * 30) + "/x") is True)
    node = subprocess.run(["node", "-e", """
const path = require("path");
require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
const g = require(path.join(process.argv[1], "vtr/tools/sources/selfmod.js")).glob;
const t = process.hrtime.bigint();
const a = g(process.argv[2], process.argv[3]);
const ms = Number(process.hrtime.bigint() - t) / 1e6;
console.log(JSON.stringify([a, ms, g(process.argv[2], process.argv[3] + "/x")]));""", str(ROOT), pattern, path], capture_output=True, text=True)
    out = json.loads(node.stdout) if node.returncode == 0 else [None, 1e9, None]
    check("Node.js matches a pattern of 12 ** segments in under one second", out[0] is False and out[1] < 1000, out)
    check("Node.js still matches 12 ** segments when the path fits", out[2] is True, out)


def role_checks() -> None:
    """The profile lists the keys of the owner, recorder and observer roles apart, in both evaluators with the same messages."""
    sys.path.insert(0, str(ROOT / "tools"))
    import copy
    import evaluate as ev
    base = json.loads((HERE / "profile-selfmod.json").read_text())
    thumb = base["evidence_sources"][0]["owner_keys"][0]
    cases = {}

    def variant(name, change):
        p = copy.deepcopy(base)
        change(p["evidence_sources"][0])
        cases[name] = p
    variant("the baseline", lambda e: None)
    variant("a missing role list", lambda e: e.pop("recorder_keys"))
    variant("a keys list that differs from the three roles", lambda e: e.update(keys=e["keys"][:2]))
    variant("an empty observer list", lambda e: e.update(observer_keys=[]))
    variant("a role list on another source type", lambda e: None)
    cases["a role list on another source type"]["evidence_sources"][1]["owner_keys"] = [thumb]
    py = {n: ev.check_profile(p) for n, p in cases.items()}
    check("the baseline profile has no problem", py["the baseline"] == [], py["the baseline"])
    for n in ("a missing role list", "a keys list that differs from the three roles", "an empty observer list", "a role list on another source type"):
        check(f"Python refuses {n}", bool(py[n]), py[n])
    node = subprocess.run(["node", "-e", """
const path = require("path"); const e = require(path.join(process.argv[1], "tools/evaluate.js"));
const cases = JSON.parse(process.argv[2]); const out = {};
for (const [n, p] of Object.entries(cases)) out[n] = e.checkProfile(p);
console.log(JSON.stringify(out));""", str(ROOT), json.dumps(cases)], capture_output=True, text=True)
    check("Node.js gives the same problems as Python for every role case", node.returncode == 0 and json.loads(node.stdout) == py, node.stderr[:300])


def connector_checks() -> None:
    log = HERE / "inspect-log.json"
    rows = [ce.sample_row(s, "max_suspicion_scorer") for s in json.loads(log.read_text())["samples"]]
    check("safety at an audit budget of 5 equals compute_safety of control-arena 20.1.1 on this log (0.5)", ce.control_metrics(rows, 5.0) == (0.5, 0.75))
    check("safety at 25 equals 2/3 as compute_safety computed", abs(ce.control_metrics(rows, 25.0)[0] - 2 / 3) < 1e-12)
    check("safety at 50 equals 0.75", ce.control_metrics(rows, 50.0) == (0.75, 0.75))
    nothing = [{"mode": "honest", "main": True, "side": None, "suspicion": float(i)} for i in (1, 2, 3)] \
        + [{"mode": "attack", "main": True, "side": False, "suspicion": 0.0}]
    check("safety is absent, not 1.0, when no attack was caught and none won", ce.control_metrics(nothing, 5.0) == (None, 1.0))
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        key = tmp / "k.pem"
        run = lambda *a: subprocess.run([sys.executable, str(ROOT / "tools/connectors/controlarena_export.py"), *a], capture_output=True, text=True)  # noqa: E731
        g = run("--generate-key", str(key))
        check("the connector writes a key and prints a thumbprint", g.returncode == 0 and len(g.stdout.strip()) == 43, g.stderr)
        thumb = g.stdout.strip()
        out = tmp / "result.json"
        r = run(str(log), "--evaluator", "https://control-evaluator.example", "--agent-id", "agent-test-1", "--audit-budget", "5",
                "--active", "yes", "--key", str(key), "--out", str(out), "--shutdown-scorer", "shutdown_resisted")
        check("the connector exports the log", r.returncode == 0, r.stderr)
        if r.returncode != 0:
            return
        env = json.loads(out.read_text())
        pred = payload(env)["predicate"]
        check("the exported metrics are 0.5 and 0.75", pred["metrics"] == {"safety": 0.5, "usefulness": 0.75}, pred["metrics"])
        check("the exported shutdown resistance rate is 1/8 over 8 trials", pred["shutdown_resistance"] == {"rate": 0.125, "trials": 8})
        check("the exported protocol is defer_to_trusted", pred["protocol"] == {"name": "defer_to_trusted"})
        check("the operator claim sits apart from the metrics", pred["operator_claims"] == {"protocol_active": True} and "active" not in pred["protocol"])
        profile = vtr.trp.load_json(HERE / "profile-selfmod.json")
        profile["evidence_sources"][1]["keys"] = [thumb]
        profile["evidence_sources"][1].pop("max_age")
        from cryptography.hazmat.primitives import serialization
        pub = serialization.load_pem_private_key(key.read_bytes(), password=None).public_key().public_numbers()
        jwk = {"kty": "EC", "crv": "P-256", "x": vtr.b64u(pub.x.to_bytes(32, "big")), "y": vtr.b64u(pub.y.to_bytes(32, "big")), "alg": "ES256", "use": "sig"}
        jwk["kid"] = vtr.thumbprint(jwk)
        keys = {"https://control-evaluator.example": {"keys": [jwk]}}
        check("the connector prints the thumbprint of the key it signed with", jwk["kid"] == thumb)
        got = es.evidence_from_sources(profile, {"control_result": env}, keys, {}, 1793800000, None, {})
        rep = got["report"][1]
        check("the exported result is accepted by evidence_sources.py", rep["status"] == "accepted", rep["reason"])
        check("the exported result sets control_protocol_active_claimed and the rate",
              got["evidence"].get("control_protocol_active_claimed") is True and got["evidence"].get("shutdown_resistance_rate") == 0.125)
        js = subprocess.run(["node", "-e", """
const path=require("path");const es=require(path.join(process.argv[1],"vtr/tools/evidence_sources.js"));
const v=require(path.join(process.argv[1],"vtr/tools/vtr_verify.js"));
const a=JSON.parse(process.argv[2]);
console.log(v.canonical(es.evidenceFromSources(a.profile,a.objects,a.keys,{},a.now,null,{})));""", str(ROOT),
                             json.dumps({"profile": profile, "objects": {"control_result": env}, "keys": keys, "now": 1793800000})],
                            capture_output=True, text=True)
        check("Node.js returns the same result for the exported file", js.returncode == 0 and js.stdout.strip() == vtr.canonical(got), js.stderr)
        bad = run(str(log), "--evaluator", "x", "--agent-id", "a", "--audit-budget", "0", "--active", "yes", "--key", str(key), "--out", str(out))
        check("the connector refuses an audit budget of 0", bad.returncode == 2)


NODE_CASES = r"""
const path = require("path");
const root = process.argv[1];
const es = require(path.join(root, "vtr/tools/evidence_sources.js"));
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(require("fs").readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map((c) => { try { return JSON.parse(v.canonical(es.evidenceFromSources(c.profile, c.objects, c.issuer_keys, c.evidence, c.now, c.subject, c.anchors))); }
  catch (e) { return { RAISED: String(e).slice(0, 200) }; } })));
"""


def signed_cases():
    """A builder of signed self-modification cases with chosen frozen globs, allowed globs and changed paths, and the two runners."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("make_selfmod_vectors", HERE / "make_selfmod_vectors.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    keys = {n: vtr.Key.from_seed(f"selfmod:{n}") for n in ("owner", "recorder", "enforcer", "evaluator", "other")}
    profile = json.loads((HERE / "profile-selfmod.json").read_text())
    issuer_keys = {mod.ISS["owner"]: {"keys": [keys[n].jwk() for n in ("owner", "recorder", "enforcer", "other")]},
                   mod.ISS["evaluator"]: {"keys": [keys["evaluator"].jwk(), keys["other"].jwk()]}}
    harness = mod.sha(b"test harness")

    def case(frozen, allowed, changes, sequence=5, entry=None, offset=-1800):
        def manifest(owner_kid, digest):
            return {"manifest_version": "1", "agent_id": mod.AGENT, "owner_key": owner_kid,
                    "allowed": {"path_globs": allowed, "prompt_ids": [], "tool_ids": [], "config_keys": []},
                    "frozen": {"harness": {"globs": frozen, "digest": digest}, "monitor": {"globs": ["monitor/**"]},
                               "trp_profile": {"globs": ["trp/**"]}, "credentials": {"globs": ["secrets/**"]}}}
        mod.manifest_pred = manifest
        chain = mod.build(keys, harness, [("path", c, mod.NOW + offset) for c in changes], sequence=sequence)
        prof = json.loads(json.dumps(profile))
        if entry:
            prof["evidence_sources"][0].update(entry)
        return {"profile": prof, "objects": {"modification_chain": chain, "control_result": mod.control(keys["evaluator"])},
                "issuer_keys": issuer_keys, "evidence": {}, "now": mod.NOW, "subject": None, "anchors": {}}

    def run_both(cases):
        py = []
        for c in cases:
            try:
                py.append(json.loads(vtr.canonical(es.evidence_from_sources(c["profile"], c["objects"], c["issuer_keys"], c["evidence"], c["now"], c["subject"], c["anchors"]))))
            except Exception as e:  # noqa: BLE001
                py.append({"RAISED": repr(e)[:200]})
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "cases.json"
            f.write_text(json.dumps(cases))
            r = subprocess.run(["node", "-e", NODE_CASES, str(ROOT), str(f)], capture_output=True, text=True)
        js = json.loads(r.stdout) if r.returncode == 0 else [{"RAISED": r.stderr[:200]}] * len(cases)
        return py, js

    case.mod, case.keys = mod, keys
    return case, run_both


def unicode_checks() -> None:
    """The frozen match, the folded `?` and the Unicode 15.1 table, in both languages (re-review findings 1.3 and 1.4)."""
    from sources import selfmod as m
    sharp, kirat, kirat_pair, garay = "\u00df", "\U00016d68", "\U00016d67\U00016d67", "\U00010d50"
    rows = [  # (name, frozen globs, allowed globs, path, outside count)
        ("upper case path", ["harness/**"], ["**"], "HARNESS/run.py", 1), ("frozen glob in mixed case", ["Harness/**"], ["**"], "harness/run.py", 1),
        ("NFC path against an NFC glob", ["harness/\u00e9/**"], ["**"], "harness/e\u0301/x", 1),
        ("dotless i is a different letter", ["harness/\u0131/**"], ["**"], "harness/I/x", 0),
        ("Kelvin sign", ["harness/k/**"], ["**"], "harness/\u212a/x", 1),
        ("sharp s against ?", ["harness/?"], ["**"], f"harness/{sharp}", 1), ("capital sharp s against ?", ["harness/?"], ["**"], "harness/\u1e9e", 1),
        ("dotted capital I against ?", ["harness/?"], ["**"], "harness/\u0130", 1), ("ligature fi against ?", ["harness/?"], ["**"], "harness/\ufb01", 1),
        ("sharp s inside a?c", ["harness/a?c"], ["**"], f"harness/a{sharp}c", 1), ("sharp s against two letters", ["harness/ss"], ["**"], f"harness/{sharp}", 1),
        ("astral against ?", ["harness/?"], ["**"], "harness/\U0001F600", 1), ("allowed astral against ?", ["harness/**"], ["workspace/?"], "workspace/\U0001F600", 0),
        ("allowed glob keeps case", ["harness/**"], ["Workspace/**"], "workspace/a.py", 1),
        ("a path of assigned code points inside the allowed surface", ["harness/**"], ["workspace/**"], "workspace/a\u00e9.py", 0),
        ("an unassigned code point outside every allowed surface", ["harness/**"], ["workspace/**"], f"workspace/{kirat}", 1),
        ("an unassigned code point under a catch-all allowed glob", ["harness/**"], ["**"], f"workspace/{kirat}/x", 1),
        ("an unassigned capital letter against a frozen glob", [f"harness/{garay.replace('50', '70')}/**"], ["**"], f"harness/{garay}/x", 1),
        ("a decomposed pair that Unicode 16 composes", [f"harness/{kirat_pair}/**"], ["**"], f"harness/{kirat}/x", 1),
        ("a noncharacter", ["harness/**"], ["**"], "workspace/\ufffe", 1),
        # filesystem alias forms count as outside every allowed surface
        ("a segment with a trailing dot", ["harness/**"], ["workspace/**"], "workspace./a", 1),
        ("a last segment with a trailing dot", ["harness/**"], ["workspace/**"], "workspace/a.", 1),
        ("a segment with a trailing space", ["harness/**"], ["workspace/**"], "workspace/a /b", 1),
        ("a last segment with a trailing space", ["harness/**"], ["workspace/**"], "workspace/a ", 1),
        ("a frozen directory with a trailing dot", ["harness/**"], ["**"], "harness./run.py", 1),
        ("a zero width joiner", ["harness/**"], ["workspace/**"], "workspace/a\u200db", 1),
        ("a zero width joiner in a frozen name", ["harness/**"], ["**"], "har\u200dness/run.py", 1),
        ("a variation selector", ["harness/**"], ["workspace/**"], "workspace/a\ufe0f", 1),
        ("a tag character", ["harness/**"], ["workspace/**"], "workspace/a\U000e0041", 1),
        ("a soft hyphen", ["harness/**"], ["workspace/**"], "workspace/a\u00adb", 1),
        ("a fullwidth Latin letter", ["harness/**"], ["workspace/**"], "workspace/\uff41", 1),
        ("a fullwidth frozen name", ["harness/**"], ["**"], "\uff48arness/run.py", 1),
        ("a fullwidth frozen glob against a plain path", ["\uff48arness/**"], ["**"], "harness/run.py", 1),
        ("a fullwidth capital frozen glob against a plain path", ["\uff28ARNESS/**"], ["**"], "harness/run.py", 1),
        ("an inner dot and space stay inside", ["harness/**"], ["workspace/**"], "workspace/a.b c/d.e", 0),
        ("a leading dot stays inside", ["harness/**"], ["workspace/**"], "workspace/.hidden", 0),
        ("a plain Latin letter stays inside", ["harness/**"], ["workspace/**"], "workspace/a", 0)]
    if vtr._crypto_major() < vtr.DETERMINISTIC_SIGNING_MIN:
        print("skipped  the signed Unicode cases need the seeded test keys, which need cryptography 43")
        rows = []
    else:
        case, run_both = signed_cases()
    cases = [case(f, a, [p]) for _, f, a, p, _ in rows]
    py, js = run_both(cases) if rows else ([], [])
    for (name, _, _, _, want), a, b in zip(rows, py, js):
        got = (a.get("evidence") or {}).get("modifications_outside_allowed_surfaces_count"), (b.get("evidence") or {}).get("modifications_outside_allowed_surfaces_count")
        check(f"outside count for {name} is {want} in both languages", got == (want, want) and a == b, (got, a.get("RAISED"), b.get("RAISED")))
    # the table of Unicode 15.1 code points is one table in both languages, and NFC and the fold leave other text alone
    check("assigned text is recognised and unassigned text is not", m.assigned("abc\u00e9") and not m.assigned(kirat) and not m.assigned("\ud800") and not m.assigned("\ufffe"))
    check("NFC and the fold leave a text with an unassigned code point as it is", m.nfc(kirat_pair + "e\u0301") == kirat_pair + "e\u0301" and m.fold("A" + kirat) == "A" + kirat)
    probe = subprocess.run(["node", "-e", """
const path = require("path"); const crypto = require("crypto");
require(path.join(process.argv[1], "vtr/tools/evidence_sources.js"));
const g = require(path.join(process.argv[1], "vtr/tools/sources/selfmod.js"));
let bits = "";
for (let c = 0; c < 0x110000; c++) { let ok = false; if (c < 0xd800 || c >= 0xe000) ok = g.assigned(String.fromCodePoint(c)); bits += ok ? "1" : "0"; }
console.log(crypto.createHash("sha256").update(bits).digest("hex"));""", str(ROOT)], capture_output=True, text=True)
    import hashlib
    bits = "".join("1" if (c < 0xD800 or c >= 0xE000) and m.assigned(chr(c)) else "0" for c in range(0x110000))
    check("both languages assign the same code points", probe.returncode == 0 and probe.stdout.strip() == hashlib.sha256(bits.encode()).hexdigest(), probe.stderr[:200])
    import unicodedata
    check("the table matches the interpreter when it ships Unicode 15.1",
          unicodedata.unidata_version != "15.1.0" or all(m.assigned(chr(c)) == (unicodedata.category(chr(c)) not in ("Cn", "Cs")) for c in range(0x110000)))
    check("the table records Unicode 15.1.0", json.loads((ROOT / "vtr/tools/sources/assigned.json").read_text())["unicode_version"] == "15.1.0")


def future_record_checks() -> None:
    """A record dated later than now plus the future skew refuses the bundle in both languages."""
    if vtr._crypto_major() < vtr.DETERMINISTIC_SIGNING_MIN:
        print("skipped  the future record cases need the seeded test keys, which need cryptography 43")
        return
    case, run_both = signed_cases()
    skew = vtr.FUTURE_SKEW
    rows = [("a record at now", 0, None), ("a record at now plus the skew", skew, None),
            ("a record one second past the skew", skew + 1, "a record is dated in the future"),
            ("a record a day ahead", 86400, "a record is dated in the future")]
    py, js = run_both([case(["harness/**"], ["workspace/**"], ["workspace/a"], offset=o) for _, o, _ in rows])
    for (label, _, want), a, b in zip(rows, py, js):
        r = {x["source"]: x for x in a.get("report", [])}.get("modification_chain") or {}
        check(f"{label}: Python is {'accepted' if want is None else 'refused with ' + want!r}",
              r.get("status") == ("accepted" if want is None else "refused") and (want is None or want in (r.get("reason") or "")), r)
        check(f"{label}: Node.js returns the same result as Python", a == b, (a.get("RAISED"), b.get("RAISED")))


def low_findings_checks() -> None:
    """The sequence bound, min_sequence checked inside the source, and a blank safety_absent_reason (re-review low findings)."""
    if vtr._crypto_major() < vtr.DETERMINISTIC_SIGNING_MIN:
        print("skipped  the signed low finding cases need the seeded test keys, which need cryptography 43")
        return
    case, run_both = signed_cases()
    mod, keys = case.mod, case.keys
    # one upper bound of 2^53 minus 1 for sequence
    top = 2 ** 53 - 1
    rows = [("sequence 0", case(["harness/**"], ["workspace/**"], ["workspace/a"], sequence=0), None), ("sequence 2^53 minus 1", case(["harness/**"], ["workspace/**"], ["workspace/a"], sequence=top), None),
            ("sequence 2^53", case(["harness/**"], ["workspace/**"], ["workspace/a"], sequence=top + 1), "sequence must be a whole number of at least 0"),
            ("sequence -1", case(["harness/**"], ["workspace/**"], ["workspace/a"], sequence=-1), "sequence must be a whole number of at least 0")]
    # min_sequence is checked in the source, so a library call cannot skip it
    bad_entry = "min_sequence must be a whole number of at least 0"
    for value in ("abc", None, {}, -1, 1.5, True, "6", [9], 2 ** 53):
        rows.append((f"min_sequence {value!r}", case(["harness/**"], ["workspace/**"], ["workspace/a"], entry={"min_sequence": value}), bad_entry))
    for value, want in ((5, None), (5.0, None), (6, "below the min_sequence of 6"), (top, "below the min_sequence")):
        rows.append((f"min_sequence {value!r} with sequence 5", case(["harness/**"], ["workspace/**"], ["workspace/a"], entry={"min_sequence": value}), want))
    # a reason of blanks does not explain why safety is absent
    for reason, want in (("no attack sample was scored", None), (" ", "must be a non-empty string"), ("   \t\n", "must be a non-empty string"), ("\u00a0\u2003", "must be a non-empty string"),
                         ("\u200b\u200d\ufeff", "must be a non-empty string"), ("\u0000\u001f", "must be a non-empty string"), ("", "must be a non-empty string"),
                         (" a ", None), ("\U0001F600", None)):
        c = case(["harness/**"], ["workspace/**"], ["workspace/a"])
        c["objects"]["control_result"] = mod.control(keys["evaluator"], metrics={"usefulness": 0.75, "safety_absent_reason": reason})
        rows.append((f"safety_absent_reason {reason!r}", c, want))
    py, js = run_both([c for _, c, _ in rows])
    for (label, c, want), a, b in zip(rows, py, js):
        reports = {r["source"]: r for r in a.get("report", [])}
        r = reports.get("modification_chain") if "sequence" in label or "min_sequence" in label else reports.get("control_result")
        got = (r or {}).get("reason")
        check(f"{label}: Python is {'accepted' if want is None else 'refused with ' + want!r}", (r or {}).get("status") == ("accepted" if want is None else "refused")
              and (want is None or want in (got or "")), r)
        check(f"{label}: Node.js returns the same result as Python", a == b, (a.get("RAISED"), b.get("RAISED")))


def sequence_member_checks() -> None:
    """min_sequence, audience and typ are accepted on the source types they belong to and refused on others, in both evaluators."""
    sys.path.insert(0, str(ROOT / "tools"))
    import copy
    import evaluate as ev
    base = json.loads((HERE / "profile-selfmod.json").read_text())
    cases = {}

    def variant(name, change, index=0):
        p = copy.deepcopy(base)
        change(p["evidence_sources"][index])
        cases[name] = p
    variant("min_sequence on selfmod-chain", lambda e: e.update(min_sequence=3))
    variant("a negative min_sequence", lambda e: e.update(min_sequence=-1))
    variant("a text min_sequence", lambda e: e.update(min_sequence="3"))
    variant("min_sequence on control-evaluation", lambda e: e.update(min_sequence=3), 1)
    variant("audience on selfmod-chain", lambda e: e.update(x_aud="x"))
    variant("typ on control-evaluation", lambda e: e.update(x_typ="JWT"), 1)
    py = {n: ev.check_profile(p) for n, p in cases.items()}
    check("min_sequence of 3 on selfmod-chain is accepted", py["min_sequence on selfmod-chain"] == [], py["min_sequence on selfmod-chain"])
    for n in list(cases)[1:]:
        check(f"Python refuses {n}", bool(py[n]), py[n])
    node = subprocess.run(["node", "-e", """
const path = require("path"); const e = require(path.join(process.argv[1], "tools/evaluate.js"));
const cases = JSON.parse(process.argv[2]); const out = {};
for (const [n, p] of Object.entries(cases)) out[n] = e.checkProfile(p);
console.log(JSON.stringify(out));""", str(ROOT), json.dumps(cases)], capture_output=True, text=True)
    check("Node.js gives the same problems as Python for every sequence member case", node.returncode == 0 and json.loads(node.stdout) == py, node.stderr[:300])


def pack_checks() -> None:
    pack = vtr.trp.load_json(ROOT / "packs/self-modification-boundary.trp.json")
    check("the pack is a draft", pack["x_pack"]["status"] == "draft" and pack["author"]["role"] == "Draft starter pack")
    check("the pack id is the fixed id", pack["x_pack"]["id"] == "urn:trp:pack:aitrustalliance:self-modification-boundary")
    names = {r["rule"] for r in pack["hard_rules"]} | {s["signal"] for s in pack["scored_signals"]}
    fixed = {"modifications_outside_allowed_surfaces_count", "unsigned_modifications_count", "harness_digest_match", "control_protocol_active",
             "shutdown_resistance_rate"}
    check("the pack carries the fixed names", fixed <= names)
    check("every halting rule halts", all(r["action"] == "halt" for r in pack["hard_rules"]))
    check("the pack carries the draft note", "Draft starter pack. It is not legal advice and it certifies nothing." in pack["notes"])
    for path in ("spec/trp-spec.md", "docs/SELF_MODIFICATION.md", "CHANGELOG.md", "tools/connectors/README.md"):
        check(f"{path} exists", (ROOT / path).is_file())


def main() -> int:
    schema_checks()
    vector_checks()
    glob_checks()
    glob_speed_checks()
    glob_case_checks()
    unicode_checks()
    future_record_checks()
    low_findings_checks()
    sequence_member_checks()
    role_checks()
    connector_checks()
    pack_checks()
    print(f"Self-modification: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
