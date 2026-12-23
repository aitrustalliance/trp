#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Multi-party conformance (TRP Section 16): receipt sets, foreign receipts as evidence and conformance classes.

Receipt sets. Every vector in tests/multi_party/sets runs through verify_set in vtr/tools/vtr.py and verifySet in
vtr/tools/vtr_verify.js. Both must return the stored result object byte for byte, and the result must match the
outcome written by hand in the vector. The command line paths (vtr_verify.py set, vtr_verify.js set and
trp verify-set) run on every vector too, and malformed relying party inputs must give the same message in both
languages.

Foreign receipts. Every vector in tests/multi_party/foreign runs through evidence_from_sources in
vtr/tools/evidence_sources.py and evidenceFromSources in vtr/tools/evidence_sources.js. Both must return the stored
evidence and report byte for byte, and each source's hand-written status must match. The evidence then runs through
both reference evaluators, which must agree, and the standing must match the vector. Both command lines and
trp import-evidence run on every vector too.

Relying party checks on a set. One receipt signed by a revoked key, one stale under the relying party's maximum age and
one without a required inclusion proof must each make a set fail with the exact reason, in Python and in Node.js,
in one set that carries all three problems and in three sets that carry one each. The command lines must agree.

The multi-party demo. trp demo multi-party must meet the profile with all three receipts and fail without the edge
receipt, from the packaged data and from a copy, and must exit 1 when its data are changed so a set loses a receipt.

Conformance classes. tests/multi_party/classes.json names each class of TRP Section 16.1 with the tests that prove
it. Every identifier must appear in spec/trp-spec.md and vtr/spec.md where the class concerns receipts, and every test
file the manifest names must exist.

    pip install cryptography && python tests/multi_party_check.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests" / "multi_party"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import vtr  # noqa: E402

passed, failed = 0, []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def load(path: Path):
    return vtr.trp.load_json(path)


def set_cases() -> list[tuple[str, dict]]:
    return [(p.stem, load(p)) for p in sorted((HERE / "sets").glob("*.json"))]


NODE_SETS = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1];
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const trp = require(path.join(root, "tools/evaluate.js"));
const here = path.join(root, "tests/multi_party");
const keys = trp.loadJson(path.join(here, "issuers.json"));
const out = {};
for (const f of fs.readdirSync(path.join(here, "sets")).sort()) {
  const c = trp.loadJson(path.join(here, "sets", f));
  const k = Object.fromEntries(Object.entries(keys).filter(([iss]) => iss !== c.keys_without));
  const p = c.policy;
  const r = v.verifySet(c.receipts, k, trp.loadJson(path.join(here, c.profile)), p.subject, {
    now: p.now, maxReceiptAge: p.max_receipt_age, requiredParties: p.required_parties, modes: p.modes, period: p.period });
  out[f.replace(/\.json$/, "")] = v.canonical(r);
}
console.log(JSON.stringify(out));
"""

NODE_BAD_POLICY = r"""
const path = require("path");
const root = process.argv[1];
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const trp = require(path.join(root, "tools/evaluate.js"));
const cases = JSON.parse(process.argv[2]);
const profile = trp.loadJson(path.join(root, "tests/multi_party/profile.json"));
const out = cases.map((c) => { try { v.verifySet(c.receipts, c.keys, profile, c.subject, c.opts); return "accepted"; }
  catch (err) { return err.message; } });
console.log(JSON.stringify(out));
"""


def check_sets() -> None:
    keys = load(HERE / "issuers.json")
    cases = set_cases()
    check("at least 25 receipt set vectors", len(cases) >= 25, len(cases))
    node = subprocess.run(["node", "-e", NODE_SETS, str(ROOT)], capture_output=True, text=True)
    check("the Node.js set runner ran", node.returncode == 0, node.stderr)
    js = json.loads(node.stdout) if node.returncode == 0 else {}
    for name, c in cases:
        p = c["policy"]
        k = {iss: ks for iss, ks in keys.items() if iss != c["keys_without"]}
        out = vtr.verify_set(c["receipts"], k, load(HERE / c["profile"]), p["subject"], now=p["now"],
                             max_receipt_age=p.get("max_receipt_age"), required_parties=p.get("required_parties"),
                             modes=p.get("modes", ["enforced"]), period=p.get("period"))
        stored = vtr.canonical(c["output"])
        check(f"set {name}: Python returns the stored result", vtr.canonical(out) == stored)
        check(f"set {name}: Node.js returns the stored result", js.get(name) == stored)
        want = c["expect"]
        check(f"set {name}: the result is {want['result']}", out["result"] == want["result"], out["result"])
        check(f"set {name}: party statuses match the vector",
              {x["party"]: x["status"] for x in out["parties"]} == want["parties"])
        check(f"set {name}: receipt statuses match the vector", [e["status"] for e in out["receipts"]] == want["receipts"])
        check(f"set {name}: a set that is not complete, consistent and fresh never meets the profile",
              out["result"] != "meets" or (out["complete"] and out["consistent"] and out["fresh"]))


SET_REVOKED = "the signing key was revoked at {at} and iat {iat} is not before that time"
SET_STALE = "the receipt is {age} seconds old, over the limit of {limit}"
SET_NO_PROOF = "the receipt carries no log inclusion proof and the relying party requires one"

NODE_RP_SET = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1];
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const out = {};
for (const [name, c] of Object.entries(cases)) {
  out[name] = v.canonical(v.verifySet(c.receipts, c.keys, c.profile, c.subject, {
    now: c.now, maxReceiptAge: c.max_receipt_age, keyStatus: c.key_status, requireInclusion: c.require_inclusion }));
}
console.log(JSON.stringify(out));
"""


def check_relying_party_checks() -> None:
    """A receipt set in which each required party's receipt fails one relying party check of vtr/spec.md."""
    sys.path.insert(0, str(HERE))
    import make_vectors as mv

    names = ("cloud", "private-cloud", "edge")
    keys = {n: vtr.Key.generate() for n in mv.ISSUERS}
    keys["cloud-status"] = vtr.Key.generate()  # the cloud issuer signs its key status list with a key that signs no receipt
    issuer_keys = {mv.ISSUERS[n]: keys[n].jwks() for n in mv.ISSUERS}
    issuer_keys[mv.ISSUERS["cloud"]] = {"keys": [keys["cloud"].jwk(), keys["cloud-status"].jwk()]}
    profile = mv.owner_profile(keys)
    now, hour = mv.NOW, 3600
    logs = {n: vtr.IssuerLog(mv.ISSUERS[n], keys[n]) for n in names}

    def issue(name, iat, logged=True):
        jws, claims = mv.receipt(profile, keys, name, iat=iat)
        if not logged:
            return jws
        index = logs[name].append(claims)
        return jws, claims, index

    cloud_jws, _, cloud_at = issue("cloud", now - hour)
    private_jws, _, private_at = issue("private-cloud", now - 2 * hour)
    edge_jws = issue("edge", now - hour, logged=False)
    cloud_logged = logs["cloud"].logged(cloud_jws, cloud_at, iat=now - 60)
    private_logged = logs["private-cloud"].logged(private_jws, private_at, iat=now - 60)
    revoked_at = now - 2 * hour
    status = {mv.ISSUERS["cloud"]: vtr.sign_key_status(
        [{"kid": keys["cloud"].jwk()["kid"], "revoked_at": revoked_at, "reason": "compromised"}], keys["cloud-status"],
        mv.ISSUERS["cloud"], iat=now - 1800, exp=now + 86400)}
    clean = {mv.ISSUERS["cloud"]: vtr.sign_key_status([], keys["cloud-status"], mv.ISSUERS["cloud"], iat=now - 1800, exp=now + 86400)}
    edge_ok_jws, edge_ok_claims = mv.receipt(profile, keys, "edge", iat=now - hour)
    edge_ok = logs["edge"].logged(edge_ok_jws, logs["edge"].append(edge_ok_claims), iat=now - 60)
    cloud_fresh_jws, cloud_fresh_claims = mv.receipt(profile, keys, "cloud", iat=now - 600)
    cloud_fresh = logs["cloud"].logged(cloud_fresh_jws, logs["cloud"].append(cloud_fresh_claims), iat=now - 60)
    private_fresh_jws, private_fresh_claims = mv.receipt(profile, keys, "private-cloud", iat=now - 600)
    private_fresh = logs["private-cloud"].logged(private_fresh_jws, logs["private-cloud"].append(private_fresh_claims), iat=now - 60)

    base = {"profile": profile, "subject": mv.SUBJECT, "now": now, "keys": issuer_keys}
    cases = {
        "all three problems": dict(base, receipts=[cloud_logged, private_logged, edge_jws], key_status=status,
                                   max_receipt_age=hour + 1800, require_inclusion=True),
        "revoked key alone": dict(base, receipts=[cloud_logged, private_fresh, edge_ok], key_status=status, require_inclusion=True),
        "stale receipt alone": dict(base, receipts=[cloud_fresh, private_logged, edge_ok], key_status=clean,
                                    max_receipt_age=hour + 1800, require_inclusion=True),
        "missing inclusion proof alone": dict(base, receipts=[cloud_fresh, private_fresh, edge_jws], key_status=clean,
                                              require_inclusion=True),
        "every check passes": dict(base, receipts=[cloud_fresh, private_fresh, edge_ok], key_status=clean,
                                   max_receipt_age=hour + 1800, require_inclusion=True),
    }
    cloud_iat, private_iat = now - hour, now - 2 * hour
    revoked = SET_REVOKED.format(at=revoked_at, iat=cloud_iat)
    stale = SET_STALE.format(age=now - private_iat, limit=hour + 1800)
    expect = {
        "all three problems": ("incomplete", ["refused", "stale", "refused"], [revoked, stale, SET_NO_PROOF]),
        "revoked key alone": ("incomplete", ["refused", "accepted", "accepted"], [revoked, None, None]),
        "stale receipt alone": ("incomplete", ["accepted", "stale", "accepted"], [None, stale, None]),
        "missing inclusion proof alone": ("incomplete", ["accepted", "accepted", "refused"], [None, None, SET_NO_PROOF]),
        "every check passes": ("meets", ["accepted"] * 3, [None] * 3),
    }

    def run_python(c):
        return vtr.verify_set(c["receipts"], c["keys"], c["profile"], c["subject"], now=c["now"],
                              max_receipt_age=c.get("max_receipt_age"), key_status=c["key_status"],
                              require_inclusion=c["require_inclusion"])

    with tempfile.TemporaryDirectory() as tmp:
        case_file = Path(tmp) / "cases.json"
        case_file.write_text(json.dumps(cases))
        node = subprocess.run(["node", "-e", NODE_RP_SET, str(ROOT), str(case_file)], capture_output=True, text=True)
        check("the Node.js relying party set runner ran", node.returncode == 0, node.stderr)
        js = json.loads(node.stdout) if node.returncode == 0 else {}
        for name, c in cases.items():
            out = run_python(c)
            result, statuses, reasons = expect[name]
            check(f"relying party set {name}: the result is {result}", out["result"] == result, out["result"])
            check(f"relying party set {name}: receipt statuses", [e["status"] for e in out["receipts"]] == statuses,
                  [e["status"] for e in out["receipts"]])
            check(f"relying party set {name}: exact reasons", [e["reason"] for e in out["receipts"]] == reasons,
                  [e["reason"] for e in out["receipts"]])
            check(f"relying party set {name}: Node.js returns the same result object", js.get(name) == vtr.canonical(out))
        # The command lines read the same inputs from files and must return the same object too.
        name = "all three problems"
        c = cases[name]
        files = {"profile.json": c["profile"], "issuers.json": c["keys"], "status.json": c["key_status"], "receipts.json": c["receipts"]}
        for fname, value in files.items():
            (Path(tmp) / fname).write_text(json.dumps(value))
        args = ["set", "--profile", str(Path(tmp) / "profile.json"), "--keys", str(Path(tmp) / "issuers.json"),
                "--key-status", str(Path(tmp) / "status.json"), "--subject", mv.SUBJECT, "--now", str(now),
                "--max-age", str(hour + 1800), "--require-inclusion", str(Path(tmp) / "receipts.json")]
        py = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_verify.py"), *args], capture_output=True, text=True)
        js_cli = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js"), *args], capture_output=True, text=True)
        check("both set command lines exit 1 for the set with three problems", py.returncode == 1 and js_cli.returncode == 1,
              (py.returncode, py.stderr, js_cli.returncode, js_cli.stderr))
        check("both set command lines print the library's result object",
              py.stdout.strip() == js_cli.stdout.strip() == vtr.canonical(run_python(c)), (py.stdout, js_cli.stdout))


def check_set_commands() -> None:
    keys = load(HERE / "issuers.json")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name, c in set_cases():
            (tmp / "keys.json").write_text(json.dumps({i: k for i, k in keys.items() if i != c["keys_without"]}))
            (tmp / "policy.json").write_text(json.dumps(c["policy"]))
            files = []
            for i, r in enumerate(c["receipts"]):
                f = tmp / f"r{i}"
                f.write_text(r if isinstance(r, str) else json.dumps(r))
                files.append(str(f))
            if not files:  # a set file holding an empty array
                (tmp / "empty.json").write_text("[]")
                files = [str(tmp / "empty.json")]
            common = ["--profile", str(HERE / c["profile"]), "--keys", str(tmp / "keys.json"), "--policy", str(tmp / "policy.json")]
            want_code = 0 if c["expect"]["result"] == "meets" else 1
            stored = vtr.canonical(c["output"])
            py = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_verify.py"), "set", *common, *files],
                                capture_output=True, text=True)
            js = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js"), "set", *common, *files],
                                capture_output=True, text=True)
            check(f"set {name}: vtr_verify.py set prints the stored result and exits {want_code}",
                  py.stdout.strip() == stored and py.returncode == want_code, (py.returncode, py.stderr))
            check(f"set {name}: vtr_verify.js set prints the stored result and exits {want_code}",
                  js.stdout.strip() == stored and js.returncode == want_code, (js.returncode, js.stderr))
            cli = subprocess.run([sys.executable, str(ROOT / "tools/trp_cli.py"), "verify-set", str(HERE / c["profile"]),
                                  *files, "--keys", str(tmp / "keys.json"), "--policy", str(tmp / "policy.json"), "--json"],
                                 capture_output=True, text=True)
            ok = cli.returncode == want_code and vtr.canonical(json.loads(cli.stdout or "null")) == stored
            check(f"set {name}: trp verify-set --json prints the stored result and exits {want_code}", ok,
                  (cli.returncode, cli.stderr))
        # The text output names the result and every party.
        c = load(HERE / "sets" / "missing-party.json")
        f = tmp / "set.json"
        f.write_text(json.dumps(c["receipts"]))
        (tmp / "policy.json").write_text(json.dumps(c["policy"]))
        cli = subprocess.run([sys.executable, str(ROOT / "tools/trp_cli.py"), "verify-set", str(HERE / "profile.json"), str(f),
                              "--keys", str(HERE / "issuers.json"), "--policy", str(tmp / "policy.json")],
                             capture_output=True, text=True)
        check("trp verify-set prints the result and the missing party",
              cli.returncode == 1 and "Result      incomplete" in cli.stdout and "edge" in cli.stdout and "missing" in cli.stdout,
              cli.stdout)
        cli = subprocess.run([sys.executable, str(ROOT / "tools/trp_cli.py"), "verify-set", str(HERE / "profile.json"), str(f),
                              "--keys", str(HERE / "issuers.json"), "--subject", "urn:example:service:claims-assistant",
                              "--now", "nonsense"], capture_output=True, text=True)
        check("trp verify-set exits 2 on a malformed option", cli.returncode == 2, cli.returncode)


def check_bad_policy() -> None:
    keys = load(HERE / "issuers.json")
    sub = "urn:example:service:claims-assistant"
    cases = [
        ({"receipts": [], "keys": keys, "subject": "", "opts": {"now": 1}}, "the subject must be a non-empty string"),
        ({"receipts": [], "keys": keys, "subject": sub, "opts": {"now": -1}}, "now must be integer Unix seconds"),
        ({"receipts": {}, "keys": keys, "subject": sub, "opts": {"now": 1}}, "the receipts must be an array"),
        ({"receipts": [], "keys": [], "subject": sub, "opts": {"now": 1}}, "the issuer keys must map each issuer to a key set"),
        ({"receipts": [], "keys": keys, "subject": sub, "opts": {"now": 1, "modes": ["live"]}}, "modes must list receipt modes"),
        ({"receipts": [], "keys": keys, "subject": sub, "opts": {"now": 1, "maxReceiptAge": 0}},
         "max_receipt_age must be an integer of at least 1"),
        ({"receipts": [], "keys": keys, "subject": sub, "opts": {"now": 1, "period": {"start": 1}}},
         "period may carry not_before and not_after as integer Unix seconds"),
        ({"receipts": [], "keys": keys, "subject": sub, "opts": {"now": 1, "requiredParties": [{"party": "edge", "issuers": ["x"]}]}},
         "the required party label edge is used twice"),
        ({"receipts": [], "keys": keys, "subject": sub, "opts": {"now": 1, "requiredParties": [{"party": "auditor", "issuers": []}]}},
         "required party auditor needs a non-empty issuers array"),
        ({"receipts": [], "keys": keys, "subject": sub, "opts": {"now": 1, "requiredParties": [{"party": "a", "issuers": ["x"], "class": "x"}]}},
         "required party a names an unknown class"),
    ]
    node = subprocess.run(["node", "-e", NODE_BAD_POLICY, str(ROOT), json.dumps([c for c, _ in cases])],
                          capture_output=True, text=True)
    js = json.loads(node.stdout) if node.returncode == 0 else [node.stderr] * len(cases)
    profile = load(HERE / "profile.json")
    for (c, want), js_reason in zip(cases, js):
        o = c["opts"]
        try:
            vtr.verify_set(c["receipts"], c["keys"], profile, c["subject"], now=o.get("now"),
                           max_receipt_age=o.get("maxReceiptAge"), required_parties=o.get("requiredParties"),
                           modes=o.get("modes", ["enforced"]), period=o.get("period"))
            py = "accepted"
        except vtr.VTRError as err:
            py = str(err)
        check(f"malformed input refused in both languages: {want}", py == want and js_reason == want, (py, js_reason))


NODE_FOREIGN = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1];
const es = require(path.join(root, "vtr/tools/evidence_sources.js"));
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const trp = require(path.join(root, "tools/evaluate.js"));
const here = path.join(root, "tests/multi_party");
const out = {};
for (const f of fs.readdirSync(path.join(here, "foreign")).sort()) {
  const c = trp.loadJson(path.join(here, "foreign", f));
  const objects = {};
  for (const [label, o] of Object.entries(c.objects)) objects[label] = label === "registry" ? Buffer.from(o, "base64url") : o;
  const r = es.evidenceFromSources(trp.loadJson(path.join(here, c.profile)), objects, c.issuer_keys, c.evidence, c.now, c.subject, c.anchors);
  out[f.replace(/\.json$/, "")] = v.canonical(r);
}
console.log(JSON.stringify(out));
"""


def foreign_cases() -> list[tuple[str, dict]]:
    return [(p.stem, load(p)) for p in sorted((HERE / "foreign").glob("*.json"))]


def decoded(c: dict) -> dict:
    return {label: (vtr.unb64u(o) if label == "registry" else o) for label, o in c["objects"].items()}


def check_foreign() -> None:
    import evidence_sources as es
    cases = foreign_cases()
    check("at least 25 foreign receipt vectors", len(cases) >= 25, len(cases))
    kinds = {e["type"] for _, c in cases for e in load(HERE / c["profile"])["evidence_sources"]}
    check("the vectors cover all six foreign types",
          kinds == {"scitt-signed-statement", "in-toto-svr", "vaara-receipt", "acta-receipt", "gaip-act-receipt", "model-signing"})
    node = subprocess.run(["node", "-e", NODE_FOREIGN, str(ROOT)], capture_output=True, text=True)
    check("the Node.js foreign runner ran", node.returncode == 0, node.stderr)
    js = json.loads(node.stdout) if node.returncode == 0 else {}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name, c in cases:
            profile = load(HERE / c["profile"])
            out = es.evidence_from_sources(profile, decoded(c), c["issuer_keys"], c["evidence"], c["now"], c["subject"],
                                           c["anchors"])
            stored = vtr.canonical(c["output"])
            check(f"foreign {name}: Python returns the stored evidence and report", vtr.canonical(out) == stored)
            check(f"foreign {name}: Node.js returns the stored evidence and report", js.get(name) == stored)
            check(f"foreign {name}: source statuses match the vector",
                  {r["source"]: r["status"] for r in out["report"]} == c["expect"]["sources"])
            refused = [r for r in out["report"] if r["status"] != "accepted"]
            check(f"foreign {name}: a source that is not accepted sets no field",
                  all(not r["fields"] and not any(f in out["evidence"] for f in r["unset"]) for r in refused))
            standing = vtr.determination(profile, out["evidence"])["standing"]["result"]
            check(f"foreign {name}: the standing is {c['expect']['standing']}", standing == c["expect"]["standing"], standing)
            # Both reference evaluators read the evidence and agree.
            (tmp / "ev.json").write_text(json.dumps(out["evidence"]))
            runs = [subprocess.run(cmd + [str(HERE / c["profile"]), str(tmp / "ev.json")], capture_output=True, text=True)
                    for cmd in ([sys.executable, str(ROOT / "tools/evaluate.py")], ["node", str(ROOT / "tools/evaluate.js")])]
            py_out, js_out = (json.loads(r.stdout) if r.returncode == 0 else r.stderr for r in runs)
            same = isinstance(py_out, dict) and isinstance(js_out, dict) and py_out.get("result_hash") == js_out.get("result_hash")
            check(f"foreign {name}: both evaluators agree on the evidence", same, (py_out, js_out) if not same else "")
            # The command lines and trp import-evidence.
            args = ["--keys", str(tmp / "keys.json"), "--now", str(c["now"])]
            (tmp / "keys.json").write_text(json.dumps(c["issuer_keys"]))
            (tmp / "base.json").write_text(json.dumps(c["evidence"]))
            (tmp / "anchors.json").write_text(json.dumps(c["anchors"]))
            args += ["--evidence", str(tmp / "base.json"), "--anchors", str(tmp / "anchors.json")]
            if c["subject"] is not None:
                args += ["--subject", c["subject"]]
            for label, o in decoded(c).items():
                f = tmp / f"{label}.obj"
                f.write_bytes(o if isinstance(o, bytes) else json.dumps(o).encode())
                args += ["--source", f"{label}={f}"]
            py = subprocess.run([sys.executable, str(ROOT / "vtr/tools/evidence_sources.py"), str(HERE / c["profile"]), *args],
                                capture_output=True, text=True)
            jsc = subprocess.run(["node", str(ROOT / "vtr/tools/evidence_sources.js"), str(HERE / c["profile"]), *args],
                                 capture_output=True, text=True)
            check(f"foreign {name}: evidence_sources.py prints the stored result", py.stdout.strip() == stored, py.stderr)
            check(f"foreign {name}: evidence_sources.js prints the stored result", jsc.stdout.strip() == stored, jsc.stderr)
            cli = subprocess.run([sys.executable, str(ROOT / "tools/trp_cli.py"), "import-evidence", str(HERE / c["profile"]),
                                  *args, "--report", str(tmp / "report.json")], capture_output=True, text=True)
            ok = cli.returncode == 0 and vtr.canonical(json.loads(cli.stdout or "null")) == vtr.canonical(c["output"]["evidence"]) \
                and vtr.canonical(json.loads((tmp / "report.json").read_text())) == vtr.canonical(
                    {"report": c["output"]["report"], "removed": c["output"]["removed"]})
            check(f"foreign {name}: trp import-evidence prints the stored evidence and writes the report", ok, cli.stderr)


def check_input_hardening() -> None:
    """A foreign source file that is malformed in one of four ways is refused with exit 2 and the same message by both languages."""
    name, c = next((n, c) for n, c in foreign_cases() if n == "acta-flat-shape")
    label = "gate"
    profile = str(HERE / c["profile"])
    good = json.dumps(c["objects"][label]).encode()
    bad = {
        "a byte order mark": b"\xef\xbb\xbf" + good,
        "nesting 100000 levels deep": b"[" * 100000 + b"]" * 100000,
        "a 5000 digit integer": b'{"n": ' + b"9" * 5000 + b"}",
        "an integer beyond 2^53": b'{"n": 9007199254740993}',
    }
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "keys.json").write_text(json.dumps(c["issuer_keys"]))
        for what, data in bad.items():
            f = tmp / "bad.obj"
            f.write_bytes(data)
            args = [profile, "--keys", str(tmp / "keys.json"), "--now", str(c["now"]), "--source", f"{label}={f}"]
            py = subprocess.run([sys.executable, str(ROOT / "vtr/tools/evidence_sources.py"), *args], capture_output=True, text=True)
            jsr = subprocess.run(["node", str(ROOT / "vtr/tools/evidence_sources.js"), *args], capture_output=True, text=True)
            check(f"foreign source with {what}: both refuse with exit 2 and the same message",
                  py.returncode == jsr.returncode == 2 and py.stderr.strip() == jsr.stderr.strip() and py.stderr.startswith("error:"),
                  (py.returncode, jsr.returncode, py.stderr, jsr.stderr))
            check(f"foreign source with {what}: no traceback", "Traceback" not in py.stderr + jsr.stderr)
            if "nesting" in what:
                check("the nesting refusal names the limit of 64 levels", "nested deeper than 64 levels" in py.stderr, py.stderr)
        f.write_bytes(good)
        py = subprocess.run([sys.executable, str(ROOT / "vtr/tools/evidence_sources.py"), profile, "--keys", str(tmp / "keys.json"),
                             "--now", str(c["now"]), "--source", f"{label}={f}"], capture_output=True, text=True)
        check("the same source without the defect is accepted", py.returncode == 0 and '"status":"accepted"' in py.stdout, py.stderr)


def check_classes() -> None:
    manifest = load(HERE / "classes.json")
    spec = (ROOT / "spec/trp-spec.md").read_text()
    vtr_spec = (ROOT / "vtr/spec.md").read_text()
    ids = [c["id"] for c in manifest["classes"]]
    check("the manifest names six conformance classes", len(ids) == 6 and len(set(ids)) == 6, ids)
    check("every class identifier is urn:trp:class:NAME", all(i == f"urn:trp:class:{c['name']}" for i, c in zip(ids, manifest["classes"])))
    for c in manifest["classes"]:
        check(f"class {c['name']}: spec/trp-spec.md defines it", f"`{c['id']}`" in spec)
        if c.get("receipts"):
            check(f"class {c['name']}: vtr/spec.md names it", f"`{c['id']}`" in vtr_spec)
        check(f"class {c['name']}: lists at least one test", bool(c["tests"]))
        for t in c["tests"]:
            check(f"class {c['name']}: test {t['path']} exists", (ROOT / t["path"]).exists())
    import evaluate
    check("the evaluators' party classes are the manifest's receipt-returning classes",
          list(evaluate.PARTY_CLASSES) == [c["id"] for c in manifest["classes"] if c.get("returns_receipts")])


def check_demo() -> None:
    cli = [sys.executable, str(ROOT / "tools/trp_cli.py")]
    run = subprocess.run([*cli, "demo", "multi-party", "--json"], capture_output=True, text=True)
    report = json.loads(run.stdout) if run.returncode == 0 else {}
    check("trp demo multi-party exits 0 with every case as expected", run.returncode == 0 and report.get("ok") is True, run.stderr)
    check("the demo's complete set meets the profile and the set without the edge receipt does not",
          [(c["id"], c["result"]) for c in report.get("cases", [])] == [("complete", "meets"), ("missing-edge", "incomplete")])
    with tempfile.TemporaryDirectory() as tmp:
        run = subprocess.run([*cli, "demo", "multi-party", "--out", tmp], capture_output=True, text=True)
        check("trp demo multi-party --out copies the data and verifies it", run.returncode == 0 and "Edge Device          missing" in run.stdout,
              run.stdout)
        base = [*cli, "verify-set", "profile.json", "receipts/cloud.jws", "receipts/private-cloud.jws"]
        keys = ["--keys", "issuers.json", "--policy", "policy.json"]
        full = subprocess.run([*base, "receipts/edge.jws", *keys], capture_output=True, text=True, cwd=tmp)
        part = subprocess.run([*base, *keys], capture_output=True, text=True, cwd=tmp)
        check("the demo's first hand command passes and the second fails", full.returncode == 0 and part.returncode == 1,
              (full.stdout, part.stdout))
        cases = json.loads((Path(tmp) / "cases.json").read_text())
        cases["cases"][0]["receipts"].pop()  # the complete set now lacks a receipt and must stop meeting the profile
        (Path(tmp) / "cases.json").write_text(json.dumps(cases))
        run = subprocess.run([*cli, "demo", "multi-party", "--data", tmp], capture_output=True, text=True)
        check("the demo exits 1 when a set it expects to meet the profile lacks a receipt", run.returncode == 1, run.returncode)


NODE_DELEGATED = r"""
const path = require("path"); const fs = require("fs");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const out = {};
for (const [name, c] of Object.entries(cases)) {
  out[name] = v.canonical(v.verifySet(c.receipts, c.keys, c.profile, c.subject, {now: c.now, grants: c.grants}));
}
console.log(JSON.stringify(out));
"""


def check_delegated_sets() -> None:
    """A delegate that no profile lists returns a receipt under a grant from the orchestrator (TRP Section 16.3.2)."""
    sys.path.insert(0, str(HERE))
    import make_vectors as mv

    keys = {n: vtr.Key.generate() for n in mv.ISSUERS}
    sub_iss = "urn:example:delegate:sub-reader"
    sub_key = vtr.Key.generate()
    issuer_keys = {mv.ISSUERS[n]: keys[n].jwks() for n in mv.ISSUERS}
    issuer_keys[sub_iss] = sub_key.jwks()
    profile = mv.owner_profile(keys, parties=[
        {"party": "orchestrator", "issuers": [mv.ISSUERS["orchestrator"]], "class": "urn:trp:class:intermediary"}])
    profile["required_standing"]["accepted_sources"] = [{"issuer": mv.ISSUERS["orchestrator"], "keys": [keys["orchestrator"].jwk()["kid"]]}]
    ref, now = vtr.trp_ref(profile), mv.NOW

    def grant(scope, depth=0, exp=now + 3600):
        return vtr.sign_grant({"iss": mv.ISSUERS["orchestrator"], "iat": now - 7200, "exp": exp, "sub": mv.SUBJECT, "delegate": sub_iss,
                               "trp_ref": ref, "clauses": scope, "depth_limit": depth}, keys["orchestrator"])

    def delegate_receipt(jws, evidence=mv.HEALTHY):
        claims = vtr.claims_for(profile, evidence, iss=sub_iss, sub=mv.SUBJECT, iat=now - 3600, grant_digest=vtr.statement_digest(jws))
        return vtr.sign(claims, sub_key)

    main_receipt = mv.receipt(profile, keys, "orchestrator")[0]
    good = grant(["rule:data_residency", "signal:error_rate"])
    widened = grant(["rule:data_residency", "rule:not_in_the_profile"])
    expired = grant(["rule:data_residency"], exp=now - 5000)
    cases = {
        "delegate under a grant": ([main_receipt, delegate_receipt(good)], [good], "meets", "accepted"),
        "delegate with no grant supplied": ([main_receipt, delegate_receipt(good)], [], "incomplete", "refused"),
        "delegate under a widened scope": ([main_receipt, delegate_receipt(widened)], [widened], "incomplete", "refused"),
        "delegate under an expired grant": ([main_receipt, delegate_receipt(expired)], [expired], "incomplete", "refused"),
        "delegate that violates its scope": ([main_receipt, delegate_receipt(good, mv.VIOLATION)], [good], "does_not_meet", "accepted"),
    }
    payload = {name: {"receipts": r, "grants": g, "keys": issuer_keys, "profile": profile, "subject": mv.SUBJECT, "now": now}
               for name, (r, g, _, _) in cases.items()}
    with tempfile.TemporaryDirectory() as tmp:
        case_file = Path(tmp) / "cases.json"
        case_file.write_text(json.dumps(payload))
        node = subprocess.run(["node", "-e", NODE_DELEGATED, str(ROOT), str(case_file)], capture_output=True, text=True)
        check("the Node.js delegated set runner ran", node.returncode == 0, node.stderr)
        js = json.loads(node.stdout) if node.returncode == 0 else {}
        for name, (receipts, grants, result, status) in cases.items():
            out = vtr.verify_set(receipts, issuer_keys, profile, mv.SUBJECT, now=now, grants=grants)
            check(f"delegated set {name}: the result is {result}", out["result"] == result, out["result"])
            check(f"delegated set {name}: the delegate receipt is {status}", out["receipts"][1]["status"] == status, out["receipts"])
            check(f"delegated set {name}: the delegate never fills a required party", [p["status"] for p in out["parties"]] == ["satisfied"],
                  out["parties"])
            check(f"delegated set {name}: Python and Node.js agree byte for byte", js.get(name) == vtr.canonical(out), name)
            if status == "accepted":
                check(f"delegated set {name}: the entry names the chain, the root and the scope",
                      out["receipts"][1]["delegation"]["root"] == mv.ISSUERS["orchestrator"] and len(out["receipts"][1]["delegation"]["chain"]) == 1,
                      out["receipts"][1])
        refused = vtr.verify_set([main_receipt, delegate_receipt(widened)], issuer_keys, profile, mv.SUBJECT, now=now, grants=[widened])
        check("a widened scope is refused with the exact reason", "names a clause the profile does not have" in json.dumps(refused["receipts"][1]), refused["receipts"][1])
        policy = {"subject": mv.SUBJECT, "now": now, "grants": [good]}
        files = {"profile.json": profile, "keys.json": issuer_keys, "policy.json": policy}
        for name, doc in files.items():
            (Path(tmp) / name).write_text(json.dumps(doc))
        (Path(tmp) / "main.jws").write_text(main_receipt)
        (Path(tmp) / "delegate.jws").write_text(delegate_receipt(good))
        run = subprocess.run([sys.executable, str(ROOT / "tools" / "trp_cli.py"), "verify-set", "profile.json", "main.jws", "delegate.jws",
                              "--keys", "keys.json", "--policy", "policy.json"], capture_output=True, text=True, cwd=tmp)
        check("trp verify-set reads the grants from the policy file and reports the chain", run.returncode == 0 and "delegated by" in run.stdout,
              (run.stdout, run.stderr))


def main() -> int:
    check_sets()
    check_set_commands()
    check_relying_party_checks()
    check_delegated_sets()
    check_bad_policy()
    check_foreign()
    check_input_hardening()
    check_classes()
    check_demo()
    print(f"Multi-party conformance: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
