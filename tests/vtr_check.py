#!/usr/bin/env python3
"""Checks the VTR v0.6 reference code. Both verifiers, Python and Node.js, must return the expected
result on every test vector in vtr/vectors, and they must agree with each other. Both accept VTR 0.5
receipts, and only on those the deprecated JOSE identifier EdDSA.

    pip install cryptography && python tests/vtr_check.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

passed, failed = 0, []


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def read(rel):
    return json.loads((ROOT / rel).read_text()) if rel else None


NODE = r"""
const v = require(process.argv[1]); const fs = require("fs"); const path = require("path");
const root = process.argv[2]; const out = {};
for (const d of ["valid", "invalid"]) for (const f of fs.readdirSync(path.join(root, "vtr/vectors", d)).sort()) {
  const t = v.parseReceipt(fs.readFileSync(path.join(root, "vtr/vectors", d, f), "utf8"));  // keeps how integers are written
  const rd = (p) => (p ? JSON.parse(fs.readFileSync(path.join(root, p), "utf8")) : null);
  const opts = { profile: rd(t.profile), evidence: rd(t.evidence), allowEdDSA: t.allow_eddsa };
  const r = typeof t.receipt === "string" ? v.verify(t.receipt, rd(t.jwks), opts) : v.verifyBatched(t.receipt, rd(t.jwks), opts);
  out[d + "/" + f] = r[1];
}
console.log(JSON.stringify(out));
"""


def main():
    node = json.loads(subprocess.run(["node", "-e", NODE, str(ROOT / "vtr/tools/vtr_verify.js"), str(ROOT)],
                                     capture_output=True, text=True, check=True).stdout)
    count = {"valid": 0, "invalid": 0}
    for d in ("valid", "invalid"):
        for f in sorted((ROOT / "vtr/vectors" / d).glob("*.json")):
            t = json.loads(f.read_text())
            kw = dict(profile=read(t["profile"]), evidence=read(t["evidence"]), allow_eddsa=t["allow_eddsa"])
            jwks = read(t["jwks"])
            ok, reason = vtr.verify(t["receipt"], jwks, **kw) if isinstance(t["receipt"], str) else vtr.verify_batched(t["receipt"], jwks, **kw)
            key = f"{d}/{f.name}"
            check(f"Python verifier on {key}", reason == t["expect"] and ok == (d == "valid"), reason)
            check(f"Node.js verifier on {key}", node.get(key) == t["expect"], node.get(key))
            count[d] += 1
    check("at least 29 valid and 20 invalid vectors", count["valid"] >= 29 and count["invalid"] >= 20, count)
    valid = [vector_claims(f"valid/{f.name}") for f in (ROOT / "vtr/vectors/valid").glob("*.json")]
    check("every kind has a valid vector", {c["kind"] for c in valid} == vtr.KINDS, sorted({c["kind"] for c in valid}))
    check("every mode has a valid vector", {c["mode"] for c in valid} == vtr.MODES, sorted({c["mode"] for c in valid}))
    for name in ("unknown-kid", "missing-subject", "coverage-out-of-range", "eddsa-on-vtr-0.6", "ed25519-not-allowed", "eddsa-not-allowed"):
        check(f"the invalid vector {name} exists", (ROOT / "vtr/vectors/invalid" / f"{name}.json").exists())

    # RFC 8785 numbers: the Python canonical form must equal ECMAScript's for awkward values.
    nums = [0, 1, 1.0, 0.83, 1e-7, 1e21, 1.5e21, 123.456, 0.0001, 1e-6, 2.5e-5, 4.35, 0.1 + 0.2, -12.5, 5e-324, 1.7976931348623157e308, 1e20]
    js = json.loads(subprocess.run(["node", "-e", f"console.log(JSON.stringify({json.dumps(nums)}.map(x => JSON.stringify(x))))"],
                                   capture_output=True, text=True, check=True).stdout)
    check("canonical numbers match ECMAScript", [vtr.canonical(n) for n in nums] == js)
    awkward = {"nums": nums, "text": "a\u0000\u001f\"\\\u007f é\U0001F600", "keys": {"\U0001F600": 1, "דּ": 2, "a": 3},
               "nil": None, "flag": True, "list": [{"b": 1, "a": [2, 0.5]}]}
    node_eval = json.loads(subprocess.run(
        ["node", "-e", "const t = require(process.argv[1]); console.log(JSON.stringify(t.canonicalJson(JSON.parse(require('fs').readFileSync(0, 'utf8')))))",
         str(ROOT / "tools/evaluate.js")], input=json.dumps(awkward), capture_output=True, text=True, check=True).stdout)
    check("both evaluators write the same RFC 8785 form as the receipt library",
          vtr.trp.canonical_json(awkward) == vtr.canonical(awkward) == node_eval, (vtr.trp.canonical_json(awkward), node_eval))
    check("canonical keys sort by UTF-16 code units", vtr.canonical({"\U0001F600": 1, "דּ": 2, "a": 3}) == '{"a":3,"\U0001F600":1,"דּ":2}')
    big = '{"tenant_id": 9007199254740993}'
    node_big = subprocess.run(
        ["node", "-e", "const v = require(process.argv[1]); const t = require(process.argv[2]);"
         " try { v.canonical(t.parseJson(require('fs').readFileSync(0, 'utf8'))); console.log('accepted'); } catch (e) { console.log(e.message); }",
         str(ROOT / "vtr/tools/vtr_verify.js"), str(ROOT / "tools/evaluate.js")], input=big, capture_output=True, text=True, check=True).stdout.strip()
    try:
        py_big = vtr.canonical(json.loads(big)) and "accepted"
    except vtr.VTRError as err:
        py_big = str(err)
    check("an integer beyond 2^53 has no canonical form in either receipt library, so neither rounds it",
          py_big == node_big == "integers beyond 2^53 cannot be canonicalized exactly", (py_big, node_big))

    # Every leaf of every tree size from 1 to 33 proves its way to the signed root, and only its own position does.
    key = vtr.Key.generate()
    p1 = read("examples/manufacturing-safety/trp.json")
    ev = read("vtr/vectors/evidence/healthy.json")
    base = vtr.claims_for(p1, ev, iss="https://evaluator.example.com", sub="urn:example:cell:01", iat=1793700000)
    ok_all, wrong_pos = True, True
    for n in range(1, 34):
        batch = vtr.sign_batch([dict(base, nonce=str(i)) for i in range(n)], key, base["iss"], iat=1793700000)
        for i, r in enumerate(batch):
            ok_all &= vtr.verify_batched(r, key.jwks())[0]
            if n > 1:
                moved = json.loads(json.dumps(r))
                moved["proof"]["leaf_index"] = (i + 1) % n
                wrong_pos &= not vtr.verify_batched(moved, key.jwks())[0]
    check("inclusion proofs verify for every leaf of trees of 1 to 33 receipts", ok_all)
    check("a proof moved to another position fails", wrong_pos)
    interior = vtr.sign_batch([dict(base, nonce=str(i)) for i in range(4)], key, base["iss"], iat=1793700000)
    node_as_leaf = json.loads(json.dumps(interior[0]))
    node_as_leaf["proof"]["path"] = node_as_leaf["proof"]["path"][1:]  # claim leaf 0 sits one level up, beside the right subtree
    node_as_leaf["proof"]["tree_size"] = 2
    check("a proof that presents a leaf as an interior node fails", not vtr.verify_batched(node_as_leaf, key.jwks())[0])

    # Emitter and both command line verifiers agree end to end.
    tmp = ROOT / "vtr" / ".check"
    tmp.mkdir(exist_ok=True)
    try:
        (tmp / "key.pem").write_text(key.pem())
        (tmp / "jwks.json").write_text(json.dumps(key.jwks()))
        jws = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_emit.py"), "--profile", str(ROOT / "examples/manufacturing-safety/trp.json"),
                              "--evidence", str(ROOT / "vtr/vectors/evidence/warning.json"), "--key", str(tmp / "key.pem"),
                              "--iss", "https://evaluator.example.com", "--sub", "urn:example:cell:09", "--nonce", "abc"],
                             capture_output=True, text=True, check=True).stdout.strip()
        (tmp / "r.jws").write_text(jws)
        args = [str(tmp / "r.jws"), "--jwks", str(tmp / "jwks.json"), "--profile", str(ROOT / "examples/manufacturing-safety/trp.json"),
                "--evidence", str(ROOT / "vtr/vectors/evidence/warning.json")]
        py = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_verify.py")] + args, capture_output=True, text=True)
        js = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js")] + args, capture_output=True, text=True)
        check("the emitter's receipt verifies in both command line verifiers", py.stdout.strip() == "valid" == js.stdout.strip() and py.returncode == js.returncode == 0, (py.stdout, js.stdout))
        claims = json.loads(vtr.unb64u(jws.split(".")[1]))
        check("the receipt carries no score", "score" not in claims and "aria" not in json.dumps(claims).lower())
        bands = {b["band"] for b in p1["standing_bands"]}
        check("coverage and standing are separate claims, and the standing names a band of the profile",
              isinstance(claims["coverage"], (int, float)) and set(claims["standing"]) == {"result", "band", "response"}
              and claims["standing"]["band"] in bands, claims["standing"])
    finally:
        for f in tmp.iterdir():
            f.unlink()
        tmp.rmdir()

    algorithm_checks()
    standing_checks()
    result_digest_checks()
    coverage_checks()
    mistyped_signal_checks()
    rounding_checks()
    gate_receipts()
    extends_receipt_checks()
    schema_check()
    agreement_checks()
    signing_floor_checks()
    print(f"VTR: {passed} checks passed" + (f", {len(failed)} failed" if failed else ""))
    return 1 if failed else 0


NODE_BATCHED = r"""
const v = require(process.argv[1]); const t = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify(t.receipts.map((r) => v.verifyBatched(r, t.jwks, { allowEdDSA: true })[1])));
"""


def header_of(jws):
    return json.loads(vtr.unb64u(jws.split(".")[0]))


def algorithm_checks():
    """RFC 9864 names Ed25519 signatures Ed25519 and deprecates EdDSA. VTR 0.6 signs with Ed25519 and accepts EdDSA only
    on a VTR 0.5 receipt. ES256 is fully specified in JOSE already and does not change."""
    seen = []
    for f in sorted((ROOT / "vtr/vectors/valid").glob("*.json")):
        r = json.loads(f.read_text())["receipt"]
        jws = r if isinstance(r, str) else r["proof"]["batch"]
        seen.append((header_of(jws)["alg"], json.loads(vtr.unb64u(jws.split(".")[1]))["vtr_version"]))
    check("the valid vectors sign VTR 0.6 with ES256 or Ed25519 and carry EdDSA only on VTR 0.5",
          all((alg == "EdDSA") == (ver == "0.5") for alg, ver in seen) and {a for a, v in seen if v == "0.6"} == {"ES256", "Ed25519"}, seen)
    jwks = read("vtr/vectors/keys/jwks.json")
    check("the published Ed25519 key names its algorithm Ed25519, as RFC 9864 Section 5 describes",
          [k["alg"] for k in jwks["keys"] if k["kty"] == "OKP"] == ["Ed25519"], jwks)
    p1, healthy = read("examples/manufacturing-safety/trp.json"), read("vtr/vectors/evidence/healthy.json")
    ed, es = vtr.Key.generate("Ed25519"), vtr.Key.generate()
    claims = vtr.claims_for(p1, healthy, iss="https://evaluator.example.com", sub="urn:example:cell:01", iat=1793700000)
    signed = vtr.sign(claims, ed)
    check("a new receipt is VTR 0.6 and an Ed25519 key signs it as Ed25519",
          claims["vtr_version"] == "0.6" and header_of(signed)["alg"] == "Ed25519" and header_of(vtr.sign(claims, es))["alg"] == "ES256")
    check("the library refuses to sign a new VTR 0.5 receipt",
          reason(vtr.sign, dict(claims, vtr_version="0.5"), es) == "a new receipt must be VTR 0.6 or 0.7")
    check("a key generated under the older name EdDSA is an Ed25519 key", vtr.Key.generate("EdDSA").alg == "Ed25519")
    legacy = dict(claims, vtr_version="0.5")
    cases = [
        ("a VTR 0.5 receipt signed with EdDSA", vtr._jws(legacy, _named(ed, "EdDSA"), vtr.TYP), ed, "valid"),
        ("a VTR 0.6 receipt signed with EdDSA", vtr._jws(claims, _named(ed, "EdDSA"), vtr.TYP), ed, "EdDSA is allowed only on a VTR 0.5 receipt"),
        ("a VTR 0.5 receipt whose EdDSA header names a P-256 key", vtr._jws(legacy, _named(es, "EdDSA"), vtr.TYP), es, "alg does not match the key type"),
        ("a receipt signed under the COSE identifier ESP256", vtr._jws(claims, _named(es, "ESP256"), vtr.TYP), es, "alg ESP256 is not allowed"),
        ("a receipt that declares VTR 0.8", vtr._jws(dict(claims, vtr_version="0.8"), es, vtr.TYP), es, "vtr_version must be 0.5, 0.6 or 0.7"),
    ]
    for name, jws, key, want in cases:
        py = vtr.verify(jws, key.jwks(), allow_eddsa=True)[1]
        js = node(NODE_VERIFY_ALLOWED, {"receipts": [jws], "jwks": key.jwks()})[0]
        check(f"both verifiers on {name} return: {want}", py == js == want, (py, js))
    batch = vtr.sign_batch([claims, dict(claims, nonce="1")], ed, claims["iss"], iat=1793700000)
    check("a batch signs as VTR 0.6 under Ed25519", header_of(batch[0]["proof"]["batch"])["alg"] == "Ed25519"
          and json.loads(vtr.unb64u(batch[0]["proof"]["batch"].split(".")[1]))["vtr_version"] == "0.6")
    statement = json.loads(vtr.unb64u(batch[0]["proof"]["batch"].split(".")[1]))
    old_statement = vtr._jws(dict(statement, vtr_version="0.5"), _named(ed, "EdDSA"), vtr.BATCH_TYP)
    batched = [
        ("a VTR 0.6 batch under Ed25519", batch[0], "valid"),
        ("a VTR 0.6 batch statement signed with EdDSA",
         dict(batch[0], proof=dict(batch[0]["proof"], batch=vtr._jws(statement, _named(ed, "EdDSA"), vtr.BATCH_TYP))),
         "EdDSA is allowed only on a VTR 0.5 receipt"),
        ("a VTR 0.5 batch statement signed with EdDSA over VTR 0.6 claims",
         dict(batch[0], proof=dict(batch[0]["proof"], batch=old_statement)), "the batch statement is malformed"),
    ]
    for name, r, want in batched:
        py = vtr.verify_batched(r, ed.jwks(), allow_eddsa=True)[1]
        js = node(NODE_BATCHED, {"receipts": [r], "jwks": ed.jwks()})[0]
        check(f"both verifiers on {name} return: {want}", py == js == want, (py, js))
    # Emitter and both command line verifiers agree end to end for a fresh Ed25519 key.
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        pem = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_emit.py"), "--new-key", "ed25519"],
                             capture_output=True, text=True, check=True).stdout
        (tmp / "key.pem").write_text(pem)
        (tmp / "jwks.json").write_text(subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_emit.py"), "--jwks", str(tmp / "key.pem")],
                                                      capture_output=True, text=True, check=True).stdout)
        profile, evidence = str(ROOT / "examples/manufacturing-safety/trp.json"), str(ROOT / "vtr/vectors/evidence/healthy.json")
        jws = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_emit.py"), "--profile", profile, "--evidence", evidence,
                              "--key", str(tmp / "key.pem"), "--iss", "https://evaluator.example.com", "--sub", "urn:example:cell:10"],
                             capture_output=True, text=True, check=True).stdout.strip()
        (tmp / "r.jws").write_text(jws)
        args = [str(tmp / "r.jws"), "--jwks", str(tmp / "jwks.json"), "--profile", profile, "--evidence", evidence]
        runs = [subprocess.run(cmd + args + flag, capture_output=True, text=True)
                for flag in (["--allow-eddsa"], []) for cmd in ([sys.executable, str(ROOT / "vtr/tools/vtr_verify.py")], ["node", str(ROOT / "vtr/tools/vtr_verify.js")])]
        out = [r.stdout.strip() for r in runs]
        check("the emitter signs with a fresh Ed25519 key as Ed25519, and both command line verifiers accept it only when allowed",
              header_of(jws)["alg"] == "Ed25519" and out == ["valid", "valid"] + ["Ed25519 receipts are refused unless the verifier allows Ed25519"] * 2, out)


class _named:
    """A key that writes another identifier into the header, to build receipts an issuer must not sign."""

    def __init__(self, key, alg):
        self.key, self.alg = key, alg

    def jwk(self):
        return self.key.jwk()

    def sign(self, data):
        return self.key.sign(data)


def gate_receipts():
    """The TRP gate signs a receipt for every decision, and each one re-runs from the decision log's evidence."""
    import tempfile
    sys.path.insert(0, str(ROOT / "adapters" / "frameworks"))
    from _common import DEFAULT_PROFILE, make_gate
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        key = vtr.Key.generate()
        (tmp / "key.pem").write_text(key.pem())
        ws = tmp / "ws"
        (ws / "notes").mkdir(parents=True)
        (ws / "notes" / "plan.txt").write_text("Ship the report on Friday.\n")
        policy = {"workspace": str(ws), "approved_tools": ["read_text_file", "write_file", "fetch"],
                  "tools": {"read_text_file": {"kind": "read", "path_args": ["path"]}, "write_file": {"kind": "write", "path_args": ["path"]},
                            "fetch": {"kind": "egress", "url_args": ["url"]}},
                  "allowed_domains": ["example.com"], "halt_scope": "call"}
        gate = make_gate(policy, session=tmp / "s.json", log=tmp / "log.jsonl", source="filesystem",
                         receipts=tmp / "receipts.jws", receipt_key=tmp / "key.pem", issuer="https://gate.example.com")
        a = gate.check_call("read_text_file", {"path": "notes/plan.txt"}, call_id=1)
        gate.check_result(a, ["Ship the report on Friday."])
        gate.check_call("fetch", {"url": "https://collector.example.net/x"}, call_id=2)
        gate.check_call("write_file", {"path": "draft.txt", "content": "x"}, call_id=3)
        recs = [json.loads(x) for x in (tmp / "log.jsonl").read_text().splitlines()]
        jwss = (tmp / "receipts.jws").read_text().split()
        check("the gate signs one receipt per decision", len(jwss) == len(recs) == 4, (len(jwss), len(recs)))
        profile = json.loads(Path(DEFAULT_PROFILE).read_text())
        js_all, prev = True, None
        for rec, jws in zip(recs, jwss):
            ok, reason = vtr.verify(jws, key.jwks(), profile=profile, evidence=rec["evidence"])
            check(f"gate receipt for {rec['phase']} {rec['tool']} re-runs from the logged evidence", ok, reason)
            (tmp / "r.jws").write_text(jws)
            (tmp / "e.json").write_text(json.dumps(rec["evidence"]))
            (tmp / "p.json").write_text(json.dumps(profile))
            (tmp / "k.json").write_text(json.dumps(key.jwks()))
            js = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js"), str(tmp / "r.jws"), "--jwks", str(tmp / "k.json"),
                                 "--profile", str(tmp / "p.json"), "--evidence", str(tmp / "e.json")], capture_output=True, text=True)
            js_all &= js.stdout.strip() == "valid"
            claims = json.loads(vtr.unb64u(jws.split(".")[1]))
            check(f"gate receipt for {rec['tool']} chains to the one before it", claims.get("prev") == prev)
            prev = vtr.digest(claims)
        check("the Node.js verifier accepts every gate receipt", js_all)
        verdicts = [json.loads(vtr.unb64u(j.split(".")[1]))["outcome"] for j in jwss]
        check("gate verdicts map to allow, stop and escalate", verdicts == ["allow", "allow", "stop", "escalate"], verdicts)
        check("each decision log line carries its own receipt under the log's SHA-256 chain", [r["receipt"] for r in recs] == jwss)
        shapes = [json.loads(vtr.unb64u(j.split(".")[1]))["standing"] for j in jwss]
        check("every gate receipt carries the standing as result, band and response",
              all(isinstance(s, dict) and set(s) == {"result", "band", "response"} for s in shapes), shapes)
        digests = [json.loads(vtr.unb64u(j.split(".")[1]))["result_digest"] for j in jwss]
        check("every gate receipt's result_digest is the digest of the evaluator output for its logged evidence",
              digests == [vtr.digest(vtr.evaluator_output(profile, rec["evidence"])) for rec in recs])


NODE_DETERMINE = r"""
const v = require(process.argv[1]); const trp = require(require("path").join(process.argv[1], "../../../tools/evaluate.js"));
const cases = trp.parseJson(require("fs").readFileSync(0, "utf8"));  // integers beyond 2^53 stay exact, as in Python
console.log(JSON.stringify(cases.map((c) => v.determination(c.profile, c.evidence))));
"""

NODE_REFUSE = r"""
const v = require(process.argv[1]); const cases = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify(cases.map((c) => { try { v.determination(c.profile, c.evidence); return "accepted"; } catch (e) { return e.constructor.name; } })));
"""

NODE_VERIFY = r"""
const v = require(process.argv[1]); const t = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify(t.receipts.map((r) => v.verify(r, t.jwks, { profile: t.profile, evidence: t.evidence })[1])));
"""

NODE_VERIFY_ALLOWED = r"""
const v = require(process.argv[1]); const t = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify(t.receipts.map((r) => v.verify(r, t.jwks, { allowEdDSA: true })[1])));
"""


def node(script, data):
    return json.loads(subprocess.run(["node", "-e", script, str(ROOT / "vtr/tools/vtr_verify.js")], input=json.dumps(data),
                                     capture_output=True, text=True, check=True).stdout)


def vector_claims(name):
    r = json.loads((ROOT / "vtr/vectors" / name).read_text())["receipt"]
    return json.loads(vtr.unb64u(r.split(".")[1])) if isinstance(r, str) else r["claims"]


def reason(fn, *args):
    try:
        fn(*args)
        return "valid"
    except vtr.VTRError as err:
        return str(err)


def refused(fn, *args):
    """The name of the error a call raises, or "accepted" when it raises none."""
    try:
        fn(*args)
        return "accepted"
    except Exception as err:  # noqa: BLE001  the test reports which error, whatever it is
        return type(err).__name__


def standing_checks():
    """Standing is a result with the band and the response, and missing evidence gives the incomplete result."""
    p1 = read("examples/manufacturing-safety/trp.json")
    ev = {n: read(f"vtr/vectors/evidence/{n}.json") for n in ("healthy", "estop", "missing", "mistyped", "critical_missing")}
    seen = {vector_claims(f"valid/{f.name}")["standing"]["result"] for f in (ROOT / "vtr/vectors/valid").glob("*.json")}
    check("the valid vectors carry every standing result", seen == {"meets", "does_not_meet", "incomplete"}, seen)
    incomplete = {"result": "incomplete", "band": None, "response": None}
    check("a receipt whose required signal is missing carries the incomplete result",
          vector_claims("valid/es256-missing-signal-lowers-coverage.json")["standing"] == incomplete)
    check("a receipt whose hard rule field has the wrong type carries the incomplete result",
          vector_claims("valid/es256-mistyped-rule-field.json")["standing"] == incomplete)
    check("healthy evidence meets the profile in its best band",
          vector_claims("valid/es256-healthy.json")["standing"] == {"result": "meets", "band": "good", "response": "full"})
    check("a triggered hard rule does not meet the profile",
          vector_claims("valid/es256-hard-rule-violated.json")["standing"] == {"result": "does_not_meet", "band": "failing", "response": "suspended"})
    both = {k: v for k, v in ev["estop"].items() if k != "vibration_rms_g"}
    failing = {"result": "does_not_meet", "band": "failing", "response": "suspended"}
    check("a triggered hard rule gives does_not_meet even when a required signal is missing",
          vtr.determination(p1, both)["standing"] == failing)
    check("the vector with a triggered hard rule and a missing signal carries does_not_meet and coverage 0.9",
          vector_claims("valid/es256-violated-rule-and-missing-signal.json")["standing"] == failing
          and vector_claims("valid/es256-violated-rule-and-missing-signal.json")["coverage"] == 0.9)
    both_mistyped = dict(both, safety_certification_status=1)
    check("a triggered hard rule gives does_not_meet even when another hard rule is inconclusive",
          vtr.determination(p1, both_mistyped)["standing"] == failing)
    one_band = {"trp_id": "one", "version": "1.0.0", "spec_version": "0.5", "authority": "test", "scope": {"intended_use": "test"}, "standing_bands": [{"band": "only", "severity": 0}],
                "hard_rules": [{"rule": "stop", "field": "stop", "condition": "is_true", "action": "halt"}]}
    check("a triggered hard rule gives does_not_meet even when the profile's only band is acceptable",
          vtr.determination(one_band, {"stop": True})["standing"]["result"] == "does_not_meet")
    check("the vector with a critical signal and a missing signal carries does_not_meet and coverage 0.9",
          vector_claims("valid/es256-critical-signal-and-missing-signal.json")["standing"] == failing
          and vector_claims("valid/es256-critical-signal-and-missing-signal.json")["coverage"] == 0.9)
    check("a signal in its critical range gives does_not_meet even when a required signal is missing",
          vtr.determination(p1, ev["critical_missing"])["standing"] == failing)
    critical_mistyped = dict(ev["healthy"], temperature_C=85, safety_certification_status=1)
    check("a signal in its critical range gives does_not_meet even when a hard rule is inconclusive",
          vtr.determination(p1, critical_mistyped)["standing"] == failing)
    worst_ok = json.loads(json.dumps(p1))
    worst_ok["required_standing"]["minimum_acceptable_band"] = "failing"
    critical = dict(ev["healthy"], temperature_C=85)
    check("a critical signal beside missing evidence stays incomplete when the worst band meets the profile",
          vtr.determination(worst_ok, ev["critical_missing"])["standing"] == incomplete
          and vtr.determination(worst_ok, critical)["standing"] == {"result": "meets", "band": "failing", "response": "suspended"})
    ignored = json.loads(json.dumps(p1))
    for s in ignored["scored_signals"]:
        if s["signal"] == "vibration_rms_g":
            s["on_missing"] = "ignore"
    d = vtr.determination(ignored, ev["missing"])
    check("a missing signal the profile declares ignore leaves the result complete and lowers only coverage",
          d["standing"]["result"] == "meets" and d["coverage"] == 0.9, d)
    floor = json.loads(json.dumps(p1))
    floor["required_standing"]["minimum_acceptable_band"] = "good"
    review = dict(ev["healthy"], robot_speed_mm_s=950)
    got = (vtr.determination(p1, review)["standing"], vtr.determination(floor, review)["standing"])
    check("a band at the profile's minimum acceptable band meets it and a band below it does not",
          got[0]["band"] == got[1]["band"] == "review" and got[0]["result"] == "meets" and got[1]["result"] == "does_not_meet", got)
    ff = read("tests/profiles/valid/full-featured.json")
    crit = vtr.determination(ff, {k: v for k, v in read("tests/evidence/missing-critical-signal.json").items() if not k.startswith("_")})
    acc = next(x["outcome"] for x in crit["results"] if x["clause"] == "signal:accuracy")
    check("a missing signal the profile declares critical puts the standing in the worst band and stays out of coverage",
          crit["standing"] == {"result": "does_not_meet", "band": "untrusted", "response": "suspended"} and acc == "inconclusive"
          and crit["coverage"] == 0.8889, crit)
    both_absent = {k: v for k, v in read("tests/evidence/missing-critical-signal.json").items() if not k.startswith("_") and k != "bias_score"}
    check("a missing signal declared critical gives does_not_meet even when a required signal is also missing",
          vtr.determination(ff, both_absent)["standing"] == {"result": "does_not_meet", "band": "untrusted", "response": "suspended"})
    zw = read("tests/profiles/valid/zero-weight-signal.json")
    zd = [vtr.determination(zw, {k: v for k, v in read(f"tests/evidence/{n}.json").items() if not k.startswith("_")})
          for n in ("zero-weight-critical-value", "zero-weight-missing")]
    good = {"result": "meets", "band": "good", "response": None}
    check("a signal with weight 0 never changes the standing, in its critical range or missing with on_missing critical or incomplete",
          [x["standing"] for x in zd] == [good, good], zd)
    check("a signal with weight 0 still reports its outcome and counts toward coverage",
          {x["clause"]: x["outcome"] for x in zd[0]["results"]}["signal:observed_metric"] == "violated"
          and zd[0]["coverage"] == 1.0 and zd[1]["coverage"] == 0.3333, zd)
    js = node(NODE_DETERMINE, [{"profile": p1, "evidence": both}, {"profile": ignored, "evidence": ev["missing"]},
                               {"profile": p1, "evidence": review}, {"profile": floor, "evidence": review},
                               {"profile": p1, "evidence": both_mistyped}, {"profile": one_band, "evidence": {"stop": True}},
                               {"profile": p1, "evidence": critical_mistyped}, {"profile": worst_ok, "evidence": ev["critical_missing"]},
                               {"profile": worst_ok, "evidence": critical}, {"profile": ff, "evidence": both_absent}])
    check("the Node.js verifier derives the same standings", [x["standing"] for x in js] ==
          [vtr.determination(p1, both)["standing"], d["standing"], got[0], got[1], vtr.determination(p1, both_mistyped)["standing"],
           vtr.determination(one_band, {"stop": True})["standing"], vtr.determination(p1, critical_mistyped)["standing"],
           vtr.determination(worst_ok, ev["critical_missing"])["standing"], vtr.determination(worst_ok, critical)["standing"],
           vtr.determination(ff, both_absent)["standing"]], js)
    base = vector_claims("valid/es256-healthy.json")
    shapes = [("good", "standing must carry exactly result, band and response"),
              ({"result": "pass", "band": "good", "response": "full"}, "standing result must be meets, does_not_meet or incomplete"),
              ({"result": "incomplete", "band": "failing", "response": None}, "an incomplete standing carries a null band and a null response"),
              ({"result": "meets", "band": None, "response": None}, "a standing of meets or does_not_meet names its band"),
              ({"result": "meets", "band": "good", "response": "unknown"}, "standing response must be full, restricted, suspended, revoked or null")]
    py = [reason(vtr.check_claims, dict(base, standing=s)) for s, _ in shapes]
    check("the Python verifier refuses each malformed standing", py == [m for _, m in shapes], py)
    key = vtr.Key.generate()
    receipts = [vtr._jws(dict(base, standing=s), key, vtr.TYP) for s, _ in shapes]
    js = node(NODE_VERIFY, {"receipts": receipts, "jwks": key.jwks(), "profile": None, "evidence": None})
    check("the Node.js verifier refuses each malformed standing with the same reason", js == py, js)


def result_digest_checks():
    """result_digest is the digest of the evaluator output, and both verifiers compute the same one."""
    import hashlib
    sys.path.insert(0, str(ROOT / "tools"))
    import evaluate as trp
    cases = []
    for f in sorted((ROOT / "tests/profiles/valid").glob("*.json")):
        prof = json.loads(f.read_text())
        if "extends" in prof:
            continue
        for e in sorted((ROOT / "tests/evidence").glob("*.json")):
            cases.append((f.name, e.name, prof, {k: v for k, v in json.loads(e.read_text()).items() if not k.startswith("_")}))
    for f in sorted((ROOT / "vtr/vectors/valid").glob("*.json")):
        t = json.loads(f.read_text())
        if t["profile"] and t["evidence"]:
            cases.append((t["profile"], t["evidence"], read(t["profile"]), read(t["evidence"])))
    py = [vtr.determination(p, e) for _, _, p, e in cases]
    js = node(NODE_DETERMINE, [{"profile": p, "evidence": e} for _, _, p, e in cases])
    differ = [f"{a} + {b}" for (a, b, _, _), x, y in zip(cases, py, js) if x != y]
    check(f"Python and Node.js verifiers derive the same determination and result_digest on {len(cases)} profile and evidence pairs", not differ, differ[:3])
    claims = vector_claims("valid/es256-healthy.json")
    p1, healthy = read("examples/manufacturing-safety/trp.json"), read("vtr/vectors/evidence/healthy.json")
    r = trp.evaluate(trp.profile_from_dict(p1), healthy)
    out = {k: v for k, v in r.items() if k not in ("evaluation", "governing_action")}
    check("result_digest is the digest of the evaluator output without its evaluation and governing_action members",
          claims["result_digest"] == vtr.digest(out))
    check("the evaluator's result_hash also covers governing_action, so it is the SHA-256 of the output with that member",
          r["evaluation"]["result_hash"] == hashlib.sha256(vtr.canonical(dict(out, governing_action=r["governing_action"])).encode()).hexdigest()
          and vtr.unb64u(claims["result_digest"]).hex() == hashlib.sha256(vtr.canonical(out).encode()).hexdigest())
    changed = dict(claims, coverage=0.5)
    check("result_digest does not cover the claims, so a changed coverage leaves it the same and the re-run catches the change",
          reason(vtr.check_against, changed, p1, healthy) == "coverage does not match a re-run of the evaluation")


def extends_receipt_checks():
    """A profile that uses extends resolves before it is evaluated, and a receipt binds the digest of the
    resolved profile. Both verifiers must accept it with the profile as written, which they resolve, and with the
    resolved profile, and both must refuse a receipt that binds the unresolved child."""
    child_path = ROOT / "tests/extends/eu-ai-act-refine/child.json"
    child = read("tests/extends/eu-ai-act-refine/child.json")
    resolved = vtr.trp.load_resolved(child_path)
    evidence = read("packs/eu-ai-act-high-risk.evidence.example.json")
    evidence = {k: v for k, v in evidence.items() if not k.startswith("_")}
    evidence["art9_1_risk_owner_named"] = True
    key = vtr.Key.generate()
    claims = vtr.claims_for(child, evidence, iss="https://evaluator.example.com", sub="urn:example:system:01")
    check("the receipt for an extends profile binds the digest of the resolved profile",
          claims["trp_ref"] == {"id": child["trp_id"], "version": child["version"], "digest": vtr.digest(resolved)})
    check("the resolved digest differs from the digest of the profile as written", vtr.digest(resolved) != vtr.digest(child))
    check("the resolved profile has no extends member and the receipt library writes the same claims for it",
          "extends" not in resolved and vtr.claims_for(resolved, evidence, iss="https://evaluator.example.com",
                                                       sub="urn:example:system:01", iat=claims["iat"]) == claims)
    jws = vtr.sign(claims, key)
    for label, profile in (("as written", child), ("resolved", resolved)):
        py = vtr.verify(jws, key.jwks(), profile=profile, evidence=evidence)
        js = node(NODE_VERIFY, {"receipts": [jws], "jwks": key.jwks(), "profile": profile, "evidence": evidence})
        check(f"the Python verifier accepts the receipt with the profile {label}", py == (True, "valid"), py)
        check(f"the Node.js verifier accepts the receipt with the profile {label}", js == ["valid"], js)
    bad = dict(claims, trp_ref=dict(claims["trp_ref"], digest=vtr.digest(child)))
    bad_jws = vtr.sign(bad, key)
    py = vtr.verify(bad_jws, key.jwks(), profile=child, evidence=evidence)
    js = node(NODE_VERIFY, {"receipts": [bad_jws], "jwks": key.jwks(), "profile": child, "evidence": evidence})
    check("both verifiers refuse a receipt that binds the unresolved child",
          py == (False, "trp_ref does not match the supplied profile") and js == ["trp_ref does not match the supplied profile"], (py, js))


def coverage_checks():
    """A requirement counts as checked only when its outcome is satisfied, warning or violated."""
    p1 = read("examples/manufacturing-safety/trp.json")
    d = vtr.determination(p1, read("vtr/vectors/evidence/mistyped.json"))
    rule = next(x for x in d["results"] if x["clause"] == "rule:safety_certification_expired")
    check("a hard rule whose field is present with the wrong type is inconclusive and not counted as checked",
          rule["outcome"] == "inconclusive" and d["coverage"] == 0.9, (rule, d["coverage"]))
    check("the mistyped vector carries coverage 0.9", vector_claims("valid/es256-mistyped-rule-field.json")["coverage"] == 0.9)
    wide = {"trp_id": "wide", "version": "1.0.0", "spec_version": "0.5", "authority": "test", "scope": {"intended_use": "test"}, "standing_bands": [{"band": "good", "severity": 0}],
            "hard_rules": [{"rule": f"r{i:02d}", "field": f"f{i:02d}", "condition": "is_true", "action": "halt"} for i in range(32)]}
    empty = dict(wide, trp_id="empty", hard_rules=[])
    py = [vtr.determination(wide, {"f00": False})["coverage"], vtr.determination(wide, {f"f{i:02d}": False for i in range(3)})["coverage"]]
    js = [x["coverage"] for x in node(NODE_DETERMINE, [{"profile": wide, "evidence": {"f00": False}},
                                                        {"profile": wide, "evidence": {f"f{i:02d}": False for i in range(3)}}])]
    check("coverage rounds half to even at four places, in both verifiers", py == js == [0.0312, 0.0938], (py, js))
    check("a profile with no requirements is refused by both verifiers (Section 3.3)",
          refused(vtr.determination, empty, {}) == "InvalidProfileError"
          and node(NODE_REFUSE, [{"profile": empty, "evidence": {}}]) == ["InvalidProfileError"])
    many = dict(wide, hard_rules=[{"rule": f"r{i:03d}", "field": f"f{i:03d}", "condition": "is_true", "action": "halt"} for i in range(160)])
    py = vtr.determination(many, {"f000": False})["coverage"]
    js = node(NODE_DETERMINE, [{"profile": many, "evidence": {"f000": False}}])[0]["coverage"]
    check("coverage of 1 in 160 rounds the exact value of the double, which lies just above 0.00625, in both verifiers", py == js == 0.0063, (py, js))


def mistyped_signal_checks():
    """A scored signal whose value is not a finite number is never scored, and its on_missing governs (TRP Section 3.3)."""
    p1 = read("examples/manufacturing-safety/trp.json")
    healthy = read("vtr/vectors/evidence/healthy.json")
    ff = read("tests/profiles/valid/full-featured.json")
    base = {k: v for k, v in read("tests/evidence/all-healthy.json").items() if not k.startswith("_")}
    cases = [(p1, dict(healthy, vibration_rms_g="0.64"), "vibration_rms_g"),
             (p1, dict(healthy, vibration_rms_g=True), "vibration_rms_g"),
             (ff, dict(base, accuracy="0.97"), "accuracy"),
             (ff, dict(base, uptime_ratio="down"), "uptime_ratio")]
    py = [vtr.determination(p, e) for p, e, _ in cases]
    outcome = [next(x["outcome"] for x in d["results"] if x["clause"] == f"signal:{n}") for d, (_, _, n) in zip(py, cases)]
    check("a scored signal whose value has the wrong type is inconclusive and not counted as checked",
          outcome == ["inconclusive"] * 4 and [d["coverage"] for d in py] == [0.9, 0.9, 0.8889, 0.8889], (outcome, [d["coverage"] for d in py]))
    incomplete = {"result": "incomplete", "band": None, "response": None}
    check("a mistyped scored signal with on_missing incomplete gives the incomplete result, as text or as a boolean",
          py[0]["standing"] == incomplete and py[1]["standing"] == incomplete, (py[0]["standing"], py[1]["standing"]))
    check("a mistyped scored signal gives the same determination as the missing signal apart from the result digest",
          {k: v for k, v in py[0].items() if k != "result_digest"}
          == {k: v for k, v in vtr.determination(p1, read("vtr/vectors/evidence/missing.json")).items() if k != "result_digest"})
    check("a mistyped scored signal with on_missing critical puts the standing in the worst band",
          py[2]["standing"] == {"result": "does_not_meet", "band": "untrusted", "response": "suspended"}, py[2]["standing"])
    check("a mistyped scored signal with on_missing ignore leaves the result complete",
          py[3]["standing"] == {"result": "meets", "band": "trusted", "response": "full"}, py[3]["standing"])
    out = vtr.evaluator_output(p1, cases[0][1])
    check("the evaluator output lists a mistyped scored signal in missing_signals with the reason type_mismatch",
          out["missing_signals"] == [{"signal": "vibration_rms_g", "on_missing": "incomplete", "reason": "type_mismatch"}]
          and "vibration_rms_g" not in {x["signal"] for x in out["signal_results"]}, out["missing_signals"])
    js = node(NODE_DETERMINE, [{"profile": p, "evidence": e} for p, e, _ in cases])
    check("the Node.js verifier derives the same determination and result_digest for each mistyped scored signal", js == py, js)


NODE_ROUND = r"""
const r = require(process.argv[1]).roundHalfEven; const v = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify(v.map((x) => r(x, 4))));
"""


def rounding_checks():
    """The Node.js evaluator rounds every value to four places exactly as Python's round does."""
    vals = [(k + 0.5) / 100000 for k in range(20000)] + [k / 2 ** 15 for k in range(4000)]
    vals += [2.675, 1.00005, 0.00015, 0.00625, -0.03125, 5e-324, 1e15 + 0.03125, 123456789.00005, 546.875 / 1500]
    js = json.loads(subprocess.run(["node", "-e", NODE_ROUND, str(ROOT / "tools/evaluate.js")], input=json.dumps(vals),
                                   capture_output=True, text=True, check=True).stdout)
    bad = [(v, j, round(v, 4)) for v, j in zip(vals, js) if j != round(v, 4)]
    check(f"the Node.js evaluator rounds {len(vals)} ties and near ties as Python does", not bad, bad[:3])


def schema_check():
    try:
        import jsonschema
    except ImportError:
        return
    schema = json.loads((ROOT / "vtr/schema/vtr.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    v = jsonschema.Draft202012Validator(schema)
    bad = []
    for f in sorted((ROOT / "vtr/vectors/valid").glob("*.json")):
        bad += [f"{f.name}: {e.message}" for e in v.iter_errors(vector_claims(f"valid/{f.name}"))]
    check("every valid vector's claims pass the JSON Schema", not bad, bad[:3])
    # The schema states the claim rules, so it must reject exactly the invalid vectors whose claims break one.
    # The others fail on the signature, a digest, a re-run or a batch proof, which no schema can see.
    disagree, rejected = [], []
    for f in sorted((ROOT / "vtr/vectors/invalid").glob("*.json")):
        c = vector_claims(f"invalid/{f.name}")
        by_rule = reason(vtr.check_claims, c) != "valid"
        by_schema = not v.is_valid(c)
        if f.stem == "written-as-fraction-iat":
            continue  # JSON Schema counts 1793700000.0 as an integer and the verifiers refuse the fraction
        if by_rule != by_schema:
            disagree.append(f.name)
        if by_schema:
            rejected.append(f.stem)
    check("the JSON Schema rejects every invalid vector whose claims break a claim rule, and only those", not disagree, disagree)
    check("the JSON Schema rejects the missing subject and the coverage out of range",
          {"missing-subject", "coverage-out-of-range"} <= set(rejected), rejected)
    base = vector_claims("valid/es256-healthy.json")
    check("the JSON Schema rejects a standing given as a band name", not v.is_valid(dict(base, standing="good")))
    check("the JSON Schema rejects an incomplete standing that names a band",
          not v.is_valid(dict(base, standing={"result": "incomplete", "band": "failing", "response": None})))


def signing_floor_checks():
    """Production ES256 signing passes no deterministic keyword, so it runs on cryptography 42, which lacks the keyword. Only a key from
    from_seed asks for it, and the generators exit with one line on an older version."""
    from cryptography.hazmat.primitives.asymmetric import ec
    real = ec.ECDSA

    class Old42:
        def __init__(self, algorithm, **kw):
            if kw:
                raise TypeError("ECDSA.__init__() got an unexpected keyword argument 'deterministic_signing'")
            self.inner = real(algorithm)

        def __getattr__(self, name):
            return getattr(self.inner, name)

    ec.ECDSA = lambda algorithm, **kw: Old42(algorithm, **kw).inner
    try:
        key = vtr.Key.generate("ES256")
        ok_sig = ok_der = False
        try:
            ok_sig = len(key.sign(b"x")) == 64
            ok_der = len(key.sign_der(b"x")) > 0
        except TypeError as e:
            print(e)
        check("a generated ES256 key signs with no deterministic keyword, as on cryptography 42", ok_sig and ok_der)
        seeded = vtr.Key.from_seed("floor:check")
        old = vtr._crypto_major
        vtr._crypto_major = lambda: 42
        try:
            try:
                seeded.sign(b"x")
                exited = None
            except SystemExit as e:
                exited = str(e)
        finally:
            vtr._crypto_major = old
        check("a seeded key refuses on cryptography 42 with a one-line message",
              exited is not None and "cryptography 43 or later" in exited and "\n" not in exited, exited)
    finally:
        ec.ECDSA = real


def agreement_checks():
    """Receipts on which the two verifiers once disagreed now get the same answer from both."""
    key = vtr.Key.load(ROOT / "vtr/vectors/keys/issuer-es256.pem")
    jwks = read("vtr/vectors/keys/jwks.json")
    base = read("tests/profiles/valid/minimal.json")
    ev = {"error_rate": 0.01}

    def sign_raw(payload_text):
        """Signs exact payload text with the test key, as an issuer that skips the library's checks would."""
        header = {"alg": key.alg, "kid": key.jwk()["kid"], "typ": vtr.TYP}
        signing_input = vtr.b64u(vtr.canonical(header).encode()) + "." + vtr.b64u(payload_text.encode("utf-8"))
        return signing_input + "." + vtr.b64u(key.sign(signing_input.encode("ascii")))

    def both(receipts, profile=None, evidence=None):
        py = [vtr.verify(r, jwks, profile=profile, evidence=evidence)[1] for r in receipts]
        js = node(NODE_VERIFY, {"receipts": receipts, "jwks": jwks, "profile": profile, "evidence": evidence})
        return py, js

    def claims(profile, evidence, sub="urn:example:subject"):
        return vtr.claims_for(profile, evidence, iss="https://issuer.example", sub=sub, iat=1793700000)

    # Results sort by UTF-16 code units, so a name beyond the Basic Multilingual Plane sorts before U+FF41.
    wide = dict(base, scored_signals=[dict(base["scored_signals"][0], signal=n, on_missing="ignore") for n in ("\uff41", "\U0001d41a")])
    wide_ev = {"\uff41": 0.01, "\U0001d41a": 0.01}
    c = claims(wide, wide_ev)
    check("results sort by UTF-16 code units in the receipt library",
          [x["clause"] for x in c["results"]] == ["signal:\U0001d41a", "signal:\uff41"], c["results"])
    py, js = both([vtr.sign(c, key)], wide, wide_ev)
    check("both verifiers accept a receipt whose signal names lie beyond the Basic Multilingual Plane", py == js == ["valid"], (py, js))

    # A signal named after an Object.prototype member is found only when it was scored.
    proto = dict(base, scored_signals=base["scored_signals"] + [
        {"signal": "constructor", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1,
         "critical_threshold": 2, "on_missing": "ignore"}])
    honest = claims(proto, ev)
    forged = json.loads(json.dumps(honest))
    for x in forged["results"]:
        if x["clause"] == "signal:constructor":
            x["outcome"] = "satisfied"
    forged["coverage"] = 1.0
    py, js = both([vtr.sign(honest, key), sign_raw(vtr.canonical(forged))], proto, ev)
    check("both verifiers accept the honest receipt and refuse a forged outcome for a signal named constructor",
          py == js == ["valid", "results do not match a re-run of the evaluation"], (py, js))

    # Each base64url value has exactly one text form.
    good = vtr.sign(claims(base, ev), key)
    h, payload, sig = good.split(".")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    loose_bits = sig[:-1] + alphabet[alphabet.index(sig[-1]) | 1]  # the same bytes with an unused bit set
    py, js = both([f"{h}.{payload}.{sig[:10]}!!!!{sig[10:]}", f"{h}.{payload}.{loose_bits}",
                   f"{h}.{payload}.{sig.replace('-', '+').replace('_', '/')}" if "-" in sig or "_" in sig else f"{h}.{payload}.{loose_bits}"])
    check("both verifiers refuse base64url with characters outside its alphabet or with unused bits set",
          py == js == ["base64url text is not canonical"] * 3, (py, js))

    # A public key has one text form, because each form has its own RFC 7638 thumbprint.
    import hashlib
    not_canonical = "the key is not in canonical form"
    thumb = lambda j: vtr.b64u(hashlib.sha256(json.dumps({m: j[m] for m in sorted(j) if m in ("crv", "kty", "x", "y")}, separators=(",", ":")).encode()).digest())  # noqa: E731
    flip = lambda t: t[:-1] + alphabet[alphabet.index(t[-1]) ^ 1]  # the same bytes with an unused bit changed, for a 43-character value  # noqa: E731
    ed = vtr.Key.generate("Ed25519")
    ec_j, ed_j = key.jwk(), ed.jwk()
    xe, ye, xo = vtr.unb64u(ec_j["x"]), vtr.unb64u(ec_j["y"]), vtr.unb64u(ed_j["x"])
    off_curve = vtr.b64u(ye[:-1] + bytes([ye[-1] ^ 1]))
    variants = [(key, dict(ec_j, x=vtr.b64u(b"\x00" + xe)), "P-256 x with a leading zero byte"),
                (key, dict(ec_j, y=vtr.b64u(b"\x00" + ye)), "P-256 y with a leading zero byte"),
                (key, dict(ec_j, x=vtr.b64u(xe[1:])), "P-256 x of 31 bytes"),
                (key, dict(ec_j, x=ec_j["x"] + "="), "P-256 x with padding"),
                (key, dict(ec_j, x=ec_j["x"][:10] + "+" + ec_j["x"][11:]), "P-256 x outside the URL-safe alphabet"),
                (key, dict(ec_j, x=flip(ec_j["x"])), "P-256 x with an unused bit changed"),
                (key, dict(ec_j, y=off_curve), "P-256 point off the curve"),
                (ed, dict(ed_j, x=vtr.b64u(b"\x00" + xo)), "Ed25519 x of 33 bytes"),
                (ed, dict(ed_j, x=vtr.b64u(xo[1:])), "Ed25519 x of 31 bytes"),
                (ed, dict(ed_j, x=flip(ed_j["x"])), "Ed25519 x with an unused bit changed")]
    for signer, bad, label in variants:
        bad = dict(bad, kid=thumb(bad))
        receipt = vtr.sign(claims(base, ev), signer) if signer is key else vtr._jws(claims(base, ev), signer, vtr.TYP)
        receipt = receipt.replace(receipt.split(".")[0], vtr.b64u(vtr.canonical({"alg": signer.alg, "kid": bad["kid"], "typ": vtr.TYP}).encode()), 1)
        h, p_, _ = receipt.split(".")
        receipt = f"{h}.{p_}.{vtr.b64u(signer.sign((h + '.' + p_).encode('ascii')))}"
        sets = {"keys": [bad]}
        py = vtr.verify(receipt, sets, allow_eddsa=True)[1]
        js = node(NODE_VERIFY_ALLOWED, {"receipts": [receipt], "jwks": sets})[0]
        check(f"both verifiers refuse a receipt whose key is a {label}, with the reason the key is not in canonical form",
              py == js == not_canonical, (py, js))
        for fn, name in ((vtr.thumbprint, "thumbprint"), (vtr.Key.from_jwk, "Key.from_jwk")):
            try:
                fn(bad)
                got = "accepted"
            except vtr.VTRError as err:
                got = str(err)
            check(f"Python {name} refuses a {label}", got == not_canonical, got)
        node_direct = subprocess.run(["node", "-e", "const v = require(process.argv[1]); const j = JSON.parse(process.argv[2]);"
                                      " for (const f of [v.thumbprint, v.publicKey]) { try { f(j); console.log('accepted'); } catch (e) { console.log(e.message); } }",
                                      str(ROOT / "vtr/tools/vtr_verify.js"), json.dumps(bad)], capture_output=True, text=True).stdout.split("\n")[:2]
        check(f"Node.js thumbprint and publicKey refuse a {label}", node_direct == [not_canonical] * 2, node_direct)
    check("the canonical form of each key still verifies in both verifiers",
          vtr.verify(good, key.jwks())[1] == node(NODE_VERIFY, {"receipts": [good], "jwks": key.jwks()})[0] == "valid")
    check("the canonical thumbprint is unchanged by the key check", vtr.thumbprint(ec_j) == thumb(ec_j) == ec_j["kid"])

    # Claims either verifier once accepted alone.
    text = vtr.canonical(claims(base, ev))
    lone = text.replace('"sub":"urn:example:subject"', '"sub":"\\ud800"')
    risk = vtr.canonical(dict(claims(base, ev), risk=[]))
    py, js = both([sign_raw(text.replace('"iat":1793700000', '"iat":100000000000000000000')),
                   sign_raw(text.replace('"iat":1793700000', '"iat":1e+21')),
                   sign_raw(text.replace('"iat":1793700000', '"iat":9007199254740992')),
                   sign_raw(risk), sign_raw(lone)])
    check("both verifiers refuse an iat beyond 2^53, a risk array and a lone surrogate, with the same reasons",
          py == js == ["integers beyond 2^53 cannot be canonicalized exactly", "iat must be integer Unix seconds",
                       "iat must be integer Unix seconds", "risk must be empty",
                       "a lone surrogate has no UTF-8 form"], (py, js))

    # A leaf_index that is negative or a boolean proves nothing.
    batch = vtr.sign_batch([claims(base, ev, sub=f"urn:example:{i}") for i in range(2)], key, iss="https://issuer.example", iat=1793700000)
    bad = []
    for index in (-1, True):
        b = json.loads(json.dumps(batch[1]))
        b["proof"]["leaf_index"] = index
        bad.append(b)
    py = [vtr.verify_batched(b, jwks)[1] for b in bad]
    js = node(NODE_BATCHED, {"receipts": bad, "jwks": jwks})
    check("both verifiers refuse a batched receipt whose leaf_index is negative or a boolean",
          py == js == ["the inclusion proof does not lead to the signed root", "leaf_index must be an integer"], (py, js))

    # The library signs only the ES256 form whose S is in the lower half of the curve order. Verifiers accept both
    # forms, since receipts issued before this rule carry either, and identify a receipt by its claims digest.
    check("the receipt library signs every ES256 receipt with a low S",
          all(int.from_bytes(vtr.unb64u(vtr.sign(claims(base, ev, sub=f"urn:example:s{i}"), key).split(".")[2])[32:], "big")
              <= vtr.P256_ORDER // 2 for i in range(32)))
    h, payload, sig = good.split(".")
    raw = vtr.unb64u(sig)
    twin = f"{h}.{payload}." + vtr.b64u(raw[:32] + (vtr.P256_ORDER - int.from_bytes(raw[32:], "big")).to_bytes(32, "big"))
    py, js = both([good, twin])
    check("both verifiers accept a signature and its high-S twin, which shares the receipt's claims digest",
          py == js == ["valid", "valid"] and vtr.unb64u(twin.split(".")[1]) == vtr.unb64u(payload), (py, js))

    # A key's own alg, use and key_ops members must allow it to verify the receipt.
    answers = []
    for change in ({"alg": "RS256"}, {"use": "enc"}, {"key_ops": ["sign"]}, {"key_ops": "verify"}, {"alg": "ES256", "use": "sig", "key_ops": ["verify"]}):
        k = dict(key.jwk(), **change)
        set_jwks = {"keys": [k]}
        answers.append((vtr.verify(good, set_jwks)[1], node(NODE_VERIFY, {"receipts": [good], "jwks": set_jwks})[0]))
    py, js = [a for a, _ in answers], [b for _, b in answers]
    check("both verifiers refuse a key whose alg, use or key_ops rules out verifying, with the same reasons",
          py == js == ["the key's alg does not match its key type", "the key's use must be sig", "the key's key_ops must include verify",
                       "the key's key_ops must include verify", "valid"], (py, js))

    # A repeated member name would let two parsers read two different receipts.
    dup = text.replace('"sub":"urn:example:subject"', '"sub":"urn:example:subject","sub":"urn:example:other"')
    py, js = both([sign_raw(dup)])
    check("both verifiers refuse claims that repeat a member name, with the same reason",
          py == js == ["malformed JWS (repeats a member name inside one object)"], (py, js))

    # Nesting past 64 levels is refused with one reason and no uncaught exception, where Python once raised RecursionError.
    deep = '{"sub":' + "[" * 100000 + "]" * 100000 + "}"
    try:
        py, js = both([sign_raw(deep)])
    except RecursionError:
        py, js = ["RecursionError"], []
    check("both verifiers refuse claims nested 100000 levels deep, with the same reason naming the limit",
          py == js == ["malformed JWS (the JSON is nested deeper than 64 levels)"], (py, js))

    # Ed25519 keys of small order, and encodings whose y is not below the field prime, are refused by both libraries. A
    # signature under a small-order key verifies for many messages at once, so such a key cannot bind a receipt.
    small = ["0100000000000000000000000000000000000000000000000000000000000000",
             "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
             "0000000000000000000000000000000000000000000000000000000000000000",
             "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
             "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"]
    small += [h[:62] + format(int(h[62:], 16) | 0x80, "02x") for h in small]  # the same points with the sign bit set
    not_canonical = ["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                     "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                     "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]
    real = vtr.Key.generate("Ed25519").jwk()

    def py_reason(raw_hex):
        try:
            vtr.check_key_canonical({"kty": "OKP", "crv": "Ed25519", "x": vtr.b64u(bytes.fromhex(raw_hex))})
            return "accepted"
        except vtr.VTRError as err:
            return str(err)

    js_src = ("const v = require(process.argv[1]); const out = [];"
              "for (const h of JSON.parse(process.argv[2])) { try { v.checkKeyCanonical({ kty: 'OKP', crv: 'Ed25519',"
              " x: Buffer.from(h, 'hex').toString('base64url') }); out.push('accepted'); } catch (e) { out.push(e.message); } }"
              "console.log(JSON.stringify(out));")
    hexes = small + not_canonical + [vtr.unb64u(real["x"]).hex()]
    js_out = json.loads(subprocess.run(["node", "-e", js_src, str(ROOT / "vtr/tools/vtr_verify.js"), json.dumps(hexes)],
                                       capture_output=True, text=True, check=True).stdout)
    py_out = [py_reason(h) for h in hexes]
    check("both verifiers refuse all eight small-order Ed25519 encodings with either sign bit",
          py_out[:len(small)] == js_out[:len(small)] == [vtr.WEAK_ED25519] * len(small), (py_out[:len(small)], js_out[:len(small)]))
    check("both verifiers refuse Ed25519 encodings whose y is not below the field prime",
          py_out[len(small):-1] == js_out[len(small):-1] == [vtr.NOT_CANONICAL] * len(not_canonical), (py_out, js_out))
    check("both verifiers accept a freshly generated Ed25519 key", py_out[-1] == js_out[-1] == "accepted", (py_out[-1], js_out[-1]))


if __name__ == "__main__":
    sys.exit(main())
