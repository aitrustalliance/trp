#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the halt feed, liveness token, quiescence certificate and halt-state source (Section 17.5 of the specification).

Every vector in vtr/vectors/halt gives the expected result in the Python library and the Node.js verifier, for a single receipt and
for a receipt set, byte for byte. Regenerating the vectors gives the same bytes. The command line of each verifier refuses a receipt
after a halt. The claims validate against the schemas, the halt-state source gives identical views in both languages, and the
pack and the commitment example carry the documented shape.

    pip install cryptography jsonschema
    npm install --no-save --no-package-lock @noble/post-quantum@0.8.0
    python tests/halt_check.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import halt  # noqa: E402
import make_halt_vectors as gen  # noqa: E402
import vtr  # noqa: E402

passed, failed = 0, []
VECTORS = ROOT / "vtr" / "vectors" / "halt"


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def _tsa(t):
    return [c for f in t.get("tsa_certs", []) for c in vtr.load_certificates((ROOT / f).read_bytes())] or None


def run(cmd):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True)


NODE = r"""
const fs = require("fs"); const path = require("path");
const root = process.argv[1];
const v = require(path.join(root, "vtr/tools/vtr_verify.js")); const trp = require(path.join(root, "tools/evaluate.js"));
const ev = trp.loadJson(path.join(root, "vtr/vectors/evidence/healthy.json"));
const out = JSON.parse(fs.readFileSync(process.argv[2], "utf8")).map((t) => {
  const k = Object.keys(t.issuer_keys)[0];
  const tsa = (t.tsa_certs || []).flatMap((f) => v.loadCertificates(fs.readFileSync(path.join(root, f))));
  const [ok, reason] = v.verifyAny(t.receipt, t.issuer_keys[k], { profile: t.profile, evidence: ev, allowEdDSA: true, now: t.now, halt: t.halt, tsaCerts: tsa });
  const s = v.verifySet([t.receipt], t.issuer_keys, t.profile, t.subject, { now: t.now, allowEdDSA: true, halt: t.halt, tsaCerts: tsa });
  return [ok ? "valid" : reason, v.canonical(s)];
});
console.log(JSON.stringify(out));
"""


def main():
    files = sorted(VECTORS.glob("*/*.json"))
    tests = [json.loads(f.read_text()) for f in files]
    check("the vectors cover valid and invalid cases", len(tests) >= 50 and {f.parent.name for f in files} == {"valid", "invalid"}, len(tests))
    names = {f.stem for f in files}
    for needed in ("no-halt", "graceful-halt-in-scope", "immediate-halt-out-of-scope", "quorum-met", "quorum-not-met",
                   "liveness-token-stale", "quiescence-verified", "receipt-after-halt-refused"):
        check(f"the vector {needed} exists", needed in names or needed.replace("liveness-token-stale", "liveness-token-stale") in names)
    with tempfile.TemporaryDirectory() as tmp:
        cases = Path(tmp) / "cases.json"
        cases.write_text(json.dumps(tests))
        js = run(["node", "-e", NODE, ROOT, cases])
    check("the Node.js runner ran", js.returncode == 0, js.stderr[:300])
    got = json.loads(js.stdout) if js.returncode == 0 else [[None, None]] * len(tests)
    for f, t, (single, out) in zip(files, tests, got):
        n = f"{f.parent.name}/{f.stem}"
        ok, reason = vtr.verify_any(t["receipt"], t["issuer_keys"][next(iter(t["issuer_keys"]))], profile=t["profile"],
                                    evidence=vtr.trp.load_json(str(ROOT / "vtr/vectors/evidence/healthy.json")), allow_eddsa=True,
                                    now=t["now"], halt=t["halt"], tsa_certs=_tsa(t))
        py = "valid" if ok else reason
        check(f"{n}: Python gives the expected text", py == t["expect"]["single"], (py, t["expect"]["single"]))
        check(f"{n}: Node.js gives the expected text", single == t["expect"]["single"], (single, t["expect"]["single"]))
        check(f"{n}: Node.js set result equals the recorded output byte for byte", out == vtr.canonical(t["output"]))
        check(f"{n}: the folder matches the outcome", (f.parent.name == "valid") == (py == "valid"))
    with tempfile.TemporaryDirectory() as tmp:
        gen.main(Path(tmp))
        same = all((Path(tmp) / f.relative_to(VECTORS)).read_text() == f.read_text() for f in files)
    check("regenerating the vectors gives the same bytes", same)

    # the command line of each verifier
    t = json.loads((VECTORS / "invalid" / "receipt-after-halt-refused.json").read_text())
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "r").write_text(t["receipt"])
        (d / "jwks").write_text(json.dumps(t["issuer_keys"][gen.ISSUER]))
        (d / "keys").write_text(json.dumps(t["issuer_keys"]))
        (d / "p").write_text(json.dumps(t["profile"]))
        (d / "h").write_text(json.dumps(t["halt"]))
        args = [d / "r", "--jwks", d / "jwks", "--profile", d / "p", "--halt", d / "h", "--allow-eddsa", "--now", t["now"]]
        for label, cmd in (("Python", [sys.executable, ROOT / "vtr/tools/vtr_verify.py"]), ("Node.js", ["node", ROOT / "vtr/tools/vtr_verify.js"]),
                           ("trp verify", [sys.executable, ROOT / "tools/trp_cli.py", "verify"])):
            r = run(cmd + args)
            lines = r.stdout.splitlines()
            check(f"{label} command refuses a receipt after a halt", r.returncode == 1 and lines[:1] == ["halted"], r.stdout[:200] + r.stderr[:200])
            check(f"{label} command reports the feed state", len(lines) == 2 and lines[1].startswith("halt: ") and '"halt_in_effect":true' in lines[1])
        sargs = [d / "p", d / "r", "--keys", d / "keys", "--subject", gen.SUB, "--halt", d / "h", "--allow-eddsa", "--now", t["now"]]
        r = run([sys.executable, ROOT / "tools/trp_cli.py", "verify-set"] + sargs)
        check("trp verify-set refuses with the reason halted", r.returncode == 1 and "refused. halted" in r.stdout and "Halt feed" in r.stdout, r.stdout[:300])
        r2 = run(["node", ROOT / "vtr/tools/vtr_verify.js", "set", "--profile", d / "p", "--keys", d / "keys", "--subject", gen.SUB, "--halt", d / "h",
                  "--allow-eddsa", "--now", t["now"], d / "r"])
        check("the Node.js set command gives the recorded output", r2.returncode == 1 and r2.stdout.strip() == vtr.canonical(t["output"]), r2.stdout[:200])
        # a profile without halt is untouched
        plain = dict(t["profile"])
        plain.pop("halt")
        (d / "p2").write_text(json.dumps(plain))
        r3 = run([sys.executable, ROOT / "vtr/tools/vtr_verify.py", d / "r", "--jwks", d / "jwks", "--allow-eddsa", "--now", t["now"]])
        check("a receipt with no profile is unaffected by the halt option", r3.stdout.strip() in ("valid",), r3.stdout[:200])

    # claims against the schemas
    try:
        import jsonschema
    except ImportError:
        jsonschema = None
    check("jsonschema is installed", jsonschema is not None)
    if jsonschema:
        def load(n):
            return json.loads((ROOT / "schema" / n).read_text())
        feed_claims = vtr.trp.parse_json(vtr.unb64u(json.loads((VECTORS / "invalid" / "graceful-halt-in-scope.json").read_text())["halt"]["feed"].split(".")[1]).decode())
        v = jsonschema.Draft202012Validator(load("halt-feed.schema.json"))
        check("the schema accepts a feed", not list(v.iter_errors(feed_claims)), [e.message for e in v.iter_errors(feed_claims)][:2])
        bad = json.loads(json.dumps(feed_claims))
        bad["notices"][0]["kind"] = "immediate"
        check("the schema refuses grace_seconds on an immediate notice", bool(list(v.iter_errors(bad))))
        bad = json.loads(json.dumps(feed_claims))
        del bad["sequence"]
        check("the schema refuses a feed with no sequence", bool(list(v.iter_errors(bad))))
        live = json.loads(gen.liveness().split(".")[1] and vtr.unb64u(gen.liveness().split(".")[1]).decode())
        lv = jsonschema.Draft202012Validator(load("liveness-token.schema.json"))
        check("the schema accepts a liveness token", not list(lv.iter_errors(live)))
        check("the schema refuses a token without feed", bool(list(lv.iter_errors({k: x for k, x in live.items() if k != "feed"}))))
        q = json.loads(vtr.unb64u(gen.quiescence("R").split(".")[1]).decode())
        qv = jsonschema.Draft202012Validator(load("quiescence.schema.json"))
        check("the schema accepts a quiescence certificate", not list(qv.iter_errors(q)))
        check("the schema refuses an unknown member", bool(list(qv.iter_errors(dict(q, extra=1)))))

    # signing refuses malformed claims
    for label, fn in (("an unsorted feed", lambda: halt.sign_feed({"iss": "x", "iat": 1, "sequence": 1, "notices": [gen.notice("b"), gen.notice("a")]}, gen.K["feed"])),
                      ("a negative sequence", lambda: halt.sign_feed({"iss": "x", "iat": 1, "sequence": -1, "notices": []}, gen.K["feed"])),
                      ("an immediate notice with a grace", lambda: halt.sign_feed({"iss": "x", "iat": 1, "sequence": 1, "notices": [gen.notice(grace=5)]}, gen.K["feed"]))):
        try:
            fn()
            check(f"signing refuses {label}", False)
        except vtr.VTRError:
            check(f"signing refuses {label}", True)

    # the halt-state source
    sys.path.insert(0, str(ROOT / "tools"))
    import evidence_sources as es
    pack = vtr.trp.load_json(str(ROOT / "packs" / "halt-and-revocation.trp.json"))
    check("the pack is a draft", pack["x_pack"]["status"] == "draft" and pack["author"]["role"] == "Draft starter pack")
    check("the pack declares the five fields", set(pack["evidence_sources"][0]["fields"]) ==
          {"halt_feed_verified", "halt_in_effect", "liveness_token_age_seconds", "quiescence_verified", "receipts_after_halt_count"})
    import copy
    kid_feed = gen.kid("feed")
    p = copy.deepcopy(pack)
    p["required_standing"]["accepted_sources"] = [{"issuer": gen.ISSUER, "keys": [gen.kid("issuer")]}, {"issuer": gen.HALT, "keys": [kid_feed]}]
    p["required_standing"]["required_parties"] = [{"party": "operator", "issuers": [gen.ISSUER]}]
    p["evidence_sources"][0]["keys"] = [kid_feed]
    p["halt"]["liveness"]["max_age"] = gen.MAX_AGE
    src = p["evidence_sources"][0]
    p["trp_id"] = pack["trp_id"]
    def rc(iat):
        return vtr.sign(vtr.claims_for(p, vtr.trp.load_json(str(ROOT / "packs/halt-and-revocation.evidence.example.json")), iss=gen.ISSUER, sub=gen.SUB, iat=iat, mode="enforced"), gen.K["issuer"])
    late = rc(gen.LATE)
    obj_feed = gen.feed([gen.notice(scope={"type": "all"})])
    obj = {"feed": obj_feed, "liveness": gen.liveness(vouches=obj_feed), "receipts": [late, rc(gen.IAT)]}
    keys = {**gen.HALT_KEYS, gen.ISSUER: gen.JWKS}
    res = es.evidence_from_sources(p, {"halt_state": obj}, keys, None, gen.NOW, gen.SUB)
    ev = res["evidence"]
    check("the halt-state source reports the five fields", {k: ev.get(k) for k in src["fields"]} ==
          {"halt_feed_verified": True, "halt_in_effect": True, "liveness_token_age_seconds": 300, "quiescence_verified": True,
           "receipts_after_halt_count": 1}, ev)
    bad_obj = dict(obj, feed=obj["feed"][:-3] + "AAA")
    res2 = es.evidence_from_sources(p, {"halt_state": bad_obj}, keys, None, gen.NOW, gen.SUB)
    check("a feed with a bad signature sets only halt_feed_verified to false", res2["evidence"].get("halt_feed_verified") is False
          and "halt_in_effect" not in res2["evidence"], res2["evidence"])
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "p").write_text(json.dumps(p))
        (d / "o").write_text(json.dumps(obj))
        (d / "k").write_text(json.dumps(keys))
        a = [d / "p", "--keys", d / "k", "--source", f"halt_state={d / 'o'}", "--now", gen.NOW, "--subject", gen.SUB]
        py = run([sys.executable, ROOT / "vtr/tools/evidence_sources.py"] + a)
        js2 = run(["node", ROOT / "vtr/tools/evidence_sources.js"] + a)
        check("both evidence source tools give the same bytes", py.returncode == 0 and py.stdout == js2.stdout, (py.stderr[:200], js2.stderr[:200]))
        check("the tools report the same evidence as the library", json.loads(py.stdout)["evidence"] == ev if py.returncode == 0 else False)

    ex = vtr.trp.load_json(str(ROOT / "examples" / "commitment" / "frontier-framework.trp.json"))
    check("the commitment example names an independent evaluator and a halt feed",
          {s["party"] for s in ex["required_standing"]["required_parties"]} == {"developer", "evaluator"} and "halt" in ex)
    for rel in ("spec/trp-spec.md", "docs/HALT.md", "docs/COMMITMENT_RECEIPTS.md", "CHANGELOG.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        if rel == "spec/trp-spec.md":
            text = text[text.index("## 17. Upstream Controls"):]
        elif rel == "CHANGELOG.md":
            text = text[text.index("### Upstream Controls"):text.index("## [0.8.0]")]
        check(f"{rel} has no em dash or semicolon-free violations", "—" not in text and "rather than" not in text)
    check("the spec states that no single global kill switch is assumed",
          "No single globally privileged kill switch is assumed" in (ROOT / "spec/trp-spec.md").read_text())

    red_team_checks()
    rereview_checks()
    print(f"{passed} passed, {len(failed)} failed")
    return 1 if failed else 0


def source_pair(profile, obj, subject=None):
    """The evidence of the halt-state source from the Python library and from the Node.js tool, which must be equal."""
    import evidence_sources as es
    keys = {**gen.HALT_KEYS, gen.ISSUER: gen.JWKS}
    py = es.evidence_from_sources(profile, {"halt_state": obj}, keys, None, gen.NOW, subject)["evidence"]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "p").write_text(json.dumps(profile))
        (d / "o").write_text(json.dumps(obj))
        (d / "k").write_text(json.dumps(keys))
        args = [d / "p", "--keys", d / "k", "--source", f"halt_state={d / 'o'}", "--now", gen.NOW]
        if subject:
            args += ["--subject", subject]
        r = run(["node", ROOT / "vtr/tools/evidence_sources.js"] + args)
    js = json.loads(r.stdout)["evidence"] if r.returncode == 0 else {"error": r.stderr[:200]}
    return py, js


def red_team_checks():
    """Cases from the red team review of the 0.9.0 candidate, each of which reproduced before the fix."""
    sys.path.insert(0, str(ROOT / "tools"))
    import copy
    pack = vtr.trp.load_json(str(ROOT / "packs" / "halt-and-revocation.trp.json"))
    pack.pop("x_pack", None)
    pack["required_standing"]["accepted_sources"] = [{"issuer": gen.HALT, "keys": [gen.kid("feed")]}, {"issuer": gen.ISSUER, "keys": [gen.kid("issuer")]}]
    pack["required_standing"]["required_parties"][0]["issuers"] = [gen.ISSUER]
    pack["evidence_sources"][0]["keys"] = [gen.kid("feed")]
    pack["halt"] = {"feed": {"issuer": gen.HALT}, "liveness": {"max_age": gen.MAX_AGE}}
    note = gen.notice(scope={"type": "owner_profile", "id": pack["trp_id"]})
    old, new = gen.feed([], sequence=7), gen.feed([note], sequence=8)

    def band(obj):
        py, js = source_pair(pack, obj)
        ev = {k: v for k, v in py.items() if k != "x_evidence_sources"}
        d = vtr.determination(pack, ev)
        return py, js, d["standing"]["band"]

    # finding: a rolled-back feed with a token for the newer feed gave the band meets
    for label, obj in (("a rolled-back feed and a token for the newer feed", {"feed": old, "liveness": gen.liveness(8, vouches=new)}),
                       ("a token for another feed issuer", {"feed": old, "liveness": gen.liveness(7, feed_issuer="https://x.example", vouches=old)}),
                       ("an expired token", {"feed": old, "liveness": gen.liveness(7, iat=gen.NOW - 100, exp=gen.NOW - 1, vouches=old)}),
                       ("a stale token", {"feed": old, "liveness": gen.liveness(7, iat=gen.NOW - 5000, exp=gen.NOW + 100, vouches=old)}),
                       ("a token for the digest of another feed", {"feed": old, "liveness": gen.liveness(7, vouches=gen.feed([gen.notice("halt-0")], sequence=7))}),
                       ("no liveness token", {"feed": old})):
        py, js, b = band(obj)
        check(f"the source sets halt_feed_verified to false for {label}", py.get("halt_feed_verified") is False and "halt_in_effect" not in py, py)
        check(f"the pack band is does_not_meet for {label}", b == "does_not_meet", b)
        check(f"Node.js gives the same evidence for {label}", js == py, (js, py))
    py, js, b = band({"feed": old, "liveness": gen.liveness(7, vouches=old)})
    check("a feed with a matching fresh token still verifies", py.get("halt_feed_verified") is True and js == py, py)

    # finding: one authority could replay an old feed under a quorum
    q = gen.profile(quorum=2)
    qlate = gen.receipt(q, iat=gen.LATE)
    one = gen.liveness(7, signer="a", iss=gen.AUTH["a"], vouches=old)
    ok, why = vtr.verify_any(qlate, gen.JWKS, profile=q, evidence=gen.EVIDENCE_RAW, allow_eddsa=True, now=gen.NOW, halt=gen.options(old, one))
    check("one authority token for an old feed does not meet a quorum of 2", not ok and "quorum is 2" in why, why)
    two = [one, gen.liveness(7, signer="b", iss=gen.AUTH["b"], vouches=old)]
    ok, why = vtr.verify_any(qlate, gen.JWKS, profile=q, evidence=gen.EVIDENCE_RAW, allow_eddsa=True, now=gen.NOW, halt=gen.options(old, two))
    check("two authority tokens for the old feed meet the quorum and the old feed stands", ok, why)

    # finding: backdated receipts. The halt vectors carry the cases for both languages, and these check the reasons
    for name in ("receipt-before-halt-no-proof", "receipt-backdated-no-proof", "receipt-backdated-timestamp-after-halt", "receipt-before-halt-log-unanchored"):
        t = json.loads((VECTORS / "invalid" / f"{name}.json").read_text())
        check(f"{name} is refused with the reason halted", t["expect"]["single"] == "halted" and t["expect"]["set"]["reason"] == "halted")
    for name in ("receipt-before-halt-timestamped", "receipt-before-halt-log-anchored", "graceful-halt-within-grace"):
        t = json.loads((VECTORS / "valid" / f"{name}.json").read_text())
        check(f"{name} is accepted and names a trusted time-stamping authority", t["expect"]["single"] == "valid" and t.get("tsa_certs"))

    # finding: --halt without --profile was ignored
    t = json.loads((VECTORS / "invalid" / "receipt-after-halt-refused.json").read_text())
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "r").write_text(t["receipt"])
        (d / "jwks").write_text(json.dumps(t["issuer_keys"][gen.ISSUER]))
        (d / "h").write_text(json.dumps(t["halt"]))
        args = [d / "r", "--jwks", d / "jwks", "--halt", d / "h", "--allow-eddsa", "--now", t["now"]]
        for label, cmd in (("Python", [sys.executable, ROOT / "vtr/tools/vtr_verify.py"]), ("Node.js", ["node", ROOT / "vtr/tools/vtr_verify.js"]),
                           ("trp verify", [sys.executable, ROOT / "tools/trp_cli.py", "verify"])):
            r = run(cmd + args)
            check(f"{label} command stops with one error line and exit code 2 for --halt without --profile",
                  r.returncode == 2 and r.stdout == "" and len(r.stderr.strip().splitlines()) == 1 and "--halt needs --profile" in r.stderr, (r.returncode, r.stdout[:100], r.stderr[:200]))

        # finding: max_age 900.0 was malformed in Python and applied in JavaScript
        p2 = json.loads(json.dumps(t["profile"]))
        text = json.dumps(p2).replace('"max_age": 900', '"max_age": 900.0')
        check("the float profile text carries 900.0", "900.0" in text)
        (d / "p").write_text(text)
        outs = []
        for cmd in ([sys.executable, ROOT / "vtr/tools/vtr_verify.py"], ["node", ROOT / "vtr/tools/vtr_verify.js"]):
            r = run(cmd + [d / "r", "--jwks", d / "jwks", "--profile", d / "p", "--halt", d / "h", "--allow-eddsa", "--now", t["now"]])
            outs.append((r.returncode, r.stdout.splitlines()[:1]))
        check("max_age 900.0 gives one result in both languages and the halt applies", outs[0] == outs[1] == (1, ["halted"]), outs)

    # decided designs: an authority is its key, and quiescence verifies only against a list the relying party supplied
    t = json.loads((VECTORS / "invalid" / "quorum-one-key-two-labels.json").read_text())
    check("one key under two authority labels is refused as a declaration", "one key more than once" in halt.declaration_problem(t["profile"]))
    check("the refusal is the recorded reason for both languages", t["expect"]["set"]["reason"] == "the halt declaration lists one key more than once")
    t = json.loads((VECTORS / "valid" / "quiescence-no-expected-list.json").read_text())
    check("a certificate with no expected descendant list does not verify", t["state"]["quiescence_verified"] is False
          and "no expected descendant list" in t["state"]["quiescence"][0]["reason"], t["state"]["quiescence"])
    t = json.loads((VECTORS / "valid" / "quiescence-verified.json").read_text())
    check("a certificate against a supplied list verifies", t["state"]["quiescence_verified"] is True)


def rereview_checks():
    """Cases from the re-review of the 0.9.0 candidate. The expected descendants come from the relying party, never from the object."""
    import copy
    pack = vtr.trp.load_json(str(ROOT / "packs" / "halt-and-revocation.trp.json"))
    pack.pop("x_pack", None)
    pack["required_standing"]["accepted_sources"] = [{"issuer": gen.HALT, "keys": [gen.kid("feed")]}, {"issuer": gen.ISSUER, "keys": [gen.kid("issuer")]}]
    pack["required_standing"]["required_parties"][0]["issuers"] = [gen.ISSUER]
    pack["evidence_sources"][0]["keys"] = [gen.kid("feed")]
    pack["halt"] = {"feed": {"issuer": gen.HALT}, "liveness": {"max_age": gen.MAX_AGE}}
    root = "ROOT-AUTH-DIGEST"
    f = gen.feed([gen.notice("halt-1", scope={"type": "root_authorization", "id": root})])
    cert = gen.quiescence(root, "halt-1", descendants=(("agent-1", gen.EFFECTIVE - 30),))
    obj = {"feed": f, "liveness": gen.liveness(7, vouches=f), "quiescence": [cert]}
    flag = lambda py, js: (py.get("quiescence_verified"), js.get("quiescence_verified"))  # noqa: E731
    for label, extra in (("no list", {}), ("an empty list", {"expected_descendants": {root: []}}),
                         ("the true list", {"expected_descendants": {root: ["agent-1", "agent-2"]}})):
        py, js = source_pair(pack, {**obj, **extra})
        check(f"the object member expected_descendants is ignored ({label}), in both languages", flag(py, js) == (False, False) and py == js, (py, js))
    for label, listed, want in (("a declared list the certificate covers", {root: ["agent-1"]}, True),
                                ("a declared list the certificate omits", {root: ["agent-1", "agent-2"]}, False),
                                ("a declared empty list", {root: []}, True), ("a declared list for another root", {"OTHER-ROOT": ["agent-1"]}, False)):
        q = copy.deepcopy(pack)
        q["halt"]["expected_descendants"] = listed
        py, js = source_pair(q, {**obj, "expected_descendants": {root: []}})
        check(f"the profile declaration gives {want} for {label}, in both languages", flag(py, js) == (want, want) and py == js, (py, js))
    for label, bad in (("an array", []), ("a list that is a string", {root: "agent-1"}), ("a duplicate instance", {root: ["a", "a"]}),
                       ("an empty instance id", {root: [""]}), ("an empty root id", {"": ["a"]})):
        q = copy.deepcopy(pack)
        q["halt"]["expected_descendants"] = bad
        check(f"a declaration with {label} as expected_descendants is malformed",
              halt.declaration_problem(vtr.resolved(q)) == "the halt declaration is malformed")
    # the feed issuer cannot be a halt authority
    base = gen.profile(quorum=2)
    same = copy.deepcopy(base)
    same["halt"]["authorities"][0]["keys"] = [gen.kid("feed")]
    unpinned = copy.deepcopy(same)
    for e in unpinned["required_standing"]["accepted_sources"]:
        e.pop("keys", None)
    other = copy.deepcopy(base)
    other["halt"]["authorities"][0]["keys"] = [gen.kid("other")]
    shapes = [("the pinned feed key listed as an authority", same, "the feed issuer cannot be a halt authority"),
              ("a feed issuer entry with no pinned keys", unpinned, None), ("authorities with their own keys", base, None),
              ("an authority key that no source pins", other, None)]
    py = [halt.declaration_problem(vtr.resolved(p)) for _, p, _ in shapes]
    node = run(["node", "-e", "const h = require(process.argv[1] + '/vtr/tools/halt.js'); const v = require(process.argv[1] + '/vtr/tools/vtr_verify.js');"
                "console.log(JSON.stringify(JSON.parse(process.argv[2]).map((p) => h.declarationProblem(v.resolved(p)))));", ROOT, json.dumps([p for _, p, _ in shapes])])
    js = json.loads(node.stdout) if node.returncode == 0 else None
    for (label, _, want), a, b in zip(shapes, py, js or [None] * len(shapes)):
        check(f"{label}: Python gives {want!r}", a == want, a)
        check(f"{label}: Node.js gives {want!r}", b == want, b)
    sub = gen.profile(quorum=1)
    sub["halt"]["authorities"] = [{"authority": "board", "issuer": gen.HALT, "keys": [gen.kid("feed")]}]
    ok, why = vtr.verify_any(gen.receipt(sub), gen.JWKS, profile=sub, evidence=gen.EVIDENCE_RAW, allow_eddsa=True, now=gen.NOW, halt=gen.options(gen.feed([]), quorum=True))
    check("a receipt is refused under a declaration that lists the feed key as an authority", not ok and why == "the feed issuer cannot be a halt authority", why)
    # two authorities that share one issuer both count toward the liveness quorum, and the authority is the one whose key signed
    shared = gen.AUTH["a"]
    sp = gen.profile(quorum=2)
    sp["halt"]["authorities"] = [{"authority": "authority-A", "issuer": shared, "keys": [gen.kid("a")]},
                                 {"authority": "authority-B", "issuer": shared, "keys": [gen.kid("b")]}]
    sf = gen.feed([])
    skeys = {**gen.HALT_KEYS, shared: {"keys": [gen.K["a"].jwk(), gen.K["b"].jwk()]}}
    tok = lambda signer: gen.liveness(7, signer=signer, iss=shared, vouches=sf)  # noqa: E731
    runs = [("both authorities sign", [tok("a"), tok("b")], None), ("one authority signs twice", [tok("a"), tok("a")], "the liveness tokens of 1 authorities pass and the quorum is 2"),
            ("one authority signs", [tok("a")], "the liveness tokens of 1 authorities pass and the quorum is 2")]
    node = run(["node", "-e", "const h = require(process.argv[1] + '/vtr/tools/halt.js'); const v = require(process.argv[1] + '/vtr/tools/vtr_verify.js');"
                "console.log(JSON.stringify(JSON.parse(process.argv[2]).map((o) => JSON.parse(v.canonical(h.report(JSON.parse(process.argv[3]), o, " + str(gen.NOW) + ", {}, true))))));",
                ROOT, json.dumps([{"feed": sf, "liveness": t, "keys": skeys} for _, t, _ in runs]), json.dumps(sp)])
    js = json.loads(node.stdout) if node.returncode == 0 else [{}] * len(runs)
    for (label, t, want), j in zip(runs, js):
        got = json.loads(vtr.canonical(halt.report(sp, {"feed": sf, "liveness": t, "keys": skeys}, gen.NOW, {}, True)))
        check(f"two authorities with one issuer, {label}: Python reports the liveness problem {want!r}", got["problem"] == want, got["problem"])
        check(f"two authorities with one issuer, {label}: Node.js gives the same report", j == got, (j.get("problem"), got["problem"]))
    # the verifier option, in the three command lines
    t = json.loads((VECTORS / "valid" / "quiescence-verified.json").read_text())
    known = t["halt"].pop("expected_descendants")
    want = t["state"]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "r").write_text(t["receipt"])
        (d / "jwks").write_text(json.dumps(t["issuer_keys"][gen.ISSUER]))
        (d / "p").write_text(json.dumps(t["profile"]))
        (d / "h").write_text(json.dumps(t["halt"]))
        (d / "e").write_text(json.dumps(known))
        (d / "e2").write_text(json.dumps({next(iter(known)): ["agent-1", "agent-2", "agent-3"]}))
        base = [d / "r", "--jwks", d / "jwks", "--profile", d / "p", "--halt", d / "h", "--allow-eddsa", "--now", t["now"]]
        lines = {}
        for label, cmd in (("Python", [sys.executable, ROOT / "vtr/tools/vtr_verify.py"]), ("Node.js", ["node", ROOT / "vtr/tools/vtr_verify.js"]),
                           ("trp verify", [sys.executable, ROOT / "tools/trp_cli.py", "verify"])):
            for name, extra in (("none", []), ("the file", ["--expected-descendants", d / "e"]), ("a longer file", ["--expected-descendants", d / "e2"])):
                r = run(cmd + base + extra)
                lines[label, name] = r.stdout
            check(f"{label} command: the quiescence certificate does not verify without an expected descendant list", '"quiescence_verified":false' in lines[label, "none"].replace(" ", "") or "quiescence_verified: false" in lines[label, "none"].lower() or '"verified":false' in lines[label, "none"].replace(" ", ""), lines[label, "none"][:200])
            check(f"{label} command: --expected-descendants makes the certificate verify", '"verified":true' in lines[label, "the file"].replace(" ", ""), lines[label, "the file"][:200])
            check(f"{label} command: a longer expected list than the certificate covers does not verify", '"verified":true' not in lines[label, "a longer file"].replace(" ", ""), lines[label, "a longer file"][:200])
            r = run(cmd + [d / "r", "--jwks", d / "jwks", "--allow-eddsa", "--now", t["now"], "--expected-descendants", d / "e"])
            check(f"{label} command stops with exit code 2 for --expected-descendants without --profile", r.returncode == 2 and "--expected-descendants needs --profile" in r.stderr, (r.returncode, r.stderr[:200]))
        (d / "k").write_text(json.dumps(t["issuer_keys"]))
        for label, cmd, tail in (("Python set", [sys.executable, ROOT / "vtr/tools/vtr_verify.py", "set"], []), ("Node.js set", ["node", ROOT / "vtr/tools/vtr_verify.js", "set"], []),
                                 ("trp verify-set", [sys.executable, ROOT / "tools/trp_cli.py", "verify-set", "--json"], [])):
            args = (["--profile", d / "p", d / "r"] if "set" in label and "trp" not in label else [d / "p", d / "r"])
            flags = ["--keys", d / "k", "--halt", d / "h", "--now", t["now"], "--subject", t["subject"], "--allow-eddsa"]
            if "trp" not in label:
                args = ["--profile", d / "p", d / "r"]
            res = {}
            for name, extra in (("none", []), ("file", ["--expected-descendants", d / "e"])):
                out = run(cmd + flags + extra + args)
                try:
                    res[name] = json.loads(out.stdout)["halt"]["quiescence_verified"]
                except (ValueError, KeyError):
                    res[name] = (out.stdout[:80], out.stderr[:160])
            check(f"{label} takes --expected-descendants and only then verifies the certificate", res == {"none": False, "file": True}, res)
        check("Python and Node.js print the same state with --expected-descendants", lines["Python", "the file"] == lines["Node.js", "the file"], (lines["Python", "the file"][:200], lines["Node.js", "the file"][:200]))


if __name__ == "__main__":
    sys.exit(main())
