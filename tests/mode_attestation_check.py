#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the mode attestation of the Verifiable Trust Receipt (VTR) in both reference verifiers.

A receipt states a mode, and an issuer declares `enforced` itself. A mode attestation is a statement that a second party signs
about the receipt issuer, and a relying party that requires attested mode counts an `enforced` receipt only when a valid
attestation covers it (vtr/spec.md, Mode Attestation). The check covers these points.

- Every vector in vtr/vectors/mode-attestation gives the expected result in the Python library, in the Node.js verifier and
  through the command line of each, with the exact reason of vtr/spec.md. Without the option, every receipt of the
  vectors verifies as it did before, except the one that breaks the version rule.
- Regenerating the vectors with vtr/tools/make_mode_attestation_vectors.py into a temporary folder gives the same bytes for
  every vector except the ML-DSA one, and the same result for all of them.
- A receipt set applies the option to every receipt, gives an unattested enforced receipt the status mode_not_accepted with the
  reason of the single receipt check, and both verifiers return the same result object byte for byte.
- A hybrid receipt and a receipt with a null claim take the same check, and the claim needs vtr_version 0.7.
- The schemas accept the claims of the vectors and refuse the malformed ones.

It needs the Python package cryptography 50.0.1 or later (ML-DSA signs the one attester vector), jsonschema, Node.js 20.19 or
later and the npm package @noble/post-quantum 0.8.0 in the repository root, which the ML-DSA vector needs.

    pip install cryptography==50.0.1 jsonschema
    npm install --no-save --no-package-lock @noble/post-quantum@0.8.0
    python tests/mode_attestation_check.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402
import make_mode_attestation_vectors as gen  # noqa: E402

passed, failed = 0, []
VECTORS = ROOT / "vtr" / "vectors" / "mode-attestation"
PYTHON_VERIFY = ROOT / "vtr" / "tools" / "vtr_verify.py"
NODE_VERIFY = ROOT / "vtr" / "tools" / "vtr_verify.js"
SPEC = (ROOT / "vtr" / "spec.md").read_text(encoding="utf-8")
ML_DSA_VECTOR = "valid/ml-dsa-attester"


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def run(cmd):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True)


def vector_files(folder=VECTORS):
    return sorted(folder.glob("*/*.json"))


def write(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return path


# ---------------------------------------------------------------- the vectors

def cli_args(t, tmp, option):
    o = t["options"]
    receipt = write(Path(tmp) / "receipt", t["receipt"])
    args = [receipt, "--jwks", write(Path(tmp) / "jwks.json", t["jwks"]), "--profile", ROOT / t["profile"],
            "--evidence", ROOT / t["evidence"], "--allow-eddsa", "--now", o["now"]]
    if option:
        args += ["--require-attested-mode", "--attesters", write(Path(tmp) / "attesters.json", o["attesters"])]
        if "mode_attestations" in o:
            args += ["--mode-attestations", write(Path(tmp) / "attestations.json", o["mode_attestations"])]
    return args


def python_outcome(t, option=True):
    o = t["options"]
    profile = vtr.trp.load_resolved(str(ROOT / t["profile"]), [])
    evidence = vtr.trp.load_json(str(ROOT / t["evidence"]))
    kw = dict(require_attested_mode=True, attesters=o["attesters"], mode_attestations=o.get("mode_attestations")) if option else {}
    ok, reason = vtr.verify_any(t["receipt"], t["jwks"], profile=profile, evidence=evidence, allow_eddsa=True, now=o["now"], **kw)
    return "valid" if ok else reason


NODE_VECTORS = r"""
const fs = require("fs"); const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const trp = require(path.join(process.argv[1], "tools/evaluate.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.flatMap((c) => [true, false].map((option) => {
  const o = c.options;
  const [ok, reason] = v.verifyAny(c.receipt, c.jwks, {
    profile: trp.loadResolved(path.join(process.argv[1], c.profile), []), evidence: trp.loadJson(path.join(process.argv[1], c.evidence)),
    allowEdDSA: true, now: o.now, requireAttestedMode: option, attesters: o.attesters, modeAttestations: o.mode_attestations });
  return ok ? "valid" : reason;
}))));
"""


def vector_checks(files, label):
    tests = [json.loads(f.read_text()) for f in files]
    names = [f"{f.parent.name}/{f.stem}" for f in files]
    check(f"the {label} vectors cover valid and invalid receipts", len(tests) >= 20 and {f.parent.name for f in files} == {"valid", "invalid"}, len(tests))
    with tempfile.TemporaryDirectory() as tmp:
        cases = write(Path(tmp) / "cases.json", tests)
        js = run(["node", "-e", NODE_VECTORS, ROOT, cases])
    check(f"the Node.js runner ran over the {label} vectors", js.returncode == 0, js.stderr[:300])
    got_js = json.loads(js.stdout) if js.returncode == 0 else [None] * (2 * len(tests))
    for i, (name, t) in enumerate(zip(names, tests)):
        with_option, without = python_outcome(t), python_outcome(t, option=False)
        check(f"{label} {name}: Python gives the expected result", with_option == t["expect"], (with_option, t["expect"]))
        check(f"{label} {name}: Node.js gives the expected result", got_js[2 * i] == t["expect"], (got_js[2 * i], t["expect"]))
        want_without = t["expect"] if name == "invalid/claim-needs-version-0.7" else "valid"
        check(f"{label} {name}: Python without the option behaves as before", without == want_without, without)
        check(f"{label} {name}: Node.js without the option behaves as before", got_js[2 * i + 1] == want_without, got_js[2 * i + 1])


def cli_checks(files):
    """The command line of both verifiers on every committed vector, with the exit codes."""
    for f in files:
        t = json.loads(f.read_text())
        name = f"{f.parent.name}/{f.stem}"
        with tempfile.TemporaryDirectory() as tmp:
            for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
                r = run([*tool, *cli_args(t, tmp, True)])
                want = 0 if t["expect"] == "valid" else 1
                check(f"{Path(tool[1]).name} {name} exits {want} and prints the reason", r.returncode == want and r.stdout.strip() == t["expect"],
                      (r.returncode, r.stdout, r.stderr[:200]))
            if name == "invalid/attester-is-issuer":
                for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
                    r = run([*tool, *cli_args(t, tmp, False)])
                    check(f"{Path(tool[1]).name} without the option prints valid", r.returncode == 0 and r.stdout.strip() == "valid", r.stdout)


def regeneration_checks():
    with tempfile.TemporaryDirectory() as tmp:
        r = run(["python3", ROOT / "vtr" / "tools" / "make_mode_attestation_vectors.py", "--out", tmp])
        check("make_mode_attestation_vectors.py regenerates the vectors", r.returncode == 0, r.stdout + r.stderr)
        if r.returncode != 0:
            return
        fresh = vector_files(Path(tmp))
        have = vector_files()
        check("the regenerated set has the same vectors as the committed set",
              [f"{f.parent.name}/{f.name}" for f in fresh] == [f"{f.parent.name}/{f.name}" for f in have])
        for a, b in zip(fresh, have):
            name = f"{b.parent.name}/{b.stem}"
            if name == ML_DSA_VECTOR:
                check("regeneration changes the signature bytes of the ML-DSA vector", json.loads(a.read_text())["options"]["attesters"] ==
                      json.loads(b.read_text())["options"]["attesters"] and json.loads(a.read_text())["receipt"] != json.loads(b.read_text())["receipt"])
                check("the regenerated ML-DSA vector expects the same result", json.loads(a.read_text())["expect"] == json.loads(b.read_text())["expect"])
            else:
                check(f"regeneration writes the same bytes for {name}", a.read_bytes() == b.read_bytes())
        vector_checks(fresh, "regenerated")


# ---------------------------------------------------------------- receipt sets

def set_world():
    profile = vtr.trp.load_resolved(str(ROOT / gen.PROFILE), [])
    good = gen.attest()
    other_profile = gen.attest(profiles=[gen.OTHER_DIGEST])
    return profile, good, other_profile


def run_set(tool, tmp, receipts, policy, flags=()):
    files = [write(Path(tmp) / f"r{i}", r) for i, r in enumerate(receipts)]
    return run([*tool, *( ["set"] ), "--profile", ROOT / gen.PROFILE, "--keys", write(Path(tmp) / "keys.json", {gen.ISSUER: {"keys": [gen.K["issuer"].jwk()]}}),
                "--policy", write(Path(tmp) / "policy.json", dict({"subject": gen.SUB, "now": gen.NOW, "allow_eddsa": True}, **policy)), *flags, *files])


def set_checks():
    _, good, other_profile = set_world()
    attesters = gen.attesters()
    policy = {"require_attested_mode": True, "attesters": attesters}
    cases = [
        ("an attested receipt meets", [gen.receipt(gen.embedded(good))], policy, 0, "meets", "accepted", None),
        ("an unattested receipt does not meet", [gen.receipt()], policy, 1, "incomplete", "mode_not_accepted",
         "the enforced mode is unattested (the receipt carries no mode attestation)"),
        ("a receipt whose attestation covers another profile does not meet", [gen.receipt(gen.embedded(other_profile))], policy, 1, "incomplete",
         "mode_not_accepted", "the enforced mode is unattested (the mode attestation does not cover the profile of the receipt)"),
        ("without the option the unattested receipt meets", [gen.receipt()], {}, 0, "meets", "accepted", None),
        ("a receipt named by digest meets when the attestation is supplied", [gen.receipt(gen.named(good))],
         dict(policy, mode_attestations=[good]), 0, "meets", "accepted", None),
        ("a receipt named by digest fails when the attestation is not supplied", [gen.receipt(gen.named(good))], policy, 1, "incomplete",
         "mode_not_accepted", "the enforced mode is unattested (the receipt names a mode attestation that was not supplied)"),
        ("a test mode receipt is not an enforced claim, so the set accepts it when it accepts test", [gen.receipt(mode="test")],
         dict(policy, modes=["enforced", "test"]), 0, "meets", "accepted", None),
        ("an attester that signs as the receipt issuer is refused", [gen.receipt(gen.embedded(gen.attest("issuer", iss=gen.ISSUER)))],
         dict(policy, attesters={gen.ISSUER: {"keys": [gen.K["issuer"].jwk()]}}), 1, "incomplete", "mode_not_accepted",
         "the enforced mode is unattested (the attester is the receipt issuer)"),
    ]
    for name, receipts, pol, code, result, status, reason in cases:
        outs = []
        for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
            with tempfile.TemporaryDirectory() as tmp:
                r = run_set(tool, tmp, receipts, pol)
            outs.append(r.stdout)
            try:
                obj = json.loads(r.stdout)
            except ValueError:
                obj = {}
            e = (obj.get("receipts") or [{}])[0]
            check(f"{Path(tool[1]).name}: {name}", r.returncode == code and obj.get("result") == result and e.get("status") == status
                  and e.get("reason") == reason, (r.returncode, r.stdout[:300], r.stderr[:200]))
        check(f"both verifiers return the same bytes: {name}", outs[0] == outs[1])
    # The options on the command line, with the same result as the policy.
    for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_set(tool, tmp, [gen.receipt(gen.named(good))], {}, ["--require-attested-mode", "--attesters", write(Path(tmp) / "a.json", attesters),
                                                                        "--mode-attestations", write(Path(tmp) / "m.json", [good])])
            check(f"{Path(tool[1]).name}: set options --require-attested-mode, --attesters and --mode-attestations", r.returncode == 0, (r.stdout[:200], r.stderr[:200]))
            r = run_set(tool, tmp, [gen.receipt()], {"require_attested_mode": True, "attesters": [1]})
            check(f"{Path(tool[1]).name}: a malformed attesters input exits 2", r.returncode == 2 and "attesters must map each attester" in r.stderr, (r.returncode, r.stderr[:200]))
            r = run_set(tool, tmp, [gen.receipt()], {"require_attested_mode": True, "attesters": attesters, "mode_attestations": {"a": 1}})
            check(f"{Path(tool[1]).name}: a malformed mode attestations input exits 2", r.returncode == 2, (r.returncode, r.stderr[:200]))
    # The key status list of an attester applies in a set too.
    status = vtr.sign_key_status([{"kid": vtr.thumbprint(gen.K["attester"].jwk()), "revoked_at": gen.IAT - 10}], gen.K["status"], gen.ATTESTER,
                                 iat=gen.NOW - 60, exp=gen.NOW + 3600)
    revoked = {gen.ATTESTER: {"keys": [gen.K["attester"].jwk(), gen.K["status"].jwk()], "key_status": status}}
    want = f"the enforced mode is unattested (the signing key of the mode attestation was revoked at {gen.IAT - 10} and the receipt iat {gen.IAT} is not before that time)"
    for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_set(tool, tmp, [gen.receipt(gen.embedded(good))], dict(policy, attesters=revoked))
            obj = json.loads(r.stdout) if r.stdout.strip() else {}
            check(f"{Path(tool[1]).name}: a revoked attester key fails the set with the exact reason", r.returncode == 1 and obj["receipts"][0]["reason"] == want, r.stdout[:300])


# ---------------------------------------------------------------- hybrid receipts, claim rules and the library

def rule_checks():
    good = gen.attest()
    c = vtr.claims_for(gen.PROFILE_RAW, gen.EVIDENCE_RAW, iss=gen.ISSUER, sub=gen.SUB, iat=gen.IAT, mode_attestation=gen.embedded(good))
    check("claims_for makes a receipt with a mode_attestation claim VTR 0.7", c["vtr_version"] == "0.7")
    check("a VTR 0.6 receipt with the claim is not signed", _raises(lambda: vtr.sign(dict(c, vtr_version="0.6"), gen.K["issuer"]),
                                                                  "the claim mode_attestation needs vtr_version 0.7 and this receipt is version 0.6"))
    for bad in ({"jws": 1}, {"digest": "x", "location": "https://a.example"}, {"digest": vtr.statement_digest(good), "location": "http://a.example"},
                {"jws": good, "digest": vtr.statement_digest(good)}, "text", {}):
        check(f"a malformed mode_attestation claim is refused ({str(bad)[:30]})", _raises(lambda b=bad: vtr.check_claims(dict(c, mode_attestation=b)), "mode_attestation must be"))
    check("a null claim is allowed and means no attestation", not _raises(lambda: vtr.check_claims(dict(c, mode_attestation=None))))
    null = vtr.sign(dict(c, mode_attestation=None), gen.K["issuer"])
    with tempfile.TemporaryDirectory() as tmp:
        for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
            r = run([*tool, write(Path(tmp) / "r", null), "--jwks", write(Path(tmp) / "k.json", {"keys": [gen.K["issuer"].jwk()]}), "--allow-eddsa",
                     "--now", gen.NOW, "--require-attested-mode", "--attesters", write(Path(tmp) / "a.json", gen.attesters())])
            check(f"{Path(tool[1]).name}: a null claim under the option is unattested", r.stdout.strip() == "the enforced mode is unattested (the receipt carries no mode attestation)", r.stdout)
    # With no attesters input every attester is unaccepted.
    ok, reason = vtr.verify(vtr.sign(c, gen.K["issuer"]), {"keys": [gen.K["issuer"].jwk()]}, allow_eddsa=True, now=gen.NOW, require_attested_mode=True)
    check("the option with no attesters accepts no attester", reason == "the enforced mode is unattested (the attester is not an accepted attester)", reason)
    ok, reason = vtr.verify(vtr.sign(c, gen.K["issuer"]), {"keys": [gen.K["issuer"].jwk()]}, allow_eddsa=True, now=gen.NOW)
    check("verify without the option accepts the receipt", ok, reason)
    # A hybrid receipt carries one claims object, so each of its two keys passes the same check.
    pq = vtr.Key.generate("ML-DSA-65")
    hybrid = vtr.sign_hybrid(c, gen.K["issuer"], pq)
    jwks = {"keys": [gen.K["issuer"].jwk(), pq.jwk()]}
    ok, reason = vtr.verify_any(hybrid, jwks, allow_eddsa=True, now=gen.NOW, require_attested_mode=True, attesters=gen.attesters())
    check("a hybrid receipt with an attestation is valid under the option", ok, reason)
    ok, reason = vtr.verify_any(vtr.sign_hybrid(dict(c, mode_attestation=None), gen.K["issuer"], pq), jwks, allow_eddsa=True, now=gen.NOW,
                                require_attested_mode=True, attesters=gen.attesters())
    check("a hybrid receipt with no attestation is unattested", reason == "the enforced mode is unattested (the receipt carries no mode attestation)", reason)
    with tempfile.TemporaryDirectory() as tmp:
        for tool in (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY]):
            r = run([*tool, write(Path(tmp) / "h.json", hybrid), "--jwks", write(Path(tmp) / "k.json", jwks), "--allow-eddsa", "--now", gen.NOW,
                     "--require-attested-mode", "--attesters", write(Path(tmp) / "a.json", gen.attesters())])
            check(f"{Path(tool[1]).name}: the hybrid receipt is valid under the option", r.stdout.strip() == "valid", r.stdout + r.stderr[:200])
    # A batched receipt takes the check on its own claims.
    batched = vtr.sign_batch([c], gen.K["issuer"], gen.ISSUER, iat=gen.IAT)[0]
    ok, reason = vtr.verify_any(batched, {"keys": [gen.K["issuer"].jwk()]}, allow_eddsa=True, now=gen.NOW, require_attested_mode=True, attesters=gen.attesters())
    check("a batched receipt with an attestation is valid under the option", ok, reason)
    # The public functions.
    claims_out = vtr.check_mode_attestation(vtr.check_claims(c) or c, gen.attesters(), None, True, gen.NOW)
    check("check_mode_attestation returns the claims of the attestation", claims_out["method"] == "audit" and claims_out["enforcement_point"] == gen.POINT)
    check("an evidence member that repeats an entry is malformed", _raises(lambda: vtr.sign_mode_attestation(
        gen.attestation_claims(evidence=[{"type": "eat", "digest": gen.EAT_DIGEST}] * 2), gen.K["attester"]), "malformed"))
    check("profiles out of order are malformed", _raises(lambda: vtr.sign_mode_attestation(
        gen.attestation_claims(profiles=sorted([gen.PROFILE_DIGEST, gen.OTHER_DIGEST], reverse=True)), gen.K["attester"]), "malformed"))
    check("an empty window is malformed", _raises(lambda: vtr.sign_mode_attestation(gen.attestation_claims(nbf=5, exp=5), gen.K["attester"]), "malformed"))


def _raises(fn, text=None):
    try:
        fn()
    except vtr.VTRError as err:
        return text is None or text in str(err)
    return False


# ---------------------------------------------------------------- schemas and the specification

def schema_checks():
    try:
        import jsonschema
    except ImportError:
        check("jsonschema is installed for the schema checks", False, "pip install jsonschema")
        return
    att = jsonschema.Draft202012Validator(json.loads((ROOT / "vtr/schema/vtr-mode-attestation.schema.json").read_text()))
    jsonschema.Draft202012Validator.check_schema(att.schema)
    receipt_schema = jsonschema.Draft202012Validator(json.loads((ROOT / "vtr/schema/vtr.schema.json").read_text()))
    for f in vector_files():
        t = json.loads(f.read_text())
        name = f"{f.parent.name}/{f.stem}"
        claims = vtr.trp.parse_json(vtr.unb64u(t["receipt"].split(".")[1]).decode())
        ok = receipt_schema.is_valid(claims)
        check(f"the receipt schema agrees with the version rule for {name}", ok == (name != "invalid/claim-needs-version-0.7"), [e.message for e in receipt_schema.iter_errors(claims)][:2])
        ref = claims.get("mode_attestation")
        if isinstance(ref, dict) and "jws" in ref:
            payload = vtr.trp.parse_json(vtr.unb64u(ref["jws"].split(".")[1]).decode())
            malformed = name in ("invalid/attestation-method-unknown", "invalid/attestation-mode-not-enforced")
            check(f"the attestation schema {'refuses' if malformed else 'accepts'} the claims of {name}", att.is_valid(payload) != malformed,
                  [e.message for e in att.iter_errors(payload)][:2])


def spec_checks():
    for text in ("vtr-mode-attestation+jwt", "the enforced mode is unattested", "the attester is the receipt issuer", "the attester is not an accepted attester",
                 "the receipt carries no mode attestation", "the receipt names a mode attestation that was not supplied",
                 "the mode attestation covers another receipt issuer", "the mode attestation does not cover the profile of the receipt",
                 "the mode attestation is malformed", "the mode attestation is invalid", "--require-attested-mode", "hardware-attestation",
                 "the claim mode_attestation needs vtr_version 0.7", "the signing key of the mode attestation was revoked at"):
        check(f"vtr/spec.md names {text!r}", text in SPEC)
    for reason in (f"the mode attestation was not yet valid at the receipt iat (nbf {{nbf}}, receipt iat {{iat}})",
                   f"the mode attestation had expired at the receipt iat (exp {{exp}}, receipt iat {{iat}})"):
        check(f"vtr/spec.md lists the reason {reason!r}", reason in SPEC)


def main():
    files = vector_files()
    check("the vectors exist", len(files) > 0)
    vector_checks(files, "committed")
    cli_checks(files)
    regeneration_checks()
    set_checks()
    rule_checks()
    schema_checks()
    spec_checks()
    print(f"{passed} checks passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
