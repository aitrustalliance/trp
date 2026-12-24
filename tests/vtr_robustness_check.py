#!/usr/bin/env python3
"""Checks that both receipt verifiers refuse a member of the wrong JSON type with the same reason and never raise.

It runs the cases of vtr/tools/make_robustness_vectors.py through the library and the command line of both languages,
runs cases for logged receipts, log copies, key sets and COSE headers, and then replaces each member a verifier reads in
each valid vector with each of the values in VALUES. Every run makes the same cases.

    pip install cryptography && python tests/vtr_robustness_check.py
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "vtr" / "tools"
VECTORS = ROOT / "vtr" / "vectors"
sys.path.insert(0, str(TOOLS))
import make_robustness_vectors as gen  # noqa: E402
import vtr  # noqa: E402

VALUES = (None, True, 1, 1.5, "x", [], {})
passed, failed = 0, []


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def read(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8")) if rel else None


# Each input line is one case {text, jwks, profile, evidence, allow_eddsa}, where text is the receipt as JSON.
NODE = r"""
const v = require(process.argv[1]); const fs = require("fs"); const path = require("path"); const root = process.argv[2];
const files = new Map();
const rd = (p) => { if (!p) return null; if (!files.has(p)) files.set(p, JSON.parse(fs.readFileSync(path.join(root, p), "utf8"))); return files.get(p); };
const out = fs.readFileSync(0, "utf8").split("\n").filter(Boolean).map((line) => {
  const t = JSON.parse(line);
  try {
    const receipt = v.parseReceipt(t.text);
    const opts = { profile: rd(t.profile), evidence: rd(t.evidence), allowEdDSA: t.allow_eddsa };
    const one = v.verifyAny(receipt, t.jwks, opts);
    if (!t.set) return one;
    return [one, v.verifySet([receipt], { [t.set]: t.jwks }, rd(t.profile), "urn:example:cell:01", { now: 1793700000 }).receipts[0].reason];
  } catch (err) { return ["raised", `${err.name}: ${err.message}`]; }
});
console.log(JSON.stringify(out));
"""


def case(receipt, jwks, profile=None, evidence=None, allow_eddsa=False, set_issuer=None):
    return {"text": json.dumps(receipt), "jwks": jwks, "profile": profile, "evidence": evidence, "allow_eddsa": allow_eddsa, "set": set_issuer}


def python_run(t):
    try:
        receipt = json.loads(t["text"])
        profile = read(t["profile"])
        one = list(vtr.verify_any(receipt, t["jwks"], profile=profile, evidence=read(t["evidence"]), allow_eddsa=t["allow_eddsa"]))
        if not t["set"]:
            return one
        return [one, vtr.verify_set([receipt], {t["set"]: t["jwks"]}, profile, "urn:example:cell:01", now=1793700000)["receipts"][0]["reason"]]
    except Exception as err:  # the property under test is that nothing is raised
        return ["raised", f"{type(err).__name__}: {err}"]


def both(cases):
    proc = subprocess.run(["node", "-e", NODE, str(TOOLS / "vtr_verify.js"), str(ROOT)], input="".join(json.dumps(c) + "\n" for c in cases),
                          capture_output=True, text=True, check=True)
    return [python_run(c) for c in cases], json.loads(proc.stdout)


def expect(named):
    """named is a list of (name, case, expected) triples."""
    py, js = both([c for _, c, _ in named])
    for (name, _, want), p, j in zip(named, py, js):
        check(name, p == j == want, f"Python {p}, Node.js {j}, expected {want}")


def vector_checks():
    cases = gen.vectors()
    jwks, profile, evidence = read("vtr/vectors/keys/jwks.json"), gen.P1, "vtr/vectors/evidence/healthy.json"
    named = []
    for name, receipt, reason in cases:
        stored = read(f"vtr/vectors/invalid/{name}.json")
        check(f"the vector {name} is current", stored is not None and json.dumps(stored["receipt"]) == json.dumps(receipt) and stored["expect"] == reason)
        named.append((name, case(receipt, jwks, profile, evidence), [False, reason]))
        if isinstance(receipt, dict) and not name.startswith("lone-surrogate-claim"):  # a receipt set takes the same reader
            named.append((f"{name} in a receipt set", case(receipt, jwks, profile, evidence, set_issuer=gen.ISS), [[False, reason], reason]))
    expect(named)

    with tempfile.TemporaryDirectory() as tmp:
        for name, receipt, reason in cases:
            path = Path(tmp) / f"{name}.json"
            path.write_text(receipt if isinstance(receipt, str) else json.dumps(receipt), encoding="utf-8")
            for cmd in ([sys.executable, str(TOOLS / "vtr_verify.py")], ["node", str(TOOLS / "vtr_verify.js")]):
                run = subprocess.run([*cmd, str(path), "--jwks", str(VECTORS / "keys" / "jwks.json")], capture_output=True, text=True, encoding="utf-8")
                check(f"the command {Path(cmd[1]).name} on {name}", run.returncode == 1 and run.stdout.strip() == reason and not run.stderr,
                      (run.returncode, run.stdout, run.stderr[-200:]))
        broken = Path(tmp) / "broken.json"
        for text in ("{", '{"claims": NaN}'):
            broken.write_text(text, encoding="utf-8")
            for cmd in ([sys.executable, str(TOOLS / "vtr_verify.py")], ["node", str(TOOLS / "vtr_verify.js")]):
                run = subprocess.run([*cmd, str(broken), "--jwks", str(VECTORS / "keys" / "jwks.json")], capture_output=True, text=True)
                check(f"the command {Path(cmd[1]).name} on the text {text}", run.returncode == 1 and run.stdout.strip() == "the receipt cannot be read"
                      and not run.stderr, (run.returncode, run.stdout, run.stderr[-200:]))


def other_checks():
    """Logged receipts, log copies, key sets and COSE headers."""
    jwks = read("vtr/vectors/keys/jwks.json")
    named = []

    def log_case(vector, name, change, reason, folder="log"):
        t = read(f"vtr/vectors/{folder}/valid/{vector}.json")
        receipt = copy.deepcopy(t["input"])
        change(receipt)
        named.append((name, case(receipt, t["jwks"], allow_eddsa=t["allow_eddsa"]), [False, reason]))

    for value, label in ((3.0, "written as a fraction"), ("3", "as a string"), (True, "as a boolean")):
        for member in ("leaf_index", "tree_size"):
            log_case("inclusion-leaf-3-of-7", f"log {member} {label}", lambda r: r["log"].update({member: value}), f"{member} must be an integer")
    for value in (None, 1, {}, [1]):
        log_case("log-copy", f"must_contain {json.dumps(value)}", lambda r: r.update(must_contain=value), "must_contain must be an array of strings")
    log_case("inclusion-leaf-3-of-7", "a log member that is null", lambda r: r.update(log=None),
             "the log member must carry leaf_index, tree_size, path and tree_head and may carry anchors")
    healthy = read("vtr/vectors/valid/es256-healthy.json")["receipt"]
    kid = json.loads(vtr.unb64u(healthy.split(".")[0]))["kid"]
    for label, keys in (("a key set that is a list", []), ("keys that is a number", {"keys": 1}), ("a key entry that is null", {"keys": [None]})):
        named.append((label, case(healthy, keys), [False, "no key in the key set has this kid"]))
    key = next(k for k in jwks["keys"] if k["kid"] == kid)
    for member in ("nbf", "exp"):
        keys = {"keys": [dict(key, **{member: 1793700000.0})]}
        named.append((f"a key {member} written as a fraction", case(healthy, keys), None))
    for alg, label in (([], "list"), ({}, "map"), (True, "boolean"), (None, "null")):
        protected = vtr.cbor_encode({1: alg, 3: "application/json", 4: b"k", 15: {1: "i", 2: "s"}})
        receipt = vtr.b64u(vtr.cbor_encode(vtr.Tag(18, [protected, {}, b"{}", b"s"])))
        named.append((f"a COSE alg that is a {label}", case(receipt, jwks), [False, "alg must be an integer"]))
    keyed = [n for n in named if n[2] is None]
    expect([n for n in named if n[2] is not None])
    # The key set is written to a line of its own JSON, so these two go through the command line, which reads the file as text.
    with tempfile.TemporaryDirectory() as tmp:
        for name, t, _ in keyed:
            member = name.split()[2]
            receipt, keys = Path(tmp) / "receipt.jws", Path(tmp) / "keys.json"
            receipt.write_text(healthy, encoding="utf-8")
            keys.write_text(json.dumps(t["jwks"]), encoding="utf-8")
            for cmd in ([sys.executable, str(TOOLS / "vtr_verify.py")], ["node", str(TOOLS / "vtr_verify.js")]):
                run = subprocess.run([*cmd, str(receipt), "--jwks", str(keys)], capture_output=True, text=True)
                check(f"{name} in {Path(cmd[1]).name}", run.stdout.strip() == f"the key's {member} must be an integer Unix time", (run.stdout, run.stderr[-200:]))


def decode(segment):
    return json.loads(vtr.unb64u(segment))


def encode(value):
    return vtr.b64u(vtr.canonical(value).encode("utf-8"))


def paths(value, names):
    """The paths of the members in `names` that `value` holds. A name is a tuple, and 0 stands for the first entry of an array."""
    for path in names:
        at = value
        for step in path:
            if isinstance(at, dict) and step in at or isinstance(at, list) and isinstance(step, int) and step < len(at):
                at = at[step]
            else:
                break
        else:
            yield path


def replaced(value, path, new):
    out = copy.deepcopy(value)
    at = out
    for step in path[:-1]:
        at = at[step]
    at[path[-1]] = new
    return out


def form(value):
    return json.dumps(value, sort_keys=True)


CLAIMS = [(k,) for k in vtr.REQUIRED + vtr.OPTIONAL] + [("trp_ref", k) for k in ("id", "version", "digest")] \
    + [("standing", k) for k in ("result", "band", "response")] + [("results", 0), ("results", 0, "clause"), ("results", 0, "outcome")] \
    + [("evaluator", k) for k in ("implementation", "version", "spec_version")]
HEADER = [("alg",), ("kid",), ("typ",)]
BATCH = [(k,) for k in ("vtr_version", "iss", "iat", "tree_size", "root")]
BATCHED = [("claims",), ("proof",)] + [("claims", *p) for p in CLAIMS] + [("proof", k) for k in ("leaf_index", "tree_size", "path", "batch")] + [("proof", "path", 0)]
LOGGED = [("receipt",), ("log",), ("timestamp",)] + [("log", k) for k in ("leaf_index", "tree_size", "path", "tree_head", "anchors")] + [("log", "path", 0)] \
    + [("first",), ("second",), ("proof",), ("proof", 0), ("tree_head",), ("entries",), ("entries", 0), ("must_contain",), ("must_contain", 0)]
KEY = [("keys",), ("keys", 0)] + [("keys", 0, k) for k in ("kid", "kty", "crv", "x", "y", "alg", "use")]


def segments(jws):
    """Every change of one member of the header or payload of a compact JWS, with the signature left as it was."""
    parts = jws.split(".")
    for i, names in ((0, HEADER), (1, CLAIMS + BATCH)):
        value = decode(parts[i])
        for path in paths(value, names):
            for new in VALUES:
                changed = replaced(value, path, new)
                if form(changed) != form(value) and vtr.canonical(changed) != vtr.canonical(value):
                    yield ".".join(parts[:i] + [encode(changed)] + parts[i + 1:])


def tampered(receipt):
    """Every change of one member of a receipt, each of which a verifier must refuse."""
    if isinstance(receipt, str):
        if "." in receipt:  # the members of a COSE_Sign1 message are CBOR, which other_checks covers
            yield from segments(receipt)
        return
    for path in paths(receipt, BATCHED + LOGGED):
        old = receipt
        for step in path:
            old = old[step]
        for new in VALUES:
            # an empty list is a legal value of must_contain, and a canonical form ignores how a number is written
            if form(new) == form(old) or (path == ("must_contain",) and new == []) or (path[0] == "claims" and isinstance(old, float) and new == old):
                continue
            yield replaced(receipt, path, new)
    if "proof" in receipt and "claims" in receipt:
        for jws in segments(receipt["proof"]["batch"]):
            yield replaced(receipt, ("proof", "batch"), jws)


def signing_keys():
    return {k.jwk()["kid"]: k for k in (vtr.Key.load(VECTORS / "keys" / f"issuer-{n}.pem") for n in ("es256", "ed25519"))}


def resigned(receipt, keys):
    """Every change of one claim of a receipt, signed again, so that the check of the claim is what decides."""
    batched = isinstance(receipt, dict)
    jws = receipt["proof"]["batch"] if batched else receipt
    header, payload = (decode(s) for s in jws.split(".")[:2])
    key = keys[header["kid"]]

    def sign(h, p):
        si = encode(h) + "." + encode(p)
        return si + "." + vtr.b64u(key.sign(si.encode("ascii")))

    claims = receipt["claims"] if batched else payload
    for path in paths(claims, CLAIMS):
        for new in VALUES:
            changed = replaced(claims, path, new)
            if not batched:
                yield sign(header, changed)
                continue
            # a batch of one receipt whose root is the digest of the changed claims
            root = vtr.b64u(vtr._leaf(vtr.unb64u(vtr.digest(changed))))
            statement = sign(header, dict(payload, tree_size=1, root=root))
            yield {"claims": changed, "proof": {"leaf_index": 0, "tree_size": 1, "path": [], "batch": statement}}


def fuzz_checks():
    start = time.monotonic()
    refuse, agree = [], []
    keys = signing_keys()
    for folder in ("valid", "log/valid", "cose/valid"):
        for f in sorted((VECTORS / folder).glob("*.json")):
            t = json.loads(f.read_text(encoding="utf-8"))
            receipt = t["receipt"] if "receipt" in t else t["input"]
            args = dict(profile=t["profile"], evidence=t["evidence"], allow_eddsa=t["allow_eddsa"])
            label = f"{folder}/{f.stem}"
            jwks = read(t["jwks"]) if isinstance(t["jwks"], str) else t["jwks"]
            refuse += [(label, case(r, jwks, **args)) for r in tampered(receipt)]
            if folder != "valid":
                continue
            used = decode((receipt["proof"]["batch"] if isinstance(receipt, dict) else receipt).split(".")[0])["kid"]
            key = next(k for k in jwks["keys"] if k["kid"] == used)
            for path in paths({"keys": [key]}, KEY):
                for new in VALUES:
                    changed = replaced({"keys": [key]}, path, new)
                    if form(changed) != form({"keys": [key]}):
                        refuse.append((label, case(receipt, changed, **args)))
            for r in resigned(receipt, keys):
                agree.append((label, case(r, jwks, allow_eddsa=t["allow_eddsa"])))
                if f.stem == "es256-healthy":  # the same changes with the profile and evidence, which run the evaluation
                    agree.append((label, case(r, jwks, **args)))
    for name, cases, must_refuse in (("a changed member", refuse, True), ("a changed claim signed again", agree, False)):
        py, js = both([c for _, c in cases])
        bad = [(label, c["text"][:300], p, j) for (label, c), p, j in zip(cases, py, js)
               if p != j or p[0] == "raised" or (must_refuse and p[0] is not False)]
        check(f"both verifiers answer alike{' and refuse' if must_refuse else ''} on {name}, {len(cases)} cases", not bad, f"{len(bad)} differ: {bad[:5]}")
        print(f"fuzz  {name}: {len(cases)} cases")
    print(f"fuzz  {time.monotonic() - start:.1f} seconds")


def main():
    vector_checks()
    other_checks()
    fuzz_checks()
    print(f"VTR robustness: {passed} checks passed" + (f", {len(failed)} failed" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
