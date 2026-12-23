#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the nonce consumption store of the Verifiable Trust Receipt (VTR) in both reference verifiers.

A relying party that must accept each receipt once gives its verifier a store. The store records the issuer, the signing key,
the identifier of the receipt (its nonce, or the digest of its claims when it has none) and the time at which the receipt stops
being fresh, and it refuses a second presentation (vtr/spec.md, Replay Store). The check covers these points.

- The memory store and the file store of each language refuse a second presentation, accept a distinct receipt, keep an entry
  until its expiry plus the clock skew, and then prune it. The Python and the Node.js file store read each other's file.
- The command line of each verifier with --nonce-store refuses a replayed receipt with its own reason and exit code 1, accepts
  distinct receipts, records nothing for a receipt that fails another check, accepts a pruned receipt again only when the
  receipt itself is still fresh under the maximum age in force, and behaves as before without the option.
- A receipt set with --nonce-store records each receipt it accepts and marks a replay as refused, and a repeat inside one set is
  a duplicate and not a replay.
- Processes that race on one store file, started together from both languages, record a receipt exactly once, and processes that
  present distinct receipts all succeed with no entry lost.
- A lock file that stays in place makes a process give up with its own reason and leaves the store unchanged, and a store file
  with an unreadable line is refused.

It needs the Python package cryptography and Node.js. It writes only to temporary folders.

    pip install cryptography
    python tests/nonce_store_check.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

passed, failed = 0, []
PYTHON_VERIFY = ROOT / "vtr" / "tools" / "vtr_verify.py"
NODE_VERIFY = ROOT / "vtr" / "tools" / "vtr_verify.js"
TOOLS = (["python3", PYTHON_VERIFY], ["node", NODE_VERIFY])
ISSUER = "https://issuer.example"
SUBJECT = "urn:example:cell:01"
T = 1793700000
PROFILE_PATH = ROOT / "examples/manufacturing-safety/trp.json"
PROFILE = vtr.trp.load_resolved(str(PROFILE_PATH), [])
HEALTHY = json.loads((ROOT / "vtr/vectors/evidence/healthy.json").read_text())
KEY = vtr.Key.generate("ES256")
JWKS = {"keys": [KEY.jwk()]}
REPLAYED = "the receipt was already presented to this relying party"


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def run(cmd, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)


def receipt(iat=T, nonce=None, sub=SUBJECT):
    extra = {"nonce": nonce} if nonce is not None else {}
    return vtr.sign(vtr.claims_for(PROFILE, HEALTHY, iss=ISSUER, sub=sub, iat=iat, **extra), KEY)


def write(path, value):
    Path(path).write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return Path(path)


def verify(tool, tmp, jws, store, now, max_age=100, extra=()):
    f = write(Path(tmp) / "receipt", jws)
    jwks = write(Path(tmp) / "jwks.json", JWKS)
    args = [f, "--jwks", jwks, "--now", now, *extra]
    if max_age is not None:
        args += ["--max-age", max_age]
    if store is not None:
        args += ["--nonce-store", store]
    return run([*tool, *args])


def entries(path):
    p = Path(path)
    return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []


# ---------------------------------------------------------------- the stores through their own interface

NODE_STORE = r"""
const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const [file, kind, steps] = [process.argv[2], process.argv[3], JSON.parse(process.argv[4])];
const store = kind === "file" ? new v.FileNonceStore(file, 60, 0.3) : new v.MemoryNonceStore(60);
console.log(JSON.stringify(steps.map(([iss, kid, id, exp, now]) => { try { return store.consume(iss, kid, id, exp, now); } catch (e) { return e.message; } })));
"""

STEPS = [
    ["https://a.example", "k1", "nonce:n1", 100, 50, True],     # new
    ["https://a.example", "k1", "nonce:n1", 100, 50, False],    # the same receipt again
    ["https://a.example", "k2", "nonce:n1", 100, 51, False],    # the same identifier under another key is the same receipt
    ["https://a.example", "k1", "nonce:n2", 100, 52, True],     # a distinct receipt
    ["https://b.example", "k1", "nonce:n1", 100, 53, True],     # the same identifier from another issuer
    ["https://a.example", "k1", "digest:d1", 100, 54, True],    # a receipt with no nonce is named by digest
    ["https://a.example", "k1", "nonce:n1", 100, 160, False],   # expiry plus the skew of 60 has not passed at 160
    ["https://a.example", "k1", "nonce:n1", 300, 161, True],    # pruned at 161, so a new entry is recorded
    ["https://a.example", "k1", "nonce:n1", 300, 162, False],   # and it is a replay again
]


def store_checks():
    with tempfile.TemporaryDirectory() as tmp:
        py_mem, py_file = vtr.MemoryNonceStore(60), vtr.FileNonceStore(Path(tmp) / "py.store", clock_skew=60)
        for label, store in (("Python memory store", py_mem), ("Python file store", py_file)):
            got = [store.consume(*s[:5]) for s in STEPS]
            check(f"{label} follows the sequence of new, replay, distinct and pruned", got == [s[5] for s in STEPS], got)
        left = entries(Path(tmp) / "py.store")
        check("the file store keeps exp, id, iss and kid on each line and no lock file", all(set(e) == {"exp", "id", "iss", "kid"} for e in left)
              and not (Path(tmp) / "py.store.lock").exists() and not list(Path(tmp).glob("*.tmp")), left)
        steps = json.dumps([s[:5] for s in STEPS])
        for kind in ("memory", "file"):
            r = run(["node", "-e", NODE_STORE, ROOT, Path(tmp) / f"js-{kind}.store", kind, steps])
            check(f"Node.js {kind} store follows the same sequence", r.returncode == 0 and json.loads(r.stdout) == [s[5] for s in STEPS], r.stdout + r.stderr[:200])
        # One file store written by one language is read by the other.
        shared = Path(tmp) / "shared.store"
        vtr.FileNonceStore(shared).consume("https://a.example", "k1", "nonce:x", 10 ** 10, 0)
        r = run(["node", "-e", NODE_STORE, ROOT, shared, "file", json.dumps([["https://a.example", "k1", "nonce:x", 10 ** 10, 1], ["https://a.example", "k1", "nonce:y", 10 ** 10, 1]])])
        check("Node.js reads a store file that Python wrote", r.returncode == 0 and json.loads(r.stdout) == [False, True], r.stdout + r.stderr[:200])
        check("Python reads a store file that Node.js wrote", vtr.FileNonceStore(shared).consume("https://a.example", "k1", "nonce:y", 10 ** 10, 2) is False)
        check("an identifier is nonce: and the nonce, or digest: and the digest of the claims",
              vtr.receipt_identifier({"nonce": "abc"}) == "nonce:abc" and vtr.receipt_identifier({"iss": "x"}) == "digest:" + vtr.digest({"iss": "x"})
              and vtr.receipt_identifier({"nonce": ""}) .startswith("digest:") and vtr.receipt_identifier({"nonce": None}).startswith("digest:"))


def lock_and_corruption_checks():
    with tempfile.TemporaryDirectory() as tmp:
        store = Path(tmp) / "locked.store"
        Path(str(store) + ".lock").write_text("12345")
        try:
            vtr.FileNonceStore(store, lock_timeout=0.2).consume("i", "k", "nonce:a", 10, 0)
            got = None
        except vtr.VTRError as err:
            got = str(err)
        check("Python gives up on a lock that stays in place", got == "the nonce store lock could not be taken", got)
        r = run(["node", "-e", NODE_STORE, ROOT, store, "file", json.dumps([["i", "k", "nonce:a", 10, 0]])])
        check("Node.js gives up on a lock that stays in place", r.returncode == 0 and json.loads(r.stdout) == ["the nonce store lock could not be taken"], r.stdout + r.stderr[:200])
        check("the lock file stays and the store is unchanged after a refused lock", Path(str(store) + ".lock").exists() and not store.exists())
        bad = Path(tmp) / "bad.store"
        bad.write_text('{"exp":1,"id":"nonce:a","iss":"i","kid":"k"}\nnot json\n')
        try:
            vtr.FileNonceStore(bad).consume("i", "k", "nonce:b", 10, 0)
            got = None
        except vtr.VTRError as err:
            got = str(err)
        check("Python refuses a store file with an unreadable line", got == "the nonce store file is malformed", got)
        r = run(["node", "-e", NODE_STORE, ROOT, bad, "file", json.dumps([["i", "k", "nonce:b", 10, 0]])])
        check("Node.js refuses a store file with an unreadable line", r.returncode == 0 and json.loads(r.stdout) == ["the nonce store file is malformed"], r.stdout)
        check("a refused store file is left as it was", bad.read_text().count("\n") == 2 and not Path(str(bad) + ".lock").exists())


# ---------------------------------------------------------------- the command line

def cli_checks():
    r1, r2, r3 = receipt(nonce="challenge-1"), receipt(nonce="challenge-2"), receipt(iat=T + 5)
    for tool in TOOLS:
        name = Path(tool[1]).name
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "nonces"
            r = verify(tool, tmp, r1, store, T + 10)
            check(f"{name}: the first presentation is valid", r.returncode == 0 and r.stdout.strip() == "valid", r.stdout + r.stderr[:200])
            check(f"{name}: the store records the issuer, the key, the nonce and the expiry",
                  entries(store) == [{"exp": T + 100, "id": "nonce:challenge-1", "iss": ISSUER, "kid": KEY.jwk()["kid"]}], entries(store))
            r = verify(tool, tmp, r1, store, T + 20)
            check(f"{name}: the second presentation is refused with its own reason and exit 1", r.returncode == 1 and r.stdout.strip() == REPLAYED, r.stdout + r.stderr[:200])
            for other, label in ((r2, "a receipt with another nonce"), (r3, "a receipt with no nonce and another iat")):
                r = verify(tool, tmp, other, store, T + 20)
                check(f"{name}: {label} is accepted", r.returncode == 0 and r.stdout.strip() == "valid", r.stdout)
            r = verify(tool, tmp, r3, store, T + 21)
            check(f"{name}: a receipt with no nonce is named by its digest and refused the second time", r.stdout.strip() == REPLAYED, r.stdout)
            check(f"{name}: the store has one entry for each accepted receipt", len(entries(store)) == 3, entries(store))
            r = verify(tool, tmp, r1, None, T + 20)
            check(f"{name}: without --nonce-store the repeated receipt is valid", r.returncode == 0 and r.stdout.strip() == "valid", r.stdout)
            r = verify(tool, tmp, r1, store, T + 20, max_age=None)
            check(f"{name}: --nonce-store without --max-age exits 2", r.returncode == 2 and "the nonce store needs a maximum receipt age" in r.stderr, (r.returncode, r.stderr))
        # A receipt that fails another check is never recorded.
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "nonces"
            r = verify(tool, tmp, r1, store, T + 10, extra=["--expect-nonce", "another"])
            check(f"{name}: a receipt that fails the nonce check is refused for that reason", r.returncode == 1 and "nonce does not match" in r.stdout, r.stdout)
            check(f"{name}: a receipt that fails another check leaves the store empty", entries(store) == [] and not Path(str(store) + ".lock").exists())
            r = verify(tool, tmp, r1, store, T + 10, extra=["--expect-nonce", "challenge-1"])
            check(f"{name}: the same receipt is valid afterwards", r.stdout.strip() == "valid", r.stdout)
        # Pruning, and acceptance again only when the receipt is still fresh.
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "nonces"
            verify(tool, tmp, r1, store, T + 10)  # the entry expires at T + 100 and is pruned after T + 160
            for now, max_age, want, label in ((T + 100, 100, REPLAYED, "at an age equal to the maximum the receipt is fresh and a replay is refused as a replay"),
                                              (T + 101, 100, "stale", "one second later the receipt is stale and the age check refuses it before the store"),
                                              (T + 160, 1000, REPLAYED, "with a larger maximum age, an entry stays until its expiry plus the skew has passed"),
                                              (T + 161, 1000, "valid", "after pruning, a receipt that is fresh under the maximum age in force is accepted again"),
                                              (T + 162, 1000, REPLAYED, "and it is recorded again, so the next presentation is a replay")):
                r = verify(tool, tmp, r1, store, now, max_age=max_age)
                got = r.stdout.strip()
                check(f"{name}: {label}", (want == "stale" and "the receipt is stale" in got) or got == want, got)
            check(f"{name}: pruning removed the first entry and recorded the second", [e["exp"] for e in entries(store)] == [T + 1000], entries(store))


def set_checks():
    keys = {ISSUER: JWKS}
    other = vtr.Key.generate("ES256")
    other_iss = "https://other.example"
    keys[other_iss] = {"keys": [other.jwk()]}
    r1 = receipt(iat=T)
    r2 = vtr.sign(vtr.claims_for(PROFILE, HEALTHY, iss=other_iss, sub=SUBJECT, iat=T), other)
    for tool in TOOLS:
        name = Path(tool[1]).name

        def run_set(tmp, receipts, store, max_age=100, extra=()):
            files = [write(Path(tmp) / f"r{i}", r) for i, r in enumerate(receipts)]
            args = ["set", "--profile", PROFILE_PATH, "--keys", write(Path(tmp) / "keys.json", keys), "--subject", SUBJECT, "--now", T + 10, *extra]
            if max_age is not None:
                args += ["--max-age", max_age]
            if store is not None:
                args += ["--nonce-store", store]
            return run([*tool, *args, *files])

        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "nonces"
            r = run_set(tmp, [r1, r2], store)
            obj = json.loads(r.stdout)
            check(f"{name}: a set of distinct receipts meets and records each one", r.returncode == 0 and obj["result"] == "meets" and len(entries(store)) == 2, r.stdout[:300] + r.stderr[:200])
            r = run_set(tmp, [r1, r2], store)
            obj = json.loads(r.stdout)
            check(f"{name}: the same set again is refused as a replay",
                  r.returncode == 1 and [e["status"] for e in obj["receipts"]] == ["refused", "refused"] and all(e["reason"] == REPLAYED for e in obj["receipts"]), r.stdout[:400])
            r = run_set(tmp, [r1], None)
            check(f"{name}: without --nonce-store the repeated set meets", r.returncode == 0, r.stdout[:200])
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "nonces"
            r = run_set(tmp, [r1, r1, r2], store)
            obj = json.loads(r.stdout)
            check(f"{name}: a repeat inside one set is a duplicate and not a replay",
                  r.returncode == 0 and [e["status"] for e in obj["receipts"]] == ["accepted", "duplicate", "accepted"] and len(entries(store)) == 2, r.stdout[:400])
            r = run_set(tmp, [r1], store, max_age=None)
            check(f"{name}: a set with a store and no maximum age exits 2", r.returncode == 2 and "the nonce store needs a maximum receipt age" in r.stderr, (r.returncode, r.stderr))
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "nonces"
            policy = write(Path(tmp) / "policy.json", {"required_parties": [
                {"party": "first", "issuers": [ISSUER]}, {"party": "second", "issuers": [other_iss]}]})
            r = run_set(tmp, [r1], store, extra=("--policy", policy))
            obj = json.loads(r.stdout)
            check(f"{name}: an incomplete set records nothing", r.returncode == 1 and obj["result"] == "incomplete" and entries(store) == [], r.stdout[:200])
            r = run_set(tmp, [r1, r2], store, extra=("--policy", policy))
            obj = json.loads(r.stdout)
            check(f"{name}: the retry with the added receipt meets and records both", r.returncode == 0 and obj["result"] == "meets" and len(entries(store)) == 2, r.stdout[:200])
            r = run_set(tmp, [r1, r2], store, extra=("--policy", policy))
            check(f"{name}: a second presentation of the meeting set is refused", r.returncode == 1 and json.loads(r.stdout)["result"] != "meets", r.stdout[:200])
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "nonces"
            stale = run_set(tmp, [receipt(iat=T - 1000)], store)
            check(f"{name}: a stale receipt in a set is not recorded", entries(store) == [], stale.stdout[:200])


NODE_SET_RACE = r"""
const path = require("path");
const v = require(path.join(process.argv[1], "vtr", "tools", "vtr_verify.js"));
const a = JSON.parse(process.argv[2]);
class Racing extends v.MemoryNonceStore {
  consume(...args) { if (!this.raced) { this.raced = true; super.consume(args[0], args[1], args[2], args[3], args[4]); } return super.consume(...args); }
}
const store = new Racing(60);
const r = v.verifySet(a.receipts, a.keys, a.profile, a.subject, { now: a.now, maxReceiptAge: 100, nonceStore: store });
console.log(JSON.stringify([r.result, r.receipts.map((e) => e.status), r.receipts.map((e) => e.reason)]));
"""


def recording_race_checks():
    other = vtr.Key.generate("ES256")
    keys = {ISSUER: JWKS, "https://other.example": {"keys": [other.jwk()]}}
    r1 = receipt(iat=T, nonce="a")
    r2 = vtr.sign(vtr.claims_for(PROFILE, HEALTHY, iss="https://other.example", sub=SUBJECT, iat=T), other)

    class Racing(vtr.MemoryNonceStore):
        """Another process records the first receipt between the check and the record."""
        raced = False

        def consume(self, *args):
            if not self.raced:
                self.raced = True
                super().consume(*args)
            return super().consume(*args)

    store = Racing(60)
    out = vtr.verify_set([r1, r2], keys, PROFILE, SUBJECT, now=T + 10, max_receipt_age=100, nonce_store=store)
    check("Python: a receipt recorded by another process after the check makes the set incomplete with a replay",
          out["result"] == "incomplete" and out["receipts"][0]["status"] == "refused" and out["receipts"][0]["reason"] == REPLAYED, out["result"])
    store = vtr.MemoryNonceStore(60)
    check("peek records nothing", store.peek(ISSUER, "nonce:a", T) is False and store.consume(ISSUER, "k", "nonce:a", T + 100, T) is True
          and store.peek(ISSUER, "nonce:a", T) is True)
    r = run(["node", "-e", NODE_SET_RACE, ROOT, json.dumps({"receipts": [r1, r2], "keys": keys, "profile": PROFILE, "subject": SUBJECT, "now": T + 10})], cwd=ROOT)
    check("Node.js: the same race makes the set incomplete with a replay", r.returncode == 0 and json.loads(r.stdout) == ["incomplete", ["refused", "accepted"], [REPLAYED, None]], r.stdout + r.stderr[:300])


# ---------------------------------------------------------------- processes that race on one store file

PY_RACER = r"""
import sys, time
sys.path.insert(0, sys.argv[1] + "/vtr/tools")
import vtr
start, store, ident = float(sys.argv[2]), sys.argv[3], sys.argv[4]
while time.time() < start:
    pass
print(vtr.FileNonceStore(store, lock_timeout=30).consume("https://a.example", "k", ident, 10 ** 10, 0))
"""
NODE_RACER = r"""
const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const [start, file, ident] = [Number(process.argv[2]), process.argv[3], process.argv[4]];
while (Date.now() / 1000 < start) { /* wait for the common start time */ }
console.log(v.FileNonceStore ? new v.FileNonceStore(file, 60, 30).consume("https://a.example", "k", ident, 1e10, 0) : "missing");
"""


def race(tmp, label, idents):
    """Starts one Python and one Node.js process for each entry of `idents` at the same moment and returns what each printed."""
    store = Path(tmp) / f"{label}.store"
    start = time.time() + 2.5
    procs = []
    for i, ident in enumerate(idents):
        cmd = ["python3", "-c", PY_RACER, ROOT, str(start), store, ident] if i % 2 == 0 else ["node", "-e", NODE_RACER, ROOT, str(start), store, ident]
        procs.append(subprocess.Popen([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
    out = []
    for p in procs:
        o, e = p.communicate(timeout=120)
        out.append((p.returncode, o.strip().lower(), e.strip()[:200]))
    return store, out


def race_checks():
    with tempfile.TemporaryDirectory() as tmp:
        for round_ in range(3):
            store, out = race(tmp, f"same{round_}", ["nonce:one"] * 10)
            check(f"round {round_}: ten Python and Node.js processes race on one receipt and every process finishes", all(rc == 0 for rc, _, _ in out), out)
            wins = [o for _, o, _ in out].count("true")
            check(f"round {round_}: exactly one process wins and nine see a replay", wins == 1 and [o for _, o, _ in out].count("false") == 9, out)
            check(f"round {round_}: the store has one entry and no lock or temporary file", len(entries(store)) == 1 and not Path(str(store) + ".lock").exists()
                  and not list(Path(tmp).glob(f"same{round_}.store.*")), entries(store))
        store, out = race(tmp, "distinct", [f"nonce:{i}" for i in range(10)])
        check("ten processes with ten distinct receipts all succeed", all(rc == 0 and o == "true" for rc, o, _ in out), out)
        check("no entry is lost when processes write one after another", sorted(e["id"] for e in entries(store)) == sorted(f"nonce:{i}" for i in range(10)), entries(store))


def main():
    store_checks()
    lock_and_corruption_checks()
    cli_checks()
    set_checks()
    recording_race_checks()
    race_checks()
    print(f"{passed} checks passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
