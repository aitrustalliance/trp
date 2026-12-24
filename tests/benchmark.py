#!/usr/bin/env python3
"""Measures how fast the two reference implementations verify receipts and evaluate profiles.

    python tests/benchmark.py [--seconds 2] [--json results.json]

It times four operations on committed test vectors, in Python and in Node.js, on one core each:

  verify               the signature and claims of one receipt (vtr/vectors/valid/agent-tool-allow.json)
  verify batch leaf    one receipt of a batch with its inclusion proof (vtr/vectors/valid/batch-of-5-leaf-0.json)
  evaluate             one evaluation of the receipt's profile against its evidence
  verify and evaluate  the signature and claims plus a re-run of the evaluation, as a relying party checks a receipt

It prints microseconds per operation and operations per second per core, with the interpreter, library and machine
details, and with --json writes the same figures to a file. Any published speed figure for TRP comes from this script, run
on the hardware it names. The figures vary with the machine and the load on it, so this script is a measurement and never
a pass or fail gate.
"""
import argparse
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import vtr  # noqa: E402

SINGLE = "vtr/vectors/valid/agent-tool-allow.json"
BATCH = "vtr/vectors/valid/batch-of-5-leaf-0.json"

NODE = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1]; const seconds = Number(process.argv[2]);
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
function load(rel) {
  const t = JSON.parse(fs.readFileSync(path.join(root, rel), "utf8")); const base = path.dirname(path.join(root, rel));
  const res = (x) => typeof x === "string" && x.endsWith(".json")
    ? JSON.parse(fs.readFileSync([path.join(base, x), path.join(root, x)].find((p) => fs.existsSync(p)), "utf8")) : x;
  for (const k of Object.keys(t)) t[k] = res(t[k]);
  return t;
}
function time(fn) {
  fn(); let n = 0; const start = process.hrtime.bigint(); const stop = start + BigInt(Math.round(seconds * 1e9)); let now = start;
  while (now < stop) { for (let i = 0; i < 20; i++) fn(); n += 20; now = process.hrtime.bigint(); }
  return Number(now - start) / 1e3 / n;
}
const s = load(process.argv[3]); const b = load(process.argv[4]);
const ok = (r) => { if (!r[0]) throw new Error(r[1]); };
const out = {
  "verify": time(() => ok(v.verify(s.receipt, s.jwks, { allowEdDSA: s.allow_eddsa }))),
  "verify batch leaf": time(() => ok(v.verifyBatched(b.receipt, b.jwks, { allowEdDSA: b.allow_eddsa }))),
  "evaluate": time(() => v.evaluatorOutput(s.profile, s.evidence)),
  "verify and evaluate": time(() => ok(v.verify(s.receipt, s.jwks, { profile: s.profile, evidence: s.evidence, allowEdDSA: s.allow_eddsa }))),
};
console.log(JSON.stringify({ runtime: `Node.js ${process.version}`, openssl: process.versions.openssl, us: out }));
"""


def load(rel):
    t = json.loads((ROOT / rel).read_text())
    base = (ROOT / rel).parent
    for k, x in list(t.items()):
        if isinstance(x, str) and x.endswith(".json"):
            p = next(c for c in (base / x, ROOT / x) if c.exists())
            t[k] = json.loads(p.read_text())
    return t


def timed(fn, seconds):
    fn()
    n, start = 0, time.perf_counter()
    stop = start + seconds
    now = start
    while now < stop:
        for _ in range(20):
            fn()
        n += 20
        now = time.perf_counter()
    return (now - start) * 1e6 / n


def python_figures(seconds):
    s, b = load(SINGLE), load(BATCH)

    def ok(r):
        if not r[0]:
            raise SystemExit(f"benchmark vector failed to verify: {r[1]}")

    us = {
        "verify": timed(lambda: ok(vtr.verify(s["receipt"], s["jwks"], allow_eddsa=s["allow_eddsa"])), seconds),
        "verify batch leaf": timed(lambda: ok(vtr.verify_batched(b["receipt"], b["jwks"], allow_eddsa=b["allow_eddsa"])), seconds),
        "evaluate": timed(lambda: vtr.evaluator_output(s["profile"], s["evidence"]), seconds),
        "verify and evaluate": timed(lambda: ok(vtr.verify(s["receipt"], s["jwks"], profile=s["profile"], evidence=s["evidence"],
                                                           allow_eddsa=s["allow_eddsa"])), seconds),
    }
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    return {"runtime": f"Python {platform.python_version()}", "cryptography": cryptography.__version__,
            "openssl": backend.openssl_version_text(), "us": us}


def node_figures(seconds):
    r = subprocess.run(["node", "-e", NODE, str(ROOT), str(seconds), SINGLE, BATCH], capture_output=True, text=True)
    if r.returncode:
        return {"runtime": "Node.js", "error": (r.stderr or r.stdout).strip().splitlines()[-1:]}
    return json.loads(r.stdout)


def machine():
    cpu = platform.processor() or platform.machine()
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {"system": f"{platform.system()} {platform.release()}", "cpu": cpu, "logical_cpus": os.cpu_count()}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seconds", type=float, default=2.0, help="time spent on each operation in each runtime (default 2)")
    ap.add_argument("--json", help="also write the figures to this file")
    a = ap.parse_args()
    result = {"machine": machine(), "results": [python_figures(a.seconds), node_figures(a.seconds)]}
    m = result["machine"]
    print(f"Machine: {m['cpu']}, {m['logical_cpus']} logical CPUs, {m['system']}")
    for r in result["results"]:
        libs = ", ".join(f"{k} {r[k]}" for k in ("cryptography", "openssl") if k in r)
        print(f"\n{r['runtime']}" + (f" ({libs})" if libs else ""))
        if "error" in r:
            print(f"  not measured: {r['error']}")
            continue
        for op, us in r["us"].items():
            print(f"  {op:<22} {us:>10,.1f} microseconds   {1e6 / us:>10,.0f} per second per core")
    if a.json:
        Path(a.json).write_text(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
