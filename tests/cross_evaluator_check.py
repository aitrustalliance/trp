#!/usr/bin/env python3
"""Cross-evaluator agreement between tools/evaluate.py and tools/evaluate.js.

Runs every valid test profile and every example profile against every
evidence sample in tests/evidence with both reference evaluators, and
requires the same output and the same result_hash byte for byte. Every valid
profile that uses extends is resolved by both, and every case in tests/extends
must give the same resolved profile, the same error message, the same output and
the same result_hash.

Requirements: Python 3.10+, Node.js 18+.

Usage:
    python3 tests/cross_evaluator_check.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from evaluate import (  # noqa: E402
    load_profile, load_resolved, evaluate, generate_sample, DriftDetector, canonical_json,
    InvalidProfileError, UnsupportedProfileError, pack_digest, pack_digest_pin,
)

NODE_EVALUATOR = str(ROOT / "tools" / "evaluate.js")

# result_hash is not volatile. Both evaluators hash the RFC 8785 canonical
# form of the same output, so it must match byte for byte.
VOLATILE = {"evaluated_at", "evaluator"}


def strip(d):
    if isinstance(d, dict):
        return {k: strip(v) for k, v in d.items() if k not in VOLATILE}
    if isinstance(d, list):
        return [strip(x) for x in d]
    return d


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


def extends_cases() -> tuple[int, int]:
    """Every case in tests/extends through both evaluators. A case that resolves must give
    the same resolved profile bytes, the same profile digest and the same evaluation with
    the same result_hash. A case that fails must give the same message from both."""
    passed = failed = 0
    cases = sorted(p for p in (ROOT / "tests" / "extends").iterdir() if p.is_dir())
    with tempfile.TemporaryDirectory() as tmp:
        for case in cases:
            expect = json.loads((case / "expect.json").read_text())
            profile_path = case / expect.get("profile", "child.json")
            variants = [[]]
            if "base_dir" in expect:
                variants = [["--base-dir", str(case / expect["base_dir"])], []]
            for extra in variants:
                name = f"{rel(profile_path)} extends" + (" with --base-dir" if extra else "")
                dirs = [extra[1]] if extra else []
                py_run = subprocess.run([sys.executable, str(ROOT / "tools" / "evaluate.py"), *extra,
                                         "--resolve-only", str(profile_path)], capture_output=True, text=True)
                js_run = subprocess.run(["node", NODE_EVALUATOR, *extra, "--resolve-only", str(profile_path)],
                                        capture_output=True, text=True)
                if py_run.returncode != js_run.returncode or py_run.stdout != js_run.stdout \
                        or py_run.stderr != js_run.stderr:
                    print(f"DISAGREE  {name} (resolve-only)")
                    failed += 1
                    continue
                if py_run.returncode != 0:
                    print(f"AGREE  {name} (both refuse with the same message)")
                    passed += 1
                    continue
                py_comp = subprocess.run([sys.executable, str(ROOT / "tools" / "evaluate.py"), *extra,
                                          "--resolve-only", "--composition", str(profile_path)],
                                         capture_output=True, text=True)
                js_comp = subprocess.run(["node", NODE_EVALUATOR, *extra, "--resolve-only", "--composition",
                                          str(profile_path)], capture_output=True, text=True)
                if py_comp.returncode != 0 or (py_comp.returncode, py_comp.stdout) != (js_comp.returncode, js_comp.stdout):
                    print(f"DISAGREE  {name} (composition record)")
                    failed += 1
                    continue
                try:
                    profile = load_profile(profile_path, dirs)
                    sample = generate_sample(profile)
                except UnsupportedProfileError:
                    print(f"AGREE  {name} (resolves, evaluation refused)")
                    passed += 1
                    continue
                evidence_path = Path(tmp) / f"{case.name}.json"
                evidence_path.write_text(json.dumps(sample))
                drift = DriftDetector(profile.drift_window, profile.drift_signals) if profile.drift_window > 0 else None
                py_result = strip(evaluate(profile, sample, drift))
                proc = subprocess.run(["node", NODE_EVALUATOR, *extra, str(profile_path), str(evidence_path)],
                                      capture_output=True, text=True)
                js_result = strip(json.loads(proc.stdout)) if proc.returncode == 0 else None
                digest_ok = py_result["evaluation"]["profile_digest"] == profile.digest is not None
                if js_result == py_result and digest_ok and \
                        py_result["evaluation"]["result_hash"] == js_result["evaluation"]["result_hash"]:
                    print(f"AGREE  {name} (same result_hash {py_result['evaluation']['result_hash'][:12]})")
                    passed += 1
                else:
                    print(f"DISAGREE  {name}\n  Python: {py_result}\n  NodeJS: {js_result or proc.stderr}")
                    failed += 1
    return passed, failed


def pack_digest_cases() -> tuple[int, int]:
    """The pack digest of every file in packs/ from both evaluators, in both forms. A file with its review level and
    status changed must keep its digest, and a file with one rule edited must change it."""
    script = (
        "const e=require(process.argv[1]);const fs=require('fs');const out={};"
        "for(const f of process.argv.slice(2)){const p=JSON.parse(fs.readFileSync(f,'utf8'));"
        "out[f]=[e.packDigest(p),e.packDigestPin(p)];}console.log(JSON.stringify(out));"
    )
    files = sorted((ROOT / "packs").glob("*.trp.json"))
    run = subprocess.run(["node", "-e", script, NODE_EVALUATOR, *map(str, files)], capture_output=True, text=True)
    if run.returncode != 0:
        print(f"DISAGREE  pack digests (Node.js failed: {run.stderr.strip()[:200]})")
        return 0, 1
    node = json.loads(run.stdout)
    passed = failed = 0
    for path in files:
        profile = json.loads(path.read_text(encoding="utf-8"))
        want = [pack_digest(profile), pack_digest_pin(profile)]
        reviewed = json.loads(json.dumps(profile))
        reviewed["x_pack"]["status"] = "expert reviewed"
        reviewed["x_pack"]["review"] = {"level": "expert_reviewed"}
        edited = json.loads(json.dumps(profile))
        edited["name"] = edited["name"] + " edited"
        ok = (node[str(path)] == want and re.fullmatch(r"sha256:[0-9a-f]{64}", want[1]) is not None
              and pack_digest_pin(reviewed) == want[1] and pack_digest_pin(edited) != want[1])
        print(f"{'AGREE' if ok else 'DISAGREE'}  {path.relative_to(ROOT)} pack digest {want[1][:19]}")
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
    return passed, failed


def main() -> int:
    profiles = sorted((ROOT / "tests" / "profiles" / "valid").glob("*.json"))
    profiles += sorted((ROOT / "examples").glob("*/trp.json"))
    evidences = sorted((ROOT / "tests" / "evidence").glob("*.json"))

    passed = failed = hash_passed = hash_failed = 0

    with tempfile.TemporaryDirectory() as tmp:
        clean_path = Path(tmp) / "clean_ev.json"

        for profile_path in profiles:
            profile = load_profile(profile_path)
            for evidence_path in evidences:
                with open(evidence_path) as f:
                    raw = json.load(f)
                clean = {k: v for k, v in raw.items() if not k.startswith("_")}
                clean_path.write_text(json.dumps(clean))

                drift = None
                if profile.drift_window > 0:
                    drift = DriftDetector(profile.drift_window, profile.drift_signals)
                py_result = strip(evaluate(profile, clean, drift))

                proc = subprocess.run(
                    ["node", NODE_EVALUATOR, str(profile_path), str(clean_path)],
                    capture_output=True, text=True,
                )
                name = f"{rel(profile_path)} + {rel(evidence_path)}"
                if proc.returncode != 0:
                    print(f"ERROR  {name}")
                    print(proc.stderr)
                    failed += 1
                    continue

                js_result = strip(json.loads(proc.stdout))

                py_hash = py_result["evaluation"]["result_hash"]
                js_hash = js_result["evaluation"]["result_hash"]
                if py_hash == js_hash:
                    hash_passed += 1
                else:
                    print(f"HASH DIFFERS  {name}: python {py_hash}, node {js_hash}")
                    hash_failed += 1

                if py_result == js_result:
                    print(f"AGREE  {name}")
                    passed += 1
                else:
                    print(f"DISAGREE  {name}")
                    print(f"  Python: {py_result}")
                    print(f"  NodeJS: {js_result}")
                    failed += 1

    ext_passed, ext_failed = extends_cases()
    passed += ext_passed
    failed += ext_failed

    pin_passed, pin_failed = pack_digest_cases()
    passed += pin_passed
    failed += pin_failed

    print()
    print(f"Cross-evaluator agreement: {passed}/{passed + failed}")
    print(f"result_hash agreement: {hash_passed}/{hash_passed + hash_failed}")
    return 1 if failed or hash_failed else 0


if __name__ == "__main__":
    sys.exit(main())
