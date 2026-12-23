#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the composition example of docs/COMPOSITION.md and properties of Section 7.3.

    python tests/composition_check.py

The example composes two packs and a company layer through the trp command and through both
reference evaluators. The strictness cases run with the bases in both orders and must give the same
entries, and the composed profile must validate against the schema when jsonschema is installed.
"""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evaluate as ev  # noqa: E402

failures = []


def check(label, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + ("" if ok else f"  {detail}"))
    if not ok:
        failures.append(label)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def main() -> int:
    example = ROOT / "examples" / "composition" / "company.trp.json"
    cli = [sys.executable, str(ROOT / "tools" / "trp_cli.py")]
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "composed.json"
        proc = run(cli + ["compose", str(example), "--out", str(out), "--coverage"])
        check("trp compose writes the example", proc.returncode == 0 and out.exists(), proc.stderr[:200])
        composed = json.loads(out.read_text(encoding="utf-8"))
        check("the composed profile has no extends and no inherited x_pack",
              "extends" not in composed and "x_pack" not in composed)
        check("37 hard rules and 11 scored signals", (len(composed["hard_rules"]), len(composed["scored_signals"])) == (37, 11))
        check("the stricter company signal wins",
              next(s for s in composed["scored_signals"] if s["signal"].startswith("govern_2_2"))["warning_threshold"] == 0.95)
        check("the coverage table names a NIST clause and an ISO clause",
              "GOVERN 2.2" in proc.stdout and "Clause 5.2" in proc.stdout)
        check("the company rule has no clause", proc.stdout.strip().endswith("Requirements with no clause: acme_model_card_published"))
        py = run([sys.executable, str(ROOT / "tools" / "evaluate.py"), "--resolve-only", "--composition", str(example)])
        js = run(["node", str(ROOT / "tools" / "evaluate.js"), "--resolve-only", "--composition", str(example)])
        check("both evaluators write the same composed profile", py.returncode == 0 and py.stdout == js.stdout, js.stderr[:200])
        check("the CLI output equals the evaluator output", json.loads(py.stdout) == composed)
        try:
            import jsonschema
            schema = json.loads((ROOT / "schema" / "trp.schema.json").read_text(encoding="utf-8"))
            errors = list(jsonschema.Draft202012Validator(schema).iter_errors(composed))
            check("the composed profile validates against the schema", not errors, str(errors[:1]))
            child = json.loads(example.read_text(encoding="utf-8"))
            check("the example validates against the schema", not list(jsonschema.Draft202012Validator(schema).iter_errors(child)))
        except ImportError:
            print("SKIP  schema validation, jsonschema is not installed")

        # The strictness cases give the same entries whatever the order of the bases.
        case = ROOT / "tests" / "extends" / "compose-strictness"
        child = json.loads((case / "child.json").read_text(encoding="utf-8"))
        flipped = copy.deepcopy(child)
        flipped["extends"] = list(reversed(child["extends"]))
        direct = ev.resolve_profile(child, "child", [], case)
        reverse = ev.resolve_profile(flipped, "child", [], case)
        key = lambda p: ({s["signal"]: s for s in p["scored_signals"]}, {r["rule"]: r for r in p["hard_rules"]})
        check("stricter definitions win in either order", key(direct) == key(reverse))

        # A one entry array resolves as the object form does.
        one = ROOT / "tests" / "extends" / "compose-array-of-one"
        arr = json.loads((one / "child.json").read_text(encoding="utf-8"))
        obj = copy.deepcopy(arr)
        obj["extends"] = arr["extends"][0]
        check("an array of one base equals the object form",
              ev.canonical_json(ev.resolve_profile(arr, "c", [], one)) == ev.canonical_json(ev.resolve_profile(obj, "c", [], one)))
    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
