#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the starter packs in packs/.

Every pack must validate against schema/trp.schema.json. Both reference evaluators must give the
same result on every pack with its example evidence, and the standing must be the best band.
Every index entry must resolve to a file, and every pack must carry the draft
status and at least one source URL.

    pip install jsonschema && python tests/packs_check.py
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "packs"
sys.path.insert(0, str(ROOT / "tools"))

from evaluate import load_profile, load_resolved, evaluate, canonical_json, profile_digest, pack_digest_pin  # noqa: E402

PENDING = "draft"
VOLATILE = {"evaluated_at", "evaluator"}
failures = []


def check(label, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + ("" if ok else f"  {detail}"))
    if not ok:
        failures.append(label)


def strip(value):
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in VOLATILE}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value


def refine_pack(validator) -> None:
    """A child in tests/extends/eu-ai-act-refine refines packs/eu-ai-act-high-risk.trp.json. It tightens
    one threshold and adds one rule. Both evaluators must resolve it to the pack with those two changes
    and evaluate the pack's example evidence on it."""
    child_path = ROOT / "tests" / "extends" / "eu-ai-act-refine" / "child.json"
    base = json.loads((PACKS / "eu-ai-act-high-risk.trp.json").read_text(encoding="utf-8"))
    child = json.loads(child_path.read_text(encoding="utf-8"))
    check("the refining child validates against the schema", not list(validator.iter_errors(child)))
    resolved = load_resolved(child_path)
    py_text = canonical_json(resolved)
    proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), "--resolve-only", str(child_path)],
                          capture_output=True, text=True)
    check("evaluate.js resolves the refining child to the same bytes", proc.stdout.strip() == py_text, proc.stderr.strip()[:200])
    base_signals = {s["signal"]: s for s in base["scored_signals"]}
    got_signals = {s["signal"]: s for s in resolved["scored_signals"]}
    check("every pack signal is kept", set(got_signals) == set(base_signals))
    changed = [n for n in base_signals if got_signals[n] != base_signals[n]]
    check("exactly one signal differs from the pack", changed == ["art9_2_days_since_risk_review"], str(changed))
    check("the tightened threshold is lower than the pack's",
          got_signals["art9_2_days_since_risk_review"]["warning_threshold"]
          < base_signals["art9_2_days_since_risk_review"]["warning_threshold"])
    base_rules = [r["rule"] for r in base["hard_rules"]]
    got_rules = [r["rule"] for r in resolved["hard_rules"]]
    check("the pack rules keep their order and the new rule follows them",
          got_rules == base_rules + ["art9_1_risk_owner_named"], str(got_rules[-2:]))
    check("the pack's x_pack status stays draft",
          resolved["x_pack"]["status"] == PENDING)
    check("the resolved profile has no extends member", "extends" not in resolved)
    evidence = json.loads((PACKS / "eu-ai-act-high-risk.evidence.example.json").read_text(encoding="utf-8"))
    evidence = {k: v for k, v in evidence.items() if not k.startswith("_")}
    evidence["art9_1_risk_owner_named"] = True
    loaded = load_profile(child_path)
    py = strip(evaluate(loaded, evidence))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "evidence.json"
        path.write_text(json.dumps(evidence), encoding="utf-8")
        proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), str(child_path), str(path)],
                              capture_output=True, text=True)
    check("the refined profile evaluates in both evaluators with the same result",
          proc.returncode == 0 and strip(json.loads(proc.stdout)) == py, proc.stderr.strip()[:200])
    check("the example evidence reaches the best band on the refined profile", py["standing"] == "meets", py["standing"])
    check("the result binds the digest of the resolved profile",
          py["evaluation"]["profile_digest"] == profile_digest(resolved) and loaded.digest == profile_digest(resolved))


def minimal_child() -> None:
    """A child with only its identity and the extends reference inherits the whole pack."""
    child_path = ROOT / "tests" / "extends" / "minimal-inherit" / "child.json"
    pack_path = PACKS / "eu-ai-act-high-risk.trp.json"
    evidence = json.loads((PACKS / "eu-ai-act-high-risk.evidence.example.json").read_text(encoding="utf-8"))
    evidence = {k: v for k, v in evidence.items() if not k.startswith("_")}
    child, base = strip(evaluate(load_profile(child_path), evidence)), strip(evaluate(load_profile(pack_path), evidence))
    check("a minimal child gives the pack's standing and response",
          (child["standing"], child["response"]) == (base["standing"], base["response"]))
    same = {k: v for k, v in child.items() if k not in ("trp_id", "evaluation")}
    check("a minimal child gives the pack's signals and rules, and only trp_id differs",
          same == {k: v for k, v in base.items() if k not in ("trp_id", "evaluation")}
          and child["trp_id"] != base["trp_id"])
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "evidence.json"
        path.write_text(json.dumps(evidence), encoding="utf-8")
        proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), str(child_path), str(path)],
                              capture_output=True, text=True)
    check("evaluate.js agrees on the minimal child",
          proc.returncode == 0 and strip(json.loads(proc.stdout)) == child, proc.stderr.strip()[:200])


def pin_parity() -> None:
    """Python and JavaScript compute the same pin for every file in packs/, and the pin has the form that extends accepts."""
    every = sorted(PACKS.glob("*.json"))
    paths = [p for p in every if isinstance(json.loads(p.read_text(encoding="utf-8")), dict)]
    check("index.json is the only file in packs/ that is not a JSON object", [p.name for p in every if p not in paths] == ["index.json"])
    script = ("const e=require(process.argv[1]);const fs=require('fs');"
              "const out={};for(const f of process.argv.slice(2)){out[f]=e.packDigestPin(JSON.parse(fs.readFileSync(f,'utf8')));}"
              "console.log(JSON.stringify(out));")
    proc = subprocess.run(["node", "-e", script, str(ROOT / "tools" / "evaluate.js"), *map(str, paths)],
                          capture_output=True, text=True)
    check("node computes the pins", proc.returncode == 0, proc.stderr.strip()[:200])
    if proc.returncode != 0:
        return
    js = json.loads(proc.stdout)
    for path in paths:
        py = pack_digest_pin(json.loads(path.read_text(encoding="utf-8")))
        check(f"{path.name} has the same pin in Python and JavaScript", js.get(str(path)) == py, f"{py} {js.get(str(path))}")
        check(f"{path.name} pin is sha256: and 64 lowercase hexadecimal characters", re.fullmatch(r"sha256:[0-9a-f]{64}", py) is not None)


def main() -> int:
    try:
        import jsonschema  # type: ignore[import-untyped]
    except ImportError:
        check("jsonschema is installed", False, "pip install jsonschema")
        return 1
    schema = json.loads((ROOT / "schema" / "trp.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)

    index = json.loads((PACKS / "index.json").read_text(encoding="utf-8"))
    check("index.json is a non-empty array", isinstance(index, list) and len(index) > 0)
    names = [e.get("name") for e in index]
    check("index names are unique", len(names) == len(set(names)))
    for entry in index:
        check(f"index entry {entry.get('name')} has name, title, description, file and status",
              all(isinstance(entry.get(k), str) and entry[k] for k in ("name", "title", "description", "file", "status")))

    present = []
    for entry in index:
        path = PACKS / entry["file"]
        check(f"index entry {entry['name']} resolves to {entry['file']}", path.is_file())
        if path.is_file():
            present.append((entry, path))

    on_disk = sorted(p.name[: -len(".trp.json")] for p in PACKS.glob("*.trp.json"))
    for name in on_disk:
        if name not in names:
            check(f"pack {name} is listed in index.json", False)

    with tempfile.TemporaryDirectory() as tmp:
        for entry, path in present:
            name = entry["name"]
            profile = json.loads(path.read_text(encoding="utf-8"))
            errors = [e.message for e in validator.iter_errors(profile)]
            check(f"{name} validates against the schema", not errors, "; ".join(errors[:3]))
            meta = profile.get("x_pack", {})
            check(f"{name} carries status {PENDING}", meta.get("status") == PENDING)
            check(f"{name} index status is {PENDING}", entry["status"] == PENDING)
            urls = [s.get("url", "") for s in meta.get("sources", [])]
            check(f"{name} lists at least one source URL", any(u.startswith("https://") for u in urls))
            check(f"{name} records a retrieval date", bool(meta.get("retrieved")))
            check(f"{name} lists the sources that were not read", isinstance(meta.get("not_read"), list))

            evidence_path = PACKS / f"{name}.evidence.example.json"
            check(f"{name} has example evidence", evidence_path.is_file())
            if not evidence_path.is_file():
                continue
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
            loaded = load_profile(path)
            py = strip(evaluate(loaded, evidence))
            copy_path = Path(tmp) / "evidence.json"
            copy_path.write_text(json.dumps(evidence), encoding="utf-8")
            proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), str(path), str(copy_path)],
                                  capture_output=True, text=True)
            check(f"{name} is accepted by evaluate.js", proc.returncode == 0, proc.stderr.strip()[:200])
            if proc.returncode == 0:
                js = strip(json.loads(proc.stdout))
                check(f"{name} evaluators agree", py == js)
            best = min(loaded.standing_bands, key=lambda b: b.severity).band
            check(f"{name} example evidence reaches the {best} band", py.get("standing") == best,
                  f"standing {py.get('standing')}")
            check(f"{name} example evidence leaves no rule triggered or inconclusive and no signal missing",
                  not py["hard_rules_triggered"] and not py["hard_rules_inconclusive"] and not py["missing_signals"])

    pin_parity()
    refine_pack(validator)
    minimal_child()

    print()
    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
