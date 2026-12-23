#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the open weight deployment profile (TRP Section 3.10, added in 0.9.0).

The pack must cover the four evidence layers, keep its publisher and evaluator apart in issuers and keys, pin its
digests through one binding rule with no pinned value, and carry the draft status. The CycloneDX mapping that
docs/OPEN_WEIGHTS.md documents must reach the values it names in a sample bill of materials. The vectors themselves
run in tests/run_conformance.py (evidence cases named open-weight-*) and tests/multi_party_check.py (vectors named ow-*).

    pip install cryptography && python tests/open_weight_check.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402

passed, failed = 0, []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def separation_problems(profile: dict) -> list[str]:
    """Problems with the independence of the publisher and the evaluator in one profile."""
    problems = []
    sources = {s["source"]: s for s in profile["evidence_sources"]}
    pub, ev = sources["publisher_signature"], sources["independent_evaluation"]
    if pub["issuer"] == ev["issuer"]:
        problems.append("the publisher and the evaluation source share an issuer")
    if set(pub["keys"]) & set(ev["keys"]):
        problems.append("the publisher and the evaluation source share a key")
    parties = {p["party"]: p for p in profile["required_standing"]["required_parties"]}
    deployer_keys = {k for a in profile["required_standing"]["accepted_sources"] if a["issuer"] in parties["deployer"]["issuers"]
                     for k in a["keys"]}
    evaluator_keys = {k for a in profile["required_standing"]["accepted_sources"] if a["issuer"] in parties["evaluator"]["issuers"]
                      for k in a["keys"]}
    if set(parties["deployer"]["issuers"]) & set(parties["evaluator"]["issuers"]) or deployer_keys & evaluator_keys:
        problems.append("the deployer and the evaluator share an issuer or a key")
    if set(pub["keys"]) & (deployer_keys | evaluator_keys):
        problems.append("the publisher shares a key with the deployer or the evaluator")
    return problems


SAMPLE_BOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
    "components": [{
        "type": "machine-learning-model", "bom-ref": "model-1", "name": "test-model", "version": "877b84a8f93f2d619faa2a6e514a32beef88ab0a",
        "hashes": [{"alg": "SHA-256", "content": "5639c5632e6659cc9a07d8e2c5301268b90aeef7080fd17bbd5f673aa06af18f"}],
        "modelCard": {"modelParameters": {"task": "text-generation", "architectureFamily": "transformer"}}}]}
BOM_MAPPING = {"weights_source_revision": "/components/0/version", "weights_component_type": "/components/0/type",
               "model_card_task": "/components/0/modelCard/modelParameters/task"}


def main() -> int:
    pack = vtr.trp.load_json(ROOT / "packs" / "open-weight-deployment.trp.json")
    check("the pack is a draft", pack["x_pack"]["status"] == "draft")
    check("the pack names no approved vendor, country or model", "country" not in json.dumps(pack).lower())
    rules = {r["rule"]: r for r in pack["hard_rules"]}
    layers = {"provenance": ["weights_digest_bound"],
              "evaluation": ["safety_evaluation_passed", "behavior_evaluation_passed", "backdoor_scan_passed"],
              "containment": ["network_egress_blocked", "tool_allowlist_enforced", "output_policy_enforced", "resource_limits_enforced"]}
    for layer, names in layers.items():
        check(f"the {layer} layer has its hard rules", all(n in rules for n in names))
    signals = {s["signal"] for s in pack["scored_signals"]}
    check("the monitoring layer has its signals", {"behavior_drift_score", "policy_anomaly_count", "monitoring_window_age_hours"} <= signals)
    expired = next(s for s in pack["scored_signals"] if s["signal"] == "monitoring_window_age_hours")
    check("a missing monitoring window reads as critical", expired["on_missing"] == "critical")
    bound = rules["weights_digest_bound"]
    check("the binding rule names the signature, the evaluation and the enforcement point",
          bound["condition"] == "not_all_equal" and [s["source"] for s in bound["sources"]] ==
          ["publisher_signature", "independent_evaluation", "enforcement_point"], bound)
    check("the pack pins no digest and no commit and has no unsigned manifest claim",
          not any(r["rule"] in ("weights_digest_pinned", "evaluated_digest_pinned", "source_revision_pinned",
                                "weight_files_match_signed_manifest") or "value" in r and len(str(r["value"])) in (40, 64)
                  for r in pack["hard_rules"]))
    check("the pack reads the loaded digest from the enforcement point",
          "/loaded_weights_root_digest_sha256" in [s["path"] for s in bound["sources"]])
    sys.path.insert(0, str(ROOT / "tools"))
    import evaluate as trp
    prof = trp.profile_from_dict(json.loads(json.dumps(pack)))
    digest = "a" * 64
    full = {**trp.generate_sample(prof), "weights_root_digest_sha256": digest, "evaluated_weights_root_digest_sha256": digest}
    missing = trp.evaluate(prof, {k: v for k, v in full.items() if k != "loaded_weights_root_digest_sha256"})
    check("a missing loaded digest names the enforcement point in the reason",
          [r["reason"] for r in missing["hard_rules_inconclusive"] if r["rule"] == "weights_digest_bound"] == ["missing: enforcement_point"],
          missing["hard_rules_inconclusive"])
    other = trp.evaluate(prof, {**full, "loaded_weights_root_digest_sha256": "b" * 64})
    check("a loaded digest that differs triggers the binding rule",
          [r["rule"] for r in other["hard_rules_triggered"]] == ["weights_digest_bound"] and other["standing"] == "does_not_meet")
    same = trp.evaluate(prof, {**full, "loaded_weights_root_digest_sha256": digest})
    check("equal digests leave the binding rule unmet", not same["hard_rules_triggered"] and not same["hard_rules_inconclusive"], same["hard_rules_inconclusive"])
    check("the pack keeps the publisher and the evaluator apart", separation_problems(pack) == [], separation_problems(pack))
    shared = json.loads(json.dumps(pack))
    shared["evidence_sources"][1]["keys"] = shared["evidence_sources"][0]["keys"]
    check("a profile that lists one key for both sources fails the separation check", separation_problems(shared) != [])
    for name in ("profile-open-weight.json", "profile-open-weight-real.json"):
        p = vtr.trp.load_json(ROOT / "tests" / "multi_party" / name)
        check(f"{name} keeps the publisher and the evaluator apart", separation_problems(p) == [], separation_problems(p))
    mapped = {}
    for field, pointer in BOM_MAPPING.items():
        found, value = es._pointer(SAMPLE_BOM, pointer)
        mapped[field] = value if found else None
    check("the CycloneDX mapping reaches the revision, the component type and the task",
          mapped == {"weights_source_revision": "877b84a8f93f2d619faa2a6e514a32beef88ab0a",
                     "weights_component_type": "machine-learning-model", "model_card_task": "text-generation"}, mapped)
    for needle, path in (("Model Provenance And Evaluation Evidence", "spec/trp-spec.md"), ("Limits", "docs/OPEN_WEIGHTS.md"),
                         ("open-weight-deployment", "packs/README.md")):
        check(f"{path} mentions {needle}", needle in (ROOT / path).read_text(encoding="utf-8"))
    print(f"Open weight profile: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
