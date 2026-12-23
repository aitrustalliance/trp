#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the data for the multi-party demo in tools/demo/multi_party.

    python tools/demo/gen_multi_party.py [--out DIR]

One owner profile names three platforms that must each return a receipt for the same service, and an insurer acts as
the relying party that verifies the receipts as one set (TRP Section 16.2). Every name is invented and every receipt is
test data. Each run creates fresh signing keys in memory and discards them, so no private key is written. Only the
public key sets, the profile, the insurer's policy and the signed receipts are written, and the demo verifies whatever
is committed. The insurer's policy fixes the verification time, so the committed receipts never grow stale.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

NOW = 1798761600  # 2027-01-01T00:00:00Z, the insurer's verification time
SUBJECT = "urn:example:service:claims-assistant"
PLATFORMS = {
    "cloud": ("Cloud Model Service", "https://receipts.cloud-model-api.example"),
    "private-cloud": ("Private Cloud", "urn:example:private-cloud:eu-central-ops"),
    "edge": ("Edge Device", "urn:example:edge:fleet-lyon"),
}
EVIDENCE = {"error_rate": 0.01, "p95_latency_ms": 180, "data_residency_satisfied": True}


def profile(keys: dict) -> dict:
    return {
        "trp_id": "claims-assistant-owner", "spec_version": "0.8", "version": "1.0.0",
        "name": "Claims Assistant Owner Profile",
        "description": "One owner's requirements for a claims assistant that runs on three platforms. Each platform returns its own receipt.",
        "authority": "example.org", "created_at": "2026-12-13T00:00:00Z", "license": "Apache-2.0",
        "taxonomy": {"industry": "insurance", "use_case": "multi-platform-service"},
        "scope": {"subject_type": "service", "intended_use": "Evidence that every platform running the claims assistant meets the owner's requirements.",
                  "boundary": "One service on three platforms.", "out_of_scope": ["The quality of individual claim decisions"]},
        "scored_signals": [
            {"signal": "error_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.03, "critical_threshold": 0.1, "unit": "ratio"},
            {"signal": "p95_latency_ms", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 800, "critical_threshold": 3000, "unit": "ms"},
        ],
        "hard_rules": [{"rule": "data_residency", "field": "data_residency_satisfied", "condition": "is_false", "action": "halt"}],
        "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
        "required_standing": {
            "minimum_acceptable_band": "good",
            "response_bands": [{"band": "good", "response": "full"}, {"band": "review", "response": "restricted"},
                               {"band": "failing", "response": "suspended"}],
            "accepted_sources": [{"issuer": iss, "keys": [keys[n].jwk()["kid"]]} for n, (_, iss) in PLATFORMS.items()],
            "required_parties": [{"party": n, "issuers": [iss]} for n, (_, iss) in PLATFORMS.items()],
            "max_receipt_age": 7 * 86400,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE / "multi_party"))
    out = Path(ap.parse_args().out)
    (out / "receipts").mkdir(parents=True, exist_ok=True)
    keys = {n: vtr.Key.generate() for n in PLATFORMS}
    prof = profile(keys)
    files = {"profile.json": prof, "issuers.json": {iss: keys[n].jwks() for n, (_, iss) in PLATFORMS.items()},
             "policy.json": {"subject": SUBJECT, "now": NOW, "max_receipt_age": 86400}}
    for name, value in files.items():
        (out / name).write_text(json.dumps(value, indent=2) + "\n")
    for n, (_, iss) in PLATFORMS.items():
        claims = vtr.claims_for(prof, EVIDENCE, iss=iss, sub=SUBJECT, iat=NOW - 3 * 3600)
        (out / "receipts" / f"{n}.jws").write_text(vtr.sign(claims, keys[n]) + "\n")
    cases = {"demo": "multi-party", "profile": "profile.json", "issuers": "issuers.json", "policy": "policy.json",
             "relying_party": "Insurer",
             "platforms": {n: title for n, (title, _) in PLATFORMS.items()},
             "cases": [
                 {"id": "complete", "title": "All Three Receipts", "receipts": [f"receipts/{n}.jws" for n in PLATFORMS],
                  "expect": "meets"},
                 {"id": "missing-edge", "title": "Edge Receipt Missing",
                  "receipts": ["receipts/cloud.jws", "receipts/private-cloud.jws"], "expect": "incomplete"},
             ]}
    (out / "cases.json").write_text(json.dumps(cases, indent=2) + "\n")
    print(f"wrote the multi-party demo data to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
