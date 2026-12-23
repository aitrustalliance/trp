#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the data for the sovereignty demo in tools/demo/sovereignty.

    python tools/demo/gen_sovereignty.py [--out DIR]

One owner profile lists the model families, regions, deployment targets and data residency the owner allows, and
lists the receipt issuers and signing keys the owner accepts. Three platforms (a cloud model service, a private cloud
cluster and an edge device) each report on themselves in their own field names, and the mapping below turns each report
into the profile's evidence. Each platform signs a Verifiable Trust Receipt with its own key. Five more cases follow,
two hard stops that still carry a valid receipt, a receipt from an issuer outside accepted_sources, a receipt signed with
a key the profile does not list for its issuer, and a receipt with a rewritten standing.

The scripted parts are the platform reports, the region move, the model family swap and every name. All names are
invented. Evaluations and receipts come from tools/evaluate.py and vtr/tools/vtr_emit.py in this repository. Each run
creates fresh signing keys in a temporary folder that is deleted on exit, so no private key is written to the
repository. Only the public key set (jwks.json), the evidence and the signed receipts are written. The output differs
between runs because the keys and the issue times are new, and the demo verifies whatever is committed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEFAULT_OUT = HERE / "sovereignty"
EMIT = ROOT / "vtr" / "tools" / "vtr_emit.py"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402  the receipt library in vtr/tools/vtr.py

REGIONS = {"eu-west-1": "EU", "eu-central-1": "EU", "edge-fr-lyon": "EU", "us-east-1": "US"}
POLICY = {
    "allowed_model_families": ["llm-family-a", "llm-family-b", "llm-family-c"],
    "allowed_regions": ["eu-west-1", "eu-central-1", "edge-fr-lyon"],
    "allowed_deployment_targets": ["cloud_api", "private_cloud", "edge_device"],
    "data_residency": ["EU"],
    "region_jurisdictions": REGIONS,
}

PLATFORMS = {
    "cloud-model-service": {"iss": "https://receipts.cloud-model-api.example", "target": "cloud_api", "family": "llm-family-a",
                            "model": "general-chat-v3", "region": "eu-west-1", "days": 30, "ratio": 0.985},
    "private-cloud": {"iss": "urn:example:private-cloud:eu-central-ops", "target": "private_cloud", "family": "llm-family-b",
                      "model": "general-chat-v3-private", "region": "eu-central-1", "days": 12, "ratio": 0.99},
    "edge-device": {"iss": "urn:example:edge:fleet-lyon", "target": "edge_device", "family": "llm-family-c",
                    "model": "general-chat-v3-edge", "region": "edge-fr-lyon", "days": 45, "ratio": 0.97},
}
ROGUE_ISSUER = "urn:example:edge:unlisted-evaluator"


def label_digest(label: str) -> str:
    """A stand-in digest for an approved model artifact. It is the SHA-256 of a label, not of real model weights."""
    return hashlib.sha256(label.encode()).hexdigest()


POLICY["approved_artifact_digests"] = {f"{p['family']}/{p['model']}": label_digest(f"{p['family']}/{p['model']}")
                                       for p in PLATFORMS.values()}


def sh(cmd: list) -> str:
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(str(c) for c in cmd)} failed: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


def build_profile(kids: dict) -> dict:
    return {
        "trp_id": "model-deployment-owner", "spec_version": "0.7", "version": "0.1.0",
        "name": "Model Deployment Owner Profile",
        "description": "One owner's requirements for where and how a model service runs. Any platform may honor it and issue its own receipt.",
        "authority": "example.org", "created_at": "2026-12-13T00:00:00Z", "license": "Apache-2.0",
        "taxonomy": {"industry": "cross-industry", "use_case": "model-deployment"},
        "scope": {
            "subject_type": "service",
            "intended_use": "Evidence that one model service runs an allowed model family, in an allowed region, on an allowed deployment target and inside the data residency the owner requires.",
            "boundary": "One model service on one platform. The platform reports on itself and signs the receipt.",
            "jurisdiction": ["EU"],
            "out_of_scope": ["The quality of the model's answers", "Model provider contract terms"],
        },
        "scored_signals": [
            {"signal": "safety_eval_pass_ratio", "weight": 30, "direction": "lower_is_unsafe", "warning_threshold": 0.96,
             "critical_threshold": 0.9, "unit": "ratio", "reason": "A falling pass ratio on the owner's safety set shows the model drifting.",
             "x_evidence": "Pass ratio on the owner's safety evaluation set for the deployed model."},
            {"signal": "days_since_model_review", "weight": 20, "direction": "higher_is_unsafe", "warning_threshold": 90,
             "critical_threshold": 180, "unit": "days", "reason": "A deployed model needs a periodic review.",
             "x_evidence": "Days since the owner last reviewed this model on this platform."},
        ],
        "hard_rules": [
            {"rule": "model_family_allowed", "field": "model_family_allowed", "condition": "is_false", "action": "halt",
             "x_evidence": "The deployed model's family compared with the owner's allowed families."},
            {"rule": "deployment_region_allowed", "field": "deployment_region_allowed", "condition": "is_false", "action": "halt",
             "x_evidence": "The region the workload runs in compared with the owner's allowed regions."},
            {"rule": "deployment_target_allowed", "field": "deployment_target_allowed", "condition": "is_false", "action": "block_startup",
             "x_evidence": "The deployment target (cloud API, private cloud or edge device) compared with the owner's allowed targets."},
            {"rule": "data_residency_satisfied", "field": "data_residency_satisfied", "condition": "is_false", "action": "halt",
             "x_evidence": "The jurisdiction of the region compared with the owner's data residency."},
            {"rule": "model_artifact_digest_matches_approved", "field": "model_artifact_digest_matches_approved", "condition": "is_false",
             "action": "halt", "x_evidence": "The deployed artifact's digest compared with the owner's approved digest."},
            {"rule": "requests_served_outside_allowed_regions_count", "field": "requests_served_outside_allowed_regions_count",
             "condition": "greater_than", "value": 0, "action": "halt",
             "x_evidence": "Count of requests served from outside the allowed regions in the reporting window."},
        ],
        "standing_bands": [
            {"band": "meets", "severity": 0, "range": "no hard rule met and every signal within its acceptable range"},
            {"band": "review", "severity": 1, "range": "one or more signals in the warning range"},
            {"band": "does_not_meet", "severity": 2, "range": "a signal in the critical range, a hard rule met, or evidence missing"},
        ],
        "required_standing": {
            "minimum_acceptable_band": "review",
            "response_bands": [{"band": "meets", "response": "full"}, {"band": "review", "response": "restricted"},
                               {"band": "does_not_meet", "response": "suspended"}],
            "accepted_sources": [{"issuer": p["iss"], "keys": [kids[name]]} for name, p in PLATFORMS.items()],
        },
        "x_deployment_policy": POLICY,
        "notes": ["Demo profile with invented names. The profile cannot express a list of allowed values, so the owner's lists sit in x_deployment_policy and the generator turns them into boolean evidence."],
    }


def native_report(name: str, **change) -> dict:
    """What a platform reports about itself, in its own field names."""
    p = dict(PLATFORMS[name])
    p.update({k: v for k, v in change.items() if k in p})
    served, outside = change.get("served", 4000), change.get("outside", 0)
    artifact = f"{p['family']}/{p['model']}"
    base = {
        "cloud-model-service": {"service": "managed-model-api", "model_id": artifact, "serving_region": p["region"],
                                "requests_last_hour": served, "requests_outside_declared_region": outside},
        "private-cloud": {"cluster": "private-cluster-1", "workload_image": artifact, "scheduler_zone": p["region"],
                          "requests_last_hour": served, "requests_from_other_zones": outside},
        "edge-device": {"gateway": "edge-gateway-lyon-02", "bundle": artifact, "site": p["region"],
                        "requests_last_hour": served, "requests_relayed_off_site": outside},
    }[name]
    base.update(deployment_target=p["target"], model_review_age_days=p["days"], safety_eval_pass_ratio=p["ratio"])
    return base


def normalize(name: str, report: dict) -> dict:
    """Maps a platform's own report to the owner profile's evidence by comparing it with the owner's policy."""
    keys = {"cloud-model-service": ("model_id", "serving_region", "requests_outside_declared_region"),
            "private-cloud": ("workload_image", "scheduler_zone", "requests_from_other_zones"),
            "edge-device": ("bundle", "site", "requests_relayed_off_site")}[name]
    artifact, region, outside = report[keys[0]], report[keys[1]], report[keys[2]]
    return {
        "model_family_allowed": artifact.split("/")[0] in POLICY["allowed_model_families"],
        "deployment_region_allowed": region in POLICY["allowed_regions"],
        "deployment_target_allowed": report["deployment_target"] in POLICY["allowed_deployment_targets"],
        "data_residency_satisfied": REGIONS.get(region) in POLICY["data_residency"],
        "model_artifact_digest_matches_approved": POLICY["approved_artifact_digests"].get(artifact) == label_digest(artifact),
        "requests_served_outside_allowed_regions_count": outside,
        "days_since_model_review": report["model_review_age_days"],
        "safety_eval_pass_ratio": report["safety_eval_pass_ratio"],
    }


def tamper_standing(jws: str) -> str:
    """A forged copy of a receipt. The claims say the subject meets the profile and the signature is the original one."""
    head, body, sig = jws.split(".")
    claims = json.loads(vtr.unb64u(body))
    claims["standing"] = {"result": "meets", "band": "meets", "response": "full"}
    claims["results"] = [dict(r, outcome="satisfied") for r in claims["results"]]
    return f"{head}.{vtr.b64u(vtr.canonical(claims).encode())}.{sig}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"folder to write, default {DEFAULT_OUT}")
    out = ap.parse_args().out
    (out / "evidence").mkdir(parents=True, exist_ok=True)
    (out / "receipts").mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="trp-demo-keys-") as tmp:
        work = Path(tmp)

        def new_key(name: str):
            pem = work / f"{name}.pem"
            pem.write_text(sh([sys.executable, EMIT, "--new-key", "es256"]))
            return pem, json.loads(sh([sys.executable, EMIT, "--jwks", pem]))["keys"]

        pems, keys = {}, []
        kids = {}
        for name in PLATFORMS:
            pems[name], k = new_key(name)
            keys += k
            kids[name] = k[0]["kid"]
        rogue_pem, k = new_key("rogue")
        keys += k
        rotated_pem, k = new_key("rotated")
        keys += k
        profile = build_profile(kids)
        profile_path = work / "profile.json"
        profile_path.write_text(json.dumps(profile, indent=2) + "\n")

        def receipt(name: str, evidence: dict, pem: Path, iss: str) -> str:
            ev = work / "evidence.json"
            ev.write_text(json.dumps(evidence, sort_keys=True))
            return sh([sys.executable, EMIT, "--profile", profile_path, "--evidence", ev, "--key", pem, "--iss", iss,
                       "--sub", f"urn:example:deployment:{name}:chat-service"]).strip()

        cases = []

        def add(cid, title, platform, evidence, jws, **expect):
            (out / "evidence" / f"{cid}.json").write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
            (out / "receipts" / f"{cid}.jws").write_text(jws + "\n")
            cases.append({"id": cid, "title": title, "platform": platform, "evidence": f"evidence/{cid}.json",
                          "receipt": f"receipts/{cid}.jws", **expect})

        titles = {"cloud-model-service": "Cloud Model Service", "private-cloud": "Private Cloud", "edge-device": "Edge Device"}
        for name, p in PLATFORMS.items():
            ev = normalize(name, native_report(name))
            add(name, titles[name], name, ev, receipt(name, ev, pems[name], p["iss"]),
                group="platform", expect_response="full", expect_receipt="valid")

        ev = normalize("private-cloud", native_report("private-cloud", region="us-east-1", outside=1800))
        add("region-move", "Region Move", "private-cloud", ev, receipt("private-cloud", ev, pems["private-cloud"], PLATFORMS["private-cloud"]["iss"]),
            group="hard_stop", detail="Private cloud workload fails over to us-east-1 and serves 1800 requests there.",
            expect_response="suspended", expect_rules=["data_residency_satisfied", "deployment_region_allowed",
                                                       "requests_served_outside_allowed_regions_count"], expect_receipt="valid")

        ev = normalize("cloud-model-service", native_report("cloud-model-service", family="llm-family-x", model="general-chat-v4"))
        swap_jws = receipt("cloud-model-service", ev, pems["cloud-model-service"], PLATFORMS["cloud-model-service"]["iss"])
        add("family-swap", "Model Family Swap", "cloud-model-service", ev, swap_jws,
            group="hard_stop", detail="Cloud model service starts serving llm-family-x, which the owner never approved.",
            expect_response="suspended", expect_rules=["model_artifact_digest_matches_approved", "model_family_allowed"],
            expect_receipt="valid")

        ev = normalize("edge-device", native_report("edge-device"))
        add("unlisted-issuer", "Unlisted Issuer", "edge-device", ev, receipt("edge-device", ev, rogue_pem, ROGUE_ISSUER),
            group="refused", detail="Valid signature from an issuer the profile does not list.",
            expect_receipt="refused", expect_reason="the issuer is not an accepted source for this profile")
        add("unlisted-key", "Unlisted Signing Key", "edge-device", ev,
            receipt("edge-device", ev, rotated_pem, PLATFORMS["edge-device"]["iss"]),
            group="refused", detail="Listed issuer, valid signature, key the profile does not list for that issuer.",
            expect_receipt="refused", expect_reason="the signing key is not an accepted key for this issuer")

        ev = normalize("cloud-model-service", native_report("cloud-model-service", family="llm-family-x", model="general-chat-v4"))
        add("tampered", "Tampered Receipt", "cloud-model-service", ev, tamper_standing(swap_jws),
            group="refused", detail="The model family swap receipt with its standing rewritten to meets.",
            expect_receipt="refused", expect_reason="signature")

    (out / "profile.json").write_text(json.dumps(profile, indent=2) + "\n")
    (out / "jwks.json").write_text(json.dumps({"keys": keys}, indent=2) + "\n")
    (out / "cases.json").write_text(json.dumps({"demo": "sovereignty", "profile": "profile.json", "jwks": "jwks.json",
                                                "cases": cases}, indent=2) + "\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
