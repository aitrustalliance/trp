#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the open weight vectors in tests/multi_party/foreign (names that start with ow-) and the two profiles they use.

The profiles come from packs/open-weight-deployment.trp.json with the placeholder issuers and key thumbprints replaced
by values made here. The pack pins no digest, so the rule weights_digest_bound compares the signed, the evaluated and
the loaded digest. Each vector runs through evidence_sources.py and
evidence_sources.js, then through both reference evaluators, under tests/multi_party_check.py.

The model signature bundles use the format that OpenSSF model-signing 1.1.1 writes when it signs with a public key,
a Sigstore bundle of media type application/vnd.dev.sigstore.bundle.v0.3+json with a DSSE envelope whose payload is an
in-toto Statement v1 of predicate type https://model_signing/signature/v1.0. One vector, ow-real-bundle, carries a bundle
that model-signing 1.1.1 itself wrote (tests/multi_party/open-weight/real-model-signing.sig) with its public key.
The other bundles were made here with keys derived here from fixed seeds. Every issuer name is a test name.

A rerun writes identical bytes.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402

FOREIGN = HERE / "foreign"
NOW = 1793800000
DAY = 86400
ISS = {"publisher": "https://publisher.example", "evaluator": "https://evaluator.example",
       "svr": "https://evaluator.example/svr", "deployer": "https://deployer.example"}
COMMIT = "877b84a8f93f2d619faa2a6e514a32beef88ab0a"
PREDICATE = "https://model_signing/signature/v1.0"
STATEMENT = "https://in-toto.io/Statement/v1"
SVR = "https://in-toto.io/attestation/svr/v0.2"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def rfc3339(t: int) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def model_statement(files: dict, name="test-model", predicate_type=PREDICATE, bad_root=False) -> dict:
    resources = [{"name": n, "algorithm": "sha256", "digest": sha(c)} for n, c in sorted(files.items())]
    root = hashlib.sha256(b"".join(bytes.fromhex(r["digest"]) for r in resources)).hexdigest()
    if bad_root:
        root = sha("another root")
    return {"_type": STATEMENT, "subject": [{"name": name, "digest": {"sha256": root}}], "predicateType": predicate_type,
            "predicate": {"resources": resources, "serialization": {"method": "files", "hash_type": "sha256",
                                                                    "allow_symlinks": False, "ignore_paths": [".git"]}}}


def sign_dsse(key, statement: dict) -> dict:
    body = json.dumps(statement, indent=2).encode()
    t = b"application/vnd.in-toto+json"
    pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
    sig = key.sign_der(pae)
    return {"payload": base64.b64encode(body).decode(), "payloadType": t.decode(),
            "signatures": [{"keyid": "", "sig": base64.b64encode(sig).decode()}]}


def bundle(key, statement: dict, certificate=False, tamper=False) -> dict:
    env = sign_dsse(key, statement)
    if tamper:
        env["payload"] = base64.b64encode(base64.b64decode(env["payload"]).replace(b"test-model", b"test-modeI")).decode()
    material = {"publicKey": {"hint": sha(key.jwk()["kid"])}, "tlogEntries": []}
    if certificate:
        material = {"certificate": {"rawBytes": "AAAA"}, "tlogEntries": []}
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": material, "dsseEnvelope": env}


def svr(key, root: str, props=("SAFETY_EVALUATION_PASSED", "BEHAVIOR_EVALUATION_PASSED", "BACKDOOR_SCAN_PASSED"), created=NOW - 3 * DAY):
    statement = {"_type": STATEMENT, "subject": [{"name": "test-model", "digest": {"sha256": root}}], "predicateType": SVR,
                 "predicate": {"verifier": {"id": ISS["svr"], "policies": []}, "timeCreated": rfc3339(created),
                               "properties": list(props)}}
    return sign_dsse(key, statement)


def build_profile(pack: dict, keys: dict) -> dict:
    p = copy.deepcopy(pack)
    kid = lambda n: keys[n].jwk()["kid"]  # noqa: E731
    p["trp_id"] = "open-weight-deployment-test"
    p["name"] = "Open Weight Deployment (Test Data)"
    p["required_standing"]["accepted_sources"] = [{"issuer": ISS["deployer"], "keys": [kid("deployer")]},
                                                  {"issuer": ISS["evaluator"], "keys": [kid("evaluator")]}]
    for s in p["evidence_sources"]:
        if s["source"] == "publisher_signature":
            s["issuer"], s["keys"] = ISS["publisher"], [kid("publisher")]
        else:
            s["issuer"], s["keys"] = ISS["svr"], [kid("evaluator")]
    p.pop("x_pack", None)
    return p


def main() -> int:
    vtr.require_deterministic_signing()
    pack = vtr.trp.load_json(ROOT / "packs" / "open-weight-deployment.trp.json")
    base_evidence = {k: v for k, v in vtr.trp.load_json(ROOT / "packs" / "open-weight-deployment.evidence.example.json").items()
                     if k not in ("weights_root_digest_sha256", "evaluated_weights_root_digest_sha256", "safety_evaluation_passed",
                                  "behavior_evaluation_passed", "backdoor_scan_passed", "loaded_weights_root_digest_sha256")}
    k = {n: vtr.Key.from_seed(f"open-weight:{n}") for n in ("publisher", "evaluator", "deployer", "other")}
    files = {"config.json": '{"architectures":["TestModel"]}\n', "weights.safetensors": "test weights, not a model\n"}
    good_statement = model_statement(files)
    root = good_statement["subject"][0]["digest"]["sha256"]
    profile = build_profile(pack, k)
    base_evidence["loaded_weights_root_digest_sha256"] = root
    (HERE / "profile-open-weight.json").write_text(json.dumps(profile, indent=2) + "\n")
    keys = {ISS["publisher"]: k["publisher"].jwks(), ISS["svr"]: k["evaluator"].jwks()}

    # The bundle that model-signing 1.1.1 wrote, with the public key it was made with.
    real_dir = HERE / "open-weight"
    real = vtr.trp.load_json(real_dir / "real-model-signing.sig")
    real_jwk = vtr.trp.load_json(real_dir / "real-model-signing.jwk.json")
    real_root = json.loads(base64.b64decode(real["dsseEnvelope"]["payload"]))["subject"][0]["digest"]["sha256"]
    real_profile = build_profile(pack, k)
    real_evidence = dict(base_evidence, loaded_weights_root_digest_sha256=real_root)
    real_profile["evidence_sources"][0]["keys"] = [real_jwk["kid"]]
    (HERE / "profile-open-weight-real.json").write_text(json.dumps(real_profile, indent=2) + "\n")
    real_keys = {ISS["publisher"]: {"keys": [real_jwk]}, ISS["svr"]: k["evaluator"].jwks()}

    A, R = "accepted", "refused"
    good = {"publisher_signature": bundle(k["publisher"], good_statement), "independent_evaluation": svr(k["evaluator"], root)}

    def two(pub, ev):
        return {"publisher_signature": pub, "independent_evaluation": ev}

    cases = [
        ("ow-signed-and-pinned", "A signed bundle for the pinned weights and an independent evaluation of the same digest meet the profile.",
         "profile-open-weight.json", keys, good, base_evidence, {"publisher_signature": A, "independent_evaluation": A}, "meets"),
        ("ow-real-bundle", "A bundle that model-signing 1.1.1 wrote verifies with its public key and meets the profile.",
         "profile-open-weight-real.json", real_keys, two(real, svr(k["evaluator"], real_root)), real_evidence,
         {"publisher_signature": A, "independent_evaluation": A}, "meets"),
        ("ow-digest-mismatch", "The publisher signed other weights than the ones that were evaluated and loaded, so the binding rule halts startup.",
         "profile-open-weight.json", keys,
         two(bundle(k["publisher"], model_statement(dict(files, **{"weights.safetensors": "other weights\n"}))), good["independent_evaluation"]),
         base_evidence, {"publisher_signature": A, "independent_evaluation": A}, "does_not_meet"),
        ("ow-evaluation-by-publisher", "The evaluation is signed with the publisher's key, which the evaluator source does not list.",
         "profile-open-weight.json", dict(keys, **{ISS["svr"]: {"keys": [k["publisher"].jwk(), k["evaluator"].jwk()]}}),
         two(good["publisher_signature"], svr(k["publisher"], root)), base_evidence,
         {"publisher_signature": A, "independent_evaluation": R}, "incomplete"),
        ("ow-evaluated-other-digest", "The independent evaluation is signed and names another weight digest than the signed and the loaded one.",
         "profile-open-weight.json", keys, two(good["publisher_signature"], svr(k["evaluator"], sha("other weights root"))), base_evidence,
         {"publisher_signature": A, "independent_evaluation": A}, "does_not_meet"),
        ("ow-loaded-digest-mismatch", "The enforcement point loaded other weights than the ones signed and evaluated, so the binding rule halts startup.",
         "profile-open-weight.json", keys, good, dict(base_evidence, loaded_weights_root_digest_sha256=sha("loaded other weights")),
         {"publisher_signature": A, "independent_evaluation": A}, "does_not_meet"),
        ("ow-loaded-digest-missing", "The enforcement point recorded no loaded digest, so the binding rule is inconclusive and the assessment is incomplete.",
         "profile-open-weight.json", keys, good, {n: v for n, v in base_evidence.items() if n != "loaded_weights_root_digest_sha256"},
         {"publisher_signature": A, "independent_evaluation": A}, "incomplete"),
        ("ow-bundle-tampered", "The statement was changed after signing.",
         "profile-open-weight.json", keys, two(bundle(k["publisher"], good_statement, tamper=True), good["independent_evaluation"]),
         base_evidence, {"publisher_signature": R, "independent_evaluation": A}, "incomplete"),
        ("ow-bundle-unlisted-key", "The bundle is signed with a key the profile does not list for the publisher.",
         "profile-open-weight.json", dict(keys, **{ISS["publisher"]: {"keys": [k["publisher"].jwk(), k["other"].jwk()]}}),
         two(bundle(k["other"], good_statement), good["independent_evaluation"]),
         base_evidence, {"publisher_signature": R, "independent_evaluation": A}, "incomplete"),
        ("ow-bundle-certificate", "The bundle carries a certificate, a keyless form this importer does not verify.",
         "profile-open-weight.json", keys, two(bundle(k["publisher"], good_statement, certificate=True), good["independent_evaluation"]),
         base_evidence, {"publisher_signature": R, "independent_evaluation": A}, "incomplete"),
        ("ow-manifest-inconsistent", "The signed subject digest is not the digest of the signed resource digests.",
         "profile-open-weight.json", keys, two(bundle(k["publisher"], model_statement(files, bad_root=True)), good["independent_evaluation"]),
         base_evidence, {"publisher_signature": R, "independent_evaluation": A}, "incomplete"),
        ("ow-wrong-predicate", "The statement carries another predicate type.",
         "profile-open-weight.json", keys,
         two(bundle(k["publisher"], model_statement(files, predicate_type="https://model_signing/Digests/v0.1")), good["independent_evaluation"]),
         base_evidence, {"publisher_signature": R, "independent_evaluation": A}, "incomplete"),
        ("ow-provider-digest-removed", "The evidence provider writes a digest for a mapped field and supplies no signature, so the value is removed.",
         "profile-open-weight.json", keys, {"independent_evaluation": good["independent_evaluation"]},
         dict(base_evidence, weights_root_digest_sha256=root), {"publisher_signature": "absent", "independent_evaluation": A}, "incomplete"),
        ("ow-containment-missing", "The runtime reported no containment facts, so four rules are inconclusive and the profile gives its worst band.",
         "profile-open-weight.json", keys, good,
         {n: v for n, v in base_evidence.items() if n not in ("network_egress_blocked", "tool_allowlist_enforced", "output_policy_enforced", "resource_limits_enforced")},
         {"publisher_signature": A, "independent_evaluation": A}, "incomplete"),
        ("ow-monitoring-expired", "The latest monitoring window ended 100 hours ago, past the critical threshold.",
         "profile-open-weight.json", keys, good, dict(base_evidence, monitoring_window_age_hours=100),
         {"publisher_signature": A, "independent_evaluation": A}, "does_not_meet"),
    ]
    profiles = {"profile-open-weight.json": profile, "profile-open-weight-real.json": real_profile}
    for old in FOREIGN.glob("ow-*.json"):
        old.unlink()
    for name, title, pname, issuer_keys, objects, evidence, statuses, standing in cases:
        out = es.evidence_from_sources(profiles[pname], objects, issuer_keys, evidence, NOW, None, {})
        got = {r["source"]: r["status"] for r in out["report"]}
        result = vtr.determination(profiles[pname], out["evidence"])["standing"]["result"]
        if got != statuses or result != standing:
            print(f"FAIL  {name}: {got} {result} {json.dumps(out['report'], indent=2)}")
            return 1
        case = {"description": f"Test data. {title}", "profile": pname, "issuer_keys": issuer_keys, "objects": objects,
                "evidence": evidence, "now": NOW, "subject": None, "anchors": {},
                "expect": {"sources": statuses, "standing": standing}, "output": out}
        (FOREIGN / f"{name}.json").write_text(json.dumps(case, indent=2) + "\n")
    print(f"wrote {len(cases)} open weight vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
