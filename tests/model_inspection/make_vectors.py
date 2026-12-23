#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the signed model inspection and lineage derivation test vectors under tests/model_inspection (Sections 17.2, 17.9 and 17.10).

Every key is a test key derived from a fixed seed (vtr.Key.from_seed), written to vtr/vectors/keys/model_inspection (see NOTICE.txt there),
and every signature is the deterministic ECDSA of RFC 6979, so a rerun writes identical bytes. The inspection scores, the probe sets and the
methods are invented test data. No model was inspected and no hardware attestation came from real hardware, so a vector shows how the
verifiers read the documented shapes and refuse the broken variants. Every issuer name is a test name.

The script writes profile.json and profile-lineage.json, one JSON file for each case in vectors and one profile for each refusal in refused. Each
vector stores the evidence source output that both implementations must reproduce.
"""
from __future__ import annotations

import copy
import datetime
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KEYS = ROOT / "vtr" / "vectors" / "keys" / "model_inspection"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402

_spec = importlib.util.spec_from_file_location("lineage_vectors", ROOT / "tests" / "lineage" / "make_vectors.py")
lv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lv)  # the weights bundle and the manifest helpers of the lineage vectors

lin = es._lineage
NOW = 1797300000  # 2026-12-15T02:00:00Z
INSPECTOR_ISSUER = "https://inspector.example"
PUBLISHER = "https://publisher.example"
TEE_ISSUER = "https://tee-verifier.example"
GPU_ISSUER = "https://gpu-verifier.example"
OPERATOR = "https://operator.example"
NONCE = hashlib.sha256(b"trp model inspection test nonce 1").hexdigest()
OTHER_NONCE = hashlib.sha256(b"trp model inspection test nonce 2").hexdigest()
LAUNCH = hashlib.sha384(b"test launch measurement").hexdigest()
CMDLINE = hashlib.sha384(b"test kernel command line").hexdigest()
IAT = NOW - 60
PROBE = lv.sha("probe set v1")
METHOD = lv.sha("linear probe on layer 12 v1")
METHOD_NOTE = "Test data. Mean and standard deviation of the score over 200 unrelated test models."


def rfc3339(t: int) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def jwt(claims: dict, key) -> str:
    enc = lambda o: vtr.b64u(json.dumps(o, sort_keys=True, separators=(",", ":")).encode())  # noqa: E731
    signing = enc({"alg": "ES256", "typ": "JWT", "kid": key.jwk()["kid"]}) + "." + enc(claims)
    return signing + "." + vtr.b64u(key.sign(signing.encode("ascii")))


def tee_token(key, nonce: str, signer: str | None = None) -> str:
    claims = {"iss": TEE_ISSUER, "iat": IAT, "nbf": IAT - 120, "exp": IAT + 3600, "eat_nonce": nonce, "dbgstat": "disabled-since-boot",
              "trp_measurements": {"launch_digest": LAUNCH, "kernel_cmdline_digest": CMDLINE}}
    if signer is not None:
        claims["trp_signer_thumbprint"] = signer  # the TEE binds this key to its session
    return jwt(claims, key)


def gpu_object(key, nonce: str, gpus=("GPU-0", "GPU-1")):
    detached = {}
    for label in gpus:
        detached[label] = jwt({"measres": "success", "x-nvidia-gpu-attestation-report-nonce-match": True,
                               "x-nvidia-gpu-attestation-report-signature-verified": True, "eat_nonce": nonce, "iss": GPU_ISSUER,
                               "nbf": IAT - 120, "exp": IAT + 3600, "iat": IAT, "jti": f"test-{label}", "dbgstat": "disabled"}, key)
    top = {"sub": "NVIDIA-PLATFORM-ATTESTATION", "nbf": IAT - 120, "iss": GPU_ISSUER, "x-nvidia-overall-att-result": True,
           "submods": {k: ["DIGEST", ["SHA-256", hashlib.sha256(v.encode()).hexdigest()]] for k, v in detached.items()},
           "eat_nonce": nonce, "iat": IAT, "jti": "test-overall", "exp": IAT + 3600}
    return [["JWT", jwt(top, key)], detached]


def inspection(key, model: str, *, score=0.62, nonce=None, at=NOW - 600, baseline=None, inspector=None, extra=None) -> dict:
    predicate = {"model": model, "probe_set_digest": PROBE, "method_digest": METHOD, "metric": "probe_auroc", "score": score,
                 "baseline": baseline or {"null_mean": 0.5, "null_stddev": 0.1},
                 "limits": "Test data. White box access to layer 12 is needed. The probe set covers one behavior and the method has no known false negative rate.",
                 "inspected_at": rfc3339(at), "inspector": inspector or key.jwk()["kid"]}
    if nonce is not None:
        predicate["nonce"] = nonce
    predicate.update(extra or {})
    st = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "model", "digest": {"sha256": model}}],
          "predicateType": "https://aitrustalliance.com/predicates/model-inspection/v1", "predicate": predicate}
    return lin.sign_statement(st, key, [], vtr)


def write(path: Path, doc) -> None:
    path.write_text(json.dumps(doc, indent=2) + "\n")


def main() -> int:
    vtr.require_deterministic_signing()
    KEYS.mkdir(parents=True, exist_ok=True)
    k = {n: vtr.Key.from_seed(f"model-inspection:{n}") for n in ("inspector", "stranger", "publisher", "tee", "gpu", "operator")}
    for n, key in k.items():
        (KEYS / f"{n}.pem").write_text(key.pem())
        (KEYS / f"{n}.jwk.json").write_text(json.dumps(key.jwk(), indent=2) + "\n")
    (KEYS / "NOTICE.txt").write_text("These are test keys made by tests/model_inspection/make_vectors.py. They protect nothing. Never use them outside tests.\n")
    kid = {n: key.jwk()["kid"] for n, key in k.items()}
    models = [lv.model_root(i) for i in range(4)]
    method = {"digest": METHOD, "baseline": METHOD_NOTE, "limits": "Test data. The probe set covers one behavior."}

    profile = {
        "trp_id": "model-inspection-test", "spec_version": "0.9.0", "version": "0.1.0", "name": "Model Inspection (Test Data)",
        "description": "Test data. A profile that reads a signed model inspection as an experimental scored signal.",
        "authority": "aitrustalliance.com", "author": {"name": "AI Trust Alliance test vectors", "role": "Draft starter pack"},
        "created_at": "2026-12-15T00:00:00Z", "license": "Apache-2.0",
        "scope": {"subject_type": "model", "intended_use": "Test data for the model-inspection evidence source.", "boundary": "One model and one inspection.",
                  "jurisdiction": ["global"], "out_of_scope": ["Whether the inspection method measures what it claims to measure"]},
        "scored_signals": [
            {"signal": "model_inspection_baseline_z", "weight": 10, "direction": "higher_is_unsafe", "warning_threshold": 3, "critical_threshold": 5,
             "unit": "standard deviations", "reason": "Test data. A score far above the null mean of the method.", "experimental": True, "method": method},
            {"signal": "model_inspection_assurance_level", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 1, "critical_threshold": 0,
             "unit": "level", "reason": "Test data. Reads the level the nonce match gives the inspection.", "on_missing": "ignore"}],
        "hard_rules": [
            {"rule": "loaded_weights_are_signed_weights", "condition": "not_all_equal", "action": "halt",
             "sources": [{"source": "weights", "path": "/weights_root_digest_sha256"}, {"source": "enforcement_point", "path": "/loaded_weights_root_digest_sha256"}]},
            {"rule": "cpu_tee_attestation_failed", "field": "cpu_tee_attestation_verified", "condition": "is_false", "action": "require_review"},
            {"rule": "gpu_attestation_failed", "field": "gpu_attestation_verified", "condition": "is_false", "action": "require_review"}],
        "standing_bands": [{"band": "meets", "severity": 0, "range": "no hard rule met and every signal within its acceptable range"},
                           {"band": "review", "severity": 1, "range": "one or more signals in the warning range"},
                           {"band": "does_not_meet", "severity": 2, "range": "a hard rule met, a signal in the critical range, or evidence missing"}],
        "required_standing": {"minimum_acceptable_band": "meets",
                              "response_bands": [{"band": "meets", "response": "full"}, {"band": "review", "response": "restricted"},
                                                 {"band": "does_not_meet", "response": "suspended"}]},
        "evidence_sources": [
            {"source": "weights", "type": "model-signing", "issuer": PUBLISHER, "keys": [kid["publisher"]],
             "fields": {"weights_root_digest_sha256": "/subject/0/digest/sha256"}},
            {"source": "inspection", "type": "model-inspection", "issuer": INSPECTOR_ISSUER, "keys": [kid["inspector"]], "max_age": 86400,
             "fields": {"model_inspection_baseline_z": "/model_inspection_baseline_z", "model_inspection_assurance_level": "/model_inspection_assurance_level"}},
            {"source": "cpu_tee", "type": "tee-attestation", "issuer": TEE_ISSUER, "keys": [kid["tee"]], "max_age": 600,
             "fields": {"cpu_tee_attestation_verified": "/cpu_tee_attestation_verified"},
             "x_reference_values": {"launch_digest": [LAUNCH], "kernel_cmdline_digest": [CMDLINE]}},
            {"source": "gpu", "type": "gpu-attestation", "issuer": GPU_ISSUER, "keys": [kid["gpu"]], "max_age": 600,
             "fields": {"gpu_attestation_verified": "/gpu_attestation_verified"}}],
        "notes": ["Test data. Every statement and token is self-generated. No model was inspected and no attestation came from hardware."]}
    write(HERE / "profile.json", profile)
    # a profile whose hard rule requires the inspection to be bound to the signed loaded weights, which is an ordinary field (Section 17.10)
    bprofile = copy.deepcopy(profile)
    bprofile["trp_id"] = "model-inspection-bound-rule-test"
    bprofile["name"] = "Model Inspection Bound Rule (Test Data)"
    bprofile["description"] = "Test data. A profile whose hard rule requires that a signed model inspection is bound to the signed loaded weights."
    bprofile["evidence_sources"][1]["fields"]["model_inspection_weights_bound"] = "/model_inspection_weights_bound"
    bprofile["hard_rules"].append({"rule": "inspection_not_bound_to_signed_weights", "field": "model_inspection_weights_bound", "condition": "is_false", "action": "halt"})
    write(HERE / "profile-bound-rule.json", bprofile)
    issuer_keys = {INSPECTOR_ISSUER: {"keys": [k["inspector"].jwk(), k["stranger"].jwk()]}, PUBLISHER: {"keys": [k["publisher"].jwk()]},
                   TEE_ISSUER: {"keys": [k["tee"].jwk()]}, GPU_ISSUER: {"keys": [k["gpu"].jwk()]}}

    def weights(i):
        return lv.weights_bundle(k["publisher"], i)

    good = lambda **kw: inspection(k["inspector"], models[1], **kw)  # noqa: E731
    tee = tee_token(k["tee"], NONCE, kid["inspector"])
    tee_unbound = tee_token(k["tee"], NONCE)
    tee_other = tee_token(k["tee"], NONCE, kid["stranger"])
    gpu = gpu_object(k["gpu"], NONCE)
    A, R = "accepted", "refused"
    SUBJECT = "sha256:" + models[1]  # the weights digest the evaluation is about, which the model-signing source compares to its bundle subject
    cases = [
        ("bound-and-verified", "The inspection names weights that a verified model-signing source covers. The inspection carries no nonce, so its level is 1.",
         {"weights": weights(1), "inspection": good()}, SUBJECT, A, dict(bound=True, level=1, z=True)),
        ("unbound-weights", "A model-signing source covers another model than the inspected one, so model_inspection_weights_bound is false. The evaluation names the weights that the model-signing source covers as its subject.",
         {"weights": weights(2), "inspection": good()}, "sha256:" + models[2], A, dict(bound=False, level=1, z=True)),
        ("loaded-weights-differ", "The inspected and the signed weights are the same and the enforcement point loaded other weights, so model_inspection_weights_bound is false.",
         {"weights": weights(1), "inspection": good()}, SUBJECT, A, dict(bound=False, level=1, z=True, loaded=models[2])),
        ("no-evaluation-subject", "The evaluation names no subject, so model_inspection_weights_bound is false although the inspected, the signed and the loaded weights are the same.",
         {"weights": weights(1), "inspection": good()}, None, A, dict(bound=False, level=1, z=True)),
        ("no-signed-weights", "No model-signing source is supplied, so the inspected weights are unbound.",
         {"inspection": good()}, None, A, dict(bound=False, fires=False, level=1, z=True)),
        ("stale", "The inspection is 3 days old and the source allows 86400 seconds.",
         {"weights": weights(1), "inspection": good(at=NOW - 3 * 86400)}, None, R, dict(reason="the object is 259200 seconds old, over the limit of 86400")),
        ("unknown-signer", "The inspection is signed by a key that the key set holds and the source does not list.",
         {"weights": weights(1), "inspection": inspection(k["stranger"], models[1])}, None, R, dict(reason="no signature of the inspection verifies under an accepted key")),
        ("inspector-not-signer", "The statement names an inspector thumbprint that is not the key that signed it.",
         {"weights": weights(1), "inspection": good(inspector=kid["stranger"])}, None, R, dict(reason="the inspector is not the key that signed the statement")),
        ("baseline-without-stddev", "The baseline carries null_mean and no null_stddev.",
         {"weights": weights(1), "inspection": good(baseline={"null_mean": 0.5})}, None, R, dict(reason="the baseline needs null_mean and null_stddev together")),
        ("threshold-baseline", "The baseline is a threshold only, so no z score is exposed.",
         {"weights": weights(1), "inspection": good(baseline={"threshold": 0.7})}, SUBJECT, A, dict(bound=True, level=1, z=False)),
        ("unknown-predicate-member", "The predicate carries a member that is neither defined nor an x_ extension.",
         {"weights": weights(1), "inspection": good(extra={"detector": "none"})}, None, R, dict(reason="the predicate has the unknown member detector")),
        ("nonce-matches-tee-l2", "The evaluation supplies a nonce and the weights digest as its subject. The inspection carries the nonce of a verified tee-attestation source whose token carries the thumbprint of the inspector key in trp_signer_thumbprint, so its level is 2, and the model-signing source covers the inspected weights, so they are bound.",
         {"weights": weights(1), "inspection": good(nonce=NONCE), "cpu_tee": tee}, SUBJECT, A, dict(bound=True, fires=False, level=2, z=True, nonce=NONCE)),
        ("nonce-matches-tee-and-gpu-l3", "The inspection carries the evaluation nonce, a tee-attestation source whose token binds the inspector key and a gpu-attestation source passed under that nonce, and the inspected weights are bound, so the level is 3.",
         {"weights": weights(1), "inspection": good(nonce=NONCE), "cpu_tee": tee, "gpu": gpu}, SUBJECT, A, dict(bound=True, fires=False, level=3, z=True, nonce=NONCE)),
        ("echoed-nonce-without-binding", "The inspector echoes the evaluation nonce and a tee-attestation source passed under it, and the token carries no trp_signer_thumbprint. The inspector key has no tie to the TEE, so the level is 1.",
         {"weights": weights(1), "inspection": good(nonce=NONCE), "cpu_tee": tee_unbound}, SUBJECT, A, dict(bound=True, fires=False, level=1, z=True, nonce=NONCE)),
        ("echoed-nonce-with-tee-and-gpu-without-binding", "The same echo with a passing gpu-attestation source. The evaluation level is 3 and the inspection level is still 1, because no token binds the inspector key.",
         {"weights": weights(1), "inspection": good(nonce=NONCE), "cpu_tee": tee_unbound, "gpu": gpu}, SUBJECT, A, dict(bound=True, fires=False, level=1, z=True, nonce=NONCE)),
        ("tee-binds-another-key", "The token carries trp_signer_thumbprint of a key other than the inspector key, so the inspection level is 1.",
         {"weights": weights(1), "inspection": good(nonce=NONCE), "cpu_tee": tee_other}, SUBJECT, A, dict(bound=True, fires=False, level=1, z=True, nonce=NONCE)),
        ("nonce-differs-from-tee", "The inspection carries a nonce that differs from the evaluation nonce and from the nonce of the verified tee-attestation source, so its level is 1.",
         {"weights": weights(1), "inspection": good(nonce=OTHER_NONCE), "cpu_tee": tee}, SUBJECT, A, dict(bound=True, fires=False, level=1, z=True, nonce=NONCE)),
        ("nonce-but-tee-refused", "The inspection carries the evaluation nonce and the tee-attestation token answers another nonce, so the source is refused and the level is 1.",
         {"weights": weights(1), "inspection": good(nonce=NONCE), "cpu_tee": tee_token(k["tee"], OTHER_NONCE, kid["inspector"])}, SUBJECT, A, dict(bound=True, fires=False, level=1, z=True, nonce=NONCE)),
        ("no-evaluation-nonce", "The evaluation supplies no nonce, so the tee-attestation source is refused and the inspection level is 1 although the inspection carries a nonce.",
         {"weights": weights(1), "inspection": good(nonce=NONCE), "cpu_tee": tee}, SUBJECT, A, dict(bound=True, fires=False, level=1, z=True, nonce=None)),
    ]
    for old in (HERE / "vectors").glob("*.json"):
        old.unlink()
    exposed = copy.deepcopy(profile)  # maps the fields that no signal reads, to check each case against what the source exposes
    exposed["evidence_sources"][1]["fields"].update(bound="/model_inspection_weights_bound", digest="/model")
    for name, title, objects, subject, status, facts in cases:
        given = {"loaded_weights_root_digest_sha256": facts.get("loaded", models[1])}  # the digest the enforcement point loaded
        out = es.evidence_from_sources(profile, objects, issuer_keys, given, NOW, subject, {}, facts.get("nonce"))
        seen = es.evidence_from_sources(exposed, objects, issuer_keys, given, NOW, subject, {}, facts.get("nonce"))["evidence"]
        rep = next(r for r in out["report"] if r["source"] == "inspection")
        ev = out["evidence"]
        bad = rep["status"] != status
        if status == R:
            bad = bad or facts["reason"] != rep["reason"] or "digest" in seen
        else:
            bad = bad or seen.get("digest") != models[1] or seen.get("bound") is not facts["bound"] or ("model_inspection_baseline_z" in ev) != facts["z"] \
                or ev.get("model_inspection_assurance_level") != facts["level"]
        standing = vtr.determination(profile, ev)["standing"]["band"]
        if bad:
            print(f"FAIL  {name}: {rep['status']} {rep['reason']} {ev}")
            return 1
        write(HERE / "vectors" / f"{name}.json",
              {"description": f"Test data. {title}", "profile": "profile.json", "issuer_keys": issuer_keys, "objects": objects, "evidence": given,
               "subject": subject, "nonce": facts.get("nonce"), "now": NOW, "expect": {"status": status, "standing": standing}, "output": out})

    for name, title, objects, subject, halts in (
            ("bound-rule-accepted", "A hard rule requires model_inspection_weights_bound to be true. The inspected weights are the signed and loaded weights, so the rule does not fire and the profile is accepted.",
             {"weights": weights(1), "inspection": good()}, SUBJECT, False),
            ("bound-rule-halts", "The same hard rule on an inspection of weights that no verified model-signing source covers. The field is false and the rule halts.",
             {"weights": weights(2), "inspection": good()}, "sha256:" + models[2], True)):
        given = {"loaded_weights_root_digest_sha256": models[1]}
        out = es.evidence_from_sources(bprofile, objects, issuer_keys, given, NOW, subject, {}, None)
        det = vtr.determination(bprofile, out["evidence"])
        if out["evidence"].get("model_inspection_weights_bound") is halts:
            print(f"FAIL  {name}: {out['evidence']}")
            return 1
        write(HERE / "vectors" / f"{name}.json",
              {"description": f"Test data. {title}", "profile": "profile-bound-rule.json", "issuer_keys": issuer_keys, "objects": objects, "evidence": given,
               "subject": subject, "nonce": None, "now": NOW, "expect": {"status": "accepted", "standing": det["standing"]["band"], "halts": halts}, "output": out})

    # lineage with derivation evidence
    lprofile = {
        "trp_id": "lineage-derivation-test", "spec_version": "0.9.0", "version": "0.1.0", "name": "Lineage Derivation (Test Data)",
        "description": "Test data. A lineage profile whose scored signal reads the weight fingerprint score from the derivation evidence.",
        "authority": "aitrustalliance.com", "author": {"name": "AI Trust Alliance test vectors", "role": "Draft starter pack"},
        "created_at": "2026-12-15T00:00:00Z", "license": "Apache-2.0",
        "scope": {"subject_type": "model", "intended_use": "Test data for the derivation evidence of the lineage source.", "boundary": "One model.",
                  "jurisdiction": ["global"], "out_of_scope": ["Whether a derivation measurement is valid"]},
        "scored_signals": [{"signal": "lineage_derivation_weight_fingerprint", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 0.8,
                            "critical_threshold": 0.5, "unit": "similarity", "on_missing": "ignore", "experimental": True, "method": method,
                            "reason": "Test data. A low weight space similarity between parent and child."}],
        "hard_rules": [{"rule": "lineage_chain_verified", "field": "lineage_chain_verified", "condition": "is_false", "action": "halt"},
                       {"rule": "weights_digest_signed", "condition": "not_all_equal", "action": "halt",
                        "sources": [{"source": "weights", "path": "/weights_root_digest_sha256"},
                                    {"source": "lineage", "path": "/loaded_weights_root_digest_sha256"}]}],
        "standing_bands": profile["standing_bands"], "required_standing": profile["required_standing"],
        "evidence_sources": [
            {"source": "lineage", "type": "lineage-record", "issuer": OPERATOR, "keys": [kid["operator"]],
             "fields": {"lineage_chain_verified": "/lineage_chain_verified", "loaded_weights_root_digest_sha256": "/loaded_weights_root_digest_sha256",
                        "lineage_derivation_weight_fingerprint": "/lineage_derivation_scores/weight_fingerprint"},
             "lineage": {"root_digest": models[0], "approvers": [], "harness_digests": [lv.sha("evaluation harness v1")]}},
            {"source": "weights", "type": "model-signing", "issuer": PUBLISHER, "keys": [kid["publisher"]],
             "fields": {"weights_root_digest_sha256": "/subject/0/digest/sha256"}}],
        "notes": ["Test data. Every record is self-generated."]}
    write(HERE / "profile-lineage.json", lprofile)
    lissuers = {OPERATOR: {"keys": [k["operator"].jwk()]}, PUBLISHER: {"keys": [k["publisher"].jwk()]}}

    def evidence_item(**kw):
        return {"method": "weight_fingerprint", "tool_digest": lv.sha("weight fingerprint tool v1"), "metric": "cosine_similarity_of_weight_deltas",
                "score": 0.91, "baseline": 0.12, "limits": "Test data. A weight space fingerprint misses distillation and undocumented merges.", **kw}

    def lineage_bundle(derivation):
        m = lv.manifest("step 1", lv.sha("evaluation harness v1"))
        st = lin.statement_for(models[0], models[1], m, "fine_tuning", [], [], "L1", rfc3339(NOW - 7200), rfc3339(NOW - 3600), es, derivation)
        return {"records": [lin.sign_statement(st, k["operator"], [], vtr)], "run_manifests": [m]}

    lcases = [
        ("lineage-without-derivation-evidence", "The record carries no derivation evidence.", lineage_bundle(None), A, [], {}),
        ("lineage-with-derivation-evidence", "The same chain with one weight fingerprint item. lineage_chain_verified is unchanged.",
         lineage_bundle([evidence_item()]), A, ["weight_fingerprint"], {"weight_fingerprint": 0.91}),
        ("lineage-with-two-methods", "The record carries a weight fingerprint and a representation similarity item. The similarity score is high and changes no chain status.",
         lineage_bundle([evidence_item(), evidence_item(method="representation_similarity", metric="linear_cka", score=0.97, baseline=0.88,
                                                          limits="Test data. Independently trained models can converge, so a high score is no evidence of lineage.")]),
         A, ["representation_similarity", "weight_fingerprint"], {"representation_similarity": 0.97, "weight_fingerprint": 0.91}),
        ("lineage-derivation-method-repeated", "Two items name the same method, so the source is refused.",
         lineage_bundle([evidence_item(), evidence_item(score=0.5)]), R, None, None),
        ("lineage-derivation-unknown-method", "An item names a method that Section 17.2 does not define, so the source is refused.",
         lineage_bundle([evidence_item(method="behavioral_probe")]), R, None, None),
        ("lineage-derivation-score-not-a-number", "An item carries a score that is a string, so the source is refused.",
         lineage_bundle([evidence_item(score="high")]), R, None, None)]
    for name, title, bundle_, status, methods, scores in lcases:
        evidence = {"loaded_weights_root_digest_sha256": models[1]}
        objects = {"lineage": bundle_, "weights": weights(1)}
        out = es.evidence_from_sources(lprofile, objects, lissuers, evidence, NOW, None, {})
        rep = next(r for r in out["report"] if r["source"] == "lineage")
        ev = out["evidence"]
        bad = rep["status"] != status
        if status == A:
            bad = bad or ev.get("lineage_chain_verified") is not True or ev.get("lineage_derivation_weight_fingerprint") != scores.get("weight_fingerprint")
            view, _ = lin.lineage_record(bundle_, lprofile["evidence_sources"][0], lissuers, NOW, None,
                                         {**evidence, lin.SIGNED_FIELD: [models[1]]}, es)
            bad = bad or view["lineage_derivation_methods"] != methods or view["lineage_derivation_scores"] != scores
        else:
            bad = bad or "lineage_chain_verified" in ev
        if bad:
            print(f"FAIL  {name}: {rep['status']} {rep['reason']} {ev}")
            return 1
        standing = vtr.determination(lprofile, ev)["standing"]["band"]
        write(HERE / "vectors" / f"{name}.json",
              {"description": f"Test data. {title}", "profile": "profile-lineage.json", "issuer_keys": lissuers, "objects": objects, "evidence": evidence,
               "subject": None, "now": NOW, "expect": {"status": status, "standing": standing}, "output": out})

    # profiles that both evaluators refuse
    for old in (HERE / "refused").glob("*.json"):
        old.unlink()
    refusals = {
        "hard-rule-on-experimental-field": ("A hard rule whose only field is a model-inspection field.",
                                            "hard_rules[3]: a hard rule cannot read an experimental field",
                                            lambda p: p["hard_rules"].append({"rule": "score_high", "field": "model_inspection_baseline_z", "condition": "greater_than", "value": 5, "action": "halt"})),
        "hard-rule-on-inspection-score": ("A hard rule whose only field is model_inspection_score.",
                                          "hard_rules[3]: a hard rule cannot read an experimental field",
                                          lambda p: p["hard_rules"].append({"rule": "score_high", "field": "model_inspection_score", "condition": "greater_than", "value": 0.9, "action": "halt"})),
        "hard-rule-on-mapped-experimental-field": ("A hard rule whose only field is a name that maps model_inspection_score.",
                                                   "hard_rules[3]: a hard rule cannot read an experimental field",
                                                   lambda p: (p["evidence_sources"][1]["fields"].update(score_alias="/model_inspection_score"),
                                                              p["hard_rules"].append({"rule": "score_high", "field": "score_alias", "condition": "greater_than", "value": 0.9, "action": "halt"}))),
        "bound-rule-on-experimental-fields": ("A not_all_equal rule whose every path is an experimental field.",
                                              "hard_rules[3]: a hard rule cannot read an experimental field",
                                              lambda p: (p["evidence_sources"][1]["fields"].update(model_inspection_score="/model_inspection_score"),
                                                         p["hard_rules"].append({"rule": "bound", "condition": "not_all_equal", "action": "halt",
                                                                                 "sources": [{"source": "inspection", "path": "/model_inspection_score"}, {"source": "other", "path": "/model_inspection_baseline_z"}]}))),
        "bound-rule-with-an-ordinary-field": ("A not_all_equal rule that pairs an experimental field with an ordinary field.",
                                              "hard_rules[3]: a hard rule cannot read an experimental field",
                                              lambda p: (p["evidence_sources"][1]["fields"].update(model_inspection_score="/model_inspection_score"),
                                                         p["hard_rules"].append({"rule": "bound", "condition": "not_all_equal", "action": "halt",
                                                                                 "sources": [{"source": "weights", "path": "/weights_root_digest_sha256"}, {"source": "inspection", "path": "/model_inspection_score"}]}))),
        "scored-signal-without-method": ("A scored signal that reads an experimental field and has no method.",
                                         "scored_signals[0] is experimental and needs a method object with digest, baseline and limits",
                                         lambda p: p["scored_signals"][0].pop("method")),
        "scored-signal-not-declared-experimental": ("A scored signal that reads an experimental field and does not set experimental.",
                                                    "scored_signals[0] reads the experimental field model_inspection_baseline_z, so it must set experimental to true",
                                                    lambda p: p["scored_signals"][0].pop("experimental")),
        "lineage-derivation-signal-without-method": ("A scored signal that reads a lineage derivation field and has no method.",
                                                     "scored_signals[0] is experimental and needs a method object with digest, baseline and limits",
                                                     None)}
    for name, (title, message, edit) in refusals.items():
        p = copy.deepcopy(lprofile if edit is None else profile)
        if edit is None:
            p["scored_signals"][0].pop("method")
        else:
            edit(p)
        p["x_test_description"] = "Test data. MUST be refused by both evaluators. " + title
        p["x_test_expected_message"] = message
        write(HERE / "refused" / f"{name}.json", p)
    print(f"wrote {len(cases) + len(lcases)} inspection and lineage vectors and {len(refusals)} refused profiles")
    return 0


if __name__ == "__main__":
    sys.exit(main())
