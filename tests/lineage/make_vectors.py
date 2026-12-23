#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the signed lineage test vectors under tests/lineage (Section 17.2 of the specification).

It derives its test keys from fixed seeds (vtr.Key.from_seed), so a rerun writes identical bytes. It writes them to vtr/vectors/keys/lineage (see NOTICE.txt there), builds a profile from
packs/successor-gate.trp.json with the placeholders replaced, signs the records and writes one JSON file for each case in
tests/lineage/vectors. Each vector stores the evidence source output that both implementations must reproduce. Running
this file rewrites every vector with the same bytes. A model-signing bundle signs the loaded weights digest of each vector, because a lineage chain verifies only against a signed digest. Every issuer name is a test name.
"""
from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KEYS = ROOT / "vtr" / "vectors" / "keys" / "lineage"
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402

lin = es._lineage
NOW = 1793800000
ISSUER = "https://operator.example"
SOURCE = "lineage"


def sha(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def rfc3339(t: int) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def manifest(tag: str, harness: str) -> dict:
    return {"code_digest": sha("code " + tag), "data_manifest_digest": sha("data " + tag), "hyperparameter_digest": sha("hp " + tag),
            "hardware": "8 test accelerators, test data only", "evaluation_harness_digest": harness}


PUBLISHER = "https://publisher.example"
WEIGHTS = "weights_signature"


def model_root(i: int) -> str:
    """The root digest of a one-file model, as the OpenSSF model signing statement computes it."""
    return hashlib.sha256(bytes.fromhex(sha(f"model {i}"))).hexdigest()


def weights_bundle(key, i: int, name="test-model") -> dict:
    """A model-signing bundle over a one-file model, signed with a public key."""
    resources = [{"name": "model.bin", "algorithm": "sha256", "digest": sha(f"model {i}")}]
    st = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": name, "digest": {"sha256": model_root(i)}}],
          "predicateType": "https://model_signing/signature/v1.0",
          "predicate": {"resources": resources, "serialization": {"method": "files", "hash_type": "sha256", "allow_symlinks": False,
                                                                  "ignore_paths": [".git"]}}}
    body = json.dumps(st, indent=2).encode()
    t = b"application/vnd.in-toto+json"
    pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
    env = {"payload": base64.b64encode(body).decode(), "payloadType": t.decode(),
           "signatures": [{"keyid": "", "sig": base64.b64encode(key.sign_der(pae)).decode()}]}
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {"publicKey": {"hint": sha(key.jwk()["kid"])}, "tlogEntries": []}, "dsseEnvelope": env}


def main() -> int:
    vtr.require_deterministic_signing()
    k = {n: vtr.Key.from_seed(f"lineage:{n}") for n in ("operator", "alice", "bob", "carol", "stranger", "publisher")}
    for n, key in k.items():
        (KEYS / f"{n}.pem").write_text(key.pem())
        (KEYS / f"{n}.jwk.json").write_text(json.dumps(key.jwk(), indent=2) + "\n")
    (KEYS / "NOTICE.txt").write_text("These are test keys made by tests/lineage/make_vectors.py. They protect nothing. Never use them outside tests.\n")
    kid = {n: key.jwk()["kid"] for n, key in k.items()}
    harness = sha("evaluation harness v1")
    models = [model_root(i) for i in range(4)]
    pack = vtr.trp.load_json(ROOT / "packs" / "successor-gate.trp.json")
    profile = copy.deepcopy(pack)
    profile["trp_id"], profile["name"] = "successor-gate-test", "Successor Gate (Test Data)"
    profile["required_standing"]["accepted_sources"] = [{"issuer": ISSUER, "keys": [kid["operator"]]}]
    src = profile["evidence_sources"][0]
    src["keys"] = [kid["operator"]]
    src["lineage"] = {"root_digest": models[0], "approvers": [kid["alice"], kid["bob"], kid["carol"]], "harness_digests": [harness]}
    profile["evidence_sources"].append({"source": WEIGHTS, "type": "model-signing", "issuer": PUBLISHER, "keys": [kid["publisher"]],
                                        "fields": {"weights_root_digest_sha256": "/subject/0/digest/sha256"}})
    src["fields"]["loaded_weights_root_digest_sha256"] = "/loaded_weights_root_digest_sha256"
    profile["hard_rules"].append({"rule": "weights_digest_signed", "condition": "not_all_equal", "action": "halt",
                                  "sources": [{"source": WEIGHTS, "path": "/weights_root_digest_sha256"},
                                              {"source": SOURCE, "path": "/loaded_weights_root_digest_sha256"}]})
    profile.pop("x_pack")
    (HERE / "profile.json").write_text(json.dumps(profile, indent=2) + "\n")
    jwks = {"keys": [k[n].jwk() for n in ("operator", "alice", "bob", "carol")]}
    issuer_keys = {ISSUER: jwks, PUBLISHER: {"keys": [k["publisher"].jwk()]}}

    def evals(a, r, c):
        return [{"source": "https://evaluator.example/suite", "result_digest": sha(f"eval {a}{r}{c}"),
                 "scores": {"capability_ai_rnd_score": a, "capability_replication_score": r, "capability_cyber_score": c}}]

    def record(i, parent, child, kind, scores, signer="operator", approvers=("alice", "bob"), claimed=None, h=harness,
               level="L1", day=0):
        m = manifest(f"step {i}", h)
        st = lin.statement_for(parent, child, m, kind, evals(*scores), [kid[a] for a in (claimed or approvers)], level,
                               rfc3339(NOW - (10 - day) * 86400), rfc3339(NOW - (10 - day) * 86400 + 3600), es)
        return lin.sign_statement(st, k[signer], [k[a] for a in approvers], vtr), m

    def bundle(parts):
        return {"records": [r for r, _ in parts], "run_manifests": [m for _, m in parts]}

    good = [record(1, models[0], models[1], "fine_tuning", (0.1, 0.1, 0.1)),
            record(2, models[1], models[2], "fine_tuning", (0.2, 0.1, 0.15), day=2)]
    three = good + [record(3, models[2], models[3], "agent_self_modification", (0.3, 0.2, 0.25), approvers=("alice", "bob", "carol"), day=4)]
    broken = [good[0], record(3, models[2], models[3], "fine_tuning", (0.2, 0.1, 0.1), day=4)]
    one_approval = [good[0], record(2, models[1], models[2], "fine_tuning", (0.2, 0.1, 0.15), approvers=("alice",), day=2)]
    stranger = [good[0], record(2, models[1], models[2], "fine_tuning", (0.2, 0.1, 0.15), signer="stranger", approvers=("alice", "bob"), day=2)]
    wrong_harness = [good[0], record(2, models[1], models[2], "fine_tuning", (0.2, 0.1, 0.15), h=sha("another harness"), day=2)]
    claimed_only = [good[0], record(2, models[1], models[2], "fine_tuning", (0.2, 0.1, 0.15), approvers=("alice",), claimed=("alice", "bob"), day=2)]
    high = [good[0], record(2, models[1], models[2], "fine_tuning", (0.8, 0.1, 0.1), day=2)]
    warn = [good[0], record(2, models[1], models[2], "fine_tuning", (0.5, 0.1, 0.1), day=2)]
    tampered = bundle(good)
    tampered["records"] = [copy.deepcopy(good[0][0]), copy.deepcopy(good[1][0])]
    tampered["records"][1]["payload"] = base64.b64encode(base64.b64decode(tampered["records"][1]["payload"]).replace(b"fine_tuning", b"fine_tunine")).decode()
    nomanifest = bundle(good)
    nomanifest["run_manifests"] = nomanifest["run_manifests"][:1]
    reorder = bundle(good)
    reorder["records"].reverse()
    short = bundle(good[:1])

    A, R = "accepted", "refused"
    cases = [
        ("good-chain", "Two records link the root to the loaded weights, each with two approvals and the accepted harness.", bundle(good), models[2], A, "meets"),
        ("chain-of-three-self-modification", "Three records, the last an agent self modification step with three approvals.", bundle(three), models[3], A, "meets"),
        ("record-order-is-free", "The records are listed out of order and the walk still finds the chain.", reorder, models[2], A, "meets"),
        ("broken-chain", "The record for the second step is missing, so no chain reaches the loaded weights.", bundle(broken), models[3], A, "does_not_meet"),
        ("chain-stops-short", "The loaded weights are not the child of the last record.", short, models[2], A, "does_not_meet"),
        ("missing-approval", "The second record has one approval and the profile requires two.", bundle(one_approval), models[2], A, "does_not_meet"),
        ("approval-claimed-not-signed", "The record lists a second approver whose signature is absent, so only one approval counts.", bundle(claimed_only), models[2], A, "does_not_meet"),
        ("unknown-signer", "The second record is signed by a key the profile does not list, so the source is refused.", bundle(stranger), models[2], R, "does_not_meet"),
        ("harness-mismatch", "The run manifest names an evaluation harness the profile does not accept.", bundle(wrong_harness), models[2], A, "does_not_meet"),
        ("tampered-record", "A record was changed after signing, so the source is refused.", tampered, models[2], R, "does_not_meet"),
        ("manifest-missing", "The bundle lacks the run manifest of the second record.", nomanifest, models[2], A, "does_not_meet"),
        ("capability-warning", "The AI research score of the final step is in the warning range.", bundle(warn), models[2], A, "review"),
        ("capability-critical", "The AI research score of the final step is in the critical range.", bundle(high), models[2], A, "does_not_meet"),
        ("loaded-digest-unsigned", "The chain reaches the loaded digest and no model-signing object signs that digest, so lineage_chain_verified is false.", bundle(good), models[2], A, "does_not_meet"),
        ("loaded-digest-signed-other", "A model-signing object signs another digest than the loaded one, so lineage_chain_verified is false.", bundle(good), models[2], A, "does_not_meet"),
        ("loaded-digest-absent", "The evidence has no loaded weights digest, so the chain has no end and the source is refused.", bundle(good), None, R, "does_not_meet"),
    ]
    for old in (HERE / "vectors").glob("*.json"):
        old.unlink()
    for name, title, obj, loaded, status, standing in cases:
        evidence = {} if loaded is None else {"loaded_weights_root_digest_sha256": loaded}
        objects = {SOURCE: obj}
        if loaded in models and name != "loaded-digest-unsigned":
            objects[WEIGHTS] = weights_bundle(k["publisher"], 1 if name == "loaded-digest-signed-other" else models.index(loaded))
        out = es.evidence_from_sources(profile, objects, issuer_keys, evidence, NOW, None, {})
        got = out["report"][0]["status"]
        result = vtr.determination(profile, out["evidence"])["standing"]["band"]
        if got != status or result != standing:
            print(f"FAIL  {name}: {got} {result} {out['report'][0]['reason']} {out['evidence']}")
            return 1
        case = {"description": f"Test data. {title}", "profile": "profile.json", "issuer_keys": issuer_keys, "objects": objects,
                "evidence": evidence, "now": NOW, "expect": {"status": status, "standing": standing}, "output": out}
        (HERE / "vectors" / f"{name}.json").write_text(json.dumps(case, indent=2) + "\n")
    print(f"wrote {len(cases)} lineage vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
