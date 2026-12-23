#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the attested compute test vectors in tests/attested_compute.

    python vtr/tools/make_attested_compute_vectors.py [--out DIR] [--keys DIR]

Every token in the vectors is self-generated. No GPU and no trusted execution environment was available, so no token
comes from real hardware, and a vector shows that a verifier reads the documented token shape and refuses the broken
variants, not that real hardware produces such tokens. The GPU tokens follow the claim names of the NVIDIA nvtrust
repository (guest_tools/attestation_sdk, read on 2026-12-15). The claim x-test-cc-mode-on is a test claim that no
attestation service writes, and the profile names it in x_cc_mode_claim so the vectors can exercise the mode check.

The keys in vtr/vectors/keys/attested_compute are test keys. Each file name starts with `test-`, and they exist only to sign
these vectors and MUST NOT sign anything real. The script writes a key the first time it runs and reads it after that.
Every signature is deterministic (RFC 6979 for ES256 and ES384, Ed25519), so a rerun writes the same bytes.

A vector is a JSON object with `description`, `objects` (each source label mapped to {kind, value}, where kind is
json, text or cbor_b64u), `nonce` (the nonce the relying party issued for the evaluation), `now`, an optional `evidence` the provider wrote,
and `expect` with the status and reason of each source, the evidence, the removed fields and the standing. The script
checks the Python importer against a table of facts it states in this file before it writes the expected result.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "tests" / "attested_compute"
KEYS = ROOT / "vtr" / "vectors" / "keys" / "attested_compute"
GPU_ISSUER = "https://nras.attestation.nvidia.com"
TEE_ISSUER = "https://tee-verifier.example"
NOW = 1797300000  # 2026-12-15T02:00:00Z
IAT = NOW - 60
NONCE = hashlib.sha256(b"trp attested compute test nonce 1").hexdigest()
OTHER_NONCE = hashlib.sha256(b"trp attested compute test nonce 2").hexdigest()
LAUNCH = hashlib.sha384(b"test launch measurement").hexdigest()
CMDLINE = hashlib.sha384(b"test kernel command line").hexdigest()
WRONG = hashlib.sha384(b"another launch measurement").hexdigest()
CC_CLAIM = "x-test-cc-mode-on"
KEY_NAMES = {"nras": "ES384", "other-nras": "ES384", "tee": "ES256", "tee-cwt": "Ed25519"}


# ---------------------------------------------------------------- keys and tokens

class TestKey:
    def __init__(self, alg, private):
        self.alg, self.private = alg, private
        pub = private.public_key()
        if alg == "Ed25519":
            raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.public = {"kty": "OKP", "crv": "Ed25519", "x": vtr.b64u(raw)}
        else:
            n = pub.public_numbers()
            size = 32 if alg == "ES256" else 48
            self.public = {"kty": "EC", "crv": "P-256" if alg == "ES256" else "P-384",
                           "x": vtr.b64u(n.x.to_bytes(size, "big")), "y": vtr.b64u(n.y.to_bytes(size, "big"))}
        self.thumbprint = vtr.thumbprint(self.public)
        self.public = {**self.public, "kid": self.thumbprint}

    def sign(self, data: bytes) -> bytes:
        if self.alg == "Ed25519":
            return self.private.sign(data)
        h = hashes.SHA256() if self.alg == "ES256" else hashes.SHA384()
        r, s = utils.decode_dss_signature(self.private.sign(data, ec.ECDSA(h, deterministic_signing=True)))
        size = 32 if self.alg == "ES256" else 48
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def load_keys(folder: Path) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    keys = {}
    for name, alg in KEY_NAMES.items():
        path = folder / f"test-{name}.private.jwk"
        if not path.exists():
            private = (ed25519.Ed25519PrivateKey.generate() if alg == "Ed25519"
                       else ec.generate_private_key(ec.SECP256R1() if alg == "ES256" else ec.SECP384R1()))
            path.write_text(json.dumps({"alg": alg, "private_key_pem": private.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()}, indent=2) + "\n")
        doc = json.loads(path.read_text())
        keys[name] = TestKey(alg, serialization.load_pem_private_key(doc["private_key_pem"].encode(), None))
    (folder / "NOTICE.md").write_text(
        "# Test Keys\n\nEvery file in this folder is a test key that `vtr/tools/make_attested_compute_vectors.py` generated "
        "to sign test vectors. It protects nothing and MUST NOT sign anything real.\n")
    return keys


def jwt(claims: dict, key: TestKey, kid: bool = True) -> str:
    header = {"alg": key.alg, "typ": "JWT"}
    if kid:
        header["kid"] = key.thumbprint
    enc = lambda o: vtr.b64u(json.dumps(o, sort_keys=True, separators=(",", ":")).encode())  # noqa: E731
    signing = enc(header) + "." + enc(claims)
    return signing + "." + vtr.b64u(key.sign(signing.encode("ascii")))


def gpu_object(key: TestKey, nonce=NONCE, iat=IAT, overall=True, gpus=("GPU-0", "GPU-1"), measres="success", report_ok=True,
               cc_mode=True, dbgstat="disabled", life=3600):
    detached = {}
    for label in gpus:
        claims = {"measres": measres, "x-nvidia-gpu-arch-check": True,
                  "x-nvidia-gpu-attestation-report-parsed": True,
                  "x-nvidia-gpu-attestation-report-nonce-match": report_ok,
                  "x-nvidia-gpu-attestation-report-signature-verified": report_ok,
                  "eat_nonce": nonce, "hwmodel": "GH100 A01 GSP BROM", "ueid": "490457405999046854973671575630853621547794591064",
                  "oemid": "5703", "iss": GPU_ISSUER, "nbf": iat - 120, "exp": iat + life, "iat": iat, "jti": f"test-{label}",
                  "secboot": True, "dbgstat": dbgstat, CC_CLAIM: cc_mode}
        detached[label] = jwt(claims, key)
    top = {"sub": "NVIDIA-PLATFORM-ATTESTATION", "x-nvidia-ver": "3.0", "nbf": iat - 120, "iss": GPU_ISSUER,
           "x-nvidia-overall-att-result": overall,
           "submods": {k: ["DIGEST", ["SHA-256", hashlib.sha256(v.encode()).hexdigest()]] for k, v in detached.items()},
           "eat_nonce": nonce, "iat": iat, "jti": "test-overall", "exp": iat + life}
    return [["JWT", jwt(top, key)], detached]


def tee_claims(nonce=NONCE, iat=IAT, launch=LAUNCH, dbgstat="disabled-since-boot"):
    return {"iss": TEE_ISSUER, "iat": iat, "nbf": iat - 120, "exp": iat + 3600, "eat_nonce": nonce, "dbgstat": dbgstat,
            "trp_measurements": {"launch_digest": launch, "kernel_cmdline_digest": CMDLINE}}


def tee_jwt(key: TestKey, **kw) -> str:
    return jwt(tee_claims(**kw), key)


def tee_cwt(key: TestKey, nonce=NONCE, iat=IAT) -> bytes:
    protected = es.cbor_encode({1: -8, 4: vtr.unb64u(key.thumbprint)})
    claims = {1: TEE_ISSUER, 4: iat + 3600, 5: iat - 120, 6: iat, 10: bytes.fromhex(nonce), 263: 2,
              "trp_measurements": {"launch_digest": LAUNCH, "kernel_cmdline_digest": CMDLINE}}
    payload = es.cbor_encode(claims)
    return es.cbor_encode(es.Tag(18, [protected, {}, payload, key.sign(es._sig_structure(protected, payload))]))


# ---------------------------------------------------------------- profile

def build_profile(keys: dict) -> dict:
    pack = json.loads((ROOT / "packs" / "attested-compute.trp.json").read_text(encoding="utf-8"))
    profile = {k: v for k, v in pack.items() if k != "x_pack"}
    profile.update(trp_id="attested-compute-vectors", name="Attested Compute Vectors (Test Data)",
                   description="Test data. The attested-compute pack with the keys and reference values of the test vectors.")
    gpu, tee = profile["evidence_sources"]
    gpu.update(keys=[keys["nras"].thumbprint], x_cc_mode_claim=CC_CLAIM)
    tee.update(keys=[keys["tee"].thumbprint, keys["tee-cwt"].thumbprint],
               x_reference_values={"launch_digest": [LAUNCH], "kernel_cmdline_digest": [CMDLINE]})
    profile["notes"] = ["Test data. Every token is self-generated and no GPU was available."]
    return profile


def issuer_keys(keys: dict) -> dict:
    return {GPU_ISSUER: {"keys": [keys["nras"].public, keys["other-nras"].public]},
            TEE_ISSUER: {"keys": [keys["tee"].public, keys["tee-cwt"].public]}}


# ---------------------------------------------------------------- vectors

def obj(kind, value):
    return {"kind": kind, "value": value}


def vectors(k: dict) -> list[dict]:
    good_gpu = obj("json", gpu_object(k["nras"]))
    good_tee = obj("text", tee_jwt(k["tee"]))
    ok = "accepted"
    # name, description, objects, extra, then the facts this script states: level, bound, statuses, reason fragments
    return [
        ("l1-operator-only", "No hardware token. The profile declares x_assurance_level 3 on both sources and the evidence provider writes assurance_level 4, and the verifier removes the value and computes level 1.",
         {}, {"evidence": {"assurance_level": 4, "gpu_attestation_verified": True}},
         dict(level=1, bound=None, status={"gpu_attestation": "absent", "cpu_tee_attestation": "absent"}, reasons={}, standing="does_not_meet")),
        ("l2-tee-only", "A CPU token whose measurements match the reference values, with no GPU token.",
         {"cpu_tee_attestation": good_tee}, {},
         dict(level=2, bound=None, status={"gpu_attestation": "absent", "cpu_tee_attestation": ok}, reasons={}, standing="does_not_meet")),
        ("l2-tee-only-cwt", "The same claims as a CBOR Web Token in a COSE_Sign1 message signed with Ed25519.",
         {"cpu_tee_attestation": obj("cbor_b64u", vtr.b64u(tee_cwt(k["tee-cwt"])))}, {},
         dict(level=2, bound=None, status={"gpu_attestation": "absent", "cpu_tee_attestation": ok}, reasons={}, standing="does_not_meet")),
        ("l3-tee-and-gpu", "A CPU token and a GPU token with two GPUs, signed by listed keys and carrying the issued nonce.",
         {"cpu_tee_attestation": good_tee, "gpu_attestation": good_gpu}, {},
         dict(level=3, bound=True, status={"gpu_attestation": ok, "cpu_tee_attestation": ok}, reasons={}, standing="meets")),
        ("gpu-only", "A GPU token with no CPU token. The level stays 1 because no TEE evidence backs the claim.",
         {"gpu_attestation": good_gpu}, {},
         dict(level=1, bound=None, status={"gpu_attestation": ok, "cpu_tee_attestation": "absent"}, reasons={}, standing="does_not_meet")),
        ("nonce-mismatch", "The GPU token carries another nonce than the one the relying party issued.",
         {"cpu_tee_attestation": good_tee, "gpu_attestation": obj("json", gpu_object(k["nras"], nonce=OTHER_NONCE))}, {},
         dict(level=2, bound=False, status={"gpu_attestation": "refused", "cpu_tee_attestation": ok},
              reasons={"gpu_attestation": "the nonce of the overall token does not match"}, standing="does_not_meet")),
        ("stale-token", "The GPU token is 3 hours old and the source allows 600 seconds.",
         {"cpu_tee_attestation": good_tee, "gpu_attestation": obj("json", gpu_object(k["nras"], iat=NOW - 10800, life=86400))}, {},
         dict(level=2, bound=False, status={"gpu_attestation": "refused", "cpu_tee_attestation": ok},
              reasons={"gpu_attestation": "the object is 10800 seconds old, over the limit of 600"}, standing="does_not_meet")),
        ("gpu-result-failed", "The overall result is true and one detached GPU token reports a failed measurement.",
         {"cpu_tee_attestation": good_tee, "gpu_attestation": obj("json", gpu_object(k["nras"], measres="failure"))}, {},
         dict(level=2, bound=False, status={"gpu_attestation": "refused", "cpu_tee_attestation": ok},
              reasons={"gpu_attestation": "the measurement result of GPU-0 is not success"}, standing="does_not_meet")),
        ("gpu-overall-false", "The overall attestation result is false.",
         {"cpu_tee_attestation": good_tee, "gpu_attestation": obj("json", gpu_object(k["nras"], overall=False))}, {},
         dict(level=2, bound=False, status={"gpu_attestation": "refused", "cpu_tee_attestation": ok},
              reasons={"gpu_attestation": "the overall attestation result is not true"}, standing="does_not_meet")),
        ("unknown-signer", "The GPU token is signed by a key that the key set holds and the source does not list.",
         {"cpu_tee_attestation": good_tee, "gpu_attestation": obj("json", gpu_object(k["other-nras"]))}, {},
         dict(level=2, bound=False, status={"gpu_attestation": "refused", "cpu_tee_attestation": ok},
              reasons={"gpu_attestation": "the signing key is not listed for this source"}, standing="does_not_meet")),
        ("tee-measurement-mismatch", "The CPU token reports a launch digest that no reference value lists.",
         {"cpu_tee_attestation": obj("text", tee_jwt(k["tee"], launch=WRONG)), "gpu_attestation": good_gpu}, {},
         dict(level=1, bound=None, status={"gpu_attestation": ok, "cpu_tee_attestation": "refused"},
              reasons={"cpu_tee_attestation": "the measurement launch_digest matches no reference value"}, standing="does_not_meet")),
        ("tee-debug-enabled", "The CPU token reports debug enabled.",
         {"cpu_tee_attestation": obj("text", tee_jwt(k["tee"], dbgstat="enabled")), "gpu_attestation": good_gpu}, {},
         dict(level=1, bound=None, status={"gpu_attestation": ok, "cpu_tee_attestation": "refused"},
              reasons={"cpu_tee_attestation": "the EAT does not report debug disabled since boot"}, standing="does_not_meet")),
        ("gpu-confidential-mode-off", "Both tokens verify and the GPU token states that confidential computing mode is off.",
         {"cpu_tee_attestation": good_tee, "gpu_attestation": obj("json", gpu_object(k["nras"], cc_mode=False))}, {},
         dict(level=2, bound=True, status={"gpu_attestation": ok, "cpu_tee_attestation": ok}, reasons={}, standing="does_not_meet")),
        ("no-nonce-supplied", "The relying party supplies no nonce, so no token can pass.",
         {"cpu_tee_attestation": good_tee, "gpu_attestation": good_gpu}, {"nonce": None},
         dict(level=1, bound=None, status={"gpu_attestation": "refused", "cpu_tee_attestation": "refused"},
              reasons={"gpu_attestation": "the evaluation supplied no nonce"}, standing="does_not_meet")),
    ]


def run_python(profile: dict, kspace: dict, case: dict) -> dict:
    objects = {}
    for label, o in case["objects"].items():
        objects[label] = (json.dumps(o["value"]).encode() if o["kind"] == "json" else
                          o["value"].encode() if o["kind"] == "text" else vtr.unb64u(o["value"]))
    return es.evidence_from_sources(profile, objects, kspace, case.get("evidence"), case["now"], None, None, case["nonce"])


def standing(profile: dict, evidence: dict) -> str:
    sys.path.insert(0, str(ROOT / "tools"))
    import evaluate
    return evaluate.evaluate(evaluate.profile_from_dict(json.loads(json.dumps(profile))), evidence)["standing"]


def main(argv=None) -> int:
    vtr.require_deterministic_signing()
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--keys", default=str(KEYS))
    args = ap.parse_args(argv)
    out = Path(args.out)
    keys = load_keys(Path(args.keys))
    profile, kspace = build_profile(keys), issuer_keys(keys)
    (out / "vectors").mkdir(parents=True, exist_ok=True)
    (out / "profile.json").write_text(json.dumps(profile, indent=2) + "\n")
    (out / "issuers.json").write_text(json.dumps(kspace, indent=2) + "\n")
    for name, description, objects, extra, facts in vectors(keys):
        case = {"description": "Test data, self-generated, no hardware. " + description, "objects": objects,
                "nonce": NONCE, "now": NOW, **extra}
        result = run_python(profile, kspace, case)
        ev, rep = result["evidence"], {r["source"]: r for r in result["report"]}
        want_bound = facts["bound"]
        problems = []
        if ev.get("assurance_level") != facts["level"]:
            problems.append(f"level {ev.get('assurance_level')} not {facts['level']}")
        if ev.get("nonce_bound_across_tee_and_gpu") != want_bound:
            problems.append(f"bound {ev.get('nonce_bound_across_tee_and_gpu')} not {want_bound}")
        for label, st in facts["status"].items():
            if rep[label]["status"] != st:
                problems.append(f"{label} is {rep[label]['status']} ({rep[label]['reason']}) not {st}")
        for label, text in facts["reasons"].items():
            if rep[label]["reason"] != text:
                problems.append(f"{label} reason {rep[label]['reason']!r} not {text!r}")
        got = standing(profile, ev)
        if got != facts["standing"]:
            problems.append(f"standing {got} not {facts['standing']}")
        if problems:
            raise SystemExit(f"{name}: " + "; ".join(problems))
        case["expect"] = {"evidence": ev, "removed": result["removed"], "standing": got,
                          "report": [{k: r[k] for k in ("source", "status", "reason")} for r in result["report"]]}
        (out / "vectors" / f"{name}.json").write_text(json.dumps(case, indent=2) + "\n")
    print(f"wrote {len(vectors(keys))} vectors to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
