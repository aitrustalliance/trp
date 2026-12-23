#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the mode attestation test vectors in vtr/vectors/mode-attestation.

    python vtr/tools/make_mode_attestation_vectors.py [--out DIR]

The vectors cover the mode attestation of vtr/spec.md, Mode Attestation, and the relying party option
--require-attested-mode. Each vector is one receipt with the attesters the relying party accepts, and the recorded `expect`
is the exact text a verifier prints. The script checks that the Python verifier returns it before it writes the file.

The keys in vtr/vectors/keys/mode-attestation are test keys. Each file name starts with `test-`, and they exist only to sign
these vectors and MUST NOT sign anything real. The script writes a key the first time it runs and reads it after that.

Every signature is Ed25519, which signs deterministically, except the ML-DSA attester, because the Python `cryptography`
package signs ML-DSA with fresh randomness. A rerun writes the same bytes for every vector but that one, and the same
outcome for every vector, which tests/mode_attestation_check.py confirms by regenerating the vectors in a temporary folder
with --out. Every time derives from the constants IAT and NOW.

A vector is a JSON object with `description`, `receipt` (a compact JWS), `jwks` (the receipt issuer's key set inline),
`profile` and `evidence` (paths from the repository root), `allow_eddsa` (true, because the signatures are Ed25519),
`options` and `expect`. `options` carries now, require_attested_mode, attesters (each accepted attester mapped to its key
set, with an optional key_status member) and mode_attestations (an array of compact JWS that a receipt names by digest).
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtr  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
KEYS = ROOT / "vtr" / "vectors" / "keys" / "mode-attestation"
OUT = ROOT / "vtr" / "vectors" / "mode-attestation"
ISSUER = "https://gate.example.com"
ATTESTER = "https://auditor.example.org"
OTHER = "https://other-auditor.example.org"
SUB = "urn:example:cell:01"
POINT = "urn:example:enforcement-point:gate-01"
PROFILE = "examples/manufacturing-safety/trp.json"
EVIDENCE = "vtr/vectors/evidence/healthy.json"
IAT = 1793700000  # 2026-11-03T08:00:00Z, the same fixed time as vtr/vectors
NOW = IAT + 3600
NBF = IAT - 86400
EXP = IAT + 86400
NAMES = {"issuer": "Ed25519", "attester": "Ed25519", "other-attester": "Ed25519", "status": "Ed25519", "attester-ml-dsa-65": "ML-DSA-65"}


def keys():
    KEYS.mkdir(parents=True, exist_ok=True)
    out = {}
    for name, alg in NAMES.items():
        pem = KEYS / f"test-{name}.pem"
        if not pem.exists():
            pem.write_text(vtr.Key.generate(alg).pem())
        out[name] = vtr.Key.load(pem)
    return out


K = keys()
PROFILE_RAW = vtr.trp.load_resolved(str(ROOT / PROFILE), [])
EVIDENCE_RAW = vtr.trp.load_json(str(ROOT / EVIDENCE))
PROFILE_DIGEST = vtr.trp_ref(PROFILE_RAW)["digest"]
OTHER_DIGEST = vtr.digest({"another": "profile"})
EAT_DIGEST = vtr.digest({"example": "entity attestation token bytes, named by digest only"})
REPORT_DIGEST = vtr.digest({"example": "audit report bytes, named by digest only"})
UNATTESTED = "the enforced mode is unattested ({})"


def attestation_claims(**override):
    c = {"iss": ATTESTER, "receipt_issuer": ISSUER, "profiles": sorted([PROFILE_DIGEST]), "enforcement_point": POINT,
         "mode": "enforced", "method": "audit", "nbf": NBF, "exp": EXP}
    c.update(override)
    return {k: v for k, v in c.items() if v is not None}


def attest(key="attester", **override):
    return vtr.sign_mode_attestation(attestation_claims(**override), K[key])


def receipt(ref=None, mode="enforced", version=None, **extra):
    claims = vtr.claims_for(PROFILE_RAW, EVIDENCE_RAW, iss=ISSUER, sub=SUB, iat=IAT, mode=mode,
                            **({"mode_attestation": ref} if ref is not None else {}), **extra)
    if version is not None:
        return vtr._jws(dict(claims, vtr_version=version), K["issuer"], vtr.TYP)
    return vtr.sign(claims, K["issuer"])


def embedded(jws):
    return {"jws": jws}


def named(jws):
    return {"digest": vtr.statement_digest(jws), "location": "https://auditor.example.org/attestations/gate-01"}


def attesters(**extra):
    out = {ATTESTER: {"keys": [K["attester"].jwk()]}}
    out.update(extra)
    return out


def vector(folder, name, description, jws, expect="valid", accepted=None, attestations=None, outdir=OUT, **options):
    opts = {"now": NOW, "require_attested_mode": True, "attesters": accepted if accepted is not None else attesters()}
    if attestations is not None:
        opts["mode_attestations"] = attestations
    opts.update(options)
    doc = {"description": f"Test data. {description}", "receipt": jws, "jwks": {"keys": [K["issuer"].jwk()]},
           "profile": PROFILE, "evidence": EVIDENCE, "allow_eddsa": True, "options": opts, "expect": expect}
    ok, reason = vtr.verify_any(jws, doc["jwks"], profile=PROFILE_RAW, evidence=EVIDENCE_RAW, allow_eddsa=True, now=NOW,
                                require_attested_mode=True, attesters=opts["attesters"], mode_attestations=opts.get("mode_attestations"))
    if reason != expect:
        raise SystemExit(f"{folder}/{name}: Python returned {reason!r}, the vector expects {expect!r}")
    path = outdir / folder / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n")


def tampered(jws):
    head, payload, sig = jws.split(".")
    return ".".join([head, payload, ("B" if sig[0] == "A" else "A") + sig[1:]])


def main(outdir=OUT):
    good = attest()
    vector("valid", "attested-embedded", "An enforced receipt that embeds a mode attestation from an accepted attester.",
           receipt(embedded(good)), outdir=outdir)
    vector("valid", "attested-by-digest", "An enforced receipt that names its mode attestation by digest and location, and the relying party supplies the attestation.",
           receipt(named(good)), attestations=[good], outdir=outdir)
    hw = attest(method="hardware-attestation", evidence=sorted([{"type": "eat", "digest": EAT_DIGEST}], key=vtr.canonical))
    vector("valid", "attested-hardware-evidence", "The method is hardware-attestation and the attestation carries the digest of an Entity Attestation Token. The verifier does not read the token.",
           receipt(embedded(hw)), outdir=outdir)
    suite = attest(method="test-harness", profiles=sorted([PROFILE_DIGEST, OTHER_DIGEST]),
                   evidence=[{"type": "report", "digest": REPORT_DIGEST}])
    vector("valid", "attested-two-profiles", "One attestation covers two profile digests and the receipt names one of them.",
           receipt(embedded(suite)), outdir=outdir)
    vector("valid", "attested-window-start-included", "The receipt iat equals the nbf of the attestation, which is inside the window.",
           receipt(embedded(attest(nbf=IAT, exp=IAT + 1))), outdir=outdir)
    vector("valid", "test-mode-needs-no-attestation", "A receipt with mode test makes no enforcement claim, so the option asks for no attestation.",
           receipt(mode="test"), outdir=outdir)
    vector("valid", "ml-dsa-attester", "The attester signs with ML-DSA-65. A verifier without an ML-DSA library exits 3.",
           receipt(embedded(attest("attester-ml-dsa-65", iss=ATTESTER))),
           accepted={ATTESTER: {"keys": [K["attester-ml-dsa-65"].jwk()]}}, outdir=outdir)

    vector("invalid", "attester-is-issuer", "The attestation is signed by the receipt issuer and the relying party lists that issuer as an attester.",
           receipt(embedded(attest("issuer", iss=ISSUER))), UNATTESTED.format("the attester is the receipt issuer"),
           accepted={ISSUER: {"keys": [K["issuer"].jwk()]}}, outdir=outdir)
    vector("invalid", "attestation-expired", "The receipt iat equals the exp of the attestation, which is outside the window.",
           receipt(embedded(attest(nbf=IAT - 100, exp=IAT))),
           UNATTESTED.format(f"the mode attestation had expired at the receipt iat (exp {IAT}, receipt iat {IAT})"), outdir=outdir)
    vector("invalid", "attestation-not-yet-valid", "The attestation starts one second after the receipt iat.",
           receipt(embedded(attest(nbf=IAT + 1, exp=IAT + 100))),
           UNATTESTED.format(f"the mode attestation was not yet valid at the receipt iat (nbf {IAT + 1}, receipt iat {IAT})"), outdir=outdir)
    vector("invalid", "wrong-profile-digest", "The attestation covers another profile digest.",
           receipt(embedded(attest(profiles=[OTHER_DIGEST]))),
           UNATTESTED.format("the mode attestation does not cover the profile of the receipt"), outdir=outdir)
    vector("invalid", "wrong-receipt-issuer", "The attestation covers another receipt issuer.",
           receipt(embedded(attest(receipt_issuer="https://another-gate.example.com"))),
           UNATTESTED.format("the mode attestation covers another receipt issuer"), outdir=outdir)

    status = vtr.sign_key_status([{"kid": vtr.thumbprint(K["attester"].jwk()), "revoked_at": IAT - 10}], K["status"], ATTESTER,
                                 iat=NOW - 60, exp=NOW + 3600)
    revoked_set = {"keys": [K["attester"].jwk(), K["status"].jwk()], "key_status": status}
    vector("invalid", "attester-key-revoked", "The attester key was revoked ten seconds before the receipt iat, in the signed key status list of the attester.",
           receipt(embedded(good)),
           UNATTESTED.format(f"the signing key of the mode attestation was revoked at {IAT - 10} and the receipt iat {IAT} is not before that time"),
           accepted={ATTESTER: revoked_set}, outdir=outdir)
    later = vtr.sign_key_status([{"kid": vtr.thumbprint(K["attester"].jwk()), "revoked_at": IAT + 10}], K["status"], ATTESTER,
                                iat=NOW - 60, exp=NOW + 3600)
    vector("valid", "attester-key-revoked-after-iat", "The attester key was revoked ten seconds after the receipt iat, so the attestation still covers the receipt.",
           receipt(embedded(good)), accepted={ATTESTER: {"keys": [K["attester"].jwk(), K["status"].jwk()], "key_status": later}}, outdir=outdir)
    vector("invalid", "attester-key-expired", "The attester key window ended at the receipt iat.",
           receipt(embedded(good)),
           UNATTESTED.format(f"the signing key of the mode attestation had expired at the receipt iat (exp {IAT}, receipt iat {IAT})"),
           accepted={ATTESTER: {"keys": [K["attester"].jwk(exp=IAT)]}}, outdir=outdir)
    vector("invalid", "unaccepted-attester", "A valid attestation from an attester the relying party does not list.",
           receipt(embedded(attest("other-attester", iss=OTHER))), UNATTESTED.format("the attester is not an accepted attester"), outdir=outdir)
    vector("invalid", "missing-attestation", "An enforced receipt that carries no mode attestation, under the option.",
           receipt(), UNATTESTED.format("the receipt carries no mode attestation"), outdir=outdir)
    vector("invalid", "attestation-not-supplied", "The receipt names an attestation by digest and the relying party supplies none.",
           receipt(named(good)), UNATTESTED.format("the receipt names a mode attestation that was not supplied"), attestations=[], outdir=outdir)
    vector("invalid", "attestation-signature-altered", "One character of the attestation signature changed.",
           receipt(embedded(tampered(good))), UNATTESTED.format("the mode attestation is invalid (bad signature)"), outdir=outdir)
    vector("invalid", "attestation-method-unknown", "The attestation names a method outside audit, test-harness and hardware-attestation.",
           receipt(embedded(vtr._jws(dict(attestation_claims(method="self-declared"), vtr_version="0.7"), K["attester"], vtr.MODE_ATTESTATION_TYP))),
           UNATTESTED.format("the mode attestation is malformed"), outdir=outdir)
    vector("invalid", "attestation-mode-not-enforced", "The attestation states a mode other than enforced.",
           receipt(embedded(vtr._jws(dict(attestation_claims(mode="shadow"), vtr_version="0.7"), K["attester"], vtr.MODE_ATTESTATION_TYP))),
           UNATTESTED.format("the mode attestation is malformed"), outdir=outdir)
    vector("invalid", "attestation-wrong-typ", "The statement is a delegation grant type, not a mode attestation.",
           receipt(embedded(vtr._jws(dict(attestation_claims(), vtr_version="0.7"), K["attester"], vtr.GRANT_TYP))),
           UNATTESTED.format("the mode attestation is invalid (typ must be vtr-mode-attestation+jwt)"), outdir=outdir)
    vector("invalid", "claim-needs-version-0.7", "A version 0.6 receipt that carries the mode_attestation claim.",
           receipt(embedded(good), version="0.6"),
           "the claim mode_attestation needs vtr_version 0.7 and this receipt is version 0.6", outdir=outdir)
    print(f"wrote {len(list((outdir).rglob('*.json')))} mode attestation vectors to {outdir}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT, help="folder to write the vectors to, default vtr/vectors/mode-attestation")
    main(ap.parse_args().out)
