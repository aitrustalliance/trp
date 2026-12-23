#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the accepted_sources vectors in conformance/vectors/accepted-sources.

The vectors use the same members as the files in vtr/vectors, with the profile and the key set written inline
because each case changes its profile. They come from the cases of tests/accepted_sources_check.py, which runs
both reference verifiers over them. Signatures use the test key vtr/vectors/keys/issuer-es256.pem, so a run
writes new signature bytes and the same expected reasons.

    pip install cryptography && python3 conformance/make_accepted_sources_vectors.py
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

OUT = ROOT / "conformance" / "vectors" / "accepted-sources"
ISSUER = "https://evaluator.example.com"
EDGE_ISSUER = "urn:example:edge-evaluator:plant-7"
NOT_LISTED = "the issuer is not an accepted source for this profile"
OTHER_KEY = "the signing key is not an accepted key for this issuer"


def main() -> int:
    profile = json.loads((ROOT / "examples/manufacturing-safety/trp.json").read_text())
    evidence = json.loads((ROOT / "vtr/vectors/evidence/healthy.json").read_text())
    key = vtr.Key.load(ROOT / "vtr/vectors/keys/issuer-es256.pem")
    other = vtr.Key.load(ROOT / "vtr/vectors/keys/issuer-ed25519.pem")
    kid, other_kid = vtr.thumbprint(key.jwk()), vtr.thumbprint(other.jwk())

    def receipt(p, kind):
        issuer = EDGE_ISSUER if kind == "edge" else ISSUER
        claims = vtr.claims_for(p, evidence, iss=issuer, sub="urn:example:cell:01", iat=1793700000)
        if kind == "batched":
            return vtr.sign_batch([dict(claims, nonce=str(i)) for i in range(3)], key, ISSUER, iat=1793700000)[1]
        return vtr.sign(claims, key)

    cases = [
        ("no-accepted-sources", "A profile with no accepted_sources keeps the version 0.7 behavior", None, "single", "valid"),
        ("listed-issuer-without-keys", "A listed https issuer with no keys member", [{"issuer": ISSUER}], "single", "valid"),
        ("unlisted-issuer", "The receipt issuer is not listed", [{"issuer": "https://other.example"}], "single", NOT_LISTED),
        ("listed-issuer-signing-key", "The listed entry names the signing key", [{"issuer": ISSUER, "keys": [kid]}], "single", "valid"),
        ("listed-issuer-another-key", "The listed entry names only another key", [{"issuer": ISSUER, "keys": [other_kid]}], "single", OTHER_KEY),
        ("one-entry-without-keys-admits-any-key", "A second entry for the issuer names no keys",
         [{"issuer": ISSUER, "keys": [other_kid]}, {"issuer": ISSUER}], "single", "valid"),
        ("edge-issuer-listed-by-key", "An edge issuer that is not an https URL, listed by key", [{"issuer": EDGE_ISSUER, "keys": [kid]}], "edge", "valid"),
        ("edge-issuer-another-key", "An edge issuer listed with another key", [{"issuer": EDGE_ISSUER, "keys": [other_kid]}], "edge", OTHER_KEY),
        ("batched-listed-issuer", "A batched receipt from a listed issuer and key", [{"issuer": ISSUER, "keys": [kid]}], "batched", "valid"),
        ("batched-another-key", "A batched receipt, the entry names another key", [{"issuer": ISSUER, "keys": [other_kid]}], "batched", OTHER_KEY),
        ("batched-unlisted-issuer", "A batched receipt from an issuer that is not listed", [{"issuer": "https://other.example"}], "batched", NOT_LISTED),
    ]
    OUT.mkdir(parents=True, exist_ok=True)
    for name, description, sources, kind, expect in cases:
        p = copy.deepcopy(profile)
        if sources is not None:
            p.setdefault("required_standing", {})["accepted_sources"] = sources
        r = receipt(p, kind)
        vector = {"description": description, "receipt": r, "jwks": key.jwks(), "profile": p,
                  "evidence": "vtr/vectors/evidence/healthy.json", "allow_eddsa": False, "options": {}, "expect": expect}
        (OUT / f"{name}.json").write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} vectors to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
