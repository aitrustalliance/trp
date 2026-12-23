#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the delegated trust test vectors in vtr/vectors/delegation.

    python vtr/tools/make_delegation_vectors.py

The vectors cover trust anchor chains (admission statements) and delegation chains (delegation grants) of
vtr/spec.md, Delegated Trust. Every signature is Ed25519, which signs deterministically, and every time derives
from the constant NOW, so a rerun with the same keys writes the same bytes. The keys in vtr/vectors/keys/delegation
are test keys. They exist only to sign these vectors and MUST NOT sign anything real. The script writes the keys the
first time it runs and reads them after that.

A vector is a JSON object with `description`, `profile` (the object), `subject`, `now`, `issuer_keys` ({iss: JWKS}),
`key_status` ({iss: compact JWS} or null), `admissions` and `grants` (arrays of compact JWS), `receipts` (compact
JWS), `allow_eddsa` (true, since the receipts are Ed25519), `expect` (`result`, and for each receipt its `status`
and `reason`) and `output`, the result object of verify_set. A verifier passes the vector when it returns the
`output` byte for byte after canonical JSON.
"""
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtr  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vtr" / "vectors" / "delegation"
KEYS = ROOT / "vtr" / "vectors" / "keys" / "delegation"
NOW = 1793800000
T0 = NOW - 600  # the iat of every receipt
SUBJECT = "urn:example:cell:01"
NAMES = {
    "anchor": "https://anchor.example",
    "admitted": "https://admitted.example",
    "intermediary": "https://intermediary.example",
    "delegate-1": "urn:example:delegate:1",
    "delegate-2": "urn:example:delegate:2",
    "delegate-3": "urn:example:delegate:3",
    "issuer": "https://issuer.example",
    "status": "https://status.example",
}
PROFILE = json.loads((ROOT / "examples/manufacturing-safety/trp.json").read_text())
HEALTHY = json.loads((ROOT / "vtr/vectors/evidence/healthy.json").read_text())
CLAUSES = sorted(vtr.profile_clauses(PROFILE), key=vtr._utf16)
SIGNALS = [c for c in CLAUSES if c.startswith("signal:")]


def keys():
    from cryptography.hazmat.primitives import serialization
    KEYS.mkdir(parents=True, exist_ok=True)
    out = {}
    for name in NAMES:
        path = KEYS / f"{name}-ed25519.pem"
        if not path.exists():
            private = vtr.Key.generate("Ed25519").private
            path.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
        out[name] = vtr.Key.load(path)
    return out


K = keys()


def kid(name):
    return vtr.thumbprint(K[name].jwk())


def key_sets(**windows):
    return {NAMES[n]: {"keys": [K[n].jwk(**windows.get(n, {}))]} for n in NAMES}


def profile_with(**required):
    p = copy.deepcopy(PROFILE)
    p.setdefault("required_standing", {}).update(required)
    return p


def delegation_profile():
    return profile_with(accepted_sources=[{"issuer": NAMES["intermediary"], "keys": [kid("intermediary")]}],
                        required_parties=[{"party": "intermediary", "issuers": [NAMES["intermediary"]],
                                           "class": "urn:trp:class:intermediary"}])


def anchor_profile():
    return profile_with(trust_anchors=[{"issuer": NAMES["anchor"], "key": kid("anchor")}])


def grant(profile, grantor, delegate, scope, depth, parent=None, iat=T0 - 3000, exp=T0 + 3000):
    claims = {"iss": NAMES[grantor], "iat": iat, "exp": exp, "sub": SUBJECT, "delegate": NAMES[delegate],
              "trp_ref": vtr.trp_ref(profile), "clauses": sorted(scope, key=vtr._utf16), "depth_limit": depth}
    if parent is not None:
        claims["parent"] = parent
    jws = vtr.sign_grant(claims, K[grantor])
    return jws, vtr.statement_digest(jws)


def statement(signer, admits, parent=None, constraints=None):
    claims = {"iss": NAMES[signer], "iat": T0 - 1000, "admits": [{"issuer": NAMES[a]} for a in admits]}
    if parent is not None:
        claims["parent"] = parent
    if constraints is not None:
        claims["limits"] = constraints
    jws = vtr.sign_admission(claims, K[signer])
    return jws, vtr.statement_digest(jws)


def receipt(profile, name, delegation=None, version=None):
    extra = {"grant_digest": delegation} if delegation is not None else {}
    claims = vtr.claims_for(profile, HEALTHY, iss=NAMES[name], sub=SUBJECT, iat=T0, **extra)
    if version is not None:
        return vtr._jws(dict(claims, vtr_version=version), K[name], vtr.TYP)
    return vtr.sign(claims, K[name])


def vector(folder, name, description, profile, receipts, grants=(), admissions=(), key_status=None, sets=None):
    sets = sets or key_sets()
    out = vtr.verify_set(list(receipts), sets, profile, SUBJECT, now=NOW, allow_eddsa=True, admissions=list(admissions),
                         grants=list(grants), key_status=key_status)
    doc = {"description": f"Test data. {description}", "profile": profile, "subject": SUBJECT, "now": NOW, "issuer_keys": sets,
           "key_status": key_status, "admissions": list(admissions), "grants": list(grants), "receipts": list(receipts),
           "allow_eddsa": True,
           "expect": {"result": out["result"], "receipts": [{"status": e["status"], "reason": e["reason"]} for e in out["receipts"]]},
           "output": out}
    path = OUT / folder / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n")
    return out


def main():
    p = delegation_profile()
    mine = receipt(p, "intermediary")
    g1, d1 = grant(p, "intermediary", "delegate-1", CLAUSES, 2)
    g2, d2 = grant(p, "delegate-1", "delegate-2", SIGNALS + CLAUSES[:1], 1, parent=d1)
    g3, d3 = grant(p, "delegate-2", "delegate-3", SIGNALS, 0, parent=d2)

    vector("valid", "grant-depth-1", "A delegate receipt under one grant from the intermediary.", p,
           [mine, receipt(p, "delegate-1", d1)], [g1])
    vector("valid", "grant-depth-2", "A delegate receipt under two grants, each narrowing the scope.", p,
           [mine, receipt(p, "delegate-2", d2)], [g1, g2])
    vector("valid", "grant-depth-3", "A delegate receipt under three grants, with the grants given out of order.", p,
           [mine, receipt(p, "delegate-3", d3)], [g3, g1, g2])

    a = anchor_profile()
    s1, h1 = statement("anchor", ["admitted"], constraints={"max_depth": 1, "subjects": ["urn:example:cell:*"]})
    s2, _ = statement("admitted", ["issuer"], parent=h1, constraints={"subjects": ["urn:example:cell:0*"]})
    vector("valid", "anchor-depth-2", "An issuer admitted through two statements from a pinned trust anchor.", a,
           [receipt(a, "issuer")], admissions=[s1, s2])

    ex, dx = grant(p, "intermediary", "delegate-1", CLAUSES, 0, iat=T0 - 5000, exp=T0 - 1)
    vector("invalid", "grant-expired", "The grant expired before the receipt iat.", p, [mine, receipt(p, "delegate-1", dx)], [ex])
    gw, dw = grant(p, "delegate-1", "delegate-2", SIGNALS + ["signal:not_in_the_parent"], 0, parent=d1)
    vector("invalid", "grant-widened-scope", "The second grant names a clause the first grant does not.", p,
           [mine, receipt(p, "delegate-2", dw)], [g1, gw])
    z1, y1 = grant(p, "intermediary", "delegate-1", CLAUSES, 0)
    z2, y2 = grant(p, "delegate-1", "delegate-2", SIGNALS, 0, parent=y1)
    vector("invalid", "grant-depth-exceeded", "The first grant allows no further grant and a second one follows.", p,
           [mine, receipt(p, "delegate-2", y2)], [z1, z2])
    vector("invalid", "grant-missing-link", "The parent grant was not supplied.", p, [mine, receipt(p, "delegate-2", d2)], [g2])
    vector("invalid", "grant-missing", "The receipt names a grant that was not supplied.", p, [mine, receipt(p, "delegate-1", d1)], [])
    vector("invalid", "receipt-version-0.6-with-delegation", "A VTR 0.6 receipt that carries the grant_digest claim.", p,
           [mine, receipt(p, "delegate-1", d1, version="0.6")], [g1])

    sets = key_sets(intermediary={"nbf": T0 + 1})
    vector("invalid", "grantor-key-not-yet-valid", "The first grantor key becomes valid one second after the receipt iat.", p,
           [mine, receipt(p, "delegate-1", d1)], [g1], sets=sets)
    revoked = {NAMES["intermediary"]: vtr.sign_key_status([{"kid": kid("intermediary"), "revoked_at": T0 - 10}], K["status"],
                                                         NAMES["intermediary"], iat=NOW - 60, exp=NOW + 3600)}
    sets = key_sets()
    sets[NAMES["intermediary"]] = {"keys": [K["intermediary"].jwk(), K["status"].jwk()]}
    vector("invalid", "grantor-key-revoked", "The first grantor key was revoked ten seconds before the receipt iat.", p,
           [mine, receipt(p, "delegate-1", d1)], [g1], key_status=revoked, sets=sets)

    other, _ = statement("admitted", ["issuer"])
    vector("invalid", "anchor-key-not-pinned", "The statement is signed by an issuer the profile does not pin.", a,
           [receipt(a, "issuer")], admissions=[other])
    sc, _ = statement("anchor", ["issuer"], constraints={"subjects": ["urn:example:plant:*"]})
    vector("invalid", "admitted-issuer-outside-constraints", "The receipt subject is outside the subjects the statement allows.", a,
           [receipt(a, "issuer")], admissions=[sc])
    print(f"wrote {len(list(OUT.rglob('*.json')))} delegation vectors to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
