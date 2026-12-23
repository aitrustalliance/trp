#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Draft. Writes the WAG binding test vectors in docs/drafts/wag/vectors.

The issuers, domains and identifiers in these vectors are illustrative. The sub template is a stand-in and is not the
format of any real issuer. Run from anywhere: python docs/drafts/wag/make_vectors.py
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "vtr" / "tools"))
import vtr  # noqa: E402

NOW = 1796990400  # 2026-12-11T12:00:00Z
AS_AUD = "https://as.example/"
ISS_A = "https://wag-issuer.example/issuers/iss-a"
ISS_B = "https://wag-issuer.example/issuers/iss-b"
TEMPLATE = "wimse://td.example/tenants/{tenant}/agents/{agent_id}"
RECEIPT_ISS = "https://receipts.example/"

PROFILES = {n: json.loads((HERE / "profiles" / f"agent-{n}.trp.json").read_text()) for n in ("baseline", "strict")}
REF = {n: vtr.trp_ref(p) for n, p in PROFILES.items()}
EVIDENCE = {
    "good": {"tool_denied_rate": 0.0, "unreviewed_credential_use": False},
    "review": {"tool_denied_rate": 0.1, "unreviewed_credential_use": False},
    "bad": {"tool_denied_rate": 0.0, "unreviewed_credential_use": True},
    "incomplete": {"unreviewed_credential_use": False},
}


def grant(iss=ISS_A, **over):
    c = {
        "iss": iss,
        "sub": TEMPLATE.format(tenant="t-100", agent_id="agent-7"),
        "aud": AS_AUD,
        "iat": NOW - 5,
        "nbf": NOW - 5,
        "exp": NOW + 40,
        "jti": "jti-0001",
        "tenant": "t-100",
        "workspace": "ws-1",
        "agent_id": "agent-7",
        "platform": "managed_agents",
        "nickname": "Invoice helper",
    }
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


def registration(**over):
    r = {
        "subject_mode": "issuer-scoped",
        "sub_template": TEMPLATE,
        "required_claims": ["tenant", "agent_id", "platform"],
        "trusts_trp_ref": False,
        "max_receipt_age_seconds": 300,
        "bindings": [{"match": {"tenant": "t-100"}, "trp": REF["baseline"]}],
    }
    r.update(over)
    return r


def subject_of(iss=ISS_A, sub=None):
    sub = sub or TEMPLATE.format(tenant="t-100", agent_id="agent-7")
    return "urn:trp:wag:" + vtr.digest({"iss": iss, "sub": sub})


def receipt(kind="good", profile="baseline", sub=None, age=60, mode="enforced"):
    return vtr.claims_for(PROFILES[profile], EVIDENCE[kind], RECEIPT_ISS, sub or subject_of(), mode=mode, iat=NOW - age)


def vector(name, description, claims, registry=None, receipts=None, profiles=("baseline",), expect=None, **extra):
    v = {
        "draft": True,
        "name": name,
        "description": description,
        "now": NOW,
        "registry": registry or {ISS_A: registration()},
        "profiles": [f"profiles/agent-{p}.trp.json" for p in profiles],
        "receipts": receipts if receipts is not None else [receipt()],
        "grant": claims,
        "expect": expect,
    }
    v.update(extra)
    return v


def allow(**x):
    return {"decision": "allow", "reason": "standing_met", "subject": subject_of(), "trp_ref": REF["baseline"], **x}


def deny(reason, **x):
    return {"decision": "deny", "reason": reason, **x}


def build():
    out = {}
    out["allow-local-binding"] = vector(
        "allow-local-binding",
        "No trp_ref claim. The local row requires the baseline profile and a fresh enforced receipt meets it.",
        grant(),
        expect=allow(
            ttl_cap_seconds=240, input_digest=vtr.digest({"iss": ISS_A, "jti": "jti-0001", "sub": grant()["sub"]})
        ),
    )
    out["allow-claim-matches-local"] = vector(
        "allow-claim-matches-local",
        "A trusted issuer names the same profile the server's row requires.",
        grant(trp_ref=REF["baseline"]),
        registry={ISS_A: registration(trusts_trp_ref=True)},
        expect=allow(ttl_cap_seconds=240),
    )
    out["allow-claim-only"] = vector(
        "allow-claim-only",
        "No local row. A trusted issuer's claim names a profile the server holds, so the claim sets the requirement.",
        grant(trp_ref=REF["baseline"]),
        registry={ISS_A: registration(trusts_trp_ref=True, bindings=[])},
        expect=allow(ttl_cap_seconds=240),
    )
    out["allow-restricted"] = vector(
        "allow-restricted",
        "The standing meets the profile in a band whose response is restricted. The server narrows the token.",
        grant(),
        receipts=[receipt("review", age=100)],
        expect=allow(decision="allow_restricted", ttl_cap_seconds=200),
    )
    out["allow-claim-ignored-untrusted-issuer"] = vector(
        "allow-claim-ignored-untrusted-issuer",
        "The issuer is not registered as trusted for trp_ref, so the claim is ignored and the local row decides.",
        grant(trp_ref=REF["strict"]),
        profiles=("baseline", "strict"),
        expect=allow(ttl_cap_seconds=240, notes=["claim_ignored"]),
    )
    out["allow-nickname-not-identity"] = vector(
        "allow-nickname-not-identity",
        "A different nickname changes nothing. The subject equals the subject of allow-local-binding.",
        grant(nickname="Someone else entirely"),
        expect=allow(ttl_cap_seconds=240),
    )
    out["allow-most-specific-row-wins"] = vector(
        "allow-most-specific-row-wins",
        "Two rows match. The row with more match keys wins, so the strict profile applies and its receipt is required.",
        grant(),
        profiles=("baseline", "strict"),
        registry={
            ISS_A: registration(
                bindings=[
                    {"match": {"tenant": "t-100"}, "trp": REF["baseline"]},
                    {"match": {"tenant": "t-100", "agent_id": "agent-7"}, "trp": REF["strict"]},
                ]
            )
        },
        receipts=[receipt("good", "strict")],
        expect=allow(trp_ref=REF["strict"], ttl_cap_seconds=240),
    )
    other = subject_of(ISS_B)
    out["subject-issuer-scope-a"] = vector(
        "subject-issuer-scope-a",
        "Same sub string under issuer A. The subject urn differs from issuer B in subject-issuer-scope-b.",
        grant(),
        expect=allow(ttl_cap_seconds=240),
    )
    out["subject-issuer-scope-b"] = vector(
        "subject-issuer-scope-b",
        "Same sub string under issuer B yields another subject, so a receipt for issuer A's agent does not carry over.",
        grant(ISS_B),
        registry={ISS_B: registration()},
        receipts=[receipt(sub=other)],
        expect=allow(
            subject=other,
            ttl_cap_seconds=240,
            input_digest=vtr.digest({"iss": ISS_B, "jti": "jti-0001", "sub": grant()["sub"]}),
        ),
    )
    out["subject-sub-uri-mode"] = vector(
        "subject-sub-uri-mode",
        "The registration declares that the issuer controls the sub namespace, so the sub is the subject.",
        grant(),
        registry={ISS_A: registration(subject_mode="sub-uri")},
        receipts=[receipt(sub=grant()["sub"])],
        expect=allow(subject=grant()["sub"], ttl_cap_seconds=240),
    )

    out["deny-unknown-issuer"] = vector(
        "deny-unknown-issuer",
        "The issuer has no registration.",
        grant("https://other.example/issuers/x"),
        expect=deny("unknown_issuer"),
    )
    out["deny-missing-claim"] = vector(
        "deny-missing-claim",
        "The registration requires agent_id and the grant lacks it.",
        grant(agent_id=None),
        expect=deny("missing_claim", claim="agent_id"),
    )
    out["deny-sub-mismatch"] = vector(
        "deny-sub-mismatch",
        "The sub is not the one the issuer's template builds from tenant and agent_id.",
        grant(agent_id="agent-8"),
        expect=deny("sub_mismatch"),
    )
    out["deny-claim-mismatch-local"] = vector(
        "deny-claim-mismatch-local",
        "The claim names the strict profile and the local row requires the baseline. A claim never replaces a row.",
        grant(trp_ref=REF["strict"]),
        registry={ISS_A: registration(trusts_trp_ref=True)},
        profiles=("baseline", "strict"),
        expect=deny("trp_binding_mismatch", subject=subject_of()),
    )
    bad = dict(REF["baseline"], digest="A" * 43)
    out["deny-claim-unknown-digest"] = vector(
        "deny-claim-unknown-digest",
        "No local row, and the claim's digest names a profile the server does not hold. The server never fetches it.",
        grant(trp_ref=bad),
        registry={ISS_A: registration(trusts_trp_ref=True, bindings=[])},
        expect=deny("unknown_trp_digest", subject=subject_of()),
    )
    out["deny-claim-malformed"] = vector(
        "deny-claim-malformed",
        "The digest carries base64 padding.",
        grant(trp_ref=dict(REF["baseline"], digest=REF["baseline"]["digest"][:-1] + "=")),
        registry={ISS_A: registration(trusts_trp_ref=True)},
        expect=deny("malformed_trp_ref", subject=subject_of()),
    )
    out["deny-unbound"] = vector(
        "deny-unbound",
        "No local row and no claim.",
        grant(),
        registry={ISS_A: registration(bindings=[])},
        expect=deny("unbound", subject=subject_of()),
    )
    out["deny-ambiguous-binding"] = vector(
        "deny-ambiguous-binding",
        "Two rows of equal specificity name different profiles.",
        grant(),
        profiles=("baseline", "strict"),
        registry={
            ISS_A: registration(
                bindings=[
                    {"match": {"tenant": "t-100"}, "trp": REF["baseline"]},
                    {"match": {"platform": "managed_agents"}, "trp": REF["strict"]},
                ]
            )
        },
        expect=deny("ambiguous_binding", subject=subject_of()),
    )
    out["deny-no-standing"] = vector(
        "deny-no-standing",
        "The server holds no receipt for this subject.",
        grant(),
        receipts=[],
        expect=deny("no_standing", subject=subject_of()),
    )
    out["deny-stale-receipt"] = vector(
        "deny-stale-receipt",
        "The only matching receipt is older than the registration's maximum age.",
        grant(),
        receipts=[receipt(age=301)],
        expect=deny("stale_receipt", subject=subject_of()),
    )
    out["deny-receipt-shadow-mode"] = vector(
        "deny-receipt-shadow-mode",
        "A shadow mode receipt records no enforced decision and never satisfies a requirement.",
        grant(),
        receipts=[receipt(mode="shadow")],
        expect=deny("no_standing", subject=subject_of()),
    )
    out["deny-receipt-other-subject"] = vector(
        "deny-receipt-other-subject",
        "The receipt is for the same sub under another issuer.",
        grant(),
        receipts=[receipt(sub=subject_of(ISS_B))],
        expect=deny("no_standing", subject=subject_of()),
    )
    out["deny-receipt-other-profile"] = vector(
        "deny-receipt-other-profile",
        "The receipt applies the strict profile and the requirement is the baseline profile.",
        grant(),
        profiles=("baseline", "strict"),
        receipts=[receipt("good", "strict")],
        expect=deny("no_standing", subject=subject_of()),
    )
    out["deny-does-not-meet"] = vector(
        "deny-does-not-meet",
        "A hard rule triggered, so the standing is does_not_meet.",
        grant(),
        receipts=[receipt("bad")],
        expect=deny("standing_not_met", subject=subject_of(), trp_ref=REF["baseline"], receipt_iat=NOW - 60, notes=[]),
    )
    out["deny-incomplete"] = vector(
        "deny-incomplete",
        "An incomplete standing is neither a pass nor a fail. The default policy denies.",
        grant(),
        receipts=[receipt("incomplete")],
        expect=deny(
            "incomplete_standing", subject=subject_of(), trp_ref=REF["baseline"], receipt_iat=NOW - 60, notes=[]
        ),
    )
    corrupt = copy.deepcopy(PROFILES["baseline"])
    corrupt["description"] = "Edited after the digest was recorded."
    out["deny-store-corrupt"] = vector(
        "deny-store-corrupt",
        "The stored document no longer matches the digest it is filed under.",
        grant(),
        expect=deny("store_corrupt", subject=subject_of()),
        store_override={REF["baseline"]["digest"]: corrupt},
    )
    expired = copy.deepcopy(PROFILES["baseline"])
    expired["valid_to"] = "2026-12-01T00:00:00Z"
    er = vtr.trp_ref(expired)
    out["deny-profile-not-in-force"] = vector(
        "deny-profile-not-in-force",
        "The profile's valid_to is in the past.",
        grant(),
        registry={ISS_A: registration(bindings=[{"match": {"tenant": "t-100"}, "trp": er}])},
        receipts=[],
        expect=deny("profile_not_in_force", subject=subject_of()),
        store_override={er["digest"]: expired},
    )
    return out


def claim_vectors():
    good = dict(REF["baseline"])
    cases = {
        "valid/minimal": (good, True),
        "valid/other-profile": (REF["strict"], True),
        "invalid/digest-short": (dict(good, digest=good["digest"][:42]), False),
        "invalid/digest-padded": (dict(good, digest=good["digest"][:-1] + "="), False),
        "invalid/digest-hex": (dict(good, digest="a" * 64), False),
        "invalid/missing-digest": ({k: v for k, v in good.items() if k != "digest"}, False),
        "invalid/extra-member": (dict(good, uri="https://example.org/p.json"), False),
        "invalid/id-uppercase": (dict(good, id="Wag-Agent"), False),
        "invalid/version-not-semver": (dict(good, version="1.0"), False),
        "invalid/not-an-object": (good["digest"], False),
    }
    return {k: {"draft": True, "claim": c, "valid": ok} for k, (c, ok) in cases.items()}


def main():
    vroot = HERE / "vectors"
    for stale in list((vroot / "grant").glob("*.json")) + list((vroot / "claim").rglob("*.json")):
        stale.unlink()
    for name, v in build().items():
        (vroot / "grant" / f"{name}.json").write_text(json.dumps(v, indent=2, ensure_ascii=False) + "\n")
    for rel, v in claim_vectors().items():
        p = vroot / "claim" / f"{rel}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(v, indent=2) + "\n")
    print("wrote", len(list(vroot.rglob("*.json"))), "vectors")


if __name__ == "__main__":
    main()
