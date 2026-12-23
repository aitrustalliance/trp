#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Draft. Reference check for the TRP binding of a workload authorization grant (WAG).

The input is a grant payload whose signature, typ, alg, aud, lifetime and replay checks an authorization
server has already passed, plus the server's own registration of the issuer, its profile store and the
verified claims of the receipts it holds. The output is a decision and the reasons. Nothing here fetches
a profile from a location a grant names.

    python docs/drafts/wag/wag_binding_ref.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

DIGEST = re.compile(r"^[A-Za-z0-9_-]{43}$")
TRP_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
MAPPED = ("tenant", "workspace", "agent_id", "platform")
SEVERE = ("suspended", "revoked")


def subject_uri(registration, claims):
    """The TRP subject for a grant. Meaning of sub is local to the issuer, so the default is issuer scoped."""
    if registration.get("subject_mode") == "sub-uri":
        return claims["sub"]
    return "urn:trp:wag:" + vtr.digest({"iss": claims["iss"], "sub": claims["sub"]})


def _expand(template, claims):
    out = template
    for name in MAPPED:
        out = out.replace("{" + name + "}", str(claims.get(name, "")))
    return out


def _claim_ok(c):
    return (
        isinstance(c, dict)
        and set(c) == {"id", "version", "digest"}
        and all(isinstance(c[k], str) for k in c)
        and TRP_ID.match(c["id"]) is not None
        and SEMVER.match(c["version"]) is not None
        and DIGEST.match(c["digest"]) is not None
    )


def _deny(reason, **extra):
    return {"decision": "deny", "reason": reason, **extra}


def _row_matches(row, claims):
    return all(claims.get(k) == v for k, v in row["match"].items())


def _binding(registration, claims):
    """The most specific local row, or None. Rows with the same specificity make the binding ambiguous."""
    rows = [r for r in registration.get("bindings", []) if _row_matches(r, claims)]
    if not rows:
        return None, None
    top = max(len(r["match"]) for r in rows)
    best = [r for r in rows if len(r["match"]) == top]
    if len({vtr.digest(r["trp"]) for r in best}) > 1:
        return None, "ambiguous_binding"
    return best[0]["trp"], None


def _pick_receipt(receipts, subject, trp, now, max_age):
    fresh, seen_enforced = [], False
    for r in receipts:
        if r.get("kind") != "evaluation" or r.get("mode") != "enforced" or r.get("sub") != subject:
            continue
        if r.get("trp_ref") != trp:
            continue
        seen_enforced = True
        if r["iat"] <= now and now - r["iat"] <= max_age:
            fresh.append(r)
    if fresh:
        return max(fresh, key=lambda r: r["iat"]), None
    return None, "stale_receipt" if seen_enforced else "no_standing"


def evaluate_grant(registry, store, receipts, claims, now):
    """Return the binding decision for one grant."""
    registration = registry.get(claims.get("iss"))
    if registration is None:
        return _deny("unknown_issuer")
    for name in registration.get("required_claims", []):
        if not isinstance(claims.get(name), str) or not claims[name]:
            return _deny("missing_claim", claim=name)
    template = registration.get("sub_template")
    if template is not None and claims.get("sub") != _expand(template, claims):
        return _deny("sub_mismatch")
    subject = subject_uri(registration, claims)
    notes = []

    claim = claims.get("trp_ref")
    if claim is not None and not registration.get("trusts_trp_ref", False):
        claim = None
        notes.append("claim_ignored")
    if claim is not None and not _claim_ok(claim):
        return _deny("malformed_trp_ref", subject=subject)

    local, problem = _binding(registration, claims)
    if problem:
        return _deny(problem, subject=subject)
    if local is not None and claim is not None and local != claim:
        return _deny("trp_binding_mismatch", subject=subject)
    required = local if local is not None else claim
    if required is None:
        return _deny("unbound", subject=subject)

    profile = store.get(required["digest"])
    if profile is None:
        return _deny("unknown_trp_digest", subject=subject)
    if vtr.digest(profile) != required["digest"]:
        return _deny("store_corrupt", subject=subject)
    if profile.get("trp_id") != required["id"] or profile.get("version") != required["version"]:
        return _deny("trp_ref_inconsistent", subject=subject)
    for bound, ok in (("valid_from", lambda t: t <= now), ("valid_to", lambda t: now <= t)):
        if bound in profile and not ok(_epoch(profile[bound])):
            return _deny("profile_not_in_force", subject=subject)

    max_age = registration.get("max_receipt_age_seconds", 300)
    receipt, problem = _pick_receipt(receipts, subject, required, now, max_age)
    if problem:
        return _deny(problem, subject=subject)
    standing = receipt["standing"]
    ttl = max_age - (now - receipt["iat"])
    out = {"subject": subject, "trp_ref": required, "receipt_iat": receipt["iat"], "notes": notes}
    if standing["result"] == "incomplete":
        return _deny("incomplete_standing", **out)
    if standing["result"] == "does_not_meet" or standing.get("response") in SEVERE:
        return _deny("standing_not_met", **out)
    decision = "allow_restricted" if standing.get("response") == "restricted" else "allow"
    return {
        "decision": decision,
        "reason": "standing_met",
        "ttl_cap_seconds": ttl,
        "input_digest": vtr.digest({"iss": claims["iss"], "jti": claims["jti"], "sub": claims["sub"]}),
        **out,
    }


def _epoch(text):
    from datetime import datetime

    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


if __name__ == "__main__":
    print(__doc__)
