# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""The foreign evidence source type `halt-state` (Section 17.5.8 of the specification), the Python reference.

The object is a JSON object with `feed` (a halt feed, compact JWS), and optionally `liveness` (a liveness token), `quiescence` (an
array of quiescence certificates), `expected_descendants` (accepted and ignored, because the object is the provider's and the relying
party's list comes from the `expected_descendants` of the profile's member halt) and `receipts` (an array of compact JWS that the source counts when they fall at or after an effective halt notice in scope). The
profile's member halt names the feed issuer, the authorities, the quorum and the longest age of a liveness token. The view that the
entry's field selectors read has these members, and a member whose input is absent or fails a check is left out so the field stays unset.

    halt_feed_verified          true when the feed and the liveness tokens pass every check of the profile, false when either does not
    halt_in_effect              true when a notice that counts, is in effect and is in scope names the profile or the subject
    liveness_token_age_seconds  the age of a liveness token whose signature verifies, even when it exceeds the limit
    quiescence_verified         true when every root authorization notice in effect has a certificate that passes
    receipts_after_halt_count   the number of listed receipts whose signature verifies and that a notice in scope refuses
"""
from __future__ import annotations

import sys
from pathlib import Path

if (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
    from .. import halt as halt_core
    from .. import vtr
else:  # run from the source tree
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import halt as halt_core  # noqa: E402
    import vtr  # noqa: E402

MEMBERS = {"feed", "liveness", "quiescence", "receipts", "expected_descendants"}


def halt_state(data, entry, issuer_keys, now, subject, profile, error, fresh):
    """(view, digest) of a halt state object. `error` is the exception class of the caller and `fresh` its max_age check."""
    if not isinstance(data, dict) or set(data) - MEMBERS or "feed" not in data:
        raise error("a halt state object carries a feed and may carry liveness, quiescence and receipts")
    profile = vtr.resolved(profile)
    if "halt" not in profile:
        raise error("the profile declares no halt feed")
    if entry["issuer"] != (profile["halt"].get("feed") or {}).get("issuer"):
        raise error("the object names another issuer")
    opts = {k: data[k] for k in ("feed", "liveness", "quiescence") if k in data}  # expected_descendants of the object is never read
    st = halt_core.prepare(profile, opts, now, issuer_keys, True, subject)
    if st.feed_problem and (halt_core.declaration_problem(profile) or st.feed_problem == "the halt options are malformed"):
        raise error(st.feed_problem)
    digest = vtr.digest(data)
    if not st.feed_verified() or st.liveness_problem is not None:  # a liveness problem fails closed, like a feed problem
        return {"halt_feed_verified": False}, digest
    if st.feed_kid not in entry["keys"]:
        raise error("the signing key is not listed for this source")
    fresh(st.feed_issued_at, entry, now)
    view = {"halt_feed_verified": True, "halt_in_effect": st.halt_in_effect(), "quiescence_verified": st.quiescence_verified()}
    if st.liveness_age is not None:
        view["liveness_token_age_seconds"] = st.liveness_age
    if "receipts" in data:
        view["receipts_after_halt_count"] = _count(data["receipts"], st, issuer_keys, subject, error)
    return view, digest


def _count(receipts, st, issuer_keys, subject, error):
    if not isinstance(receipts, list) or not all(isinstance(r, str) for r in receipts):
        raise error("receipts must be an array of compact JWS")
    n = 0
    for r in receipts:
        peek = vtr._peek_claims(r)
        jwks = issuer_keys.get(peek["iss"]) if peek else None
        if not isinstance(jwks, dict):
            continue
        try:
            claims, _ = vtr._verified(r, jwks, True)
        except vtr.VTRError:
            continue
        if subject is not None and claims["sub"] != subject:
            continue
        if any(claims["iat"] >= x["threshold"] for x in st.in_effect(claims)):
            n += 1
    return n
