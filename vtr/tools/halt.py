#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Halt feed, liveness token, quiescence certificate and the relying party halt check (Section 17.5 of the specification).

A halt feed is a compact JWS in which a halt authority lists halt notices. A liveness token is a short-lived compact JWS that
names the sequence number of the feed, and a quiescence certificate is a compact JWS that lists the delegated descendants of a
root authorization with the last action time of each. An owner profile declares the feed in its member `halt`. A relying party
that supplies the feed, the token and the certificates refuses every receipt issued at or after the threshold of a halt notice
in scope, with the reason `halted`, and refuses every receipt when it cannot prove the feed state. vtr.py calls this module
from verify_any and verify_set. vtr_verify.js and halt.js apply the same rules with the same reasons.

    from halt import sign_feed, sign_liveness, sign_quiescence, sign_approval, prepare, refusal
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

if (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
    from . import vtr
else:  # run from the source tree
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import vtr  # noqa: E402

VTRError = vtr.VTRError

FEED_TYP = "vtr-halt-feed+jwt"
APPROVAL_TYP = "vtr-halt-approval+jwt"
LIVENESS_TYP = "vtr-halt-liveness+jwt"
QUIESCENCE_TYP = "vtr-quiescence+jwt"
HALTED = "halted"
KINDS = ("graceful", "immediate")
SCOPE_TYPES = ("owner_profile", "subject", "root_authorization", "all")
MAX_NOTICES = 4096
MAX_APPROVALS = 64
MAX_GRACE = 86400
MAX_DESCENDANTS = 100000
ID_MAX = 128
REASON = re.compile(r"[a-z][a-z0-9_]{0,63}")
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
FEED_ISSUER_AUTHORITY = "the feed issuer cannot be a halt authority"
DECLARATION_MEMBERS = {"feed", "liveness", "authorities", "quorum", "quiescence_signers", "expected_descendants"}
NO_FEED = "the profile declares a halt feed and the relying party supplied none"
NO_LIVENESS = "the profile declares a halt feed and the relying party supplied no liveness token"


def _is_time(v):
    return _is_whole(v)


def _is_whole(v):
    """True for an integer below 2^53 in magnitude, and for a float whose value is such an integer, as 900.0 is in JavaScript."""
    if isinstance(v, bool):
        return False
    if isinstance(v, float):
        return v.is_integer() and abs(v) < 2 ** 53
    return isinstance(v, int) and abs(v) < 2 ** 53


def _is_count(v):
    return _is_whole(v) and v >= 0


def _norm(v):
    """The value with every float that has an integer value replaced by that integer, so both languages report the same numbers."""
    if isinstance(v, float) and v.is_integer() and abs(v) < 2 ** 53:
        return int(v)
    if isinstance(v, list):
        return [_norm(x) for x in v]
    if isinstance(v, dict):
        return {k: _norm(x) for k, x in v.items()}
    return v


def _text(v, maximum=None):
    return isinstance(v, str) and bool(v) and (maximum is None or len(v) <= maximum)


# ---------------------------------------------------------------- claims

def check_notice(n):
    """Raises VTRError when a halt notice is malformed."""
    def bad():
        raise VTRError("the claims are malformed")
    if not isinstance(n, dict) or not {"id", "scope", "kind", "effective", "issuer", "reason"} <= set(n) \
            or set(n) - {"id", "scope", "kind", "effective", "issuer", "reason", "grace_seconds", "approvals"}:
        bad()
    if not _text(n["id"], ID_MAX) or not _text(n["issuer"]) or n["kind"] not in KINDS or not _is_time(n["effective"]) \
            or n["effective"] < 0 or not isinstance(n["reason"], str) or not REASON.fullmatch(n["reason"]):
        bad()
    s = n["scope"]
    if not isinstance(s, dict) or s.get("type") not in SCOPE_TYPES:
        bad()
    if s["type"] == "all":
        if set(s) != {"type"}:
            bad()
    elif s["type"] == "subject":
        if set(s) != {"type", "pattern"} or not vtr._pattern_ok(s["pattern"]):
            bad()
    elif set(s) != {"type", "id"} or not _text(s["id"]):
        bad()
    if n["kind"] == "immediate" and "grace_seconds" in n:
        bad()
    if "grace_seconds" in n and (not _is_count(n["grace_seconds"]) or n["grace_seconds"] > MAX_GRACE):
        bad()
    if "approvals" in n and (not isinstance(n["approvals"], list) or len(n["approvals"]) > MAX_APPROVALS
                             or not all(isinstance(a, str) for a in n["approvals"])):
        bad()


def check_feed_claims(c):
    """Raises VTRError when the claims of a halt feed are malformed."""
    def bad():
        raise VTRError("the claims are malformed")
    if not isinstance(c, dict) or set(c) != {"iss", "iat", "sequence", "notices"}:
        bad()
    if not _text(c["iss"]) or not _is_time(c["iat"]) or not _is_count(c["sequence"]) or not isinstance(c["notices"], list) \
            or len(c["notices"]) > MAX_NOTICES:
        bad()
    for n in c["notices"]:
        try:
            check_notice(n)
        except VTRError:
            bad()
    ids = [n["id"] for n in c["notices"]]
    if len(set(ids)) != len(ids) or ids != sorted(ids, key=vtr._utf16):
        bad()


def check_approval_claims(c):
    if not isinstance(c, dict) or set(c) != {"iss", "iat", "authority", "feed", "notice"} \
            or not all(_text(c[k]) for k in ("iss", "authority", "feed")) or not _is_time(c["iat"]) or not vtr._is_digest(c["notice"]):
        raise VTRError("the claims are malformed")


def check_liveness_claims(c):
    if not isinstance(c, dict) or set(c) != {"iss", "iat", "exp", "feed", "sequence", "feed_digest"} or not _text(c["iss"]) or not _text(c["feed"]) \
            or not _is_time(c["iat"]) or not _is_time(c["exp"]) or c["iat"] >= c["exp"] or not _is_count(c["sequence"]) \
            or not vtr._is_digest(c["feed_digest"]):
        raise VTRError("the claims are malformed")


def check_quiescence_claims(c):
    def bad():
        raise VTRError("the claims are malformed")
    if not isinstance(c, dict) or set(c) != {"iss", "iat", "root", "halt", "descendants"} or not all(_text(c[k]) for k in ("iss", "root", "halt")) \
            or not _is_time(c["iat"]) or not isinstance(c["descendants"], list) or len(c["descendants"]) > MAX_DESCENDANTS:
        bad()
    for d in c["descendants"]:
        if not isinstance(d, dict) or set(d) != {"instance", "last_action"} or not _text(d["instance"]) or not _is_time(d["last_action"]):
            bad()
    ids = [d["instance"] for d in c["descendants"]]
    if len(set(ids)) != len(ids) or ids != sorted(ids, key=vtr._utf16):
        bad()


def notice_digest(notice):
    """The digest a halt approval names, taken over the notice without its approvals."""
    return vtr.digest({k: v for k, v in notice.items() if k != "approvals"})


def sign_feed(claims, key):
    check_feed_claims(claims)
    return vtr._jws(claims, key, FEED_TYP)


def sign_approval(claims, key):
    check_approval_claims(claims)
    return vtr._jws(claims, key, APPROVAL_TYP)


def sign_liveness(claims, key):
    check_liveness_claims(claims)
    return vtr._jws(claims, key, LIVENESS_TYP)


def sign_quiescence(claims, key):
    check_quiescence_claims(claims)
    return vtr._jws(claims, key, QUIESCENCE_TYP)


# ---------------------------------------------------------------- the declaration

def declaration_problem(profile_raw):
    """None when the member halt of a resolved profile is well formed and names a feed issuer in accepted_sources, else the reason."""
    d = profile_raw.get("halt")
    bad = "the halt declaration is malformed"
    if not isinstance(d, dict) or not {"feed", "liveness"} <= set(d) or set(d) - DECLARATION_MEMBERS:
        return bad
    feed, live = d["feed"], d["liveness"]
    if not isinstance(feed, dict) or set(feed) != {"issuer"} or not _text(feed["issuer"]):
        return bad
    if not isinstance(live, dict) or set(live) != {"max_age"} or not _is_whole(live["max_age"]) or live["max_age"] < 1:
        return bad
    auth = d.get("authorities")
    if auth is not None:
        if not isinstance(auth, list) or not auth:
            return bad
        labels = [a.get("authority") if isinstance(a, dict) else None for a in auth]
        if len(set(labels)) != len(labels):
            return bad
        listed = [k for a in auth if isinstance(a, dict) and isinstance(a.get("keys"), list) for k in a["keys"]]
        if len(set(map(str, listed))) != len(listed):  # an authority is its key, so one key under two labels is refused
            return "the halt declaration lists one key more than once"
        for a in auth:
            if not isinstance(a, dict) or set(a) != {"authority", "issuer", "keys"} or not _text(a["authority"]) or not _text(a["issuer"]) \
                    or not _keys_ok(a["keys"]):
                return bad
    if "quorum" in d:
        k = d["quorum"]
        if auth is None or not _is_count(k) or not 1 <= k <= len(auth):
            return bad
    signers = d.get("quiescence_signers")
    if signers is not None:
        if not isinstance(signers, list) or not signers:
            return bad
        for s in signers:
            if not isinstance(s, dict) or set(s) != {"issuer", "keys"} or not _text(s["issuer"]) or not _keys_ok(s["keys"]):
                return bad
    exp = d.get("expected_descendants")
    if exp is not None:
        if not isinstance(exp, dict) or not all(_text(r) and isinstance(v, list) and all(_text(x) for x in v) and len(set(v)) == len(v)
                                                for r, v in exp.items()):
            return bad
    entry = _accepted_entry(profile_raw, feed["issuer"])
    if entry is None:
        return "the halt feed issuer is not in the accepted sources of the profile"
    pinned = entry.get("keys")
    if auth is not None and isinstance(pinned, list) and {str(k) for k in pinned} & {str(k) for a in auth for k in a["keys"]}:
        return FEED_ISSUER_AUTHORITY  # one key as the feed issuer and as an authority would let the feed approve itself
    return None


def _keys_ok(keys):
    return isinstance(keys, list) and bool(keys) and len(set(keys)) == len(keys) and all(isinstance(k, str) and THUMBPRINT.fullmatch(k) for k in keys)


def _accepted_entry(profile_raw, issuer):
    for e in (profile_raw.get("required_standing") or {}).get("accepted_sources") or []:
        if isinstance(e, dict) and e.get("issuer") == issuer:
            return e
    return None


# ---------------------------------------------------------------- the state of the feed

class State:
    """The halt state a relying party computed once for a verification. `problem` is the reason the state is unproven, and
    every receipt is refused with it."""

    def __init__(self, now):
        self.now = now
        self.problem = None
        self.feed_problem = None
        self.liveness_problem = None
        self.feed_issuer = None
        self.feed_kid = None
        self.sequence = None
        self.feed_issued_at = None
        self.feed_digest = None
        self.liveness_age = None
        self.liveness_count = 0
        self.quorum = None
        self.notices = []  # {"id", "kind", "scope", "effective", "threshold", "counted", "in_effect", "approvals"}
        self.quiescence = []  # {"root", "halt", "verified", "reason"}
        self.context = None
        self.quiescence_checked = False

    def feed_verified(self):
        return self.feed_problem is None

    def in_effect(self, claims):
        """The in-effect notices that name this receipt's scope."""
        return [n for n in self.notices if n["in_effect"] and in_scope(n["scope"], claims)]

    def halt_in_effect(self):
        return any(n["in_effect"] and in_scope(n["scope"], self.context) for n in self.notices)

    def quiescence_verified(self):
        return all(q["verified"] for q in self.quiescence)

    def report(self):
        return {
            "declared": True, "problem": self.problem, "feed_verified": self.feed_verified(), "feed_issuer": self.feed_issuer,
            "sequence": self.sequence, "feed_issued_at": self.feed_issued_at, "liveness_age_seconds": self.liveness_age,
            "quorum": self.quorum, "halt_in_effect": self.halt_in_effect() if self.feed_verified() else None,
            "quiescence_verified": self.quiescence_verified() if self.feed_verified() else None,
            "notices": [dict(n) for n in self.notices], "quiescence": [dict(q) for q in self.quiescence], "verified_at": self.now,
        }


def in_scope(scope, claims):
    """Whether a receipt, or the context of an evidence check, falls in the scope of a notice. A root authorization is named by the
    digest of the first grant of a delegation chain, which a receipt names in grant_digest or through its chain."""
    t = scope["type"]
    if t == "all":
        return True
    if t == "owner_profile":
        return claims["trp_ref"]["id"] == scope["id"]
    if t == "subject":
        return claims.get("sub") is None or vtr._pattern_matches(claims["sub"], scope["pattern"])
    chain = claims.get("x_chain")
    return claims.get("x_roots_unknown") is True or claims.get("grant_digest") == scope["id"] or (chain is not None and scope["id"] in chain)


def _skew():
    return vtr.DEFAULT_CLOCK_SKEW


def _open_for(jws, typ, issuer, pins, keys, allow_eddsa, key_status, now, label, claims_check):
    """The claims of a statement signed by a key of `issuer` that passes the pins, the key window and the key status list."""
    jwks = keys.get(issuer) if isinstance(keys, dict) else None
    if not isinstance(jwks, dict):
        raise VTRError(f"no key set is known for the {label} issuer")
    try:
        header, c, _, jwk = vtr._open(jws, jwks, typ, allow_eddsa)
        claims_check(c)
        c = _norm(c)
    except VTRError as err:
        raise VTRError(f"the {label} is invalid ({err})") from None
    if c["iss"] != issuer:
        raise VTRError(f"the {label} is signed for another issuer")
    if pins is not None and header["kid"] not in pins:
        raise VTRError(f"the {label} is signed by a key the profile does not accept")
    try:
        vtr.check_key_window(jwk, c["iat"], f"the signing key of the {label}")
        listed = (key_status or {}).get(issuer)
        if listed is not None:
            vtr.check_key_status(listed, jwks, issuer, header["kid"], c["iat"], now, allow_eddsa)
    except VTRError as err:
        raise VTRError(str(err)) from None
    if c["iat"] > now + _skew():
        raise VTRError(f"the {label} is issued after the verification time")
    return header["kid"], c


def _pins(profile_raw, d, issuer):
    """The key thumbprints the profile accepts for a halt issuer, or None when only the key set of the relying party limits it."""
    if issuer == d["feed"]["issuer"]:
        entry = _accepted_entry(profile_raw, issuer)
        return list(entry["keys"]) if entry and entry.get("keys") else None
    for a in d.get("authorities") or []:
        if a["issuer"] == issuer:
            return list(a["keys"])
    for s in d.get("quiescence_signers") or []:
        if s["issuer"] == issuer:
            return list(s["keys"])
    return None


def _strings(v):
    """A compact JWS or a non-empty array of them."""
    return isinstance(v, str) or (isinstance(v, list) and bool(v) and all(isinstance(x, str) for x in v))


def _options(opts):
    if opts is None:
        return {}
    if not isinstance(opts, dict) or set(opts) - {"feed", "liveness", "quiescence", "keys", "key_status", "expected_descendants"}:
        raise VTRError("the halt options are malformed")
    q = opts.get("quiescence")
    if (opts.get("feed") is not None and not isinstance(opts["feed"], str)) or (opts.get("liveness") is not None and not _strings(opts["liveness"])) \
            or (q is not None and not (isinstance(q, list) and all(isinstance(x, str) for x in q))) \
            or (opts.get("keys") is not None and not isinstance(opts["keys"], dict)) \
            or (opts.get("key_status") is not None and not (isinstance(opts["key_status"], dict) and all(isinstance(v, str) for v in opts["key_status"].values()))) \
            or (opts.get("expected_descendants") is not None and not (isinstance(opts["expected_descendants"], dict)
                                                                       and all(isinstance(v, list) and all(isinstance(x, str) for x in v)
                                                                               for v in opts["expected_descendants"].values()))):
        raise VTRError("the halt options are malformed")
    return opts


def prepare(profile_raw, opts, now, keys=None, allow_eddsa=False, subject=None):
    """The State for a profile that declares a halt feed, or None for a profile that declares none.

    opts is None or {"feed", "liveness", "quiescence", "keys", "key_status", "expected_descendants"}, where feed and liveness are
    compact JWS, quiescence is an array of them, keys maps each issuer to its key set (keys of the relying party's own
    kept after these), key_status maps each issuer to its signed key status list and expected_descendants maps a root authorization
    to the instance ids the relying party knows. The function never raises. A state it cannot prove sets `problem`."""
    profile_raw = vtr.resolved(profile_raw)
    if not isinstance(profile_raw, dict) or "halt" not in profile_raw:
        return None
    st = State(now)
    st.context = {"trp_ref": {"id": profile_raw.get("trp_id")}, "sub": subject, "x_roots_unknown": True}
    why = declaration_problem(profile_raw)
    if why:
        st.problem = st.feed_problem = why
        return st
    d = profile_raw["halt"]
    st.feed_issuer = d["feed"]["issuer"]
    st.quorum = d.get("quorum")
    try:
        o = _options(opts)
    except VTRError as err:
        st.problem = st.feed_problem = str(err)
        return st
    all_keys = {**(keys or {}), **(o.get("keys") or {})}
    key_status = o.get("key_status")
    if o.get("feed") is None:
        st.problem = st.feed_problem = NO_FEED
        return st
    try:
        kid, feed = _open_for(o["feed"], FEED_TYP, st.feed_issuer, _pins(profile_raw, d, st.feed_issuer), all_keys, allow_eddsa, key_status,
                              now, "halt feed", check_feed_claims)
    except VTRError as err:
        st.problem = st.feed_problem = str(err)
        return st
    st.feed_kid, st.sequence, st.feed_issued_at = kid, feed["sequence"], feed["iat"]
    st.feed_digest = vtr.digest(feed)
    for n in feed["notices"]:
        threshold = n["effective"] + (n.get("grace_seconds", 0) if n["kind"] == "graceful" else 0)
        approvals = _count_approvals(n, d, st.feed_issuer, all_keys, allow_eddsa, key_status, now) if "quorum" in d else None
        counted = approvals is None or approvals >= d["quorum"]
        st.notices.append({"id": n["id"], "kind": n["kind"], "scope": n["scope"], "effective": n["effective"], "threshold": threshold,
                           "counted": counted, "in_effect": counted and n["effective"] <= now, "approvals": approvals})
    _liveness(st, o, d, profile_raw, all_keys, allow_eddsa, key_status, now)
    _quiescence(st, o, d, profile_raw, all_keys, allow_eddsa, key_status, now)
    st.problem = st.liveness_problem
    return st


def _count_approvals(n, d, feed_issuer, keys, allow_eddsa, key_status, now):
    wanted = notice_digest(n)
    authorities = {a["authority"]: a for a in d["authorities"]}
    got, used = set(), set()
    for jws in n.get("approvals", []):
        peek = vtr._peek_statement(jws)
        label = peek.get("authority") if peek else None
        a = authorities.get(label) if isinstance(label, str) else None
        if a is None or peek["iss"] != a["issuer"]:
            continue
        try:
            kid, c = _open_for(jws, APPROVAL_TYP, a["issuer"], a["keys"], keys, allow_eddsa, key_status, now, "halt approval", check_approval_claims)
        except VTRError:
            continue
        if c["authority"] == label and c["feed"] == feed_issuer and c["notice"] == wanted and kid not in used:
            got.add(label)
            used.add(kid)  # one key is one authority, whatever label the approval carries
    return len(got)


def _liveness(st, o, d, profile_raw, keys, allow_eddsa, key_status, now):
    """A liveness token counts only when it carries the digest of the feed that was presented and the sequence of that feed. Under a
    quorum, tokens count from distinct listed authorities and at least k of them must pass. Without a quorum, one token of the feed
    issuer passes."""
    limit = int(d["liveness"]["max_age"])
    given = o.get("liveness")
    if given is None:
        st.liveness_problem = NO_LIVENESS
        return
    tokens = [given] if isinstance(given, str) else list(given)
    quorum = d.get("quorum")
    authorities = d.get("authorities") or []
    passed, problems, ages, used = set(), [], [], set()
    for jws in tokens:
        peek = vtr._peek_statement(jws)
        label = None
        if quorum is None:
            allowed = peek is not None and peek["iss"] == st.feed_issuer
        else:
            same = [a for a in authorities if peek is not None and a["issuer"] == peek["iss"]]  # authorities that share one issuer all count
            allowed = bool(same)
        if not allowed:
            problems.append("the liveness token is invalid (the issuer is not a halt authority of the profile)")
            continue
        try:
            pins = [k for a in same for k in a["keys"]] if quorum is not None else _pins(profile_raw, d, peek["iss"])
            kid, c = _open_for(jws, LIVENESS_TYP, peek["iss"], pins, keys, allow_eddsa, key_status, now, "liveness token", check_liveness_claims)
        except VTRError as err:
            problems.append(str(err))
            continue
        ages.append(max(0, now - c["iat"]))
        if quorum is not None:
            label = next((a["authority"] for a in same if kid in a["keys"]), None)  # the authority is the one whose key signed
            if label is None:
                problems.append("the liveness token is signed by a key the profile does not accept")
                continue
        if c["feed"] != st.feed_issuer:
            problems.append("the liveness token names another feed")
        elif now >= c["exp"]:
            problems.append(f"the liveness token expired at {c['exp']} (now {now})")
        elif now - c["iat"] > limit:
            problems.append(f"the liveness token is stale (age {now - c['iat']} seconds, limit {limit})")
        elif st.feed_problem is None and c["feed_digest"] != st.feed_digest:
            problems.append("the liveness token names the digest of another feed")
        elif st.feed_problem is None and c["sequence"] != st.sequence:
            problems.append(f"the liveness token names feed sequence {c['sequence']} and the feed is at {st.sequence}")
        elif quorum is not None and kid in used:
            problems.append("the liveness token is signed by a key that already counted")
        else:
            passed.add(label if quorum is not None else st.feed_issuer)
            used.add(kid)
    if ages:
        st.liveness_age = max(ages)
    st.liveness_count = len(passed)
    need = 1 if quorum is None else quorum
    if len(passed) < need:
        st.liveness_problem = (f"the liveness tokens of {len(passed)} authorities pass and the quorum is {quorum}"
                               if passed else problems[0] if problems else NO_LIVENESS)


def _quiescence(st, o, d, profile_raw, keys, allow_eddsa, key_status, now):
    certs = []
    signers = [{"issuer": st.feed_issuer}] + list(d.get("quiescence_signers") or [])
    for jws in o.get("quiescence") or []:
        peek = vtr._peek_statement(jws)
        if peek is None or peek["iss"] not in [s["issuer"] for s in signers]:
            continue
        try:
            _, c = _open_for(jws, QUIESCENCE_TYP, peek["iss"], _pins(profile_raw, d, peek["iss"]), keys, allow_eddsa, key_status, now,
                             "quiescence certificate", check_quiescence_claims)
        except VTRError:
            continue
        certs.append(c)
    expected = {r: list(v) for r, v in (d.get("expected_descendants") or {}).items()}  # the owner profile declares it
    for r, v in (o.get("expected_descendants") or {}).items():  # a verifier option adds to it, and the certificate must cover both
        expected[r] = expected.get(r, []) + [x for x in v if x not in expected.get(r, [])]
    for n in st.notices:
        if not (n["in_effect"] and n["scope"]["type"] == "root_authorization"):
            continue
        st.quiescence_checked = True
        root = n["scope"]["id"]
        item = {"root": root, "halt": n["id"], "verified": False, "reason": "no quiescence certificate covers this notice"}
        if root not in expected:  # a certificate verifies only against a list the relying party supplied, never against nothing
            item["reason"] = "the relying party supplied no expected descendant list for this root authorization"
            st.quiescence.append(item)
            continue
        for c in certs:
            if c["root"] != root or c["halt"] != n["id"]:
                continue
            if c["iat"] < n["effective"]:
                item["reason"] = "the quiescence certificate was issued before the effective time"
            elif any(x["last_action"] > n["threshold"] for x in c["descendants"]):
                item["reason"] = "a descendant acted after the halt threshold"
            elif not set(expected[root]) <= {x["instance"] for x in c["descendants"]}:
                item["reason"] = "the quiescence certificate omits an expected descendant"
            else:
                item.update(verified=True, reason=None)
                break
        st.quiescence.append(item)


# ---------------------------------------------------------------- the check of one receipt

def proven_time(receipt, token, log, jwks, allow_eddsa=False, tsa_certs=None):
    """The earliest time, in Unix seconds, that a source the receipt issuer cannot set shows the receipt existed, or None. Two sources count.
    An RFC 3161 time stamp token over the receipt signature gives the time the authority stamped. A log inclusion proof counts through
    the RFC 3161 anchors of its tree head, which give the time the authority stamped for a head that already contained the receipt.
    A tree head with no RFC 3161 anchor gives no time, because the issuer signs the time of its own heads. The receipt `iat` is the
    issuer's claim and gives no time. The function never raises."""
    times = []
    try:
        signature = vtr.signature_of(receipt)
        if token is not None and tsa_certs:
            times.append(vtr.verify_timestamp(token, signature, tsa_certs))
        if isinstance(log, dict) and tsa_certs and isinstance(log.get("anchors"), list):
            head, head_sig, _ = vtr.open_tree_head(log["tree_head"], jwks, allow_eddsa)
            for a in log["anchors"]:
                if isinstance(a, dict) and a.get("method") == "rfc3161" and isinstance(a.get("token"), str):
                    times.append(vtr.verify_timestamp(a["token"], head_sig, tsa_certs))
    except (VTRError, KeyError, TypeError, ValueError, IndexError, AttributeError):
        pass
    return min(times) if times else None


def refusal(st, claims, proof=None):
    """None when the state lets this receipt through, else the reason to refuse it. The reason is `halted` when a notice that is in
    effect and in scope has a threshold at or before the receipt iat, and the reason the state is unproven otherwise. A receipt whose
    `iat` is before the threshold of such a notice, after that threshold has passed, is let through only when `proof`, a time or a
    function that returns one, shows a time before the threshold. The `iat` is the issuer's claim, so it never shows that on its own."""
    if st.feed_problem:
        return st.feed_problem
    proven = None
    for n in st.in_effect(claims):
        if claims["iat"] >= n["threshold"]:
            return HALTED
        if st.now >= n["threshold"]:
            if proven is None:
                proven = proof() if callable(proof) else proof
                proven = False if proven is None else proven
            if proven is False or proven >= n["threshold"]:
                return HALTED
    return st.liveness_problem


def receipt_claims(receipt):
    """The claims of a receipt in any form a verifier takes, or None for an object that is not a receipt."""
    try:
        if isinstance(receipt, dict) and ("entries" in receipt or ("proof" in receipt and "first" in receipt)):
            return None
        if isinstance(receipt, dict) and "receipt" in receipt:
            receipt = vtr.unwrap_container(receipt)[0]
        return vtr._peek_claims(receipt)
    except VTRError:
        return None


def gate(ok, reason, receipt, jwks, profile, opts, now=None, allow_eddsa=False, tsa_certs=None):
    """(ok, reason) of verify_any after the halt check. A receipt that failed its own checks keeps its reason.
    `tsa_certs` are the DER certificates of the time-stamping authorities the relying party trusts, which prove when a receipt existed."""
    if not ok or not isinstance(profile, dict):
        return ok, reason
    profile = vtr.resolved(profile)
    if "halt" not in profile:
        return ok, reason
    claims = receipt_claims(receipt)
    if claims is None:
        return ok, reason
    now = int(time.time()) if now is None else now
    st = prepare(profile, opts, now, {claims["iss"]: jwks}, allow_eddsa, claims.get("sub"))
    inner, token, log = receipt, None, None
    try:
        if isinstance(receipt, dict) and "receipt" in receipt:
            inner, token, log = vtr.unwrap_container(receipt)
    except VTRError:
        pass
    why = refusal(st, claims, lambda: proven_time(inner, token, log, jwks, allow_eddsa, tsa_certs))
    return (False, why) if why else (ok, reason)


def receipt_report(receipt, jwks, profile, opts, now=None, allow_eddsa=False):
    """The printable state of the feed for one receipt, computed as gate computes it, or None when the profile declares no feed."""
    if not isinstance(profile, dict):
        return None
    claims = receipt_claims(receipt)
    return report(profile, opts, now, {claims["iss"]: jwks} if claims else None, allow_eddsa, claims.get("sub") if claims else None)


def report(profile, opts, now, jwks_by_issuer=None, allow_eddsa=False, subject=None):
    """The printable state of the feed for a profile that declares one, else None."""
    st = prepare(profile, opts, int(time.time()) if now is None else now, jwks_by_issuer, allow_eddsa, subject)
    return None if st is None else st.report()
