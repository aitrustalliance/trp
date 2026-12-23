#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Delegated trust and delegation chains (Section 16.3 of the Trust Requirements Profile specification) in both receipt verifiers.

Trust anchors. A profile that lists required_standing.trust_anchors accepts an issuer through a chain of signed admission
statements that starts at a pinned anchor key. The chain has depth 1 to 3 here, and the cases that must fail are an anchor
key that is not pinned, an issuer outside the subjects, modes or window of a statement, a statement that widens a
constraint of the statement above it, a chain deeper than the maximum depth, a key the statement does not admit, a
signer the statement above does not admit, a missing parent and a flat list that keeps working unchanged.

Delegation chains. A receipt with a `grant_digest` claim names the grant that passes work to its issuer. The chain has depth
1 to 3 here, and the cases that must fail are a widened scope, a scope that names a clause the profile lacks, an expired
grant, a grant not yet valid, a validity window wider than the grant above, an excess depth, a depth limit that grows, a
missing link, a missing grant, a first grantor the profile does not accept, a grantor that is not the delegate above it,
a delegate key that does not match, a grant for another subject or profile, a delegate receipt that does not cover the
scope, a tampered grant, and a delegate receipt with a violation in scope, which makes the set does_not_meet.

Every case runs through verify_set in vtr/tools/vtr.py and verifySet in vtr/tools/vtr_verify.js. Both must return the same
result object byte for byte and the exact reason the case expects. The reasons also appear in vtr/spec.md. The command lines
vtr_verify.py set, vtr_verify.js set and trp verify-set run on one valid chain and one broken chain, and single receipt
verification with vtr.verify and verify in Node.js runs on the anchor cases.

Every key, issuer, subject and receipt here is test data made with keys generated for the run and kept in memory only.

    pip install cryptography && python tests/delegation_check.py
"""
from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402

passed, failed = 0, []
NOW = 1793800000
T0 = NOW - 600  # the iat of the first receipt of each case
SUBJECT = "urn:example:cell:01"
INT = "https://intermediary.example"
D1, D2, D3 = "urn:example:delegate:1", "urn:example:delegate:2", "urn:example:delegate:3"
ANCHOR, MID1, MID2, ISSUER = "https://anchor.example", "https://admitted-1.example", "https://admitted-2.example", "https://issuer.example"
PROFILE = json.loads((ROOT / "examples/manufacturing-safety/trp.json").read_text())
HEALTHY = json.loads((ROOT / "vtr/vectors/evidence/healthy.json").read_text())
MISSING = json.loads((ROOT / "vtr/vectors/evidence/missing.json").read_text())
ESTOP = json.loads((ROOT / "vtr/vectors/evidence/estop.json").read_text())
CLAUSES = sorted(vtr.profile_clauses(PROFILE), key=vtr._utf16)
ALL = CLAUSES
SIGNALS = [c for c in CLAUSES if c.startswith("signal:")]
RULES = [c for c in CLAUSES if c.startswith("rule:")]
OTHER_PROFILE = dict(PROFILE, trp_id="another-profile")


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


class World:
    """The keys of one run. Every issuer has one key, and an issuer can also have a second key for the cases that need one."""

    def __init__(self):
        self.keys = {name: vtr.Key.generate() for name in (INT, D1, D2, D3, ANCHOR, MID1, MID2, ISSUER)}
        self.second = {name: vtr.Key.generate() for name in (ANCHOR, MID1, D1)}

    def kid(self, name, second=False):
        return vtr.thumbprint((self.second if second else self.keys)[name].jwk())

    def key_sets(self):
        out = {name: {"keys": [k.jwk()]} for name, k in self.keys.items()}
        for name, k in self.second.items():
            out[name]["keys"].append(k.jwk())
        return out


W = World()


def profile_with(**required):
    p = copy.deepcopy(PROFILE)
    p.setdefault("required_standing", {}).update(required)
    return p


def delegation_profile():
    return profile_with(accepted_sources=[{"issuer": INT, "keys": [W.kid(INT)]}],
                        required_parties=[{"party": "intermediary", "issuers": [INT], "class": "urn:trp:class:intermediary"}])


def grant(profile, grantor, delegate, scope, depth, parent=None, iat=T0 - 3000, exp=T0 + 3000, delegate_key=None, sub=SUBJECT,
          ref=None, key=None):
    claims = {"iss": grantor, "iat": iat, "exp": exp, "sub": sub, "delegate": delegate, "trp_ref": ref or vtr.trp_ref(profile),
              "clauses": sorted(scope, key=vtr._utf16), "depth_limit": depth}
    if parent is not None:
        claims["parent"] = parent
    if delegate_key is not None:
        claims["delegate_key"] = delegate_key
    jws = vtr.sign_grant(claims, key or W.keys[grantor])
    return jws, vtr.statement_digest(jws)


def receipt(profile, issuer, evidence=HEALTHY, delegation=None, iat=T0, sub=SUBJECT, prev=None, key=None):
    extra = {}
    if delegation is not None:
        extra["grant_digest"] = delegation
    if prev is not None:
        extra["prev"] = prev
    return vtr.sign(vtr.claims_for(profile, evidence, iss=issuer, sub=sub, iat=iat, **extra), key or W.keys[issuer])


def own_receipt(profile):
    return receipt(profile, INT)


def case(name, profile, receipts, want_result, reason=None, grants=(), admissions=(), index=1, extra=None, status="refused"):
    return {"name": name, "profile": profile, "receipts": list(receipts), "grants": list(grants), "admissions": list(admissions),
            "want": want_result, "reason": reason, "index": index, "status": status, "policy": extra or {}}


def chain_cases():
    """Receipt sets with delegation chains."""
    out = []
    p = delegation_profile()
    mine = own_receipt(p)
    ref = vtr.trp_ref(p)

    # Valid chains of depth 1 to 3.
    g1, d1 = grant(p, INT, D1, ALL, 2, delegate_key=W.kid(D1))
    out.append(case("depth 1 chain meets", p, [mine, receipt(p, D1, delegation=d1)], "meets", grants=[g1], status="accepted"))
    g2, d2 = grant(p, D1, D2, SIGNALS + RULES[:2], 1, parent=d1)
    out.append(case("depth 2 chain meets", p, [mine, receipt(p, D2, delegation=d2)], "meets", grants=[g1, g2], status="accepted"))
    g3, d3 = grant(p, D2, D3, SIGNALS, 0, parent=d2)
    out.append(case("depth 3 chain meets", p, [mine, receipt(p, D3, delegation=d3)], "meets", grants=[g1, g2, g3], status="accepted"))
    out.append(case("a chain with every grant out of order still meets", p, [mine, receipt(p, D3, delegation=d3)], "meets",
                    grants=[g3, g1, g2], status="accepted"))
    ga, da = grant(p, INT, D1, SIGNALS, 1)
    gb, db = grant(p, D1, D2, SIGNALS, 0, parent=da)
    out.append(case("a grant that keeps the scope of the grant above meets", p, [mine, receipt(p, D2, delegation=db)], "meets",
                    grants=[ga, gb], status="accepted"))

    # The first grantor.
    gx, dx = grant(p, D1, D2, SIGNALS, 0)
    out.append(case("first grantor is not accepted", p, [mine, receipt(p, D2, delegation=dx)], "incomplete",
                    "the first grantor of the delegation is not an issuer this profile accepts", grants=[gx]))
    p_party = profile_with(required_parties=[{"party": "intermediary", "issuers": [INT], "class": "urn:trp:class:intermediary"}])
    gp, dp = grant(p_party, INT, D1, ALL, 0)
    out.append(case("with no accepted sources a required party can start a chain", p_party, [own_receipt(p_party), receipt(p_party, D1, delegation=dp)],
                    "meets", grants=[gp], status="accepted"))
    p_none = profile_with()
    gn, dn = grant(p_none, INT, D1, ALL, 0)
    out.append(case("with neither accepted sources nor parties no chain has a start", p_none, [receipt(p_none, INT), receipt(p_none, D1, delegation=dn)],
                    "incomplete", "the first grantor of the delegation is not an issuer this profile accepts", grants=[gn]))

    # Scope.
    gw, dw = grant(p, D1, D2, SIGNALS[:2], 0, parent=d1)
    gw2, dw2 = grant(p, D1, D2, SIGNALS[:1] + ["signal:not_in_the_parent"], 0, parent=d1)
    out.append(case("widened scope fails", p, [mine, receipt(p, D2, delegation=dw2)], "incomplete",
                    "a delegation grant widens the scope of the grant above it", grants=[g1, gw2]))
    gf, df = grant(p, INT, D1, ALL + ["rule:not_in_the_profile"], 0)
    out.append(case("first grant names a clause the profile lacks", p, [mine, receipt(p, D1, delegation=df)], "incomplete",
                    "the first delegation grant names a clause the profile does not have", grants=[gf]))
    out.append(case("a narrowed scope within the parent meets", p, [mine, receipt(p, D2, delegation=dw)], "meets",
                    grants=[g1, gw], status="accepted"))

    # Validity.
    ge, de = grant(p, INT, D1, ALL, 0, iat=T0 - 5000, exp=T0 - 1)
    out.append(case("expired grant fails", p, [mine, receipt(p, D1, delegation=de)], "incomplete",
                    f"a delegation grant had expired at iat (exp {T0 - 1}, iat {T0})", grants=[ge]))
    gl, dl = grant(p, INT, D1, ALL, 0, iat=T0 + 1, exp=T0 + 5000)
    out.append(case("grant not yet valid fails", p, [mine, receipt(p, D1, delegation=dl)], "incomplete",
                    f"a delegation grant was not yet valid at iat (grant iat {T0 + 1}, iat {T0})", grants=[gl]))
    gv, dv = grant(p, D1, D2, SIGNALS, 0, parent=d1, exp=T0 + 4000)
    out.append(case("grant that outlasts the grant above fails", p, [mine, receipt(p, D2, delegation=dv)], "incomplete",
                    "the validity of a delegation grant extends beyond the grant above it", grants=[g1, gv]))
    gv2, dv2 = grant(p, D1, D2, SIGNALS, 0, parent=d1, iat=T0 - 4000)
    out.append(case("grant that starts before the grant above fails", p, [mine, receipt(p, D2, delegation=dv2)], "incomplete",
                    "the validity of a delegation grant extends beyond the grant above it", grants=[g1, gv2]))
    gie, die = grant(p, D1, D2, SIGNALS, 0, parent=d1, iat=T0 - 100, exp=T0 - 1)
    out.append(case("an expired inner grant fails even when the outer grant is valid", p, [mine, receipt(p, D2, delegation=die)], "incomplete",
                    f"a delegation grant had expired at iat (exp {T0 - 1}, iat {T0})", grants=[g1, gie]))

    # Depth.
    gz1, dz1 = grant(p, INT, D1, ALL, 0)
    gz2, dz2 = grant(p, D1, D2, SIGNALS, 0, parent=dz1)
    out.append(case("excess depth fails", p, [mine, receipt(p, D2, delegation=dz2)], "incomplete",
                    "the delegation chain is deeper than the depth limit of the grant above it", grants=[gz1, gz2]))
    gy1, dy1 = grant(p, INT, D1, ALL, 1)
    gy2, dy2 = grant(p, D1, D2, SIGNALS, 1, parent=dy1)
    out.append(case("a depth limit that does not shrink fails", p, [mine, receipt(p, D2, delegation=dy2)], "incomplete",
                    "a delegation grant widens the depth limit of the grant above it", grants=[gy1, gy2]))
    gu1, du1 = grant(p, INT, D1, ALL, 1)
    gu2, du2 = grant(p, D1, D2, SIGNALS, 1, parent=du1)
    gu3, du3 = grant(p, D2, D3, SIGNALS, 0, parent=du2)
    out.append(case("a third grant under a depth limit of 1 fails at the second link", p, [mine, receipt(p, D3, delegation=du3)], "incomplete",
                    "a delegation grant widens the depth limit of the grant above it", grants=[gu1, gu2, gu3]))

    # Links.
    out.append(case("missing parent grant fails", p, [mine, receipt(p, D2, delegation=d2)], "incomplete",
                    "the delegation grant names a parent that was not supplied", grants=[g2]))
    out.append(case("missing grant fails", p, [mine, receipt(p, D1, delegation=d1)], "incomplete",
                    "the receipt names a delegation grant that was not supplied", grants=[]))
    gq, dq = grant(p, D3, D2, SIGNALS, 0, parent=d1)
    out.append(case("a grantor that is not the delegate above fails", p, [mine, receipt(p, D2, delegation=dq)], "incomplete",
                    "a grantor is not the delegate of the grant above it", grants=[g1, gq]))
    gk1, dk1 = grant(p, INT, D1, ALL, 1, delegate_key=W.kid(D1, second=True))
    gk2, dk2 = grant(p, D1, D2, SIGNALS, 0, parent=dk1)
    out.append(case("a grantor key that is not the key named above fails", p, [mine, receipt(p, D2, delegation=dk2)], "incomplete",
                    "a grantor key is not the key the grant above it names", grants=[gk1, gk2]))
    out.append(case("a delegate key that does not match fails", p, [mine, receipt(p, D1, delegation=dk1)], "incomplete",
                    "the delegation grant names another key for the delegate", grants=[gk1]))
    out.append(case("a receipt from another delegate fails", p, [mine, receipt(p, D2, delegation=d1)], "incomplete",
                    "the delegation grant names another delegate", grants=[g1]))
    gs, ds = grant(p, INT, D1, ALL, 0, sub="urn:example:cell:02")
    out.append(case("a grant for another subject fails", p, [mine, receipt(p, D1, delegation=ds)], "incomplete",
                    "a delegation grant is for another subject", grants=[gs]))
    gr, dr = grant(p, INT, D1, ALL, 0, ref=vtr.trp_ref(OTHER_PROFILE))
    out.append(case("a grant for another profile fails", p, [mine, receipt(p, D1, delegation=dr)], "incomplete",
                    "a delegation grant names another profile", grants=[gr]))
    tampered = g1[:-4] + ("AAAA" if not g1.endswith("AAAA") else "BBBB")
    out.append(case("a tampered grant fails", p, [mine, receipt(p, D1, delegation=d1)], "incomplete",
                    None, grants=[tampered]))
    out.append(case("an unreadable receipt beside a chain is refused", p, [mine, "x"], "incomplete",
                    "the receipt cannot be read", grants=[]))

    # Coverage and standing.
    gc, dc = grant(p, INT, D1, ["signal:vibration_rms_g"], 0)
    out.append(case("a delegate receipt that does not cover the scope fails", p, [mine, receipt(p, D1, evidence=MISSING, delegation=dc)], "incomplete",
                    "the receipt does not cover the delegated scope, signal:vibration_rms_g has no outcome", grants=[gc]))
    gh, dh = grant(p, INT, D1, ["rule:estop_active"], 0)
    out.append(case("a violation in scope makes the set does_not_meet", p, [mine, receipt(p, D1, evidence=ESTOP, delegation=dh)],
                    "does_not_meet", grants=[gh], status="accepted"))
    gh2, dh2 = grant(p, INT, D1, ["signal:vibration_rms_g"], 0)
    out.append(case("a violation outside the scope does not change the result", p, [mine, receipt(p, D1, evidence=ESTOP, delegation=dh2)],
                    "meets", grants=[gh2], status="accepted"))

    # The delegate's own chain.
    r1 = receipt(p, D1, delegation=d1, iat=T0 - 20)
    r2 = receipt(p, D1, delegation=d1, iat=T0 - 10, evidence=HEALTHY, prev=None)
    out.append(case("two delegate receipts that do not chain leave the set incomplete", p, [mine, r1, r2], "incomplete",
                    grants=[g1], status="accepted"))
    c1 = vtr.claims_for(p, HEALTHY, iss=D1, sub=SUBJECT, iat=T0 - 20, grant_digest=d1)
    c2 = vtr.claims_for(p, HEALTHY, iss=D1, sub=SUBJECT, iat=T0 - 10, grant_digest=d1, prev=vtr.digest(c1))
    out.append(case("two delegate receipts that chain meet", p, [mine, vtr.sign(c1, W.keys[D1]), vtr.sign(c2, W.keys[D1])], "meets",
                    grants=[g1], status="accepted"))

    # A delegate that signs under a key the relying party does not keep is refused as before.
    out.append(case("a delegate with no key set is refused", p, [mine, receipt(p, D1, delegation=d1)], "incomplete",
                    "no key set is known for this issuer", grants=[g1], extra={"keys_without": D1}))
    out.append(case("a grantor with no key set is refused", p, [mine, receipt(p, D2, delegation=d2)], "incomplete",
                    "no key set is known for the grantor of a delegation grant", grants=[g1, g2], extra={"keys_without": D1}))
    return out


def anchor_statement(grantor, admits, parent=None, constraints=None, key=None, iat=T0 - 1000):
    claims = {"iss": grantor, "iat": iat, "admits": admits}
    if parent is not None:
        claims["parent"] = parent
    if constraints is not None:
        claims["limits"] = constraints
    jws = vtr.sign_admission(claims, key or W.keys[grantor])
    return jws, vtr.statement_digest(jws)


def anchor_profile(**extra):
    return profile_with(trust_anchors=[{"issuer": ANCHOR, "key": W.kid(ANCHOR)}], **extra)


def anchor_cases():
    """Receipt sets whose issuer is admitted through trust anchor chains."""
    out = []
    p = anchor_profile()

    def one(name, statements, want, reason=None, issuer=ISSUER, profile=p, receipt_kw=None, status=None, extra=None):
        r = receipt(profile, issuer, **(receipt_kw or {}))
        out.append(case(name, profile, [r], want, reason, admissions=statements, index=0, status=status or ("refused" if reason else "accepted"), extra=extra))

    k = W.kid(ISSUER)
    s1, h1 = anchor_statement(ANCHOR, [{"issuer": ISSUER}])
    one("depth 1 admission meets", [s1], "meets")
    s1k, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER, "keys": [k]}])
    one("depth 1 admission with the key listed meets", [s1k], "meets")
    sm, hm = anchor_statement(ANCHOR, [{"issuer": MID1}], constraints={"max_depth": 1})
    s2, h2 = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hm)
    one("depth 2 admission meets", [sm, s2], "meets")
    sn, hn = anchor_statement(ANCHOR, [{"issuer": MID1}], constraints={"max_depth": 2})
    sn2, hn2 = anchor_statement(MID1, [{"issuer": MID2}], parent=hn, constraints={"max_depth": 1})
    sn3, _ = anchor_statement(MID2, [{"issuer": ISSUER}], parent=hn2)
    one("depth 3 admission meets", [sn3, sn, sn2], "meets")

    sbad, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}], key=W.second[ANCHOR], iat=T0 - 999)
    one("anchor key not pinned fails", [sbad], "incomplete", "the admission statement is not signed by a pinned trust anchor key")
    sother, _ = anchor_statement(MID1, [{"issuer": ISSUER}])
    one("a statement from an issuer that is not an anchor fails", [sother], "incomplete", "the admission statement is not signed by a pinned trust anchor key")
    one("no statement falls back to the flat list reason", [], "incomplete", "the issuer is not an accepted source for this profile")
    sunrelated, _ = anchor_statement(ANCHOR, [{"issuer": MID2}])
    one("a statement for another issuer falls back to the flat list reason", [sunrelated], "incomplete",
        "the issuer is not an accepted source for this profile")

    sk, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER, "keys": [W.kid(MID1)]}])
    one("a key the statement does not admit fails", [sk], "incomplete", "the signing key is not admitted for this issuer")

    # Constraints on the issuer.
    sc, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}], constraints={"subjects": ["urn:example:cell:*"]})
    one("a subject inside a prefix pattern meets", [sc], "meets")
    sc2, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}], constraints={"subjects": ["urn:example:cell:01"]})
    one("a subject equal to an exact pattern meets", [sc2], "meets")
    sc3, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}], constraints={"subjects": ["urn:example:plant:*", "urn:example:line:3"]})
    one("a subject outside the patterns fails", [sc3], "incomplete", "the receipt subject is outside the admission constraints")
    sc4, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}], constraints={"modes": ["shadow", "observed"]})
    one("a mode outside the statement fails", [sc4], "incomplete", "the receipt mode is outside the admission constraints")
    sc5, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}], constraints={"not_before": T0 + 5})
    one("a receipt before the window fails", [sc5], "incomplete", f"the receipt iat {T0} is before the admission window opens at {T0 + 5}")
    sc6, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}], constraints={"not_after": T0 - 5})
    one("a receipt after the window fails", [sc6], "incomplete", f"the receipt iat {T0} is after the admission window closes at {T0 - 5}")
    sc7, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}], constraints={"not_before": T0, "not_after": T0, "modes": ["enforced"],
                                                                         "subjects": [SUBJECT], "max_depth": 0})
    one("a receipt on the edge of every constraint meets", [sc7], "meets")

    # Chains.
    swide, hw = anchor_statement(ANCHOR, [{"issuer": MID1}], constraints={"max_depth": 1, "subjects": ["urn:example:cell:*"]})
    sw2, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hw, constraints={"subjects": ["urn:example:*"]})
    one("a statement that widens the subjects above it fails", [swide, sw2], "incomplete",
        "an admission statement widens a constraint of the statement above it")
    sw3, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hw)
    one("a statement that drops the subjects above it fails", [swide, sw3], "incomplete",
        "an admission statement widens a constraint of the statement above it")
    sw4, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hw, constraints={"subjects": ["urn:example:cell:0*"]})
    one("a statement that narrows the subjects above it meets", [swide, sw4], "meets")
    sx, hx = anchor_statement(ANCHOR, [{"issuer": MID1}], constraints={"modes": ["enforced", "shadow"], "not_after": T0 + 100, "max_depth": 1})
    sx2, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hx, constraints={"modes": ["enforced", "test"], "not_after": T0 + 100})
    one("a statement that adds a mode fails", [sx, sx2], "incomplete", "an admission statement widens a constraint of the statement above it")
    sx3, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hx, constraints={"modes": ["enforced"], "not_after": T0 + 200})
    one("a statement that extends the window fails", [sx, sx3], "incomplete", "an admission statement widens a constraint of the statement above it")
    sx4, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hx, constraints={"modes": ["enforced"]})
    one("a statement that drops the window fails", [sx, sx4], "incomplete", "an admission statement widens a constraint of the statement above it")
    sd, hd = anchor_statement(ANCHOR, [{"issuer": MID1}])
    sd2, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hd)
    one("an admission chain under a maximum depth of 0 fails", [sd, sd2], "incomplete",
        "the admission chain is deeper than the maximum depth of the statement above it")
    sg, hg = anchor_statement(ANCHOR, [{"issuer": MID1}], constraints={"max_depth": 1})
    sg2, hg2 = anchor_statement(MID1, [{"issuer": MID2}], parent=hg, constraints={"max_depth": 1})
    sg3, _ = anchor_statement(MID2, [{"issuer": ISSUER}], parent=hg2)
    one("a maximum depth that does not shrink fails", [sg, sg2, sg3], "incomplete", "an admission statement widens a constraint of the statement above it")
    sh, hh = anchor_statement(ANCHOR, [{"issuer": MID1}], constraints={"max_depth": 1})
    sh2, hh2 = anchor_statement(MID1, [{"issuer": MID2}], parent=hh)
    sh3, _ = anchor_statement(MID2, [{"issuer": ISSUER}], parent=hh2)
    one("three statements under a maximum depth of 1 fail at the second link", [sh, sh2, sh3], "incomplete",
        "the admission chain is deeper than the maximum depth of the statement above it")
    so, ho = anchor_statement(ANCHOR, [{"issuer": MID1, "keys": [W.kid(MID1, second=True)]}], constraints={"max_depth": 1})
    so2, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=ho)
    one("a signer whose key the statement above does not admit fails", [so, so2], "incomplete",
        "the signing key of an admission statement is not admitted by the statement above it")
    sp, hp = anchor_statement(ANCHOR, [{"issuer": MID2}], constraints={"max_depth": 1})
    sp2, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hp)
    one("a signer the statement above does not admit fails", [sp, sp2], "incomplete",
        "the issuer of an admission statement is not admitted by the statement above it")
    sq, hq = anchor_statement(ANCHOR, [{"issuer": MID1}], constraints={"max_depth": 1})
    sq2, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hq)
    one("missing parent statement fails", [sq2], "incomplete", "the admission statement names a parent that was not supplied")
    tampered = s1[:-4] + ("AAAA" if not s1.endswith("AAAA") else "BBBB")
    one("a tampered statement fails", [tampered], "incomplete", None, status="refused")
    # A second candidate that is valid when the first, by digest, is not.
    one("a valid candidate wins over an invalid one", [s1, sbad, sc3], "meets")

    # Flat lists.
    flat = profile_with(accepted_sources=[{"issuer": ISSUER}])
    out.append(case("a flat list alone is unchanged", flat, [receipt(flat, ISSUER)], "meets", index=0, status="accepted"))
    both = profile_with(accepted_sources=[{"issuer": ISSUER}], trust_anchors=[{"issuer": ANCHOR, "key": W.kid(ANCHOR)}])
    out.append(case("a listed issuer passes with anchors present and no statements", both, [receipt(both, ISSUER)], "meets", index=0, status="accepted"))
    out.append(case("an unlisted issuer is admitted by a statement beside a flat list", both, [receipt(both, MID2)], "meets",
                    admissions=[anchor_statement(ANCHOR, [{"issuer": MID2}])[0]], index=0, status="accepted"))
    both_keys = profile_with(accepted_sources=[{"issuer": ISSUER, "keys": [W.kid(MID1)]}], trust_anchors=[{"issuer": ANCHOR, "key": W.kid(ANCHOR)}])
    out.append(case("a flat list key mismatch falls to the statements and then to the flat reason", both_keys, [receipt(both_keys, ISSUER)], "incomplete",
                    "the signing key is not an accepted key for this issuer", index=0, status="refused"))

    # A delegate admitted by a chain also works as the first grantor of a delegation chain.
    pd = profile_with(trust_anchors=[{"issuer": ANCHOR, "key": W.kid(ANCHOR)}],
                      required_parties=[{"party": "intermediary", "issuers": [MID1], "class": "urn:trp:class:intermediary"}])
    sa, _ = anchor_statement(ANCHOR, [{"issuer": MID1}])
    gd, dd = grant(pd, MID1, D1, ALL, 0)
    out.append(case("an admitted intermediary starts a delegation chain", pd, [receipt(pd, MID1), receipt(pd, D1, delegation=dd)], "meets",
                    grants=[gd], admissions=[sa], status="accepted"))
    out.append(case("an intermediary no statement admits cannot start a delegation chain", pd, [receipt(pd, MID1), receipt(pd, D1, delegation=dd)], "incomplete",
                    "the first grantor of the delegation is not an issuer this profile accepts", grants=[gd], admissions=[]))
    return out


NODE_RUN = r"""
const fs = require("fs"); const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const out = cases.map((c) => {
  try {
    return v.canonical(v.verifySet(c.receipts, c.keys, c.profile, c.subject, { now: c.now, admissions: c.admissions, grants: c.grants,
      requiredParties: c.required_parties, keyStatus: c.key_status }));
  } catch (err) { return "error: " + err.message; }
});
console.log(JSON.stringify(out));
"""

NODE_SINGLE = r"""
const fs = require("fs"); const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map((c) => {
  const [ok, reason] = v.verify(c.receipt, c.jwks, { profile: c.profile, admissions: c.admissions, grants: c.grants, issuerKeys: c.keys,
    requiredParties: c.required_parties, now: c.now });
  return [ok, reason];
})));
"""


def node(script, payload):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "cases.json"
        f.write_text(json.dumps(payload))
        run = subprocess.run(["node", "-e", script, str(ROOT), str(f)], capture_output=True, text=True)
    return run


def case_keys(c, keys):
    k = {iss: ks for iss, ks in keys.items() if iss != c["policy"].get("keys_without")}
    k.update(c["policy"].get("keys", {}))
    return k


def run_python(c, keys):
    return vtr.verify_set(c["receipts"], case_keys(c, keys), c["profile"], SUBJECT, now=NOW, admissions=c["admissions"], grants=c["grants"],
                          key_status=c["policy"].get("key_status"))


def check_cases(cases):
    keys = W.key_sets()
    payload = [{"receipts": c["receipts"], "keys": case_keys(c, keys), "key_status": c["policy"].get("key_status"),
                "profile": c["profile"], "subject": SUBJECT, "now": NOW, "admissions": c["admissions"], "grants": c["grants"]} for c in cases]
    run = node(NODE_RUN, payload)
    check("the Node.js runner ran", run.returncode == 0, run.stderr)
    js = json.loads(run.stdout) if run.returncode == 0 else [None] * len(cases)
    for c, js_out in zip(cases, js):
        py = run_python(c, keys)
        name = c["name"]
        check(f"{name}: both verifiers return the same result object", vtr.canonical(py) == js_out, (vtr.canonical(py), js_out))
        check(f"{name}: the result is {c['want']}", py["result"] == c["want"], py["result"])
        entry = py["receipts"][c["index"]]
        if c["reason"] is not None:
            check(f"{name}: the receipt is {c['status']} with the exact reason", entry["status"] == c["status"] and entry["reason"] == c["reason"], entry)
        elif c["status"] == "refused":
            check(f"{name}: the receipt is refused", entry["status"] == "refused" and bool(entry["reason"]), entry)
        else:
            check(f"{name}: the receipt is accepted", entry["status"] == "accepted", entry)
        if c["want"] == "meets":
            check(f"{name}: a set that meets is complete, consistent and fresh", py["complete"] and py["consistent"] and py["fresh"])


def check_flat_list_unchanged():
    """A profile without trust_anchors and a set without delegation give the same object as before the feature, with no new member."""
    p = profile_with(accepted_sources=[{"issuer": ISSUER}], required_parties=[{"party": "one", "issuers": [ISSUER]}])
    out = vtr.verify_set([receipt(p, ISSUER)], W.key_sets(), p, SUBJECT, now=NOW)
    check("a set without delegation adds no member to the result", set(out["receipts"][0]) == {"index", "iss", "digest", "status", "reason"}
          and set(out["parties"][0]) == {"party", "class", "issuers", "source", "status", "receipts"}, out)
    check("a set without delegation meets", out["result"] == "meets")


def check_single_receipts():
    p = anchor_profile()
    s1, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}])
    r = receipt(p, ISSUER)
    keys = W.key_sets()
    cases = [("an admitted issuer verifies alone", r, [s1], (True, "valid")),
             ("no statement refuses the receipt alone", r, [], (False, "the issuer is not an accepted source for this profile")),
             ("a statement under an unpinned key refuses the receipt alone", r, [anchor_statement(ANCHOR, [{"issuer": ISSUER}], key=W.second[ANCHOR])[0]],
              (False, "the admission statement is not signed by a pinned trust anchor key"))]
    payload = [{"receipt": rec, "jwks": keys[ISSUER], "profile": p, "admissions": adm, "grants": [], "keys": keys, "now": NOW} for _, rec, adm, _ in cases]
    run = node(NODE_SINGLE, payload)
    check("the Node.js single receipt runner ran", run.returncode == 0, run.stderr)
    js = json.loads(run.stdout) if run.returncode == 0 else [None] * len(cases)
    for (name, rec, adm, want), js_out in zip(cases, js):
        py = vtr.verify(rec, keys[ISSUER], profile=p, admissions=adm, issuer_keys=keys)
        check(f"{name}: Python", py == want, py)
        check(f"{name}: Node.js", js_out is not None and tuple(js_out) == want, js_out)
    pd = delegation_profile()
    g, d = grant(pd, INT, D1, ALL, 0)
    rd = receipt(pd, D1, delegation=d)
    py = vtr.verify(rd, keys[D1], profile=pd, grants=[g], issuer_keys=keys)
    check("a delegate receipt verifies alone with its grant", py == (True, "valid"), py)
    py = vtr.verify(rd, keys[D1], profile=pd, grants=[], issuer_keys=keys)
    check("a delegate receipt with no grant fails alone", py == (False, "the receipt names a delegation grant that was not supplied"), py)
    run = node(NODE_SINGLE, [{"receipt": rd, "jwks": keys[D1], "profile": pd, "admissions": [], "grants": [g], "keys": keys, "now": NOW},
                             {"receipt": rd, "jwks": keys[D1], "profile": pd, "admissions": [], "grants": [], "keys": keys, "now": NOW}])
    js = json.loads(run.stdout) if run.returncode == 0 else [None, None]
    check("Node.js verifies a delegate receipt with its grant", js[0] == [True, "valid"], js)
    check("Node.js refuses a delegate receipt with no grant", js[1] == [False, "the receipt names a delegation grant that was not supplied"], js)


def check_command_lines():
    p = delegation_profile()
    g1, d1 = grant(p, INT, D1, ALL, 1)
    g2, d2 = grant(p, D1, D2, SIGNALS, 0, parent=d1)
    keys = W.key_sets()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "p.json").write_text(json.dumps(p))
        (tmp / "keys.json").write_text(json.dumps(keys))
        (tmp / "grants.json").write_text(json.dumps([g1, g2]))
        (tmp / "one.json").write_text(json.dumps([g1]))
        (tmp / "r1").write_text(own_receipt(p))
        (tmp / "r2").write_text(receipt(p, D2, delegation=d2))
        base = ["--profile", str(tmp / "p.json"), "--keys", str(tmp / "keys.json"), "--subject", SUBJECT, "--now", str(NOW)]
        tools = [("vtr_verify.py", [sys.executable, str(ROOT / "vtr/tools/vtr_verify.py"), "set"]),
                 ("vtr_verify.js", ["node", str(ROOT / "vtr/tools/vtr_verify.js"), "set"])]
        outs = {}
        for label, cmd in tools:
            ok = subprocess.run(cmd + base + ["--grants", str(tmp / "grants.json"), str(tmp / "r1"), str(tmp / "r2")], capture_output=True, text=True)
            bad = subprocess.run(cmd + base + ["--grants", str(tmp / "one.json"), str(tmp / "r1"), str(tmp / "r2")], capture_output=True, text=True)
            none = subprocess.run(cmd + base + [str(tmp / "r1"), str(tmp / "r2")], capture_output=True, text=True)
            check(f"{label} set meets with the chain", ok.returncode == 0 and json.loads(ok.stdout)["result"] == "meets", ok.stdout + ok.stderr)
            check(f"{label} set fails with the missing link", bad.returncode == 1 and "that was not supplied" in bad.stdout, bad.stdout)
            check(f"{label} set fails with no grants", none.returncode == 1 and "was not supplied" in none.stdout, none.stdout)
            outs[label] = (ok.stdout, bad.stdout, none.stdout)
        check("both command lines print the same bytes", outs["vtr_verify.py"] == outs["vtr_verify.js"])
        cli = [sys.executable, str(ROOT / "tools/trp_cli.py"), "verify-set", str(tmp / "p.json"), str(tmp / "r1"), str(tmp / "r2"), "--keys",
               str(tmp / "keys.json"), "--subject", SUBJECT, "--now", str(NOW), "--json"]
        good = subprocess.run(cli + ["--grants", str(tmp / "grants.json")], capture_output=True, text=True)
        broken = subprocess.run(cli + ["--grants", str(tmp / "one.json")], capture_output=True, text=True)
        check("trp verify-set meets with the chain", good.returncode == 0 and json.loads(good.stdout)["result"] == "meets", good.stdout + good.stderr)
        check("trp verify-set fails with the missing link", broken.returncode == 1, broken.stdout + broken.stderr)
        text = subprocess.run([c for c in cli if c != "--json"] + ["--grants", str(tmp / "grants.json")], capture_output=True, text=True)
        check("trp verify-set names the delegation in its report", "delegated by" in text.stdout and "delegate receipt" in text.stdout, text.stdout)


def check_schemas():
    """Every statement and grant the cases sign satisfies its JSON Schema, and a payload that breaks the schema does not."""
    try:
        import jsonschema
    except ImportError:
        print("jsonschema is not installed, so the schema checks are skipped")
        return
    schemas = {t: json.loads((ROOT / f"vtr/schema/vtr-{t}.schema.json").read_text()) for t in ("admission", "delegation")}
    seen = {"admission": 0, "delegation": 0}
    for c in chain_cases() + anchor_cases():
        for kind, items in (("admission", c["admissions"]), ("delegation", c["grants"])):
            for jws in items:
                payload = vtr._peek_statement(jws)
                if payload is None:
                    continue
                errors = list(jsonschema.Draft202012Validator(schemas[kind]).iter_errors(payload))
                seen[kind] += 1
                if errors:
                    check(f"{c['name']}: a signed {kind} satisfies its schema", False, errors[0].message)
    check("the signed statements of the cases satisfy vtr-admission.schema.json", seen["admission"] > 30, seen)
    check("the signed grants of the cases satisfy vtr-delegation.schema.json", seen["delegation"] > 20, seen)
    broken = [("admission", {"vtr_version": "0.6", "iss": ANCHOR, "iat": 1, "admits": [{"issuer": "urn:example:no-keys"}]}),
              ("admission", {"vtr_version": "0.6", "iss": ANCHOR, "iat": 1, "admits": [{"issuer": ISSUER}], "limits": {"max_depth": 9}}),
              ("admission", {"vtr_version": "0.6", "iss": ANCHOR, "iat": 1, "admits": [{"issuer": ISSUER}], "limits": {"subjects": ["a*b"]}}),
              ("delegation", {"vtr_version": "0.6", "iss": INT, "iat": 1, "exp": 2, "sub": "s", "delegate": D1, "clauses": ["signal:a"], "depth_limit": 0}),
              ("delegation", {"vtr_version": "0.6", "iss": INT, "iat": 1, "exp": 2, "sub": "s", "delegate": D1, "clauses": [], "depth_limit": 0,
                              "trp_ref": vtr.trp_ref(PROFILE)})]
    for kind, payload in broken:
        check(f"a broken {kind} payload fails its schema", bool(list(jsonschema.Draft202012Validator(schemas[kind]).iter_errors(payload))), payload)
    claims = vtr.claims_for(PROFILE, HEALTHY, iss=D1, sub=SUBJECT, iat=T0, grant_digest="A" * 43)
    check("a receipt with a delegation digest satisfies vtr.schema.json",
          not list(jsonschema.Draft202012Validator(json.loads((ROOT / "vtr/schema/vtr.schema.json").read_text())).iter_errors(claims)))


def check_malformed_inputs():
    p = delegation_profile()
    keys = W.key_sets()
    for label, kw in (("grants that are not an array", {"grants": "x"}), ("admissions that are not an array", {"admissions": {"a": 1}}),
                      ("grants with a number in them", {"grants": [1]})):
        try:
            vtr.verify_set([], keys, p, SUBJECT, now=NOW, **kw)
            py = "accepted"
        except vtr.VTRError as err:
            py = str(err)
        want = ("admissions" if "admissions" in kw else "grants") + " must be an array of compact JWS"
        check(f"{label} are refused", py == want, py)
        out = subprocess.run(["node", "-e", NODE_BAD, str(ROOT), json.dumps(p), json.dumps(kw)], capture_output=True, text=True)
        check(f"{label} are refused with the same message in Node.js", out.stdout.strip() == want, out.stdout + out.stderr)
    try:
        vtr.sign_grant({"iss": INT, "iat": 5, "exp": 4, "sub": SUBJECT, "delegate": D1, "trp_ref": vtr.trp_ref(PROFILE), "clauses": ["signal:a"],
                        "depth_limit": 0}, W.keys[INT])
        refused = False
    except vtr.VTRError:
        refused = True
    check("a grant that ends before it starts is not signed", refused)
    try:
        vtr.sign_admission({"iss": ANCHOR, "iat": 5, "admits": [{"issuer": "urn:example:no-keys"}]}, W.keys[ANCHOR])
        refused = False
    except vtr.VTRError:
        refused = True
    check("an admitted issuer that is not an https URI must list its keys", refused)
    try:
        vtr.claims_for(PROFILE, HEALTHY, iss=D1, sub=SUBJECT, iat=T0, grant_digest="short")
        refused = False
    except vtr.VTRError:
        refused = True
    check("a grant_digest claim must be a digest", refused)


NODE_BAD = r"""
const path = require("path"); const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const kw = JSON.parse(process.argv[3]);
try { v.verifySet([], {}, JSON.parse(process.argv[2]), "s", { now: 1793800000, ...kw }); console.log("accepted"); } catch (err) { console.log(err.message); }
"""


def check_documents(cases):
    spec = (ROOT / "vtr/spec.md").read_text(encoding="utf-8")
    missing = set()
    for c in cases:
        reason = c["reason"]
        if not reason:
            continue
        template = reason
        template = re.sub(r"(?:signal|rule):[A-Za-z0-9_]+", "{n}", re.sub(r"\d{10}", "{n}", template))
        if "{n}" in template:
            # A reason that carries numbers appears in the table with named placeholders, so compare the text between them.
            pieces = [x for x in template.split("{n}") if len(x) > 6]
            ok = all(x in spec for x in pieces)
        elif "no key set is known for this issuer" in reason:
            ok = True
        elif reason.startswith("the receipt cannot be read"):
            ok = True
        else:
            ok = reason in spec
        if not ok:
            missing.add(reason)
    check("every exact reason a case expects appears in vtr/spec.md", not missing, sorted(missing))
    trp_spec = (ROOT / "spec/trp-spec.md").read_text(encoding="utf-8")
    check("TRP Section 16.3 names the admission statement and the delegation grant",
          "### 16.3 " in trp_spec and "admission statement" in trp_spec and "delegation grant" in trp_spec)
    check("the trust_anchors member is in the TRP field table", "| trust_anchors |" in trp_spec)


def windowed(name, **members):
    """The key set of `name` with the members (nbf, exp) added to its first key."""
    ks = W.key_sets()[name]
    return {"keys": [dict(ks["keys"][0], **members)] + ks["keys"][1:]}


def signer_cases():
    """The key validity window and the key status list apply to the keys of grants and admission statements at the receipt iat."""
    out = []
    p = delegation_profile()
    mine = own_receipt(p)
    g1, d1 = grant(p, INT, D1, ALL, 1)
    g2, d2 = grant(p, D1, D2, SIGNALS, 0, parent=d1)
    r2 = receipt(p, D2, delegation=d2)
    what = "the signing key of the delegation grant"

    def chain(name, want, reason, extra):
        out.append(case(name, p, [mine, r2], want, reason, grants=[g1, g2], extra=extra, status="accepted" if reason is None else "refused"))

    chain("a grantor key before its nbf fails", "incomplete", f"{what} was not yet valid at the receipt iat (nbf {T0 + 1}, receipt iat {T0})",
          {"keys": {D1: windowed(D1, nbf=T0 + 1)}})
    chain("a grantor key at its exp fails", "incomplete", f"{what} had expired at the receipt iat (exp {T0}, receipt iat {T0})",
          {"keys": {D1: windowed(D1, exp=T0)}})
    chain("a grantor key inside its window meets", "meets", None, {"keys": {D1: windowed(D1, nbf=T0 - 5, exp=T0 + 5)}})

    def status(name, revoked_at, iss=D1):
        ks = W.key_sets()[iss]
        status_key = W.second[iss]
        return {iss: vtr.sign_key_status([{"kid": W.kid(iss), "revoked_at": revoked_at}], status_key, iss, iat=NOW - 60, exp=NOW + 3600)}

    chain("a revoked grantor key fails", "incomplete", f"{what} was revoked at {T0 - 10} and the receipt iat {T0} is not before that time",
          {"key_status": status("revoked", T0 - 10)})
    chain("a grantor key revoked at the receipt iat fails", "incomplete", f"{what} was revoked at {T0} and the receipt iat {T0} is not before that time",
          {"key_status": status("revoked-at-iat", T0)})
    chain("a grantor key revoked after the receipt iat meets", "meets", None, {"key_status": status("revoked-later", T0 + 10)})
    expired_list = {D1: vtr.sign_key_status([], W.second[D1], D1, iat=NOW - 7200, exp=NOW - 3600)}
    chain("an expired key status list for a grantor fails", "incomplete", f"the key status list expired at {NOW - 3600} (now {NOW})",
          {"key_status": expired_list})

    # The first grantor's key, which the profile accepts through the flat list.
    ga, da = grant(p, INT, D1, ALL, 0)
    out.append(case("a first grantor key before its nbf fails", p, [mine, receipt(p, D1, delegation=da)], "incomplete",
                    f"{what} was not yet valid at the receipt iat (nbf {T0 + 1}, receipt iat {T0})", grants=[ga],
                    extra={"keys": {INT: windowed(INT, nbf=T0 + 1)}}))

    # Admission statements.
    pa = anchor_profile()
    sa, _ = anchor_statement(ANCHOR, [{"issuer": ISSUER}])
    ra = receipt(pa, ISSUER)
    awhat = "the signing key of the admission statement"

    def admitted(name, want, reason, extra):
        out.append(case(name, pa, [ra], want, reason, admissions=[sa], index=0, extra=extra, status="accepted" if reason is None else "refused"))

    admitted("an anchor key before its nbf fails", "incomplete", f"{awhat} was not yet valid at the receipt iat (nbf {T0 + 1}, receipt iat {T0})",
             {"keys": {ANCHOR: windowed(ANCHOR, nbf=T0 + 1)}})
    admitted("an anchor key past its exp fails", "incomplete", f"{awhat} had expired at the receipt iat (exp {T0 - 1}, receipt iat {T0})",
             {"keys": {ANCHOR: windowed(ANCHOR, exp=T0 - 1)}})
    admitted("a revoked anchor key fails", "incomplete", f"{awhat} was revoked at {T0 - 1} and the receipt iat {T0} is not before that time",
             {"key_status": status("anchor", T0 - 1, iss=ANCHOR)})
    admitted("an anchor key revoked after the receipt iat meets", "meets", None, {"key_status": status("anchor-later", T0 + 1, iss=ANCHOR)})
    sm, hm = anchor_statement(ANCHOR, [{"issuer": MID1}], constraints={"max_depth": 1})
    s2, _ = anchor_statement(MID1, [{"issuer": ISSUER}], parent=hm)
    out.append(case("a revoked intermediate statement key fails", pa, [ra], "incomplete",
                    f"{awhat} was revoked at {T0 - 1} and the receipt iat {T0} is not before that time", admissions=[sm, s2], index=0,
                    extra={"key_status": status("mid", T0 - 1, iss=MID1)}))
    return out


def check_versions():
    """A receipt with a grant_digest claim is VTR 0.7 and VTR 0.6 receipts verify as before (vtr/spec.md, Versions)."""
    p = delegation_profile()
    g, d = grant(p, INT, D1, ALL, 0)
    c7 = vtr.claims_for(p, HEALTHY, iss=D1, sub=SUBJECT, iat=T0, grant_digest=d)
    c6 = vtr.claims_for(p, HEALTHY, iss=D1, sub=SUBJECT, iat=T0)
    check("a receipt with a grant_digest claim is signed as VTR 0.7", c7["vtr_version"] == "0.7", c7["vtr_version"])
    check("a receipt without one is signed as VTR 0.6", c6["vtr_version"] == "0.6", c6["vtr_version"])
    check("an admission statement and a grant are VTR 0.7", json.loads(vtr.unb64u(g.split(".")[1]))["vtr_version"] == "0.7")
    wrong = {"claims": dict(c7, vtr_version="0.6"), "want": "the claim grant_digest needs vtr_version 0.7 and this receipt is version 0.6"}
    for label, claims, reason in (("0.6", wrong["claims"], wrong["want"]), ("0.5", dict(c7, vtr_version="0.5"),
                                  "the claim grant_digest needs vtr_version 0.7 and this receipt is version 0.5")):
        try:
            vtr.sign(claims, W.keys[D1])
            got = None
        except vtr.VTRError as err:
            got = str(err)
        check(f"the library refuses to sign a VTR {label} receipt with a grant_digest claim", got == reason, got)
    try:
        vtr.sign(dict(c6, vtr_version="0.7"), W.keys[D1])
        got = None
    except vtr.VTRError as err:
        got = str(err)
    check("the library refuses to sign a VTR 0.7 receipt without a grant_digest claim", got == "a receipt without a grant_digest claim must be VTR 0.6", got)
    keys = W.key_sets()
    forged6 = vtr._jws(dict(c7, vtr_version="0.6"), W.keys[D1], vtr.TYP)
    plain7 = vtr._jws(dict(c6, vtr_version="0.7"), W.keys[D1], vtr.TYP)
    sign6 = vtr.sign(c6, W.keys[D1])
    cases = [("a hand-signed VTR 0.6 receipt with a grant_digest claim", forged6, [g], (False, wrong["want"])),
             ("a VTR 0.7 receipt without a grant_digest claim", plain7, [], (True, "valid")),
             ("a VTR 0.6 receipt", sign6, [], (True, "valid")),
             ("a VTR 0.7 receipt with its grant", vtr.sign(c7, W.keys[D1]), [g], (True, "valid"))]
    run = node(NODE_SINGLE, [{"receipt": r, "jwks": keys[D1], "profile": p, "admissions": [], "grants": gs, "keys": keys, "now": NOW}
                             for _, r, gs, _ in cases])
    js = json.loads(run.stdout) if run.returncode == 0 else [None] * len(cases)
    for (name, r, gs, want), js_out in zip(cases, js):
        py = vtr.verify(r, keys[D1], profile=p, grants=gs, issuer_keys=keys)
        if name == "a VTR 0.6 receipt" or name == "a VTR 0.7 receipt without a grant_digest claim":
            py = vtr.verify(r, keys[D1])
            js_out = json.loads(node(NODE_SINGLE, [{"receipt": r, "jwks": keys[D1], "profile": None, "admissions": [], "grants": [],
                                                    "keys": keys, "now": NOW}]).stdout)[0]
        check(f"{name}: Python", py == want, py)
        check(f"{name}: Node.js", js_out is not None and tuple(js_out) == want, js_out)
    batch = vtr.sign_batch([c7], W.keys[D1], D1, iat=T0)
    batch6 = vtr.sign_batch([c6], W.keys[D1], D1, iat=T0)
    head = lambda b: json.loads(vtr.unb64u(b[0]["proof"]["batch"].split(".")[1]))["vtr_version"]  # noqa: E731
    check("a batch of VTR 0.7 receipts is signed as VTR 0.7 and a batch of VTR 0.6 receipts as VTR 0.6", head(batch) == "0.7" and head(batch6) == "0.6")
    try:
        vtr.sign_batch([c6, c7], W.keys[D1], D1, iat=T0)
        got = None
    except vtr.VTRError as err:
        got = str(err)
    check("a batch of mixed versions is refused", got == "a batch carries receipts of one vtr_version", got)


NODE_VECTORS = r"""
const fs = require("fs"); const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map((c) => v.canonical(v.verifySet(c.receipts, c.issuer_keys, c.profile, c.subject, {
  now: c.now, admissions: c.admissions, grants: c.grants, keyStatus: c.key_status, allowEdDSA: c.allow_eddsa })))));
"""


def check_vectors():
    """Every vector in vtr/vectors/delegation, which outside implementers can run, returns its recorded output in both verifiers."""
    files = sorted((ROOT / "vtr/vectors/delegation").rglob("*.json"))
    check("at least 12 delegation vectors", len(files) >= 12, len(files))
    docs = [json.loads(f.read_text()) for f in files]
    run = node(NODE_VECTORS, docs)
    check("the Node.js vector runner ran", run.returncode == 0, run.stderr)
    js = json.loads(run.stdout) if run.returncode == 0 else [None] * len(docs)
    for f, d, js_out in zip(files, docs, js):
        name = f"{f.parent.name}/{f.stem}"
        py = vtr.verify_set(d["receipts"], d["issuer_keys"], d["profile"], d["subject"], now=d["now"], allow_eddsa=d["allow_eddsa"],
                            admissions=d["admissions"], grants=d["grants"], key_status=d["key_status"])
        check(f"vector {name}: Python returns the recorded output", vtr.canonical(py) == vtr.canonical(d["output"]), py["receipts"])
        check(f"vector {name}: Node.js returns the recorded output", js_out == vtr.canonical(d["output"]), js_out)
        want = d["expect"]
        check(f"vector {name}: the folder matches the result", (f.parent.name == "valid") == (want["result"] == "meets"), want["result"])
        check(f"vector {name}: the expected statuses and reasons are in the output",
              [{"status": e["status"], "reason": e["reason"]} for e in py["receipts"]] == want["receipts"] and py["result"] == want["result"])
    keys = sorted((ROOT / "vtr/vectors/keys/delegation").glob("*.pem"))
    check("the delegation test keys are in vtr/vectors/keys/delegation", len(keys) >= 8, len(keys))


NODE_GRANTS = r"""
const fs = require("fs"); const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map((c) => {
  try { return v.canonical(v.checkGrants(c.grants, c.profile, c.delegate, c.kid, c.sub, c.iat, c.keys, {})); }
  catch (err) { return "error: " + err.message; }
})));
"""


def check_grants_before_receipt():
    """check_grants and checkGrants run the chain check before the delegate's receipt exists, which the A2A gate relies on."""
    p = delegation_profile()
    g1, d1 = grant(p, INT, D1, ALL, 1)
    g2, d2 = grant(p, D1, D2, SIGNALS, 0, parent=d1)
    gw, _ = grant(p, D1, D2, SIGNALS + ["signal:not_in_the_parent"], 0, parent=d1)
    keys = W.key_sets()
    base = {"profile": p, "sub": SUBJECT, "iat": T0, "keys": keys}
    cases = [("a chain of two grants", dict(base, grants=[g2, g1], delegate=D2, kid=W.kid(D2)), None),
             ("a widened scope", dict(base, grants=[g1, gw], delegate=D2, kid=W.kid(D2)), "a delegation grant widens the scope of the grant above it"),
             ("no grant for the delegate", dict(base, grants=[g1], delegate=D3, kid=W.kid(D3)), "no delegation grant names this delegate as the end of a chain"),
             ("the chain stops before the delegate", dict(base, grants=[g1, g2], delegate=D1, kid=W.kid(D1)), "no delegation grant names this delegate as the end of a chain")]
    run = node(NODE_GRANTS, [c for _, c, _ in cases])
    js = json.loads(run.stdout) if run.returncode == 0 else [None] * len(cases)
    for (name, c, want), js_out in zip(cases, js):
        try:
            got = vtr.canonical(vtr.check_grants(c["grants"], c["profile"], c["delegate"], c["kid"], c["sub"], c["iat"], c["keys"]))
            reason = None
        except vtr.VTRError as err:
            got, reason = None, str(err)
        check(f"check_grants on {name}: Python", reason == want, reason)
        check(f"check_grants on {name}: Node.js agrees", js_out == (got if want is None else f"error: {want}"), js_out)


def main():
    chain, anchors, signers = chain_cases(), anchor_cases(), signer_cases()
    check("at least 35 delegation chain cases", len(chain) >= 35, len(chain))
    check("at least 30 trust anchor cases", len(anchors) >= 30, len(anchors))
    check_cases(chain + anchors + signers)
    check_versions()
    check_vectors()
    check_grants_before_receipt()
    check_flat_list_unchanged()
    check_single_receipts()
    check_command_lines()
    check_malformed_inputs()
    check_schemas()
    check_documents(chain + anchors + signers)
    print(f"Delegation: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
