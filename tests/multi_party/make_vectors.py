#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the receipt set vectors in tests/multi_party/sets (TRP Section 16.2) and the foreign receipt vectors in
tests/multi_party/foreign (TRP Section 3.9).

    python tests/multi_party/make_vectors.py

Every key, issuer, subject and receipt here is test data. Each run creates fresh signing keys, keeps them in memory
only and discards them, so no private key is written to the repository. Only the public key sets, the profiles and the
signed receipts are written. ECDSA signatures and keys are new on each run, so a rerun changes the receipts and the
expected digests, and tests/multi_party_check.py checks whatever is committed.

Each case file carries the relying party's policy, the receipts in the order the relying party received them, the
outcome a reader can check by hand (result, the three properties and every party and receipt status), and the full
result object the Python verifier returned at generation time. The check requires the Python and Node.js verifiers
to return that object byte for byte and to agree with the hand-written outcome.

The foreign vectors carry SCITT signed statements with COSE Receipts, in-toto Simple Verification Result attestations in
DSSE envelopes, Vaara decision receipts, Acta envelope receipts and act log receipts in the form of
draft-gaip-act-receipt-00 with their hash chain records. Each was made here with keys generated here, in the
shape the cited text describes. None is a real statement from any issuer named in those texts, and every issuer name
is a test name. A COSE Receipt here comes from a stand-in transparency service built in this file over a Merkle tree
of test entries, and its entry construction is the one evidence_sources.py documents, which no deployed transparency
service has confirmed.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402

SETS = HERE / "sets"
NOW = 1793800000  # the verification time of every case, fixed so the vectors do not depend on the clock
DAY = 86400
SUBJECT = "urn:example:service:claims-assistant"
ISSUERS = {
    "cloud": "https://receipts.cloud-platform.example",
    "private-cloud": "urn:example:private-cloud:ops",
    "edge": "urn:example:edge:fleet-7",
    "orchestrator": "urn:example:orchestrator:intake",
    "delegate": "urn:example:delegate:document-reader",
    "auditor": "urn:example:auditor:field-checks",
    "unlisted": "urn:example:unlisted-evaluator",
}
HEALTHY = {"error_rate": 0.01, "p95_latency_ms": 120, "data_residency_satisfied": True}
WARNING = {"error_rate": 0.04, "p95_latency_ms": 120, "data_residency_satisfied": True}
VIOLATION = {"error_rate": 0.01, "p95_latency_ms": 120, "data_residency_satisfied": False}
MISSING = {"p95_latency_ms": 120, "data_residency_satisfied": True}


def owner_profile(keys: dict, parties: list | None = None, max_age: int | None = 7 * DAY) -> dict:
    listed = [n for n in ISSUERS if n != "unlisted"]
    req = {
        "minimum_acceptable_band": "good",
        "response_bands": [{"band": "good", "response": "full"}, {"band": "review", "response": "restricted"},
                           {"band": "failing", "response": "suspended"}],
        "accepted_sources": [{"issuer": ISSUERS[n], "keys": [keys[n].jwk()["kid"]]} for n in listed],
    }
    if parties is not False:
        req["required_parties"] = parties or [{"party": n, "issuers": [ISSUERS[n]]} for n in ("cloud", "private-cloud", "edge")]
    if max_age is not None:
        req["max_receipt_age"] = max_age
    return {
        "trp_id": "multi-party-owner", "spec_version": "0.8", "version": "1.0.0",
        "name": "Multi-Party Owner Profile (Test Data)",
        "description": "Test data. One owner's requirements for a service that runs on three platforms, each of which returns its own receipt.",
        "authority": "example.org", "created_at": "2026-12-13T00:00:00Z", "license": "Apache-2.0",
        "taxonomy": {"industry": "cross-industry", "use_case": "multi-party-test"},
        "scope": {"subject_type": "service", "intended_use": "Test vectors for receipt sets.",
                  "boundary": "One service on three platforms.", "out_of_scope": ["Anything outside the test vectors"]},
        "scored_signals": [
            {"signal": "error_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.03,
             "critical_threshold": 0.1, "unit": "ratio", "reason": "Errors reach the people the service serves."},
            {"signal": "p95_latency_ms", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 500,
             "critical_threshold": 2000, "unit": "ms", "reason": "Slow answers time out."},
        ],
        "hard_rules": [{"rule": "data_residency", "field": "data_residency_satisfied", "condition": "is_false", "action": "halt"}],
        "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
        "required_standing": req,
    }


def receipt(profile, keys, name, evidence=HEALTHY, iat=NOW - 3600, sub=SUBJECT, signer=None, **optional):
    claims = vtr.claims_for(profile, evidence, iss=ISSUERS[name], sub=sub, iat=iat, **optional)
    return vtr.sign(claims, keys[signer or name]), claims


def tampered(jws: str) -> str:
    """The same receipt with its standing rewritten to meets and the old signature kept, which no key signed."""
    payload = jws.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["standing"] = {"result": "meets", "band": "good", "response": "full"}
    head, _, sig = jws.split(".")
    return head + "." + vtr.b64u(vtr.canonical(claims).encode()) + "." + sig


def main() -> int:
    keys = {name: vtr.Key.generate() for name in ISSUERS}
    keys["cloud-rotated"] = vtr.Key.generate()
    issuer_keys = {ISSUERS[n]: keys[n].jwks() for n in ISSUERS}
    issuer_keys[ISSUERS["cloud"]] = {"keys": [keys["cloud"].jwk(), keys["cloud-rotated"].jwk()]}
    profile = owner_profile(keys)
    intermediary = owner_profile(keys, parties=[
        {"party": "orchestrator", "issuers": [ISSUERS["orchestrator"]], "class": "urn:trp:class:intermediary"},
        {"party": "delegate", "issuers": [ISSUERS["delegate"]], "class": "urn:trp:class:receipt-issuer"}])
    open_profile = owner_profile(keys, parties=False, max_age=None)
    other = copy.deepcopy(profile)
    other["scored_signals"][0]["warning_threshold"] = 0.05  # same trp_id and version, another document

    SETS.mkdir(parents=True, exist_ok=True)
    for old in SETS.glob("*.json"):
        old.unlink()
    files = {"profile.json": profile, "profile-intermediary.json": intermediary, "profile-open.json": open_profile,
             "issuers.json": issuer_keys}
    for name, value in files.items():
        (HERE / name).write_text(json.dumps(value, indent=2) + "\n")

    cloud, cloud_claims = receipt(profile, keys, "cloud")
    private, _ = receipt(profile, keys, "private-cloud")
    edge, _ = receipt(profile, keys, "edge")
    base_policy = {"subject": SUBJECT, "now": NOW}
    ok3 = {"cloud": "satisfied", "private-cloud": "satisfied", "edge": "satisfied"}

    # A prev chain from the cloud issuer: three receipts for the same subject, each naming the one before.
    c1, c1c = receipt(profile, keys, "cloud", iat=NOW - 3 * 3600)
    c2, c2c = receipt(profile, keys, "cloud", iat=NOW - 2 * 3600, prev=vtr.digest(c1c))
    c3, _ = receipt(profile, keys, "cloud", iat=NOW - 3600, prev=vtr.digest(c2c))
    batch = vtr.sign_batch([vtr.claims_for(profile, HEALTHY, iss=ISSUERS["edge"], sub=s, iat=NOW - 600)
                            for s in ("urn:example:service:other", SUBJECT)], keys["edge"], ISSUERS["edge"], iat=NOW - 600)

    cases = [
        ("complete", "Every required party returned a fresh receipt whose standing is meets.",
         {}, [cloud, private, edge], "meets", ok3, ["accepted"] * 3),
        ("missing-party", "The edge platform returned no receipt.",
         {}, [cloud, private], "incomplete", dict(ok3, edge="missing"), ["accepted"] * 2),
        ("refused-issuer", "The third receipt comes from an issuer the profile does not list, so the edge party is still missing.",
         {}, [cloud, private, receipt(profile, keys, "unlisted")[0]], "incomplete", dict(ok3, edge="missing"),
         ["accepted", "accepted", "refused"]),
        ("refused-key", "The cloud receipt is signed with a key the cloud issuer publishes and the profile does not list.",
         {}, [receipt(profile, keys, "cloud", signer="cloud-rotated")[0], private, edge], "incomplete",
         dict(ok3, cloud="refused"), ["refused", "accepted", "accepted"]),
        ("bad-signature", "The edge receipt's standing was rewritten after signing.",
         {}, [cloud, private, tampered(receipt(profile, keys, "edge", evidence=VIOLATION)[0])], "incomplete",
         dict(ok3, edge="refused"), ["accepted", "accepted", "refused"]),
        ("mixed-profile-digests", "The private cloud receipt names the same trp_id and version over another document.",
         {}, [cloud, receipt(other, keys, "private-cloud")[0], edge], "incomplete",
         dict(ok3, **{"private-cloud": "refused"}), ["accepted", "inconsistent", "accepted"]),
        ("stale-receipt", "The edge receipt is eight days old and the profile allows seven.",
         {}, [cloud, private, receipt(profile, keys, "edge", iat=NOW - 8 * DAY)[0]], "incomplete",
         dict(ok3, edge="stale"), ["accepted", "accepted", "stale"]),
        ("relying-party-max-age", "The relying party allows one hour, so the two-hour-old private cloud receipt is stale.",
         {"max_receipt_age": 3600}, [cloud, receipt(profile, keys, "private-cloud", iat=NOW - 7200)[0], edge], "incomplete",
         dict(ok3, **{"private-cloud": "stale"}), ["accepted", "stale", "accepted"]),
        ("future-receipt", "The edge receipt is dated a day after the verification time.",
         {}, [cloud, private, receipt(profile, keys, "edge", iat=NOW + DAY)[0]], "incomplete",
         dict(ok3, edge="stale"), ["accepted", "accepted", "future"]),
        ("duplicate-receipt", "The cloud receipt arrives twice and counts once.",
         {}, [cloud, private, edge, cloud], "meets", ok3, ["accepted"] * 3 + ["duplicate"]),
        ("duplicate-fills-no-slot", "Two copies of the cloud receipt do not stand in for the missing edge receipt.",
         {}, [cloud, cloud, private], "incomplete", dict(ok3, edge="missing"), ["accepted", "duplicate", "accepted"]),
        ("chain-intact", "The cloud issuer returns three chained receipts with no gap.",
         {}, [c3, c1, c2, private, edge], "meets", ok3, ["accepted"] * 5),
        ("chain-gap", "The cloud issuer returns the first and third receipts of its chain and withholds the second.",
         {}, [c1, c3, private, edge], "incomplete", dict(ok3, cloud="chain_gap"), ["accepted"] * 4),
        ("does-not-meet-dominates", "The edge receipt reports a broken residency rule, which outranks the missing private cloud receipt.",
         {}, [cloud, receipt(profile, keys, "edge", evidence=VIOLATION)[0]], "does_not_meet",
         dict(ok3, edge="does_not_meet", **{"private-cloud": "missing"}), ["accepted"] * 2),
        ("warning-band", "The private cloud receipt is in the review band, which the profile does not accept.",
         {}, [cloud, receipt(profile, keys, "private-cloud", evidence=WARNING)[0], edge], "does_not_meet",
         dict(ok3, **{"private-cloud": "does_not_meet"}), ["accepted"] * 3),
        ("incomplete-standing", "The edge receipt is incomplete because its evidence lacks error_rate.",
         {}, [cloud, private, receipt(profile, keys, "edge", evidence=MISSING)[0]], "incomplete",
         dict(ok3, edge="incomplete"), ["accepted"] * 3),
        ("other-subject", "The edge receipt is about another service.",
         {}, [cloud, private, receipt(profile, keys, "edge", sub="urn:example:service:other")[0]], "incomplete",
         dict(ok3, edge="refused"), ["accepted", "accepted", "other_subject"]),
        ("shadow-mode", "The edge receipt records a shadow decision, which the relying party does not accept.",
         {}, [cloud, private, receipt(profile, keys, "edge", mode="shadow")[0]], "incomplete",
         dict(ok3, edge="refused"), ["accepted", "accepted", "mode_not_accepted"]),
        ("shadow-mode-accepted", "The relying party accepts shadow receipts, so the same set meets the profile.",
         {"modes": ["enforced", "shadow"]}, [cloud, private, receipt(profile, keys, "edge", mode="shadow")[0]], "meets",
         ok3, ["accepted"] * 3),
        ("outside-period", "The relying party asks for receipts issued in the last thirty minutes.",
         {"period": {"not_before": NOW - 1800}}, [cloud, private, receipt(profile, keys, "edge", iat=NOW - 600)[0]],
         "incomplete", dict(ok3, cloud="refused", **{"private-cloud": "refused"}),
         ["outside_period", "outside_period", "accepted"]),
        ("relying-party-adds-party", "The relying party also requires the auditor, which returned nothing.",
         {"required_parties": [{"party": "auditor", "issuers": [ISSUERS["auditor"]]}]}, [cloud, private, edge],
         "incomplete", dict(ok3, auditor="missing"), ["accepted"] * 3),
        ("batched-receipt", "The edge receipt comes from a signed batch.",
         {}, [cloud, private, batch[1]], "meets", ok3, ["accepted"] * 3),
        ("unreadable-receipt", "One entry is not a receipt.",
         {}, [cloud, private, edge, "not-a-receipt"], "incomplete", ok3, ["accepted"] * 3 + ["refused"]),
        ("no-key-set", "The relying party keeps no key set for the auditor, whose receipt is refused.",
         {"keys_without": ISSUERS["auditor"]}, [cloud, private, edge, receipt(profile, keys, "auditor")[0]],
         "incomplete", ok3, ["accepted"] * 3 + ["refused"]),
        ("intermediary-missing-delegate", "The orchestrator returned its own receipt and none from the agent it delegated to.",
         {"profile": "profile-intermediary.json"}, [receipt(intermediary, keys, "orchestrator")[0]], "incomplete",
         {"orchestrator": "satisfied", "delegate": "missing"}, ["accepted"]),
        ("intermediary-complete", "The orchestrator passed on the delegate's receipt unchanged beside its own.",
         {"profile": "profile-intermediary.json"},
         [receipt(intermediary, keys, "orchestrator")[0], receipt(intermediary, keys, "delegate")[0]], "meets",
         {"orchestrator": "satisfied", "delegate": "satisfied"}, ["accepted"] * 2),
        ("no-required-parties", "The profile names no party, so each issuer that returned a receipt is required.",
         {"profile": "profile-open.json"}, [receipt(open_profile, keys, "cloud")[0]], "meets",
         {ISSUERS["cloud"]: "satisfied"}, ["accepted"]),
        ("empty-set", "No receipt at all is never a pass.",
         {"profile": "profile-open.json"}, [], "incomplete", {}, []),
    ]

    for name, title, extra, receipts, result, parties, statuses in cases:
        policy = dict(base_policy)
        profile_file = extra.pop("profile", "profile.json") if "profile" in extra else "profile.json"
        without = extra.pop("keys_without", None)
        policy.update(extra)
        keyset = {k: v for k, v in issuer_keys.items() if k != without}
        out = vtr.verify_set(receipts, keyset, json.loads((HERE / profile_file).read_text()), policy["subject"],
                             now=policy["now"], max_receipt_age=policy.get("max_receipt_age"),
                             required_parties=policy.get("required_parties"), modes=policy.get("modes", ["enforced"]),
                             period=policy.get("period"))
        got = {p["party"]: p["status"] for p in out["parties"]}
        if out["result"] != result or got != parties or [e["status"] for e in out["receipts"]] != statuses:
            print(f"FAIL  {name}: {json.dumps(out, indent=2)}")
            return 1
        case = {"description": f"Test data. {title}", "profile": profile_file, "keys_without": without,
                "policy": policy, "receipts": receipts,
                "expect": {"result": result, "parties": parties, "receipts": statuses}, "output": out}
        (SETS / f"{name}.json").write_text(json.dumps(case, indent=2) + "\n")
    print(f"wrote {len(cases)} receipt set vectors to {SETS.relative_to(ROOT)}")
    return foreign()


# ---------------------------------------------------------------- foreign receipts as evidence (TRP Section 3.9)

FOREIGN = HERE / "foreign"
F_ISS = {"registry": "https://registry.example", "ts": "https://transparency.example",
         "build": "https://verifier.example/policy-engine/v1", "gate": "urn:example:vaara-gate",
         "mcp": "example:issuer:mcp-proxy", "notary": "example-act-log"}
F_SUB = "urn:example:service:claims-assistant"
DER = True


def foreign_profile(k: dict) -> dict:
    kid = lambda n: k[n].jwk()["kid"]  # noqa: E731
    return {
        "trp_id": "foreign-evidence-owner", "spec_version": "0.8", "version": "1.0.0",
        "name": "Foreign Evidence Owner Profile (Test Data)",
        "description": "Test data. An owner profile whose evidence comes partly from receipts in other formats.",
        "authority": "example.org", "created_at": "2026-12-13T00:00:00Z", "license": "Apache-2.0",
        "taxonomy": {"industry": "cross-industry", "use_case": "foreign-evidence-test"},
        "scope": {"subject_type": "service", "intended_use": "Test vectors for evidence sources.",
                  "out_of_scope": ["Anything outside the test vectors"]},
        "scored_signals": [{"signal": "error_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.03,
                            "critical_threshold": 0.1, "unit": "ratio"}],
        "hard_rules": [
            {"rule": "data_residency", "field": "data_residency_satisfied", "condition": "is_false", "action": "halt"},
            {"rule": "security_review", "field": "security_review_passed", "condition": "is_false", "action": "halt"},
            {"rule": "gate_allowed", "field": "gate_decision", "condition": "not_equals", "value": "allow", "action": "require_review"},
            {"rule": "mcp_allowed", "field": "mcp_decision", "condition": "not_equals", "value": "allow", "action": "halt"},
            {"rule": "act_recorded", "field": "act_kind", "condition": "not_equals", "value": "CHECKED", "action": "halt"},
        ],
        "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
        "required_standing": {"minimum_acceptable_band": "good"},
        "evidence_sources": [
            {"source": "registry", "type": "scitt-signed-statement", "issuer": F_ISS["registry"], "keys": [kid("registry")],
             "fields": {"data_residency_satisfied": "/residency/satisfied"}, "max_age": 30 * DAY,
             "transparency": {"issuer": F_ISS["ts"], "keys": [kid("ts")]}},
            {"source": "build", "type": "in-toto-svr", "issuer": F_ISS["build"], "keys": [kid("build")],
             "fields": {"security_review_passed": "property:EXAMPLE_SECURITY_REVIEW_PASSED"}, "max_age": 7 * DAY},
            {"source": "gate", "type": "vaara-receipt", "issuer": F_ISS["gate"], "keys": [kid("gate")],
             "fields": {"gate_decision": "/decisionDerived/decision"}},
            {"source": "mcp", "type": "acta-receipt", "issuer": F_ISS["mcp"], "keys": [kid("mcp")],
             "fields": {"mcp_decision": "/decision"}},
            {"source": "notary", "type": "gaip-act-receipt", "issuer": F_ISS["notary"], "keys": [kid("notary")],
             "fields": {"act_kind": "/kind"}, "max_age": 7 * DAY},
        ],
    }


def rfc3339(t: int) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cose_sign1(key, protected: dict, payload, unprotected: dict | None = None) -> tuple[bytes, bytes, bytes]:
    raw = es.cbor_encode(protected)
    sig = key.sign(es._sig_structure(raw, payload))
    return raw, sig, es.cbor_encode(es.Tag(18, [raw, unprotected or {}, payload, sig]))


def scitt(k, *, key="registry", iss=None, iat=NOW - DAY, payload=None, ts_iss=None, ts_key="ts", receipt=True,
          bad_path=False, detached=False, tamper=False, alg=-9):
    body = payload if payload is not None else json.dumps(
        {"residency": {"satisfied": True, "region": "eu-west-1"}, "statement": "test data"}).encode()
    kid = vtr.unb64u(k[key].jwk()["kid"])
    protected = {1: alg, 3: "application/json", 4: kid, 15: {1: iss or F_ISS["registry"], 2: F_SUB, 6: iat}}
    raw, sig, _ = cose_sign1(k[key], protected, body)
    if tamper:
        body = body.replace(b"true", b"false")
    unprotected = {}
    if receipt:
        entry = es.cbor_encode(es.Tag(18, [raw, {}, body, sig]))
        leaves = [vtr._leaf(f"other entry {i}".encode()) for i in range(6)]
        leaves.insert(3, vtr._leaf(entry))
        root = vtr._root(leaves)
        path = vtr._path(3, leaves)
        if bad_path:
            path = path[:-1] + [vtr._leaf(b"not a node")]
        rprot = {1: -7, 4: vtr.unb64u(k[ts_key].jwk()["kid"]), 395: 1, 15: {1: ts_iss or F_ISS["ts"], 2: F_SUB}}
        proof = es.cbor_encode([len(leaves), 3, path])
        _, _, rbytes = cose_sign1(k[ts_key], rprot, root, None)
        # The receipt's payload is detached, as RFC 9942 Section 4.4 advises, so it is written with nil.
        rparts = es.cbor_decode(rbytes).value
        rbytes = es.cbor_encode(es.Tag(18, [rparts[0], {396: {-1: [proof]}}, None, rparts[3]]))
        unprotected = {394: [rbytes]}
    return vtr.b64u(es.cbor_encode(es.Tag(18, [raw, unprotected, None if detached else body, sig])))


def dsse_svr(k, *, key="build", props=("EXAMPLE_SECURITY_REVIEW_PASSED", "EXAMPLE_SLSA_BUILD_LEVEL_3"),
             created=NOW - DAY, ptype="https://in-toto.io/attestation/svr/v0.2", tamper=False, der=True, verifier=None):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    statement = {"_type": "https://in-toto.io/Statement/v1",
                 "subject": [{"name": F_SUB, "digest": {"sha256": hashlib.sha256(b"test artifact").hexdigest()}}],
                 "predicateType": ptype,
                 "predicate": {"verifier": {"id": verifier or F_ISS["build"], "policies": []},
                               "timeCreated": rfc3339(created), "properties": list(props)}}
    body = json.dumps(statement, indent=2).encode()
    t = b"application/vnd.in-toto+json"
    pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
    sig = k[key].private.sign(pae, ec.ECDSA(hashes.SHA256())) if der else k[key].sign(pae)
    if tamper:
        body = body.replace(b"EXAMPLE_SLSA_BUILD_LEVEL_3", b"EXAMPLE_SLSA_BUILD_LEVEL_4")
    return {"payload": base64.b64encode(body).decode(), "payloadType": t.decode(),
            "signatures": [{"keyid": "", "sig": base64.b64encode(sig).decode()}]}


def vaara(k, *, decision="allow", alg="ES256", block_alg=None, execution=False):
    receipt = {
        "version": 1, "alg": alg,
        "backLink": {"attestationDigest": "sha256:" + hashlib.sha256(b"test request").hexdigest(), "attestationNonce": "test-nonce-1"},
        "decisionDerived": {"decision": decision, "decidedAt": rfc3339(NOW - 600), "policyId": "test-policy"},
        "issuerAsserted": {"iss": F_ISS["gate"], "sub": F_SUB, "iat": rfc3339(NOW - 600), "nonce": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
                           "alg": block_alg or alg, "secretVersion": k["gate"].jwk()["kid"]},
    }
    if execution:
        receipt["outcomeDerived"] = receipt.pop("decisionDerived")
        receipt["receiptAsserted"] = receipt.pop("issuerAsserted")
    signed = {m: receipt[m] for m in receipt}
    receipt["signature"] = k["gate"].sign(vtr.canonical(signed).encode()).hex()
    return receipt


def acta(k, *, flat=False, issuer_id=None, carried=False, issued=NOW - 300):
    payload = {"type": "protectmcp:decision", "tool_name": "read_file", "decision": "allow", "issued_at": rfc3339(issued),
               "issuer_id": issuer_id or F_ISS["mcp"], "agent_id": F_SUB}
    if carried:
        payload["public_key"] = k["mcp"].jwk()["x"]
    sig = k["mcp"].sign(vtr.canonical(payload).encode()).hex()
    if flat:
        return dict(payload, signature=sig)
    return {"payload": payload, "signature": {"alg": "EdDSA", "kid": F_ISS["mcp"], "sig": sig}}


def gaip_kid(key) -> str:
    """The act log key id of draft-gaip-act-receipt-00 Section 5.2, the first sixteen hex characters of the key's SHA-256."""
    return hashlib.sha256(vtr.unb64u(key.jwk()["x"])).hexdigest()[:16]


def gaip_jwk(key, status="active") -> dict:
    return {"kty": "OKP", "crv": "Ed25519", "x": key.jwk()["x"], "alg": "EdDSA", "kid": gaip_kid(key), "status": status}


def gaip(k, *, kind="CHECKED", recorded=NOW - 3600, tamper=None, break_chain=False):
    """An act entry, signed as Section 5.2 states, and three hash chain records of Section 5.3 ending at a test head."""
    h = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    entry = {"schema_version": "gaip.act.v1", "service": "ACT_LOG", "evidence_class": "ACT", "brand": F_ISS["notary"],
             "kind": kind, "subject_sha256": h(F_SUB.encode()), "content_sha256": h(b"test act content"),
             "actor_handle_hash": h(b"test handle"), "recorded_at_utc": rfc3339(recorded), "observed_at_utc": rfc3339(recorded),
             "submitted_by": "AGENT", "sentence": "Test data. A test agent submitted this entry at the stated time.",
             "published": False, "data_classification": "PSEUDONYMOUS", "content_retained": False, "price_gbp": 0}
    digest_hex = es._sha256_hex(entry)
    message = f"{es.GAIP_PURPOSE}:{digest_hex}"
    signed = dict(entry, receipt_id="ac-" + base64.b32encode(bytes.fromhex(digest_hex)).decode().lower()[:12],
                  entry_sha256=digest_hex, signature_status="SIGNED",
                  signature={"alg": "Ed25519", "kid": gaip_kid(k["notary"]), "sig": vtr.b64u(k["notary"].sign(message.encode())),
                             "purpose": es.GAIP_PURPOSE, "signed_message": message})
    if tamper == "entry":  # a field changed after signing, with the stored digest left as it was
        signed["kind"] = "TOLD"
    elif tamper == "resigned-digest":  # a field changed and the digest and message rewritten, with the old signature kept
        signed["kind"] = "TOLD"
        d2 = es._sha256_hex({k2: v for k2, v in signed.items() if k2 not in es.GAIP_UNDIGESTED})
        signed["entry_sha256"] = d2
        signed["signature"] = dict(signed["signature"], signed_message=f"{es.GAIP_PURPOSE}:{d2}")
    chain, previous = [], h(b"test record before this entry")
    for obs in (signed, {"test_observation": 1}, {"test_observation": 2}):
        record = {"previous_record_sha256": previous, "observation": obs}
        previous = es._sha256_hex(record)
        chain.append(dict(record, record_sha256=previous))
    if break_chain:
        chain[1] = {"previous_record_sha256": h(b"another record"), "observation": chain[1]["observation"]}
    return {"entry": signed, "chain": chain}, chain[-1]["record_sha256"] if not break_chain else previous


def foreign() -> int:
    k = {"registry": vtr.Key.generate(), "ts": vtr.Key.generate(), "build": vtr.Key.generate(),
         "gate": vtr.Key.generate(), "mcp": vtr.Key.generate("Ed25519"), "spare": vtr.Key.generate(),
         "notary": vtr.Key.generate("Ed25519")}
    acta_jwk = dict(k["mcp"].jwk(), kid=F_ISS["mcp"])
    keys = {F_ISS["registry"]: {"keys": [k["registry"].jwk(), k["spare"].jwk()]}, F_ISS["ts"]: k["ts"].jwks(),
            F_ISS["build"]: k["build"].jwks(), F_ISS["gate"]: k["gate"].jwks(), F_ISS["mcp"]: {"keys": [acta_jwk]},
            F_ISS["notary"]: {"keys": [gaip_jwk(k["notary"])]}}
    profile = foreign_profile(k)
    (HERE / "profile-foreign.json").write_text(json.dumps(profile, indent=2) + "\n")
    FOREIGN.mkdir(parents=True, exist_ok=True)
    for old in FOREIGN.glob("*.json"):
        old.unlink()
    notary, head = gaip(k)
    good = {"registry": scitt(k), "build": dsse_svr(k), "gate": vaara(k), "mcp": acta(k), "notary": notary}
    anchors = {F_ISS["notary"]: [hashlib.sha256(b"an older test head").hexdigest(), head]}
    base = {"error_rate": 0.01}
    windowed = dict(acta_jwk, valid_until=rfc3339(NOW - 3600))
    A = "accepted"
    all_ok = {"registry": A, "build": A, "gate": A, "mcp": A, "notary": A}
    cases = [
        ("all-accepted", "Every source verifies and the evaluation meets the profile.", {}, {}, all_ok, "meets"),
        ("scitt-bad-signature", "The signed statement's payload was changed after signing.",
         {"registry": scitt(k, tamper=True)}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("scitt-wrong-issuer", "The statement's CWT iss is another issuer.",
         {"registry": scitt(k, iss="https://other-registry.example")}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("scitt-unlisted-key", "The registry signs with a key it publishes and the profile does not list.",
         {"registry": scitt(k, key="spare")}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("scitt-no-receipt", "The statement carries no COSE Receipt and the profile names a transparency service.",
         {"registry": scitt(k, receipt=False)}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("scitt-receipt-bad-proof", "The inclusion proof leads to another root.",
         {"registry": scitt(k, bad_path=True)}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("scitt-receipt-other-service", "The COSE Receipt names a transparency service the profile does not name.",
         {"registry": scitt(k, ts_iss="https://other-transparency.example")}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("scitt-stale", "The statement is forty days old and the source allows thirty.",
         {"registry": scitt(k, iat=NOW - 40 * DAY)}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("scitt-detached", "The statement's payload is detached, so no field can be read.",
         {"registry": scitt(k, detached=True)}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("scitt-es256-identifier", "The statement names ES256 (-7), which RFC 9864 deprecates and RFC 9053 defines.",
         {"registry": scitt(k, alg=-7)}, {}, all_ok, "meets"),
        ("scitt-malformed", "The registry object is not CBOR.",
         {"registry": vtr.b64u(b"\x9f\x01\x02")}, {}, dict(all_ok, registry="refused"), "incomplete"),
        ("svr-property-absent", "The attestation verifies and does not list the property, which never reads as a pass.",
         {"build": dsse_svr(k, props=("EXAMPLE_SLSA_BUILD_LEVEL_3",))}, {}, all_ok, "incomplete"),
        ("svr-raw-signature", "The DSSE signature is the 64-byte r and s form.",
         {"build": dsse_svr(k, der=False)}, {}, all_ok, "meets"),
        ("svr-wrong-predicate", "The statement carries version 0.1 of the predicate.",
         {"build": dsse_svr(k, ptype="https://in-toto.io/attestation/svr/v0.1")}, {}, dict(all_ok, build="refused"), "incomplete"),
        ("svr-tampered-payload", "The statement was changed after signing.",
         {"build": dsse_svr(k, tamper=True)}, {}, dict(all_ok, build="refused"), "incomplete"),
        ("svr-other-verifier", "verifier.id names another verifier.",
         {"build": dsse_svr(k, verifier="https://verifier.example/policy-engine/v2")}, {}, dict(all_ok, build="refused"), "incomplete"),
        ("vaara-block", "The Vaara gate blocked the action, and the profile's rule turns that into a review.",
         {"gate": vaara(k, decision="block")}, {}, all_ok, "does_not_meet"),
        ("vaara-hs256", "An HS256 receipt cannot be checked by a third party.",
         {"gate": vaara(k, alg="HS256")}, {}, dict(all_ok, gate="refused"), "incomplete"),
        ("vaara-alg-mismatch", "The envelope alg and the issuer block alg differ.",
         {"gate": vaara(k, block_alg="RS256")}, {}, dict(all_ok, gate="refused"), "incomplete"),
        ("vaara-execution-receipt", "An execution receipt records what followed and carries no decision.",
         {"gate": vaara(k, execution=True)}, {}, dict(all_ok, gate="refused"), "incomplete"),
        ("acta-flat-shape", "The Acta receipt uses the older flat shape.",
         {"mcp": acta(k, flat=True)}, {}, dict(all_ok, mcp="refused"), "incomplete"),
        ("acta-issuer-mismatch", "The payload's issuer_id differs from signature.kid.",
         {"mcp": acta(k, issuer_id="example:issuer:someone-else")}, {}, dict(all_ok, mcp="refused"), "incomplete"),
        ("acta-carried-key", "The payload carries a public key.",
         {"mcp": acta(k, carried=True)}, {}, dict(all_ok, mcp="refused"), "incomplete"),
        ("acta-outside-window", "The Acta key's validity window closed before the receipt was issued.",
         {}, {"keys": {F_ISS["mcp"]: {"keys": [windowed]}}}, dict(all_ok, mcp="refused"), "incomplete"),
        ("provider-value-removed", "The provider wrote data_residency_satisfied itself while the registry statement fails, and the value is removed.",
         {"registry": scitt(k, tamper=True)}, {"evidence": {"error_rate": 0.01, "data_residency_satisfied": True}},
         dict(all_ok, registry="refused"), "incomplete"),
        ("absent-source", "No Acta receipt was supplied.",
         {"mcp": None}, {}, dict(all_ok, mcp="absent"), "incomplete"),
        ("subject-checked", "The relying party names another subject, and every source is about this one.",
         {}, {"subject": "urn:example:service:other"},
         {"registry": "refused", "build": "refused", "gate": "refused", "mcp": "refused", "notary": "refused"}, "incomplete"),
        ("gaip-entry-changed", "A field of the act entry was changed after signing and its stored digest was left as it was.",
         {"notary": gaip(k, tamper="entry")[0]}, {}, dict(all_ok, notary="refused"), "incomplete"),
        ("gaip-bad-signature", "A field was changed and the digest and signed message rewritten, with the old signature kept.",
         {"notary": gaip(k, tamper="resigned-digest")[0]}, {}, dict(all_ok, notary="refused"), "incomplete"),
        ("gaip-retired-key", "The key set marks the act log key retired, and the source accepts only active keys.",
         {}, {"keys": {F_ISS["notary"]: {"keys": [gaip_jwk(k["notary"], status="retired")]}}}, dict(all_ok, notary="refused"), "incomplete"),
        ("gaip-chain-break", "The second chain record does not name the first.",
         {"notary": gaip(k, break_chain=True)[0]}, {}, dict(all_ok, notary="refused"), "incomplete"),
        ("gaip-unanchored", "The chain ends at a head the relying party does not know from any anchor.",
         {}, {"anchors": {F_ISS["notary"]: [hashlib.sha256(b"an older test head").hexdigest()]}}, dict(all_ok, notary="refused"), "incomplete"),
        ("gaip-no-anchors", "The relying party knows no anchored chain head for the act log.",
         {}, {"anchors": {}}, dict(all_ok, notary="refused"), "incomplete"),
        ("gaip-other-kind", "The act log recorded an act of another kind, and the profile's rule halts on it.",
         {"notary": gaip(k, kind="TOLD")[0]}, {"anchors": "kind-told"}, all_ok, "does_not_meet"),
        ("gaip-stale", "The act was recorded eight days ago and the source allows seven.",
         {"notary": gaip(k, recorded=NOW - 8 * DAY)[0]}, {"anchors": "stale"}, dict(all_ok, notary="refused"), "incomplete"),
    ]
    for name, title, objs, extra, statuses, standing in cases:
        objects = dict(good)
        for label, value in objs.items():
            if value is None:
                objects.pop(label)
            else:
                objects[label] = value
        issuer_keys = copy.deepcopy(keys)
        issuer_keys.update(extra.get("keys", {}))
        evidence = extra.get("evidence", base)
        subject = extra.get("subject")
        case_anchors = extra.get("anchors", anchors)
        if isinstance(case_anchors, str):  # a case whose own chain ends at its own head
            last = objects["notary"]["chain"][-1]["record_sha256"]
            case_anchors = {F_ISS["notary"]: anchors[F_ISS["notary"]] + [last]}
        decoded = {lab: (vtr.unb64u(o) if lab == "registry" else o) for lab, o in objects.items()}
        out = es.evidence_from_sources(profile, decoded, issuer_keys, evidence, NOW, subject, case_anchors)
        got = {r["source"]: r["status"] for r in out["report"]}
        result = vtr.determination(profile, out["evidence"])["standing"]["result"]
        if got != statuses or result != standing:
            print(f"FAIL  foreign {name}: {got} {result} {json.dumps(out['report'], indent=2)}")
            return 1
        case = {"description": f"Test data. {title}", "profile": "profile-foreign.json", "issuer_keys": issuer_keys,
                "objects": objects, "evidence": evidence, "now": NOW, "subject": subject, "anchors": case_anchors,
                "expect": {"sources": statuses, "standing": standing}, "output": out}
        (FOREIGN / f"{name}.json").write_text(json.dumps(case, indent=2) + "\n")
    print(f"wrote {len(cases)} foreign receipt vectors to {FOREIGN.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
