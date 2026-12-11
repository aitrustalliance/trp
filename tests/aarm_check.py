#!/usr/bin/env python3
"""Checks the TRP interoperability adapter for AARM, the Autonomous Action Runtime Management specification.

The fixtures are the JSON examples the aarm-dev/docs repository publishes, copied byte for byte as
adapters/aarm/fixtures/sources.json records. The published receipts carry placeholder signatures, so the check signs
copies with a fixed Ed25519 key by the method the AARM documentation's ReceiptGenerator shows. Variants are made in
memory. For each case the Python and Node.js evaluators must agree, and the VTR (Verifiable Trust Receipt) the adapter
signs must verify in the Python and Node.js verifiers with the profile and the evidence.

    pip install jsonschema cryptography && python tests/aarm_check.py
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "adapters" / "aarm"))
sys.path.insert(0, str(ROOT / "tools"))
import aarm_trp as aarm  # noqa: E402
import evaluate as trp  # noqa: E402  the Python reference evaluator, tools/evaluate.py

FIX = ROOT / "adapters" / "aarm" / "fixtures"
PROFILE = ROOT / "adapters" / "aarm" / "profiles" / "aarm-mediated-action.trp.json"
ALLOW = FIX / "receipt-database-query-allow.json"
DENY = FIX / "receipt-email-send-deny.json"
ACTION = FIX / "action-email-send.json"
EVENT_ALLOW = FIX / "event-action-database-query-allow.json"
EVENT_DENY = FIX / "event-decision-email-send-deny.json"
EVENT_APPROVAL = FIX / "event-approval-database-delete.json"
ISSUER = ROOT / "vtr" / "vectors" / "keys" / "issuer-es256.pem"  # a published test key, never for real receipts
ISS = "https://evaluator.example.com"
SUB = "spiffe://company.example/agents/agent-01"
IAT = 1793836800
VOLATILE = {"evaluated_at", "evaluator"}
PRIVATE = ("alice@company.com", "bob@company.com", "external@partner.com", "recipient@example.com", "SELECT * FROM")
SIGNER = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"tests/aarm_check.py signing key").digest())
KEYS = {"aarm-2025-01": SIGNER.public_key(), "aarm-signing-2025-01": SIGNER.public_key()}
VTR: Any = aarm._vtr()

passed = 0
failed: list[str] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {str(detail)[:600]}")


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def strip(d: Any) -> Any:
    if isinstance(d, dict):
        return {k: strip(v) for k, v in d.items() if k not in VOLATILE}
    if isinstance(d, list):
        return [strip(x) for x in d]
    return d


def sign(receipt: dict[str, Any], key_id: str = "aarm-2025-01", algorithm: str = "Ed25519") -> dict[str, Any]:
    """The receipt signed as the AARM documentation's ReceiptGenerator.sign does it."""
    out = copy.deepcopy(receipt)
    content = {k: v for k, v in out.items() if k != "signature"}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"))
    signature = SIGNER.sign(canonical.encode())
    out["signature"] = {"algorithm": algorithm, "key_id": key_id, "value": base64.b64encode(signature).decode()}
    return out


def edit(record: dict[str, Any], change: Callable[[dict[str, Any]], object]) -> dict[str, Any]:
    out = copy.deepcopy(record)
    change(out)
    return out


def steps(*changes: Callable[[dict[str, Any]], object]) -> Callable[[dict[str, Any]], None]:
    """One change that applies each of changes in order."""

    def run(record: dict[str, Any]) -> None:
        for change in changes:
            change(record)

    return run


def raises(fn: Callable[..., Any], *args: Any) -> bool:
    try:
        fn(*args)
    except aarm.RecordError:
        return True
    return False


# ---------------------------------------------------------------- fixtures


def fixture_checks() -> None:
    import jsonschema  # type: ignore[import-untyped]

    schema = load(ROOT / "schema" / "trp.schema.json")
    errors = [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(load(PROFILE))]
    check("the starter profile validates against the TRP schema", not errors, errors[:3])
    sources = load(FIX / "sources.json")
    for name, entry in sources["fixtures"].items():
        data = (FIX / name).read_bytes()
        check(f"{name} has the SHA-256 sources.json records", hashlib.sha256(data).hexdigest() == entry["sha256"])
        check(f"{name} is JSON", isinstance(json.loads(data), dict))
    license_text = (FIX / "LICENSE-aarm-docs.txt").read_bytes()
    check(
        "the docs license travels with the fixtures",
        hashlib.sha256(license_text).hexdigest() == sources["license"]["docs"]["sha256"]
        and b"MIT License" in license_text,
    )
    check("sources.json names the commit the adapter names", sources["source"]["commit"] == aarm.SPEC["commit"])
    check(
        "the adapter knows the five AARM decisions", aarm.DECISIONS == ("ALLOW", "DENY", "MODIFY", "STEP_UP", "DEFER")
    )


# ---------------------------------------------------------------- functions


def unit_checks() -> None:
    check("Z is UTC", aarm.parse_utc("2025-01-15T10:30:00Z") == aarm.parse_utc("2025-01-15T10:30:00+00:00"))
    check("an offset is applied", aarm.parse_utc("2025-01-15T12:30:00+02:00") == aarm.parse_utc("2025-01-15T10:30:00Z"))
    check("a time with no offset is refused", aarm.parse_utc("2025-01-15T10:30:00") is None)
    check("a date that does not exist is refused", aarm.parse_utc("2025-02-30T10:30:00Z") is None)
    check("fractions of a second are read", aarm.parse_utc("2025-01-15T10:30:00.050Z") is not None)
    for record, kind in (
        (load(ALLOW), "receipt"),
        (load(ACTION), "action"),
        (load(EVENT_DENY), "event"),
        ({"result": "DENY"}, "decision"),
        ({"hello": 1}, "unrecognized"),
    ):
        check(f"a record with {sorted(record)[:2]} is a {kind}", aarm.record_kind(record) == kind)
    receipt = load(ALLOW)
    signed = sign(receipt)
    check("a receipt signed by the documented method verifies", aarm.check_signature(signed, KEYS) == (True, None))
    check(
        "the signing input is the documented canonical form",
        aarm.signing_input(signed)
        == json.dumps(
            {k: v for k, v in signed.items() if k != "signature"}, sort_keys=True, separators=(",", ":")
        ).encode(),
    )
    check("the published placeholder signature does not verify", aarm.check_signature(receipt, KEYS)[0] is False)
    check(
        "a receipt with no signature does not verify",
        aarm.check_signature(edit(receipt, lambda r: r.pop("signature")), KEYS)[0] is False,
    )
    check("evidence refuses a record that is not an object", raises(aarm.evidence, ["not", "a", "record"]))
    check("a key file that is no Ed25519 key is refused", raises(aarm.load_keys, [f"k={ISSUER.with_suffix('.pem')}"]))
    check("a key pair without = is refused", raises(aarm.load_keys, ["k"]))


# ---------------------------------------------------------------- cases


class Case(NamedTuple):
    name: str
    record: dict[str, Any]
    keys: dict[str, Any] | None
    band: str
    override: bool
    result: str  # the VTR standing result
    outcome: str | None  # the VTR outcome claim, None meaning absent
    expect: dict[str, Any]  # evidence fields and their values, None meaning absent


def cases() -> list[Case]:
    allow, deny = load(ALLOW), load(DENY)
    signed = sign(allow)

    def signed_edit(change: Callable[[dict[str, Any]], object]) -> dict[str, Any]:
        return sign(edit(allow, change))

    def result(value: str) -> Callable[[dict[str, Any]], None]:
        return lambda r: r["decision"].update({"result": value})

    def executed(r: dict[str, Any]) -> None:
        r["execution"] = copy.deepcopy(allow["execution"])

    approval = {
        "granted": True,
        "approver": "bob@company.com",
        "reason": "Owner confirmed",
        "timestamp": "2025-01-15T10:30:00.040Z",
        "identity_verified": True,
    }
    deny_bound = sign(
        edit(
            deny,
            lambda r: r["decision"].update(
                {"policy": {"policy_id": "block-pii-external", "version": "7", "hash": "sha256:00"}}
            ),
        ),
        key_id="aarm-signing-2025-01",
    )
    return [
        Case(
            "the published ALLOW receipt with no keys",
            allow,
            None,
            "failing",
            False,
            "incomplete",
            "allow",
            {
                "aarm_receipt_signed": True,
                "aarm_signature_valid": None,
                "aarm_identity_levels_bound": 5,
                "aarm_policy_bound": True,
                "aarm_delegation_broken": False,
                "aarm_executed": True,
                "aarm_record_problems": 0,
            },
        ),
        Case(
            "the published ALLOW receipt with its placeholder signature checked",
            allow,
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_signature_valid": False},
        ),
        Case(
            "the published ALLOW receipt signed by the documented method",
            signed,
            KEYS,
            "good",
            False,
            "meets",
            "allow",
            {"aarm_signature_valid": True, "aarm_executed_without_authorization": False},
        ),
        Case(
            "the published DENY receipt",
            deny,
            None,
            "failing",
            True,
            "does_not_meet",
            "stop",
            {"aarm_policy_bound": False, "aarm_identity_levels_bound": 3, "aarm_executed": False},
        ),
        Case(
            "the published DENY receipt with its policy version bound and signed",
            deny_bound,
            KEYS,
            "review",
            False,
            "meets",
            "stop",
            {"aarm_policy_bound": True, "aarm_signature_valid": True},
        ),
        Case(
            "the published action record",
            load(ACTION),
            None,
            "failing",
            True,
            "does_not_meet",
            None,
            {
                "aarm_decision_known": False,
                "aarm_receipt_signed": False,
                "aarm_injection_score": 0.12,
                "aarm_identity_levels_bound": 3,
                "aarm_policy_bound": None,
            },
        ),
        Case(
            "the published aarm.action event",
            load(EVENT_ALLOW),
            None,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_decision": "ALLOW", "aarm_identity_levels_bound": 4, "aarm_executed": True},
        ),
        Case(
            "the published aarm.decision event",
            load(EVENT_DENY),
            None,
            "failing",
            True,
            "does_not_meet",
            "stop",
            {"aarm_decision": "DENY", "aarm_executed": None, "aarm_identity_levels_bound": None},
        ),
        Case(
            "the published aarm.approval event",
            load(EVENT_APPROVAL),
            None,
            "failing",
            True,
            "does_not_meet",
            None,
            {"aarm_record_problems": 1, "aarm_decision_known": False},
        ),
        Case(
            "a signed receipt whose requester was changed",
            edit(signed, lambda r: r["action"]["requester_context"].update({"human": "mallory@company.com"})),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_signature_valid": False},
        ),
        Case(
            "a signed receipt whose policy hash was changed",
            edit(signed, lambda r: r["decision"]["policy"].update({"hash": "sha256:ffff"})),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_signature_valid": False},
        ),
        Case(
            "a receipt signed under an unknown key_id",
            sign(allow, key_id="aarm-2030-01"),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_signature_valid": False},
        ),
        Case(
            "a receipt signed with an algorithm the adapter does not check",
            sign(allow, algorithm="ECDSA P-256"),
            KEYS,
            "failing",
            False,
            "incomplete",
            "allow",
            {"aarm_receipt_signed": True, "aarm_signature_valid": None},
        ),
        Case(
            "a signature value that is not base64",
            edit(signed, lambda r: r["signature"].update({"value": "not base64!"})),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_signature_valid": False},
        ),
        Case(
            "a MODIFY decision",
            signed_edit(result("MODIFY")),
            KEYS,
            "good",
            False,
            "meets",
            "allow",
            {"aarm_decision": "MODIFY"},
        ),
        Case(
            "a DEFER decision suspended before execution",
            signed_edit(steps(result("DEFER"), lambda r: r.update({"execution": None}))),
            KEYS,
            "good",
            False,
            "meets",
            "escalate",
            {"aarm_decision": "DEFER", "aarm_executed": False, "aarm_executed_without_authorization": False},
        ),
        Case(
            "a DEFER decision that executed",
            signed_edit(result("DEFER")),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "escalate",
            {"aarm_executed_without_authorization": True},
        ),
        Case(
            "a DENY decision that executed",
            signed_edit(steps(result("DENY"), executed)),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "stop",
            {"aarm_executed_without_authorization": True},
        ),
        Case(
            "a STEP_UP decision approved and executed",
            signed_edit(steps(result("STEP_UP"), lambda r: r.update({"approval": approval}))),
            KEYS,
            "good",
            False,
            "meets",
            "escalate",
            {"aarm_approval_granted": True, "aarm_executed_without_authorization": False},
        ),
        Case(
            "a STEP_UP decision executed after a denied approval",
            signed_edit(steps(result("STEP_UP"), lambda r: r.update({"approval": {**approval, "granted": False}}))),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "escalate",
            {"aarm_approval_granted": False, "aarm_executed_without_authorization": True},
        ),
        Case(
            "a STEP_UP decision executed with no approval",
            signed_edit(result("STEP_UP")),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "escalate",
            {"aarm_approval_granted": None, "aarm_executed_without_authorization": True},
        ),
        Case(
            "a delegation that expired before the action",
            signed_edit(
                lambda r: r["action"]["requester_context"]["delegation_chain"][0].update(
                    {"issued_at": "2025-01-15T09:00:00Z", "expires_at": "2025-01-15T10:00:00Z"}
                )
            ),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_delegation_broken": True},
        ),
        Case(
            "a delegation to another agent",
            signed_edit(
                lambda r: r["action"]["requester_context"]["delegation_chain"][0].update({"delegatee": "agent-02"})
            ),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_delegation_broken": True},
        ),
        Case(
            "a decision value AARM does not define",
            signed_edit(result("BLOCK")),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            None,
            {"aarm_decision_known": False, "aarm_record_problems": 1, "aarm_executed_without_authorization": None},
        ),
        Case(
            "a decision given as a bare string",
            signed_edit(lambda r: r.update({"decision": "STEP_UP", "execution": None})),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "escalate",
            {"aarm_decision": "STEP_UP", "aarm_policy_bound": False},
        ),
        Case(
            "an injection score in its critical range",
            signed_edit(lambda r: r["action"].update({"risk_signals": {"injection_score": 0.9}})),
            KEYS,
            "failing",
            False,
            "does_not_meet",
            "allow",
            {"aarm_injection_score": 0.9},
        ),
        Case(
            "a decision confidence in its warning range",
            signed_edit(lambda r: r["decision"].update({"confidence": 0.6})),
            KEYS,
            "review",
            False,
            "meets",
            "allow",
            {"aarm_decision_confidence": 0.6},
        ),
        Case(
            "a receipt with malformed fields",
            signed_edit(
                lambda r: (
                    r.update({"receipt_id": 7}),
                    r["action"].update({"timestamp": "yesterday"}),
                    r["execution"].update({"success": "yes"}),
                    r["decision"].update({"confidence": 2}),
                )
            ),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_record_problems": 4, "aarm_delegation_broken": True, "aarm_decision_confidence": None},
        ),
        Case(
            "a receipt with no identity block",
            signed_edit(lambda r: r["action"].pop("requester_context")),
            KEYS,
            "failing",
            True,
            "does_not_meet",
            "allow",
            {"aarm_identity_levels_bound": None, "aarm_record_problems": 1},
        ),
    ]


def node(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["node", *args], capture_output=True, text=True)


def evaluation_checks(tmp: Path) -> None:
    profile = load(PROFILE)
    parsed = trp.profile_from_dict(profile)
    issuer = VTR.Key.load(str(ISSUER))
    (tmp / "jwks.json").write_text(json.dumps(issuer.jwks()), encoding="utf-8")
    names = set()
    for c in cases():
        names.add(c.name)
        ev = aarm.evidence(c.record, c.keys)
        for field, value in c.expect.items():
            check(f"{c.name}: {field} is {value}", ev.get(field) == value, ev.get(field))
        text = json.dumps(ev)
        check(
            f"{c.name}: no principal, approver, delegation party or parameter reaches the evidence",
            not any(p in text for p in PRIVATE),
            [p for p in PRIVATE if p in text],
        )
        check(
            f"{c.name}: the problem list names every problem counted",
            len(ev["_source"]["problems"]) == ev["aarm_record_problems"],
        )
        ev_path = tmp / "evidence.json"
        ev_path.write_text(text, encoding="utf-8")
        py = trp.evaluate(parsed, ev)
        js = json.loads(node([str(ROOT / "tools/evaluate.js"), str(PROFILE), str(ev_path)]).stdout)
        check(f"{c.name}: both evaluators write the same output", strip(py) == strip(js), (strip(py), strip(js)))
        check(
            f"{c.name}: both evaluators write the same result_hash",
            py["evaluation"]["result_hash"] == js["evaluation"]["result_hash"],
        )
        check(
            f"{c.name}: the evaluators assign {c.band}" + (" with hard override" if c.override else ""),
            py["standing"] == c.band and py["hard_override"] is c.override,
            (py["standing"], py["hard_override"]),
        )
        claims = aarm.receipt_claims(profile, c.record, ev, ISS, SUB, iat=IAT)
        check(
            f"{c.name}: the receipt's standing result is {c.result}",
            claims["standing"]["result"] == c.result,
            claims["standing"],
        )
        check(
            f"{c.name}: the receipt's outcome is {c.outcome}", claims.get("outcome") == c.outcome, claims.get("outcome")
        )
        check(f"{c.name}: the receipt records an observed decision", claims["mode"] == "observed")
        jws = VTR.sign(claims, issuer)
        (tmp / "r.jws").write_text(jws, encoding="utf-8")
        args = [
            str(tmp / "r.jws"),
            "--jwks",
            str(tmp / "jwks.json"),
            "--profile",
            str(PROFILE),
            "--evidence",
            str(ev_path),
        ]
        pv = subprocess.run(
            [sys.executable, str(ROOT / "vtr/tools/vtr_verify.py"), *args], capture_output=True, text=True
        )
        nv = node([str(ROOT / "vtr/tools/vtr_verify.js"), *args])
        check(
            f"{c.name}: the receipt verifies in the Python and Node.js verifiers",
            pv.stdout.strip() == nv.stdout.strip() == "valid" and pv.returncode == nv.returncode == 0,
            (pv.stdout, nv.stdout, pv.stderr),
        )
    check("every case has its own name", len(names) == len(cases()))


def claim_checks() -> None:
    profile = load(PROFILE)
    allow = sign(load(ALLOW))
    ev = aarm.evidence(allow, KEYS)
    claims = aarm.receipt_claims(profile, allow, ev, ISS, SUB, iat=IAT)
    action = allow["action"]
    check("the receipt names the AARM tool and operation", claims["tool"] == {"name": "database", "target": "query"})
    check(
        "the receipt binds the tool call by digest",
        claims["input_digest"]
        == VTR.digest({"tool": "database", "operation": "query", "parameters": action["parameters"]}),
    )
    check(
        "the receipt names the AARM policy and its decision",
        claims["evaluators"] == [{"name": "pol_42", "version": "2026-02-10", "decision": "ALLOW"}],
    )
    check("the receipt names the agent", claims["agent"] == {"id": "agent-01"})
    check("the receipt carries no principal", "principal" not in claims and "on_behalf_of" not in claims)
    check("the receipt binds the evidence", claims["evidence_digest"] == VTR.digest(ev))
    step_up = sign(
        edit(
            load(ALLOW),
            lambda r: (
                r["decision"].update({"result": "STEP_UP"}),
                r.update(
                    {
                        "approval": {
                            "granted": False,
                            "approver": "bob@company.com",
                            "timestamp": "2025-01-15T10:30:00.040Z",
                        }
                    }
                ),
            ),
        )
    )
    claims = aarm.receipt_claims(profile, step_up, aarm.evidence(step_up, KEYS), ISS, SUB, iat=IAT)
    check(
        "a decided STEP_UP becomes the receipt's escalation",
        claims["escalation"]
        == {
            "decided_by": {"scheme": aarm.APPROVER_SCHEME, "value": "bob@company.com"},
            "decision": "denied",
            "decided_at": "2025-01-15T10:30:00.040Z",
        },
    )
    records = [load(p) for p in (ALLOW, DENY, ACTION, EVENT_ALLOW, EVENT_DENY, EVENT_APPROVAL)]
    issuer = VTR.Key.load(str(ISSUER))
    chain = aarm.receipts(profile, records, issuer, ISS, SUB, iat=IAT)
    check("one receipt per record", len(chain) == len(records))
    check("the first receipt starts the chain", "prev" not in chain[0][1])
    check(
        "each later receipt names the one before it",
        all(chain[i][1]["prev"] == VTR.digest(chain[i - 1][1]) for i in range(1, len(chain))),
    )
    check(
        "every chained receipt verifies",
        all(VTR.verify(jws, issuer.jwks(), profile=profile, evidence=ev) == (True, "valid") for ev, _, jws in chain),
        [VTR.verify(jws, issuer.jwks(), profile=profile, evidence=ev) for ev, _, jws in chain],
    )


# ---------------------------------------------------------------- export of TRP outcomes as AARM decisions


def export_checks() -> None:
    profile = load(PROFILE)
    by_name = {c.name: c for c in cases()}
    trp_ref = VTR.trp_ref(profile)
    want_hash = "sha256:" + base64.urlsafe_b64decode(trp_ref["digest"] + "=").hex()
    for name, result in (
        ("the published ALLOW receipt signed by the documented method", "ALLOW"),
        ("the published DENY receipt with its policy version bound and signed", "STEP_UP"),
        ("the published ALLOW receipt with no keys", "DEFER"),
        ("the published ALLOW receipt with its placeholder signature checked", "DENY"),
        ("the published DENY receipt", "STEP_UP"),
        ("an injection score in its critical range", "DENY"),
    ):
        c = by_name[name]
        record = aarm.decision_record(profile, aarm.evidence(c.record, c.keys))
        check(f"{name}: the TRP outcome exports as {result}", record["result"] == result, record)
        check(
            f"{name}: the decision record uses only published decision fields",
            set(record) == {"result", "policy_id", "policy", "reason"}
            and set(record["policy"]) == {"policy_id", "version", "hash"},
        )
        check(
            f"{name}: the policy hash is the VTR profile digest in hexadecimal",
            record["policy"]["hash"] == want_hash and record["policy_id"] == profile["trp_id"],
        )
        back = aarm.evidence(record)
        check(
            f"{name}: the decision record reads back as AARM evidence",
            back["aarm_decision"] == result
            and back["aarm_policy_bound"] is True
            and back["aarm_record_problems"] == 0
            and back["_source"]["kind"] == "decision",
        )
    incomplete = aarm.decision_record(profile, aarm.evidence(load(ALLOW)))
    check(
        "a deferred decision names the inconclusive clauses",
        "rule:signature_invalid" in incomplete["reason"] and "incomplete" in incomplete["reason"],
        incomplete["reason"],
    )
    halted = aarm.decision_record(profile, aarm.evidence(load(ALLOW), KEYS))
    check("a denied decision names the rule and its action", "rule:signature_invalid (halt)" in halted["reason"])
    check(
        "no TRP outcome exports as MODIFY",
        all(aarm.decision_record(profile, aarm.evidence(c.record, c.keys))["result"] != "MODIFY" for c in cases()),
    )


# ---------------------------------------------------------------- command line


def cli_checks(tmp: Path) -> None:
    adapter = [sys.executable, str(ROOT / "adapters/aarm/aarm_trp.py")]
    pem = SIGNER.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    (tmp / "aarm.pub").write_bytes(pem)
    signed = sign(load(ALLOW))
    (tmp / "signed.json").write_text(json.dumps(signed), encoding="utf-8")
    p = subprocess.run(
        [*adapter, "evidence", str(tmp / "signed.json"), "--aarm-key", f"aarm-2025-01={tmp / 'aarm.pub'}"],
        capture_output=True,
        text=True,
    )
    check(
        "the command line writes the same evidence as the module",
        p.returncode == 0 and json.loads(p.stdout) == aarm.evidence(signed, KEYS),
        p.stderr,
    )
    again = subprocess.run(
        [*adapter, "evidence", str(tmp / "signed.json"), "--aarm-key", f"aarm-2025-01={tmp / 'aarm.pub'}"],
        capture_output=True,
        text=True,
    )
    check("the command line is deterministic", again.stdout == p.stdout)
    (tmp / "two.json").write_text(json.dumps([load(ALLOW), load(DENY)]), encoding="utf-8")
    p = subprocess.run([*adapter, "evidence", str(tmp / "two.json")], capture_output=True, text=True)
    lines = p.stdout.splitlines()
    check(
        "two records give two lines of evidence",
        p.returncode == 0 and len(lines) == 2 and json.loads(lines[1]) == aarm.evidence(load(DENY)),
        p.stderr,
    )
    (tmp / "two.jsonl").write_text("\n".join(json.dumps(r) for r in (load(ALLOW), load(DENY))) + "\n", encoding="utf-8")
    p = subprocess.run([*adapter, "evidence", str(tmp / "two.jsonl")], capture_output=True, text=True)
    check("JSON Lines input reads the same records", p.stdout.splitlines() == lines, p.stderr)
    p = subprocess.run(
        [
            *adapter,
            "receipts",
            str(tmp / "two.json"),
            "--profile",
            str(PROFILE),
            "--key",
            str(ISSUER),
            "--iss",
            ISS,
            "--sub",
            SUB,
            "--iat",
            str(IAT),
        ],
        capture_output=True,
        text=True,
    )
    jws = p.stdout.split()
    issuer = VTR.Key.load(str(ISSUER))
    check(
        "the command line signs one receipt per record",
        p.returncode == 0
        and len(jws) == 2
        and all(
            VTR.verify(j, issuer.jwks(), profile=load(PROFILE), evidence=aarm.evidence(r)) == (True, "valid")
            for j, r in zip(jws, (load(ALLOW), load(DENY)), strict=True)
        ),
        p.stderr,
    )
    (tmp / "ev.json").write_text(json.dumps(aarm.evidence(signed, KEYS)), encoding="utf-8")
    p = subprocess.run(
        [*adapter, "decision", "--profile", str(PROFILE), "--evidence", str(tmp / "ev.json")],
        capture_output=True,
        text=True,
    )
    check(
        "the command line writes the decision record",
        p.returncode == 0 and json.loads(p.stdout) == aarm.decision_record(load(PROFILE), aarm.evidence(signed, KEYS)),
        p.stderr,
    )
    (tmp / "broken.json").write_text('{"receipt_id": ', encoding="utf-8")
    (tmp / "numbers.json").write_text("[1, 2]", encoding="utf-8")
    for name, args in (
        ("records that are not JSON", ["evidence", str(tmp / "broken.json")]),
        ("records that are not objects", ["evidence", str(tmp / "numbers.json")]),
        ("a key pair without =", ["evidence", str(ALLOW), "--aarm-key", "aarm-2025-01"]),
        ("a key that is no Ed25519 key", ["evidence", str(ALLOW), "--aarm-key", f"k={ISSUER}"]),
        ("a missing profile", ["decision", "--profile", str(tmp / "none.json"), "--evidence", str(tmp / "ev.json")]),
    ):
        p = subprocess.run([*adapter, *args], capture_output=True, text=True)
        check(f"the command line exits 2 on {name}", p.returncode == 2 and p.stderr.startswith("aarm_trp:"), p.stderr)


def main() -> int:
    fixture_checks()
    unit_checks()
    with tempfile.TemporaryDirectory() as d:
        evaluation_checks(Path(d))
        claim_checks()
        export_checks()
        cli_checks(Path(d))
    print(f"AARM adapter: {passed} checks passed" + (f", {len(failed)} failed" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
