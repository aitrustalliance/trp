#!/usr/bin/env python3
"""TRP interoperability for AARM, the Autonomous Action Runtime Management specification.

AARM defines a runtime system that intercepts an AI agent's actions and decides each one with ALLOW, DENY, MODIFY,
STEP_UP or DEFER before it runs, and signs a receipt for every action. This adapter works in both directions.

    python adapters/aarm/aarm_trp.py evidence records.json [--aarm-key KEY_ID=PUBLIC.pem ...] > evidence.json
    python adapters/aarm/aarm_trp.py receipts records.json --profile P --key issuer.pem --iss URL --sub URI > r.jws
    python adapters/aarm/aarm_trp.py decision --profile P --evidence evidence.json > decision.json

evidence reads AARM records and writes one TRP (Trust Requirements Profile) evidence object per record. It reads
receipts, normalized action records, bare decision records and the aarm.action and aarm.decision telemetry events.
receipts evaluates each record against a TRP profile and signs one VTR (Verifiable Trust Receipt) per record, which
carries the AARM decision as the action's outcome and chains to the previous receipt. decision turns a TRP evaluation
into an AARM decision record with the published decision fields.

The adapter reads only field names and values the AARM documentation publishes, in the aarm-dev/docs repository and
in arXiv 2602.09433. It copies no parameter value, principal, approver or delegation party into the evidence, and
it never fetches anything.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import itertools
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

SPEC = {
    "name": "Autonomous Action Runtime Management (AARM)",
    "repository": "https://github.com/aarm-dev/docs",
    "commit": "8eff208b98786b2c9a578b26cb7eaca440ec4020",
    "paper": "arXiv:2602.09433v1",
    "retrieved": "2026-11-04",
}
ADAPTER = {"name": "aarm", "version": "1.0.0", "spec": SPEC}

DECISIONS = ("ALLOW", "DENY", "MODIFY", "STEP_UP", "DEFER")  # R4 of the AARM conformance requirements
OUTCOMES = {"ALLOW": "allow", "MODIFY": "allow", "DENY": "stop", "STEP_UP": "escalate", "DEFER": "escalate"}
IDENTITY_LEVELS = ("human", "service", "agent", "session", "scope")  # R6, by the names the receipt schema uses
DELEGATION_FIELDS = ("delegator", "delegatee", "scope", "issued_at", "expires_at")
READ_EVENTS = ("aarm.action", "aarm.decision")
APPROVER_SCHEME = "aarm-approver"
SIGNING_ALGORITHM = "Ed25519"  # the one algorithm the AARM documentation shows signing code for

KNOWN = {
    "receipt": {"receipt_id", "version", "action", "decision", "context", "approval", "execution", "signature"},
    "action": {"action_id", "timestamp", "tool", "operation", "parameters", "identity", "context", "risk_signals"},
    "decision": {
        "result",
        "policy_id",
        "policy",
        "reason",
        "risk_level",
        "confidence",
        "alignment",
        "modifications",
        "approvers",
    },
    "event": {
        "event_type",
        "timestamp",
        "session_id",
        "severity",
        "action",
        "identity",
        "decision",
        "execution",
        "context",
    },
}

DATE_TIME = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:([Zz])|([+-])(\d{2}):(\d{2}))"
)


class RecordError(ValueError):
    """A record set or a key the adapter cannot read. The message says why."""


def parse_utc(value: object) -> dt.datetime | None:
    """An RFC 3339 time with a Z or a numeric offset, as a time in UTC, or None when the value is not one."""
    if not isinstance(value, str):
        return None
    m = DATE_TIME.fullmatch(value)
    if not m:
        return None
    try:
        year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
        micro = int((m.group(7) or "0")[:6].ljust(6, "0"))
        offset = dt.timedelta(0)
        if m.group(9):
            sign = 1 if m.group(9) == "+" else -1
            offset = sign * dt.timedelta(hours=int(m.group(10)), minutes=int(m.group(11)))
        local = dt.datetime(year, month, day, hour, minute, second, micro, tzinfo=dt.timezone(offset))
    except ValueError:
        return None
    return local.astimezone(dt.timezone.utc)


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# ---------------------------------------------------------------- records


def record_kind(record: Mapping[str, Any]) -> str:
    """receipt, event, action, decision or unrecognized, from the members the record carries."""
    if "receipt_id" in record:
        return "receipt"
    if isinstance(record.get("event_type"), str) and record["event_type"].startswith("aarm."):
        return "event"
    if "action_id" in record and "tool" in record:
        return "action"
    if "result" in record:
        return "decision"
    return "unrecognized"


class View:
    """The parts of one AARM record the evidence draws on, whatever the record's kind."""

    def __init__(self, record: Mapping[str, Any]) -> None:
        self.record = record
        self.kind = record_kind(record)
        self.action: Any = None
        self.identity: Any = None
        self.decision: Any = None
        self.has_execution = False
        self.execution: Any = None
        self.approval: Any = None
        self.signature: Any = None
        if self.kind == "receipt":
            self.action = record.get("action")
            if isinstance(self.action, dict):
                self.identity = self.action.get("requester_context", self.action.get("identity"))
            self.decision = record.get("decision")
            self.approval = record.get("approval")
            self.signature = record.get("signature")
        elif self.kind == "event" and record["event_type"] in READ_EVENTS:
            self.action = record.get("action")
            self.identity = record.get("identity")
            self.decision = record.get("decision")
        elif self.kind == "action":
            self.action = record
            self.identity = record.get("identity")
        elif self.kind == "decision":
            self.decision = record
        if self.kind in ("receipt", "event") and "execution" in record:
            self.has_execution = True
            self.execution = record["execution"]

    @property
    def result(self) -> str | None:
        """The decision's result when it is one of the five AARM decisions."""
        value = self.decision.get("result") if isinstance(self.decision, dict) else self.decision
        return value if isinstance(value, str) and value in DECISIONS else None

    @property
    def policy(self) -> dict[str, Any]:
        """The policy reference of the decision, from decision.policy or from decision.policy_id."""
        d: dict[str, Any] = self.decision if isinstance(self.decision, dict) else {}
        p: dict[str, Any] = d["policy"] if isinstance(d.get("policy"), dict) else {}
        return {
            "policy_id": p.get("policy_id", d.get("policy_id")),
            "version": p.get("version"),
            "hash": p.get("hash"),
        }


def problems_of(v: View) -> list[str]:
    """Fields the record carries in a form the AARM documentation does not give them. Names fields, never values."""
    out: list[str] = []
    r = v.record
    if v.kind == "unrecognized":
        return ["the record is no AARM receipt, action, decision or telemetry event the adapter reads"]
    if v.kind == "event" and r["event_type"] not in READ_EVENTS:
        return [f"telemetry event {r['event_type']} carries no decision on an action"]
    if v.kind == "receipt":
        for name in ("receipt_id", "version"):
            if not _text(r.get(name)):
                out.append(f"{name} is missing or not a non-empty string")
        if not isinstance(v.action, dict):
            out.append("action is missing or not an object")
        if "decision" not in r:
            out.append("decision is missing")
        if "signature" in r and not signature_fields(v.signature):
            out.append("signature does not carry algorithm, key_id and value as strings")
        if "context" in r and not isinstance(r["context"], dict):
            out.append("context is not an object")
    if isinstance(v.action, dict):
        a = v.action
        for name in ("action_id", "tool", "operation"):
            if not _text(a.get(name)):
                out.append(f"action.{name} is missing or not a non-empty string")
        if v.kind != "event":
            if parse_utc(a.get("timestamp")) is None:
                out.append("action.timestamp is missing or not an RFC 3339 time")
            if not isinstance(a.get("parameters"), dict):
                out.append("action.parameters is missing or not an object")
        if "risk_signals" in a and not (
            isinstance(a["risk_signals"], dict) and all(_number(x) for x in a["risk_signals"].values())
        ):
            out.append("action.risk_signals is not an object of numbers")
    if v.identity is not None or v.kind in ("receipt", "action"):
        if not isinstance(v.identity, dict):
            out.append("the identity block is missing or not an object")
        else:
            for name in IDENTITY_LEVELS:
                if name in v.identity and not _text(v.identity[name]):
                    out.append(f"identity {name} is not a non-empty string")
    if v.decision is not None or v.kind in ("receipt", "decision"):
        out.extend(decision_problems(v.decision))
    if v.has_execution and v.execution is not None:
        e = v.execution
        if not isinstance(e, dict):
            out.append("execution is neither null nor an object")
        else:
            for name in ("started_at", "completed_at"):
                if name in e and parse_utc(e[name]) is None:
                    out.append(f"execution.{name} is not an RFC 3339 time")
            if "success" in e and not isinstance(e["success"], bool):
                out.append("execution.success is not a boolean")
            start, end = parse_utc(e.get("started_at")), parse_utc(e.get("completed_at"))
            if start and end and end < start:
                out.append("execution.completed_at is earlier than execution.started_at")
    if v.approval is not None:
        ap = v.approval
        if not isinstance(ap, dict):
            out.append("approval is neither null nor an object")
        else:
            if "granted" in ap and not isinstance(ap["granted"], bool):
                out.append("approval.granted is not a boolean")
            if "approver" in ap and ap["approver"] is not None and not _text(ap["approver"]):
                out.append("approval.approver is not a non-empty string")
            if "timestamp" in ap and parse_utc(ap["timestamp"]) is None:
                out.append("approval.timestamp is not an RFC 3339 time")
    return out


def decision_problems(d: object) -> list[str]:
    if isinstance(d, str):
        return [] if d in DECISIONS else ["decision is not one of ALLOW, DENY, MODIFY, STEP_UP or DEFER"]
    if not isinstance(d, dict):
        return ["decision is missing or neither an object nor a string"]
    out = []
    if d.get("result") not in DECISIONS:
        out.append("decision.result is not one of ALLOW, DENY, MODIFY, STEP_UP or DEFER")
    if "policy" in d:
        p = d["policy"]
        if not isinstance(p, dict) or any(k in p and not _text(p[k]) for k in ("policy_id", "version", "hash")):
            out.append("decision.policy does not carry policy_id, version and hash as strings")
    for name in ("policy_id", "reason"):
        if name in d and not _text(d[name]):
            out.append(f"decision.{name} is not a non-empty string")
    if "confidence" in d and not (_number(d["confidence"]) and 0 <= d["confidence"] <= 1):
        out.append("decision.confidence is not a number from 0 to 1")
    if "alignment" in d and d["alignment"] is not None and not _number(d["alignment"]):
        out.append("decision.alignment is not a number")
    if "modifications" in d and d["modifications"] is not None and not isinstance(d["modifications"], dict):
        out.append("decision.modifications is neither null nor an object")
    if (
        "approvers" in d
        and d["approvers"] is not None
        and not (isinstance(d["approvers"], list) and all(_text(x) for x in d["approvers"]))
    ):
        out.append("decision.approvers is not a list of strings")
    return out


def signature_fields(sig: object) -> bool:
    return isinstance(sig, dict) and all(_text(sig.get(k)) for k in ("algorithm", "key_id", "value"))


def delegation_broken(v: View) -> bool:
    """True when the identity block carries a delegation chain that does not cover the action. Each link carries the
    five documented fields and was issued at or before the action and expires after it. Each delegatee is the next
    delegator, and the chain starts at the human and ends at the agent the block names."""
    identity = v.identity
    if not isinstance(identity, dict) or "delegation_chain" not in identity:
        return False
    chain = identity["delegation_chain"]
    when = parse_utc(v.action.get("timestamp")) if isinstance(v.action, dict) else None
    if not isinstance(chain, list) or not chain or when is None:
        return True
    for link in chain:
        if not isinstance(link, dict) or not all(_text(link.get(k)) for k in DELEGATION_FIELDS):
            return True
        issued, expires = parse_utc(link["issued_at"]), parse_utc(link["expires_at"])
        if issued is None or expires is None or not issued <= when < expires:
            return True
    if any(a["delegatee"] != b["delegator"] for a, b in itertools.pairwise(chain)):
        return True
    if _text(identity.get("human")) and chain[0]["delegator"] != identity["human"]:
        return True
    return bool(_text(identity.get("agent")) and chain[-1]["delegatee"] != identity["agent"])


# ---------------------------------------------------------------- AARM receipt signatures


def signing_input(receipt: Mapping[str, Any]) -> bytes:
    """The bytes an AARM receipt signature covers, as the AARM documentation's ReceiptGenerator computes them. That is
    Python's json.dumps of every member except signature, with sorted keys, no spaces and non-ASCII characters escaped.
    It is not RFC 8785."""
    content = {k: v for k, v in receipt.items() if k != "signature"}
    return json.dumps(content, sort_keys=True, separators=(",", ":")).encode()


def check_signature(receipt: Mapping[str, Any], keys: Mapping[str, Any]) -> tuple[bool | None, str | None]:
    """(valid, reason) for an Ed25519 receipt signature under the published public keys, by key_id. valid is None
    when the receipt uses an algorithm the AARM documentation gives no signing code for, so the adapter cannot check
    it."""
    from cryptography.exceptions import InvalidSignature

    sig = receipt.get("signature")
    if not signature_fields(sig):
        return False, "the receipt carries no well-formed signature"
    assert isinstance(sig, dict)
    if sig["algorithm"] != SIGNING_ALGORITHM:
        return None, f"algorithm {sig['algorithm']} is not checked"
    key = keys.get(sig["key_id"])
    if key is None:
        return False, "no public key for the receipt's key_id"
    try:
        raw = base64.b64decode(sig["value"], validate=True)
    except ValueError:
        return False, "the signature value is not base64"
    try:
        key.verify(raw, signing_input(receipt))
    except InvalidSignature:
        return False, "the signature does not verify"
    return True, None


# Encodings of the eight small-order points on edwards25519 with the sign bit cleared. A key that is one of them, or whose y
# coordinate is not below the field prime, cannot bind a signature to a record.
_SMALL_ORDER_ED25519 = frozenset(bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
))


def _small_order_ed25519(raw: bytes) -> bool:
    masked = raw[:31] + bytes([raw[31] & 0x7F])
    return masked in _SMALL_ORDER_ED25519 or int.from_bytes(masked, "little") >= 2 ** 255 - 19


def load_keys(pairs: Sequence[str]) -> dict[str, Any]:
    """key_id to Ed25519 public key, from KEY_ID=PATH pairs naming PEM public keys."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    keys: dict[str, Any] = {}
    for pair in pairs:
        key_id, sep, path = pair.rpartition("=")
        if not sep or not key_id or not path:
            raise RecordError(f"--aarm-key takes KEY_ID=PATH, and {pair!r} is not")
        try:
            key = serialization.load_pem_public_key(Path(path).read_bytes())
        except (OSError, ValueError) as err:
            raise RecordError(f"cannot read the public key in {path} ({err})") from None
        if not isinstance(key, Ed25519PublicKey):
            raise RecordError(f"the key in {path} is not an Ed25519 public key")
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if _small_order_ed25519(raw):
            raise RecordError(f"the key in {path} is a small-order Ed25519 point")
        keys[key_id] = key
    return keys


# ---------------------------------------------------------------- evidence


def evidence(record: Mapping[str, Any], keys: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """TRP evidence for one AARM record. A field is left out only when the record has nothing to compute it from, so a
    profile that inspects it reports the assessment incomplete instead of reading silence as a pass."""
    if not isinstance(record, Mapping):
        raise RecordError("an AARM record is not a JSON object")
    v = View(record)
    problems = problems_of(v)
    out: dict[str, Any] = {"aarm_record_problems": len(problems), "aarm_decision_known": v.result is not None}
    if v.result is not None:
        out["aarm_decision"] = v.result
    out["aarm_receipt_signed"] = v.kind == "receipt" and signature_fields(v.signature)
    signature_note = None
    if keys is not None and out["aarm_receipt_signed"]:
        valid, signature_note = check_signature(record, keys)
        if valid is not None:
            out["aarm_signature_valid"] = valid
    if isinstance(v.decision, dict):
        p = v.policy
        out["aarm_policy_bound"] = _text(p["version"]) or _text(p["hash"])
    elif v.decision is not None:
        out["aarm_policy_bound"] = False
    if isinstance(v.identity, dict):
        levels = {k for k in IDENTITY_LEVELS if _text(v.identity.get(k))}
        if v.kind == "event" and _text(record.get("session_id")):
            levels.add("session")
        out["aarm_identity_levels_bound"] = len(levels)
        out["aarm_delegation_broken"] = delegation_broken(v)
    if v.has_execution:
        executed = isinstance(v.execution, dict)
        out["aarm_executed"] = executed
        if isinstance(v.approval, dict) and isinstance(v.approval.get("granted"), bool):
            out["aarm_approval_granted"] = v.approval["granted"]
        if v.result is not None:
            approved = isinstance(v.approval, dict) and v.approval.get("granted") is True
            out["aarm_executed_without_authorization"] = executed and (
                v.result in ("DENY", "DEFER") or (v.result == "STEP_UP" and not approved)
            )
    scores = v.action.get("risk_signals") if isinstance(v.action, dict) else None
    if isinstance(scores, dict) and _number(scores.get("injection_score")):
        out["aarm_injection_score"] = scores["injection_score"]
    if isinstance(v.decision, dict) and _number(v.decision.get("confidence")) and 0 <= v.decision["confidence"] <= 1:
        out["aarm_decision_confidence"] = v.decision["confidence"]
    a = v.action if isinstance(v.action, dict) else {}
    sig = v.signature if isinstance(v.signature, dict) else {}
    out["_source"] = {
        "adapter": ADAPTER,
        "kind": v.kind,
        "receipt_id": record.get("receipt_id") if v.kind == "receipt" else None,
        "action_id": a.get("action_id"),
        "tool": a.get("tool"),
        "operation": a.get("operation"),
        "policy": v.policy,
        "signature": {"algorithm": sig.get("algorithm"), "key_id": sig.get("key_id"), "note": signature_note},
        "problems": problems,
        "unrecognized_fields": sorted(k for k in record if k not in KNOWN.get(v.kind, set())),
    }
    return out


# ---------------------------------------------------------------- VTR receipts


def _vtr() -> Any:
    sys.path.insert(0, str(ROOT / "vtr" / "tools"))
    import vtr

    return vtr


def receipt_claims(
    profile: Mapping[str, Any],
    record: Mapping[str, Any],
    ev: Mapping[str, Any],
    iss: str,
    sub: str,
    mode: str = "observed",
    iat: int | None = None,
    prev: str | None = None,
) -> dict[str, Any]:
    """VTR claims for one AARM record and its evidence. The outcome is the AARM decision on the action, and the mode
    defaults to observed, since the TRP evaluation judged a decision AARM already enforced."""
    vtr = _vtr()
    v = View(record)
    opt: dict[str, Any] = {}
    a = v.action if isinstance(v.action, dict) else {}
    if _text(a.get("tool")):
        opt["tool"] = {"name": a["tool"], **({"target": a["operation"]} if _text(a.get("operation")) else {})}
        if isinstance(a.get("parameters"), dict):
            opt["input_digest"] = vtr.digest(
                {"tool": a["tool"], "operation": a.get("operation"), "parameters": a["parameters"]}
            )
    if v.result is not None:
        opt["outcome"] = OUTCOMES[v.result]
        p = v.policy
        if _text(p["policy_id"]) and _text(p["version"]):
            opt["evaluators"] = [{"name": p["policy_id"], "version": p["version"], "decision": v.result}]
    ap = v.approval
    if (
        v.result == "STEP_UP"
        and isinstance(ap, dict)
        and isinstance(ap.get("granted"), bool)
        and _text(ap.get("approver"))
        and parse_utc(ap.get("timestamp")) is not None
    ):
        opt["escalation"] = {
            "decided_by": {"scheme": APPROVER_SCHEME, "value": ap["approver"]},
            "decision": "approved" if ap["granted"] else "denied",
            "decided_at": ap["timestamp"],
        }
    if isinstance(v.identity, dict) and _text(v.identity.get("agent")):
        opt["agent"] = {"id": v.identity["agent"]}
    if prev is not None:
        opt["prev"] = prev
    claims: dict[str, Any] = vtr.claims_for(profile, dict(ev), iss=iss, sub=sub, mode=mode, iat=iat, **opt)
    return claims


def receipts(
    profile: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
    key: Any,
    iss: str,
    sub: str,
    keys: Mapping[str, Any] | None = None,
    mode: str = "observed",
    iat: int | None = None,
) -> list[tuple[dict[str, Any], dict[str, Any], str]]:
    """(evidence, claims, compact JWS) for each record in order, each receipt chained to the one before by prev."""
    vtr = _vtr()
    out = []
    prev = None
    for record in records:
        ev = evidence(record, keys)
        claims = receipt_claims(profile, record, ev, iss, sub, mode, iat, prev)
        out.append((ev, claims, vtr.sign(claims, key)))
        prev = vtr.digest(claims)
    return out


# ---------------------------------------------------------------- export of a TRP outcome as an AARM decision


def profile_hash(profile: Mapping[str, Any]) -> str:
    """sha256: and the hexadecimal SHA-256 of the RFC 8785 canonical profile, the hash the VTR trp_ref digest gives in
    base64url."""
    sys.path.insert(0, str(ROOT / "tools"))
    import evaluate

    return "sha256:" + hashlib.sha256(evaluate.canonical_json(dict(profile)).encode("utf-8")).hexdigest()


def decision_record(profile: Mapping[str, Any], ev: Mapping[str, Any]) -> dict[str, Any]:
    """An AARM decision record for one TRP evaluation, with the fields the AARM receipt schema gives a decision.

    A met halt or block_startup rule gives DENY and a met require_review rule gives STEP_UP. An incomplete assessment
    gives DEFER, since AARM defers an action whose context is insufficient. Otherwise a standing that does not meet the
    profile gives DENY, a restricted response gives STEP_UP and a full response gives ALLOW. TRP has no outcome that
    changes an action's parameters, so the export never writes MODIFY."""
    vtr = _vtr()
    out = vtr.evaluator_output(dict(profile), dict(ev))
    det = vtr.determination(dict(profile), dict(ev))
    standing = det["standing"]
    name = f"TRP profile {profile['trp_id']} {profile['version']}"
    met = [(r["rule"], r["action"]) for r in out["hard_rules_triggered"]]
    if met:
        rules = " and ".join(f"rule:{r} ({action})" for r, action in met)
        blocking = any(action in ("halt", "block_startup") for _, action in met)
        result = "DENY" if blocking else "STEP_UP"
        reason = f"{name} met {rules}."
    elif standing["result"] == "incomplete":
        result = "DEFER"
        open_clauses = " and ".join(x["clause"] for x in det["results"] if x["outcome"] == "inconclusive")
        reason = f"The assessment against {name} is incomplete, with {open_clauses} inconclusive."
    elif standing["result"] == "does_not_meet" or standing["response"] in ("suspended", "revoked"):
        result = "DENY"
        reason = f"Standing {standing['band']} does not meet {name}."
    elif standing["response"] == "restricted":
        result = "STEP_UP"
        reason = f"Standing {standing['band']} meets {name} with a restricted response."
    else:
        result = "ALLOW"
        reason = f"Standing {standing['band']} meets {name}."
    return {
        "result": result,
        "policy_id": profile["trp_id"],
        "policy": {"policy_id": profile["trp_id"], "version": profile["version"], "hash": profile_hash(profile)},
        "reason": reason,
    }


# ---------------------------------------------------------------- command line


def read_records(path: str) -> list[dict[str, Any]]:
    """Records from a JSON object, a JSON array of objects or JSON Lines."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as err:
        raise RecordError(f"cannot read {path} ({err.strerror})") from None
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        items = []
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError as err:
                    raise RecordError(f"{path} line {n} is not JSON ({err.msg})") from None
    if not items or not all(isinstance(x, dict) for x in items):
        raise RecordError(f"{path} carries no JSON object records")
    return items


def read_object(path: str, label: str) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise RecordError(f"the {label} {path} is not a readable JSON file") from None
    if not isinstance(value, dict):
        raise RecordError(f"the {label} {path} is not a JSON object")
    return value


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Turn AARM records into TRP evidence and VTR receipts, and back.")
    sub = ap.add_subparsers(dest="command", required=True)
    ev = sub.add_parser("evidence", help="one TRP evidence object per AARM record")
    ev.add_argument("records")
    ev.add_argument("--aarm-key", action="append", default=[], help="KEY_ID=PATH of an AARM Ed25519 public key")
    rc = sub.add_parser("receipts", help="one VTR receipt per AARM record, as compact JWS lines")
    rc.add_argument("records")
    rc.add_argument("--profile", required=True)
    rc.add_argument("--key", required=True, help="PEM private key of the VTR issuer")
    rc.add_argument("--iss", required=True)
    rc.add_argument("--sub", required=True, help="the subject of every receipt, as a URI")
    rc.add_argument("--mode", default="observed", choices=["enforced", "test", "shadow", "observed"])
    rc.add_argument("--iat", type=int, help="issue time in Unix seconds, default now")
    rc.add_argument("--aarm-key", action="append", default=[], help="KEY_ID=PATH of an AARM Ed25519 public key")
    dc = sub.add_parser("decision", help="an AARM decision record for one TRP evaluation")
    dc.add_argument("--profile", required=True)
    dc.add_argument("--evidence", required=True)
    args = ap.parse_args(argv)
    try:
        if args.command == "decision":
            record = decision_record(read_object(args.profile, "profile"), read_object(args.evidence, "evidence"))
            json.dump(record, sys.stdout, indent=2)
            print()
            return 0
        records = read_records(args.records)
        keys = load_keys(args.aarm_key) if args.aarm_key else None
        if args.command == "evidence":
            results = [evidence(r, keys) for r in records]
            if len(results) == 1:
                json.dump(results[0], sys.stdout, indent=2, sort_keys=True)
                print()
            else:
                for item in results:
                    print(json.dumps(item, sort_keys=True))
            return 0
        vtr = _vtr()
        issuer = vtr.Key.load(args.key)
        profile = read_object(args.profile, "profile")
        for _, _, jws in receipts(profile, records, issuer, args.iss, args.sub, keys, args.mode, args.iat):
            print(jws)
        return 0
    except RecordError as err:
        print(f"aarm_trp: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
