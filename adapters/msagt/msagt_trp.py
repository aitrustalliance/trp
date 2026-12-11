#!/usr/bin/env python3
"""TRP evidence adapter for the Microsoft Agent Governance Toolkit (AGT).

Reads records the toolkit documents and writes one flat TRP (Trust Requirements Profile) evidence object, so
both reference evaluators and the VTR (Verifiable Trust Receipt) emitter can judge an agent the toolkit governs.

    python adapters/msagt/msagt_trp.py audit.jsonl trust-scores.json --agent did:mesh:abc123 > evidence.json
    python tools/evaluate.py adapters/msagt/profiles/msagt-governed-agent.trp.json evidence.json

Each record is recognized by the fields the toolkit requires, in toolkit 5.0.0 at commit 6b2e03f.

    Flight recorder row      audit_log table of agent_os/modules/control-plane/.../flight_recorder.py, checked on
                             rows the toolkit recorded
    Agent OS audit entry     docs/specs/AUDIT-COMPLIANCE-1.0.md Section 4.1, Appendix A.1 and A.2
    Agent Mesh audit entry   docs/specs/AUDIT-COMPLIANCE-1.0.md Sections 4.3, 4.4 and 9.2, Appendix A.3
    Trust score item         docs/studio/openapi.yaml, components.schemas.TrustScoreItem

Any other record, a kill switch result among them, counts toward msagt_unrecognized_records and adds nothing
else. The toolkit's trust score becomes one scored signal, msagt_trust_score. The profile's bands set the standing.

A field is left out only when the records carry nothing to compute it from, so a profile that declares it reports
the assessment incomplete instead of reading silence as a pass.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import sys
from pathlib import Path

TOOLKIT = {"name": "Microsoft Agent Governance Toolkit", "version": "5.0.0", "commit": "6b2e03f835f413f17fd505718baa67eb2b5de8fc"}

DECISIONS = {"allow", "deny", "escalate", "warn"}  # Section 2.4 Decision Outcomes
TRUST_LEVELS = {"untrusted", "probationary", "standard", "trusted", "verified_partner"}  # TrustScoreItem.trust_level
AGENT_OS_REQUIRED = ("timestamp", "event_type", "agent_id", "action", "decision")  # Section 4.1
AGENT_MESH_REQUIRED = ("entry_id", "timestamp", "event_type", "agent_did", "action")  # Section 4.3
RECORDER_REQUIRED = ("trace_id", "timestamp", "agent_id", "tool_name", "policy_verdict")  # NOT NULL columns of audit_log
RECORDER_VERDICTS = {"pending", "allowed", "blocked", "shadow", "error"}  # FlightRecorder.query_logs
# log_error records a call the policy allowed that then failed, so error counts as an allow decision. pending has no
# outcome yet and shadow returned a simulated result, so neither counts as a policy decision.
RECORDER_DECISIONS = {"allowed": "allow", "blocked": "deny", "error": "allow"}
HASHED_FIELDS = ("entry_id", "timestamp", "event_type", "agent_did", "action", "resource", "data", "outcome", "previous_hash")  # Section 4.4

FLIGHT_RECORDER = "flight_recorder_row"
AGENT_OS = "agent_os_audit_entry"
AGENT_MESH = "agent_mesh_audit_entry"
TRUST_SCORE = "trust_score_item"
UNRECOGNIZED = "unrecognized"


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def kind_of(record):
    """Which documented record this is, by its required fields, or unrecognized."""
    if not isinstance(record, dict):
        return UNRECOGNIZED
    if all(isinstance(record.get(k), str) for k in RECORDER_REQUIRED) and record["policy_verdict"] in RECORDER_VERDICTS \
            and "entry_hash" in record and "content_hash" in record:
        return FLIGHT_RECORDER
    if all(isinstance(record.get(k), str) for k in AGENT_OS_REQUIRED) and record["decision"] in DECISIONS:
        return AGENT_OS
    if all(isinstance(record.get(k), str) for k in AGENT_MESH_REQUIRED):
        return AGENT_MESH
    if isinstance(record.get("agent_did"), str) and _is_int(record.get("trust_score")) \
            and 0 <= record["trust_score"] <= 1000 and record.get("trust_level") in TRUST_LEVELS:
        return TRUST_SCORE
    return UNRECOGNIZED


def read_records(path):
    """Records from one file. A JSON object is one record, and a JSON array is a list of records. A paginated
    response is unwrapped from its `items` member (Studio API) or its `entries` member (audit collector query,
    Section 15.3.3), and a table dump with `tables` and `rows` from its `rows` member. A file that is not one JSON
    value is read as JSON Lines, the JSONL audit backend's format (Section 5.3)."""
    text = Path(path).read_text(encoding="utf-8")
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        if isinstance(value.get("items"), list) and "pagination" in value:
            return value["items"]
        if isinstance(value.get("entries"), list) and "total" in value:
            return value["entries"]
        if isinstance(value.get("rows"), list) and "tables" in value:
            return value["rows"]
    return [value]


def _iso(timestamp):
    """The timestamp as Python's datetime.isoformat() writes it, which is the form the toolkit hashes."""
    text = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
    return dt.datetime.fromisoformat(text).isoformat()


def entry_hashes(entry):
    """The Section 4.4 entry hash of an Agent Mesh audit entry, in both serializations the toolkit describes.

    Section 4.4 asks for JSON with sorted keys and no extra whitespace. AuditEntry.compute_hash in
    agent-mesh/src/agentmesh/governance/audit.py at the same commit calls json.dumps(data, sort_keys=True), which
    puts a space after each comma and colon, and hashes timestamp.isoformat(). A stored entry_hash that matches
    either form passes. Absent optional fields take the model defaults, resource null, data {}, outcome "success"
    and previous_hash "".
    """
    data = {
        "entry_id": entry["entry_id"],
        "timestamp": _iso(entry["timestamp"]),
        "event_type": entry["event_type"],
        "agent_did": entry["agent_did"],
        "action": entry["action"],
        "resource": entry.get("resource"),
        "data": entry.get("data", {}),
        "outcome": entry.get("outcome", "success"),
        "previous_hash": entry.get("previous_hash", ""),
    }
    as_implemented = json.dumps(data, sort_keys=True)
    as_specified = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return {hashlib.sha256(s.encode("utf-8")).hexdigest() for s in (as_implemented, as_specified)}


def check_chain(entries):
    """(True, None) when each entry's entry_hash is the Section 4.4 hash of its content and each previous_hash names
    the entry before it, or (False, reason). The first entry's previous_hash is not checked, since a log segment
    starts after entries the reader has not seen."""
    before = None
    for i, entry in enumerate(entries):
        stored = entry.get("entry_hash")
        label = f"entry {i} ({entry.get('entry_id')})"
        if not isinstance(stored, str) or not stored:
            return False, f"{label} carries no entry_hash"
        try:
            hashes = entry_hashes(entry)
        except (ValueError, TypeError, AttributeError) as err:
            return False, f"{label} cannot be hashed ({err})"
        if not any(hmac.compare_digest(stored, h) for h in hashes):
            return False, f"{label} entry_hash is not the Section 4.4 hash of the entry"
        if before is not None and entry.get("previous_hash") != before:
            return False, f"{label} previous_hash does not name the entry before it"
        before = stored
    return True, None


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _column(v):
    """A column value as FlightRecorder's f-strings write it. NULL is "None", and REAL is a Python float."""
    return str(float(v)) if _is_number(v) else str(v)


def recorder_entry_hash(row):
    """The chain hash FlightRecorder.start_trace writes once, at insert time, while the verdict is still pending.

    sha256("<previous_hash or 'genesis'>:<trace_id>:<timestamp>:<agent_id>:<tool_name>:<tool_args>:pending")
    """
    data = ":".join(_column(row.get(k)) for k in ("trace_id", "timestamp", "agent_id", "tool_name", "tool_args")) + ":pending"
    return _sha256(f"{row.get('previous_hash') or 'genesis'}:{data}")


def recorder_content_hash(row):
    """The content hash FlightRecorder rewrites with each outcome and verify_integrity recomputes.

    sha256("<trace_id>:<timestamp>:<agent_id>:<tool_name>:<tool_args>:<policy_verdict>:<violation_reason>:<result>:
    <execution_time_ms>")
    """
    keys = ("trace_id", "timestamp", "agent_id", "tool_name", "tool_args", "policy_verdict", "violation_reason",
            "result", "execution_time_ms")
    return _sha256(":".join(_column(row.get(k)) for k in keys))


def check_recorder_chain(rows):
    """(True, None) when every flight recorder row's entry_hash and content_hash are the hashes FlightRecorder writes
    for it and each previous_hash names the row before it, or (False, reason). Rows are taken in id order, as
    verify_integrity reads them. The toolkit's verify_integrity checks the links and the content hash. The adapter
    also recomputes entry_hash, which covers the fields written when the trace started. A row without a content_hash
    fails here, since nothing then shows its outcome fields are unaltered, where verify_integrity skips it. The first
    row's previous_hash is not checked, since a log segment can start partway through a chain."""
    if all(_is_int(r.get("id")) for r in rows):
        rows = sorted(rows, key=lambda r: r["id"])
    before = None
    for i, row in enumerate(rows):
        label = f"row {row.get('id', i)} ({row.get('trace_id')})"
        if not isinstance(row.get("entry_hash"), str):
            return False, f"{label} carries no entry_hash"
        if not hmac.compare_digest(row["entry_hash"], recorder_entry_hash(row)):
            return False, f"{label} entry_hash is not the hash FlightRecorder writes for the row"
        if not isinstance(row.get("content_hash"), str):
            return False, f"{label} carries no content_hash, so its outcome fields cannot be checked"
        if not hmac.compare_digest(row["content_hash"], recorder_content_hash(row)):
            return False, f"{label} content_hash does not match the row's fields"
        if before is not None and row.get("previous_hash") != before:
            return False, f"{label} previous_hash does not name the row before it"
        before = row["entry_hash"]
    return True, None


def chain_faults(records):
    """The first fault of each hash chain in the input, the Agent Mesh audit chain and the flight recorder chain."""
    kinds = [kind_of(r) for r in records]
    faults = []
    for kind, check in ((AGENT_MESH, check_chain), (FLIGHT_RECORDER, check_recorder_chain)):
        chained = [r for r, k in zip(records, kinds) if k == kind]
        if chained:
            ok, why = check(chained)
            if not ok:
                faults.append(f"{kind}: {why}")
    return faults


def to_evidence(records, agent=None):
    """TRP evidence for one agent, or for every record when agent is None.

    agent matches agent_id or agent_did. Each hash chain is checked over all of its records in the input, since a
    chain links the records of every agent.
    """
    kinds = [kind_of(r) for r in records]
    unrecognized = kinds.count(UNRECOGNIZED)
    mine = [(r, k) for r, k in zip(records, kinds)
            if k != UNRECOGNIZED and (agent is None or agent in (r.get("agent_id"), r.get("agent_did")))]

    decisions, latencies, scores, mesh_mine, recorder_mine = [], [], [], [], []
    for r, k in mine:
        if k == FLIGHT_RECORDER:
            recorder_mine.append(r)
            if r["policy_verdict"] in RECORDER_DECISIONS:
                decisions.append(RECORDER_DECISIONS[r["policy_verdict"]])
        elif k == AGENT_OS:
            decisions.append(r["decision"])
            if _is_number(r.get("latency_ms")):
                latencies.append(r["latency_ms"])
        elif k == AGENT_MESH:
            mesh_mine.append(r)
            pd = r.get("policy_decision")
            if pd in DECISIONS:
                decisions.append(pd)
            elif pd is not None:
                unrecognized += 1  # a decision outside the documented vocabulary
        elif k == TRUST_SCORE:
            scores.append((r["agent_did"], r["trust_score"]))

    if len({did for did, _ in scores}) > 1:
        raise ValueError("the records carry trust scores for more than one agent, so name the agent to judge")

    evidence = {
        "msagt_records_read": len(records),
        "msagt_policy_decisions": len(decisions),
        "msagt_unrecognized_records": unrecognized,
    }
    if decisions:
        evidence["msagt_deny_ratio"] = decisions.count("deny") / len(decisions)
    if latencies:
        evidence["msagt_decision_latency_ms_max"] = max(latencies)
    if scores:
        evidence["msagt_trust_score"] = min(s for _, s in scores)
    if recorder_mine:
        evidence["msagt_pending_traces"] = sum(r["policy_verdict"] == "pending" for r in recorder_mine)
        evidence["msagt_shadow_executions"] = sum(r["policy_verdict"] == "shadow" for r in recorder_mine)
    if any(k in (AGENT_MESH, FLIGHT_RECORDER) for k in kinds):
        evidence["msagt_audit_chain_intact"] = not chain_faults(records)
    ran = [r for r in mesh_mine if isinstance(r.get("policy_decision"), str) and isinstance(r.get("outcome"), str)]
    if ran or recorder_mine:
        # log_violation sets the verdict and leaves result alone, so a blocked row with a result had an outcome
        # recorded for an action the policy blocked.
        evidence["msagt_denied_action_succeeded"] = any(
            r["policy_decision"] == "deny" and r["outcome"] == "success" for r in ran) or any(
            r["policy_verdict"] == "blocked" and r.get("result") is not None for r in recorder_mine)
    return evidence


def main():
    ap = argparse.ArgumentParser(description="Convert Microsoft Agent Governance Toolkit records into TRP evidence.")
    ap.add_argument("records", nargs="+", help="JSON, JSON array or JSON Lines files of toolkit records")
    ap.add_argument("--agent", help="the agent_id or agent_did to judge. The audit chain is always checked whole")
    a = ap.parse_args()
    records = [r for p in a.records for r in read_records(p)]
    try:
        evidence = to_evidence(records, agent=a.agent)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    for fault in chain_faults(records):
        print(f"audit chain: {fault}", file=sys.stderr)
    print(json.dumps(evidence, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
