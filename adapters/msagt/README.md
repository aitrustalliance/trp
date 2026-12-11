# TRP Evidence Adapter For The Microsoft Agent Governance Toolkit

`msagt_trp.py` reads the records the Microsoft Agent Governance Toolkit (AGT) writes about an AI agent and turns them into TRP (Trust Requirements Profile) evidence. Both reference evaluators and the Verifiable Trust Receipt (VTR) emitter then judge the agent against any profile that declares those fields. The toolkit decides each action at runtime, and TRP judges whether the record of those decisions meets a profile.

The flight recorder format is Proven, since the check runs the adapter on every `audit_log` row the toolkit's own `FlightRecorder` wrote in one run of version 5.0.0 at commit `6b2e03f`, and the adapter verifies that recording's hash chain and content hashes. The other formats are Built, meaning the adapter converts them as the toolkit documents them at the same commit and passes its checks on samples copied from that documentation, with no record from a running toolkit.

## Records Read

| Record | Recognized By | Source | Status |
|---|---|---|---|
| Flight recorder row | `trace_id`, `timestamp`, `agent_id`, `tool_name`, a `policy_verdict` of `pending`, `allowed`, `blocked`, `shadow` or `error`, and the `entry_hash` and `content_hash` columns | `audit_log` table written by `agent-governance-python/agent-os/modules/control-plane/src/agent_control_plane/flight_recorder.py` | Proven |
| Agent OS audit entry | `timestamp`, `event_type`, `agent_id`, `action` and a `decision` of `allow`, `deny`, `escalate` or `warn` | `docs/specs/AUDIT-COMPLIANCE-1.0.md` Section 4.1, Appendix A.1 and A.2 | Built |
| Agent Mesh audit entry | `entry_id`, `timestamp`, `event_type`, `agent_did`, `action` | `docs/specs/AUDIT-COMPLIANCE-1.0.md` Sections 4.3, 4.4 and 9.2, Appendix A.3 | Built |
| Trust score item | `agent_did`, an integer `trust_score` from 0 to 1000 and a documented `trust_level` | `docs/studio/openapi.yaml`, `TrustScoreItem` | Built |

`agent_did` is the agent's Decentralized Identifier (DID). An input file can be one JSON record, a JSON array such as the rows `FlightRecorder.get_log()` returns, a paginated response with `items` or `entries`, a table dump with `tables` and `rows`, or JSON Lines as the toolkit's JSONL audit backend writes them.

## Evidence Written

| Field | Type | Meaning | Written When |
|---|---|---|---|
| `msagt_records_read` | number | Records in the input | Always |
| `msagt_policy_decisions` | number | Policy decisions read for the agent. A flight recorder `allowed` or `error` row counts as an allow and a `blocked` row as a deny | Always |
| `msagt_unrecognized_records` | number | Records the adapter cannot read, plus Agent Mesh decisions outside the four documented outcomes | Always |
| `msagt_deny_ratio` | number | Share of the agent's decisions that were `deny` | The agent has at least one decision |
| `msagt_decision_latency_ms_max` | number | Slowest decision, from Agent OS `latency_ms` | An Agent OS entry carries `latency_ms` |
| `msagt_trust_score` | number | The toolkit's trust score for the agent, the lowest when there are several | A trust score item names the agent |
| `msagt_pending_traces` | number | Flight recorder traces with no outcome yet | The agent has a flight recorder row |
| `msagt_shadow_executions` | number | Flight recorder traces answered with a simulated result | The agent has a flight recorder row |
| `msagt_audit_chain_intact` | boolean | Every flight recorder row and every Agent Mesh entry verifies against its own chain | The input has a flight recorder row or an Agent Mesh entry |
| `msagt_denied_action_succeeded` | boolean | An Agent Mesh entry has `policy_decision` `deny` and `outcome` `success`, or a flight recorder row is `blocked` and carries a `result` | The agent has a flight recorder row or an Agent Mesh entry with both fields |

A field is left out only when the records carry nothing to compute it from. A profile that declares it then reports the assessment incomplete, so missing records never read as a pass.

## Trust Score

The toolkit's trust score enters TRP as one scored signal, `msagt_trust_score`, and the profile's bands and hard rules set the standing. In the documentation samples a trust score of 750, tier `trusted`, is satisfied while the standing stays `incomplete` or `does_not_meet` on the other clauses.

## Flight Recorder

`FlightRecorder` keeps one SQLite `audit_log` row per tool call. `start_trace` inserts the row as `pending` and writes `entry_hash` once, the SHA-256 of `<previous_hash or genesis>:<trace_id>:<timestamp>:<agent_id>:<tool_name>:<tool_args>:pending`. Each outcome method then sets the verdict and rewrites `content_hash`, the SHA-256 of `<trace_id>:<timestamp>:<agent_id>:<tool_name>:<tool_args>:<policy_verdict>:<violation_reason>:<result>:<execution_time_ms>`, with an empty column written as `None`. The adapter recomputes both hashes for every row in `id` order and checks each `previous_hash` against the row before it.

The toolkit's own `verify_integrity` checks the links and the content hash. The adapter also recomputes `entry_hash`, which catches an edit to the fields written when the trace started, and it fails a row with no `content_hash`, which `verify_integrity` skips. Neither hash is keyed or signed, so anyone who can rewrite the whole log can rebuild every hash, and the check shows such a rewrite still verifies. An external anchor or a signed receipt closes that gap.

`log_violation` sets `blocked` and leaves `result` alone, so a `blocked` row that carries a `result` had an outcome recorded for an action the policy blocked. The adapter reads that as a denied action that ran. `log_error` records a call the policy allowed that then failed, so `error` counts as an allow decision. `pending` and `shadow` rows are counted on their own and never as decisions.

The recording in `fixtures/flight-recorder-audit-log.json` contains four traces for `agent-demo`. `file_read` was allowed with a result, `http_post` was blocked for egress to an unapproved domain, `db_delete` ran in shadow execution and `file_write` ended in an error. The toolkit's `verify_integrity` returned valid for all four rows, and the adapter verifies the same chain. Under the example profile the recording does not meet, since one deny in three decisions puts the deny ratio in its critical range. `fixtures/flight-recorder-runner.py` is the script that made the recording, and `fixtures/sources.json` records how the recording was made and which toolkit commit it came from.

## Agent Mesh Audit Chain

Section 4.4 of the audit specification hashes nine fields of an Agent Mesh entry with SHA-256. The adapter recomputes that hash for every Agent Mesh entry in input order and checks each `previous_hash` against the entry before it. It checks the whole chain even when `--agent` narrows everything else, since the chain links entries of every agent. The first entry's `previous_hash` is not checked, because a log segment can start partway through a chain.

The documentation and the code differ on one detail, where Section 4.4 asks for JSON with no extra whitespace and `AuditEntry.compute_hash` in `agent-governance-python/agent-mesh/src/agentmesh/governance/audit.py` at the same commit calls `json.dumps(data, sort_keys=True)`, which writes a space after each comma and colon. The adapter accepts a stored hash that matches either form. Both forms hash the timestamp as Python's `datetime.isoformat()` writes it.

## Documentation Gaps

- These gaps cover the documented formats, and the flight recorder format, which comes from rows the toolkit recorded, has none of them.
- The Agent Mesh sample in Appendix A.3 carries a `previous_hash` equal to the SHA-256 of empty input and an `entry_hash` equal to the SHA3-256 of empty input. Neither is the Section 4.4 hash of that entry, so the adapter reports the documented chain as broken. A chain recorded from a running toolkit is the evidence that would show the hash check agrees with the toolkit.
- The Agent Hypervisor specification lists the `KillResult` fields with Python types such as `datetime` and `KillReason`, and the audit specification names the `AGENT_KILLED` event with `kill_reason` only as a typical payload field. Neither document shows a serialized kill switch record, so the adapter does not read one. A kill switch record counts toward `msagt_unrecognized_records`, and the example profile sends the agent to review.
- The trust score record in Section 9.3 of the AgentMesh Identity and Trust specification lists `dimensions` as a map and `calculated_at` as a datetime with no serialized form. The adapter reads the Studio `TrustScoreItem`, whose OpenAPI schema is exact. The documentation shows no complete `TrustScoreItem`, so the check builds one from the example value of each property.
- Governance events (audit specification Section 6.3), the Studio `Decision` and the Studio `AuditLogEntry` appear as field tables with no full instance, and the adapter does not read them yet. Studio audit entries also leave out fields Section 4.4 hashes, so they cannot carry a verifiable chain.

## Example Profile

`profiles/msagt-governed-agent.trp.json` halts the agent when a hash chain breaks or a denied action ran, and sends it to review when a record cannot be read. Scored signals cover the deny ratio and the slowest decision. The toolkit's own trust score is one more scored signal and never sets the standing on its own. A deployment that writes only Agent OS audit entries leaves both halt rules inconclusive under this profile, so its assessment stays incomplete.

## Files

| File | Purpose |
|---|---|
| `msagt_trp.py` | The adapter, Python standard library only |
| `profiles/msagt-governed-agent.trp.json` | Example profile for an agent the toolkit governs |
| `fixtures/flight-recorder-audit-log.json` | Every `audit_log` row from one run of the toolkit's `FlightRecorder`, with its `verify_integrity` result, byte for byte |
| `fixtures/flight-recorder-runner.py` | The script that made the recording, which no check runs |
| `fixtures/*.json`, `fixtures/*.yaml` | The other fixtures, samples copied verbatim from the toolkit documentation |
| `fixtures/sources.json` | Source, commit, status and copy method of each fixture, with the runner command for the recording |

## Use

```bash
python adapters/msagt/msagt_trp.py audit.jsonl trust-scores.json --agent did:mesh:abc123 > evidence.json
python tools/evaluate.py adapters/msagt/profiles/msagt-governed-agent.trp.json evidence.json
node tools/evaluate.js adapters/msagt/profiles/msagt-governed-agent.trp.json evidence.json
python vtr/tools/vtr_emit.py --profile adapters/msagt/profiles/msagt-governed-agent.trp.json --evidence evidence.json \
  --key issuer.pem --iss https://evaluator.example.com --sub did:mesh:abc123 > receipt.jws
```

`--agent` takes an `agent_id` or an `agent_did`. Without it every record counts toward one subject, and trust scores for more than one agent are refused. A broken chain prints its first fault on standard error.

## Checks

```bash
pip install jsonschema cryptography && python tests/msagt_check.py
```

The check verifies the recorded flight recorder chain and content hashes, then shows which edit each hash catches on edited copies of the recording. It runs the adapter on the recording, on each documentation fixture alone and on the documentation fixtures together. For each run the Python and Node.js evaluators must write the same output, and a receipt from the VTR emitter must verify in the Python and Node.js verifiers. The check also runs the hash verifier on chains derived from the documented sample. Those show the verifier is consistent with itself and say nothing about the toolkit's own hashes.
