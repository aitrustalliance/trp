# AARM Interoperability Adapter

`aarm_trp.py` connects TRP (Trust Requirements Profile) and VTR (Verifiable Trust Receipt) with AARM, the Autonomous Action Runtime Management specification. An AARM system intercepts each action an AI agent takes and decides it with `ALLOW`, `DENY`, `MODIFY`, `STEP_UP` or `DEFER` before it runs, and it signs a receipt for every action. The adapter reads AARM records into TRP evidence and VTR receipts, and it writes a TRP evaluation as an AARM decision record. It follows the AARM documentation in the `aarm-dev/docs` repository at commit `8eff208` of 2026-05-25 and the paper arXiv 2602.09433v1. `docs/aarm-alignment.md` maps the AARM components onto TRP and VTR.

## Use

```bash
python adapters/aarm/aarm_trp.py evidence receipt.json --aarm-key aarm-2025-01=aarm-signing.pub > evidence.json
python tools/evaluate.py adapters/aarm/profiles/aarm-mediated-action.trp.json evidence.json
python adapters/aarm/aarm_trp.py receipts receipts.jsonl --profile adapters/aarm/profiles/aarm-mediated-action.trp.json \
  --key issuer.pem --iss https://evaluator.example.com --sub spiffe://example.com/agents/agent-01 > receipts.jws
python adapters/aarm/aarm_trp.py decision --profile adapters/aarm/profiles/aarm-mediated-action.trp.json \
  --evidence evidence.json > decision.json
```

An input file carries one JSON record, a JSON array of records or JSON Lines. `evidence` prints one evidence object for one record and one line of JSON per record for several. `--aarm-key KEY_ID=PATH` names a PEM (Privacy-Enhanced Mail) public key the AARM system publishes for receipt signatures, under the `key_id` its receipts carry. `receipts` prints one compact JWS (JSON Web Signature) per record, and each receipt after the first names the one before it in `prev`. The adapter exits 2 with a message on standard error when it cannot read its input.

## Records Read

| Record | Recognized By | Source Page | Status |
|---|---|---|---|
| Receipt | `receipt_id` | `components/receipts.mdx` and `patterns/receipt-signing.mdx` | Built |
| Normalized action | `action_id` and `tool` | `components/action-mediation.mdx` | Built |
| Decision | `result` | `components/policy-engine.mdx`, the `Decision` type | Built |
| Telemetry event | `event_type` `aarm.action` or `aarm.decision` | `components/telemetry.mdx` | Built |

Built means the adapter reads the formats as the AARM documentation publishes them and passes its checks on the published examples and on edited copies of them. No record from a running AARM system was available, so no format is Proven. A telemetry event of another type, such as `aarm.approval`, carries no decision on an action, so the adapter counts it as a record problem.

## Evidence Written

| Field | Type | Meaning | Written When |
|---|---|---|---|
| `aarm_record_problems` | number | Fields the record carries in a form the documentation does not give them | Always |
| `aarm_decision_known` | boolean | The decision is one of the five AARM decisions | Always |
| `aarm_decision` | string | `ALLOW`, `DENY`, `MODIFY`, `STEP_UP` or `DEFER` | The decision is known |
| `aarm_receipt_signed` | boolean | The record is a receipt whose `signature` carries `algorithm`, `key_id` and `value` | Always |
| `aarm_signature_valid` | boolean | The Ed25519 signature verifies under the key its `key_id` names | Keys are given and the receipt is signed with Ed25519 |
| `aarm_policy_bound` | boolean | The decision binds a policy version or a policy hash | The record carries a decision |
| `aarm_identity_levels_bound` | number | How many of `human`, `service`, `agent`, `session` and `scope` the identity block names | The record carries an identity block |
| `aarm_delegation_broken` | boolean | A delegation chain is present and does not cover the action | Same |
| `aarm_executed` | boolean | `execution` is an object | The record carries `execution` |
| `aarm_approval_granted` | boolean | `approval.granted` | `approval.granted` is a boolean |
| `aarm_executed_without_authorization` | boolean | The action ran under `DENY` or `DEFER`, or under `STEP_UP` with no granted approval | The decision is known and the record carries `execution` |
| `aarm_injection_score` | number | `action.risk_signals.injection_score` | It is a number |
| `aarm_decision_confidence` | number | `decision.confidence` | It is a number from 0 to 1 |

A field is left out only when the record carries nothing to compute it from, so a TRP profile that inspects it reports the assessment incomplete. `_source` names the adapter with its specification commit, along with the record's kind and identifiers. It also gives the policy reference, the signature's algorithm, its key identifier and each problem by field name. The evidence copies no parameter value, principal, approver or delegation party.

A delegation chain covers the action when every link carries `delegator`, `delegatee`, `scope`, `issued_at` and `expires_at` and was issued at or before the action and expires after it. Each link hands over to the next link's delegator, and the chain starts at the human and ends at the agent the identity block names.

## Receipts

| VTR Claim | From The AARM Record |
|---|---|
| `outcome` | `allow` for `ALLOW` and `MODIFY`, `stop` for `DENY`, `escalate` for `STEP_UP` and `DEFER` |
| `tool` | `{name: action.tool, target: action.operation}` |
| `input_digest` | The VTR digest of `{tool, operation, parameters}` |
| `evaluators` | `{name: policy_id, version: policy version, decision}` when the decision names both |
| `escalation` | For a `STEP_UP` with an approval that carries `granted`, `approver` and `timestamp`. `decided_by` uses the scheme `aarm-approver` |
| `agent` | `{id}` from the identity block's `agent` |
| `mode` | `observed` by default, since AARM enforced the decision before TRP judged it |
| `standing`, `results`, `coverage` and `result_digest` | The TRP evaluation of the evidence against the profile |

The standing judges the record, and the outcome reports the AARM decision on the action. A receipt that records a correct `DENY` can meet the profile with the outcome `stop`. The adapter writes no `principal`, since an AARM receipt names its human principal by an identifier such as an email address and VTR asks for pairwise identifiers where a relying party needs no stable one.

## Decision Export

`decision` writes `result`, `policy_id`, `policy` and `reason`, the fields an AARM receipt gives a decision. `policy` repeats the profile's `trp_id` as `policy_id` and adds the profile's `version` and `hash`.

| TRP Evaluation | AARM Decision |
|---|---|
| A met `halt` or `block_startup` rule | `DENY` |
| A met `require_review` rule and no stricter rule | `STEP_UP` |
| An incomplete assessment | `DEFER` |
| A standing that does not meet the profile | `DENY` |
| A standing that meets the profile with the response `restricted` | `STEP_UP` |
| A standing that meets the profile with the response `full` | `ALLOW` |

TRP has no outcome that changes an action's parameters, so the export never writes `MODIFY`. `policy.hash` is `sha256:` and the hexadecimal SHA-256 of the RFC 8785 canonical profile, which is the hash the VTR `trp_ref.digest` gives in base64url. The adapter reads its own decision records back as AARM decisions.

## Signatures

The AARM documentation signs a receipt with Ed25519 over Python's `json.dumps` of every member except `signature`, with sorted keys and no spaces, and encodes the signature in standard base64. The adapter checks a receipt the same way, with two differences. It refuses a signature value that is not strict base64, where the documentation's verifier would drop the characters it cannot read. It reports an algorithm other than Ed25519 as unchecked and leaves `aarm_signature_valid` out, since the documentation names ECDSA (Elliptic Curve Digital Signature Algorithm) P-256 and RSA as allowed and gives no signing code for them. An unknown `key_id` gives `false`, as the documentation's verifier does.

## Documentation Gaps

- The receipt examples end their hashes and signature values in three dots, so no published receipt verifies. The check signs copies of them with its own key by the documented method.
- `patterns/receipt-signing.mdx` binds a `policy_id` with no policy version or hash, which `components/receipts.mdx` lists as a MUST, so under the starter profile that example needs review.
- The two receipt examples name the identity block `requester_context` and `identity`. The adapter reads either.
- The approval record is a Python type with `granted`, `approver`, `reason`, `timestamp` and `identity_verified`, and the documentation shows no approval in JSON. The adapter reads those names and checks no example of them.
- The documentation shows no `MODIFY` or `DEFER` receipt and no record of a deferral's resolution. The check edits the published receipt to make them.
- Some threat pages show receipts with `decision` as a bare string. The adapter reads a bare string decision and reports it as binding no policy.

## Starter Profile

`profiles/aarm-mediated-action.trp.json` halts the agent when a receipt shows an action that ran without authorization, a signature that fails or a broken delegation. It sends the record to review when the receipt is unsigned, binds no policy version or hash, carries an unknown decision or has malformed fields. The identity levels the receipt binds, the injection score and the decision confidence are scored signals, and the last two are left out when a receipt carries none. Without the AARM system's public keys the signature rule stays inconclusive, so the assessment of a signed receipt is incomplete.

## License

The AARM documentation repository carries the MIT License with the notice of its documentation template, Copyright (c) 2023 Mintlify, and its README says the specification is published under the MIT License. The fixtures are copies of published JSON examples, and `fixtures/LICENSE-aarm-docs.txt` carries that license with them. The arXiv paper is under CC BY 4.0, and nothing is copied from it. The adapter and its documentation copy no AARM prose. `fixtures/sources.json` records the finding.

## Fixtures

| File | Source |
|---|---|
| `fixtures/receipt-database-query-allow.json` | The receipt example of `components/receipts.mdx` |
| `fixtures/receipt-email-send-deny.json` | The receipt example of `patterns/receipt-signing.mdx` |
| `fixtures/action-email-send.json` | The action example of `components/action-mediation.mdx` |
| `fixtures/event-action-database-query-allow.json`, `fixtures/event-decision-email-send-deny.json`, `fixtures/event-approval-database-delete.json` | The event examples of `components/telemetry.mdx` |
| `fixtures/LICENSE-aarm-docs.txt` | `LICENSE.txt` of the repository |
| `fixtures/sources.json` | Commit, page, line range and SHA-256 of every fixture, and the license finding |

## Checks

```bash
pip install jsonschema cryptography && python tests/aarm_check.py
```

The check runs the adapter on the six published examples in seven cases and on 22 edited copies, among them a tampered requester, a tampered policy hash, a `DEFER` that executed, a `STEP_UP` approved and one denied, and an expired delegation. For each case both evaluators must write the same output and the VTR receipt must verify in the Python and Node.js verifiers. No principal or parameter value may reach the evidence. It also checks the chain of receipts, the decision export for every TRP outcome, the reading back of each decision and the command line.
