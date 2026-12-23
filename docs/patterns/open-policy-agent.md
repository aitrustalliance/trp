<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Open Policy Agent

## Purpose

This pattern passes a Trust Requirements Profile (TRP) standing to Open Policy Agent (OPA) as policy input, so an existing authorization decision can require a standing and the adopter can hand an auditor the Verifiable Trust Receipt (VTR) that supported the decision.

## Placement

TRP sits ahead of the policy decision as an input source. The adopter evaluates the evidence and sends the determination in the `input` of a query. OPA then decides with rules the adopter already runs.

```text
caller --> enforcement point --> OPA  POST /v1/data/<path>
                |                     ^
         TRP evaluation --> input.trp (standing, response)
                |
             receipt <-- decision_id stored beside it
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `input.trp.standing` | Evaluator `standing` | Band name from the profile |
| `input.trp.response` | Evaluator `response` | Value such as `full` or `restricted` |
| `input.trp.governing_action` | Evaluator `governing_action` | `null` when no hard rule triggered |
| `input.trp.result_hash` | `evaluation.result_hash` | Lets the policy and the receipt name the same run |
| `decision_id` | Adopter's log | Stored beside the receipt when decision logging is on |

## Worked Example

The profile blocks startup when decision logging is off and watches the denial rate and the policy error rate.

```json
{
  "trp_id": "opa-gated-service", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Requests to one service whose access decision uses a standing from Open Policy Agent input."},
  "scored_signals": [
    {"signal": "denied_request_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.05, "critical_threshold": 0.2, "unit": "ratio"},
    {"signal": "policy_eval_error_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.001, "critical_threshold": 0.01, "unit": "ratio"}
  ],
  "hard_rules": [
    {"rule": "decision_logging_off", "field": "decision_logging_disabled", "condition": "is_true", "action": "block_startup"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "denied_request_rate": 0.01,
  "policy_eval_error_rate": 0.0,
  "decision_logging_disabled": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:opa:service-payments > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
curl -X POST -H "Content-Type: application/json" --data @opa-input.json https://opa.example.com/v1/data/trp/allow
```

## Target Side

The OPA documentation describes `POST /v1/data/{path}` with a body in JavaScript Object Notation (JSON) whose `input` member carries the query data. Other top-level keys count as request metadata and appear in decision logs under `custom.request_metadata`. The response carries `result`, which is omitted with a `200` and `{}` when the path is undefined, and `decision_id` when decision logging is on. The query parameters include `provenance` and `explain`. The page shows a policy named `allow_request`, and this pattern leaves the policy language itself to the OPA documentation. See https://www.openpolicyagent.org/docs/rest-api

## Status

Status: Pattern

Moving this pattern to Built takes a verified policy example under `adapters/opa/` that reads `input.trp`, and a check that runs a local OPA server on fixed inputs and compares the decisions.
