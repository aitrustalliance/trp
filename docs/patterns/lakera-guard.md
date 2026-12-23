<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Lakera Guard

## Purpose

This pattern turns Lakera Guard verdicts into evidence for a Trust Requirements Profile (TRP), so each screened prompt or response leaves a Verifiable Trust Receipt (VTR) that an adopter can hand to an auditor or a buyer. The receipt carries the standing and the evidence digest, and the verdict stays in the adopter's records.

## Placement

TRP sits after the screening call as the consumer of its answer. The adopter sends the messages to Lakera Guard before the model call and again after the response, then evaluates the verdicts.

```text
application --> Lakera Guard (screen) --> verdict
      |                                      |
      +--> model --> response --> Lakera Guard (screen)
                                             v
                         evidence --> TRP evaluation --> receipt
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `flagged` | `lakera_flagged` | Always `false` in Detect mode, so use `breakdown` there |
| `breakdown[].detected` | `detectors_triggered` | Count of guardrails with `detected` true |
| `breakdown[]` confidence level | `max_detector_confidence` | Value type is not verified here |
| `payload` match locations | Not mapped | Locations stay with the adopter to limit what the evidence reveals |
| `metadata.request_uuid` | Adopter's own log | Stored beside the receipt digest for lookup |
| `project_id` | Profile selection | One profile per Lakera project |

## Worked Example

The profile sends a flagged item to a person for review and watches the number of triggered detectors and the flag rate.

```json
{
  "trp_id": "lakera-screened-traffic", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Prompts and responses screened by one Lakera Guard project."},
  "scored_signals": [
    {"signal": "detectors_triggered", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 3, "unit": "detectors"},
    {"signal": "flag_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "unit": "ratio"}
  ],
  "hard_rules": [
    {"rule": "flagged_and_enforced", "field": "lakera_flagged", "condition": "is_true", "action": "require_review"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "detectors_triggered": 0,
  "flag_rate": 0.004,
  "lakera_flagged": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:lakera:project-support > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

The Lakera Guard page documents a `POST` to `https://api.lakera.ai/v2/guard` with an `Authorization: Bearer` header and a JSON body. The body takes `messages` with the roles `system`, `user`, `assistant` and `tool`, a `project_id` that selects the policy, a `tools` array in function-calling format, and the switches `breakdown` and `payload`. The response carries `flagged`, `action`, `metadata` with `request_uuid`, `breakdown` and `payload`. The page defines `action` only through an example value of `enforce`. The adopter keeps the access key in its own secret store and never in a profile or an evidence file. See https://docs.lakera.ai/docs/api/guard

## Status

Status: Pattern

Moving this pattern to Built takes a client under `adapters/lakera/` with a verified `action` vocabulary, and a check that replays recorded responses and compares the receipt digest.
