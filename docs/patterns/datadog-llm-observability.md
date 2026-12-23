<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Datadog LLM Observability

## Purpose

This pattern submits each Trust Requirements Profile (TRP) standing to Datadog as a custom evaluation on the span it judged, so a team sees pass or fail beside the trace and can hand an auditor the matching Verifiable Trust Receipt (VTR). Monitors and dashboards in Datadog then work on the standing.

## Placement

TRP sits after the response as an evaluation writer. It exports the span context and evaluates the evidence, then submits the result against the span.

```text
application --> LLM Observability span --> LLMObs.export_span()
                                                   |
                                            evidence file
                                                   v
   TRP evaluation --> receipt --> LLMObs.submit_evaluation(...)
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| Standing result `meets` | `assessment` set to `pass` | Sent with `metric_type` `categorical` |
| Standing result `does_not_meet` | `assessment` set to `fail` | Rule identifiers go in `reasoning` |
| Standing result `incomplete` | No `assessment` | The label shows the result and the missing signals go in `reasoning` |
| `ml_app` | Receipt `sub` suffix | Written as `urn:example:datadog:mlapp-<name>` |
| Evaluation `label` | `trp_standing` | Starts with a letter and uses ASCII letters, digits and underscores |

## Worked Example

The profile halts on sensitive data in an output and watches the evaluation failure rate and a hallucination score.

```json
{
  "trp_id": "datadog-llm-span", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Spans of one application in Datadog LLM Observability."},
  "scored_signals": [
    {"signal": "evaluation_fail_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.03, "critical_threshold": 0.15, "unit": "ratio"},
    {"signal": "hallucination_score", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.2, "critical_threshold": 0.5, "unit": "score"}
  ],
  "hard_rules": [
    {"rule": "sensitive_data_in_output", "field": "sensitive_data_in_output", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "evaluation_fail_rate": 0.01,
  "hallucination_score": 0.06,
  "sensitive_data_in_output": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:datadog:mlapp-support > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
python3 adapters/otel/trp_otel.py receipts receipt.jws --signal traces > receipt.otlp.json
```

## Target Side

The Datadog page on submitting evaluations shows the Python call `LLMObs.submit_evaluation()` used with `LLMObs.export_span()`. The parameters are `span`, `ml_app`, `label`, `metric_type` (`score` or `categorical`), `value`, and the optional `tags`, `timestamp_ms`, `assessment` (`pass` or `fail`) and `reasoning`. The web form sends `data.type` set to `evaluation_metric` with an `attributes.metrics` array whose entries carry `id`, `join_on`, `ml_app`, `timestamp_ms`, `metric_type`, `label`, `score_value`, `tags`, `assessment` and `reasoning`. The page https://docs.datadoghq.com/llm_observability/setup/api/ gives the Evaluations API as a `POST` to `https://api.<site>/api/intake/llm-obs/v2/eval-metric` (the fetch showed a blank where the site domain goes) and the spans endpoint as a `POST` to `https://api.<site>/api/intake/llm-obs/v1/trace/spans`. Both need the headers `DD-API-KEY` and `Content-Type: application/json`, and the page does not mention `DD-APPLICATION-KEY`. For OpenTelemetry spans, tags should include `source:otel` and span and trace identifiers must be decimal strings. See https://docs.datadoghq.com/llm_observability/evaluations/submit_evaluations/

## Status

Status: Pattern

Moving this pattern to Built takes a verified endpoint path and a writer under `adapters/datadog/`, with a check that posts to a recorded mock and compares the body.
