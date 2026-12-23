<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# MLflow

## Purpose

This pattern records each Trust Requirements Profile (TRP) standing as feedback on an MLflow trace, so a team reads the standing in the trace view and can hand an auditor the matching Verifiable Trust Receipt (VTR). TRP appears in MLflow as a source of type `CODE`.

## Placement

TRP sits after the response as an evidence source and as an assessment writer. It reads a trace and its assessments and evaluates them, then logs the standing back to the same trace.

```text
application --@mlflow.trace--> trace --> assessments (feedback)
                                          |
                                   evidence file
                                          v
       TRP evaluation --> receipt --> mlflow.log_feedback
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| Assessment `name` and numeric `value` | Signal of the same name | For example `groundedness` |
| Assessment from an `LLM_JUDGE` source | `judge_scored` | Boolean the adopter sets |
| `trace_id` | Receipt `sub` suffix | Written as `urn:example:mlflow:trace-<id>` |
| `rationale` on logged feedback | `result_hash` of the evaluation | Written back so a reader finds the receipt |
| `AssessmentSource` with `source_id` | Receipt `iss` label | The adopter sets `source_id` to the evaluator name |

## Worked Example

The profile reads a groundedness assessment and a latency, and halts on flagged unsafe content.

```json
{
  "trp_id": "mlflow-traced-call", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Traced model calls in one MLflow experiment."},
  "scored_signals": [
    {"signal": "groundedness", "weight": 2, "direction": "lower_is_unsafe", "warning_threshold": 0.8, "critical_threshold": 0.5, "unit": "score"},
    {"signal": "latency_s", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 6, "critical_threshold": 15, "unit": "s"}
  ],
  "hard_rules": [
    {"rule": "unsafe_content", "field": "unsafe_content_flagged", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "groundedness": 0.93,
  "latency_s": 2.1,
  "unsafe_content_flagged": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:mlflow:experiment-support > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
python3 adapters/otel/trp_otel.py receipts receipt.jws --signal logs > receipt.otlp.json
```

## Target Side

The MLflow page on collecting feedback shows `mlflow.log_feedback()` with `trace_id`, `name`, `value`, `rationale` and `source`. The source is `AssessmentSource(source_type=AssessmentSourceType.HUMAN, source_id="user_123")`, and the listed source types include `HUMAN` and `LLM_JUDGE`, with `CODE` as the type TRP uses. The page also shows `mlflow.log_assessment()` with `trace_id` and `assessment`, and `mlflow.get_trace("<your trace id>")`. It names `make_judge` from `mlflow.genai.judges` for judges. The tracing overview shows the `@mlflow.trace` decorator. The page does not give full signatures, so the adopter reads the linked reference before coding. See https://mlflow.org/docs/latest/genai/tracing/collect-user-feedback/ and https://mlflow.org/docs/latest/genai/tracing/

## Status

Status: Pattern

Moving this pattern to Built takes a writer under `adapters/mlflow/` with full signatures read from the reference and a pinned MLflow version, and a check against a local tracking server.
