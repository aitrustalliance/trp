<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Langfuse

## Purpose

This pattern writes each Trust Requirements Profile (TRP) standing into Langfuse as a score on the trace it judged, so a team reads the standing next to the trace and can hand an auditor the matching Verifiable Trust Receipt (VTR). The same pattern reads existing Langfuse scores as evidence.

## Placement

TRP sits after the response as an evidence source and as a score writer. It reads scores on a trace and evaluates them, then writes the standing back to the same trace.

```text
application --> Langfuse trace --> scores (name, value, data type)
                                         |
                                  evidence file
                                         v
          TRP evaluation --> receipt --> score on the trace
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| Score `name` with `NUMERIC` value | Signal of the same name | For example `answer_relevance` |
| Score with `BOOLEAN` data type | Hard rule field | The value `1` or `0` maps to `true` or `false` |
| `trace_id` | Receipt `sub` suffix | Written as `urn:example:langfuse:trace-<id>` |
| Score `comment` | `result_hash` of the evaluation | Written back so a reader finds the receipt |
| `config_id` | Not mapped | Score configuration stays in Langfuse |

## Worked Example

The profile reads two numeric scores and one boolean score from a trace and halts when personal data is flagged.

```json
{
  "trp_id": "langfuse-scored-trace", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Traces whose scores come from one Langfuse project."},
  "scored_signals": [
    {"signal": "answer_relevance", "weight": 2, "direction": "lower_is_unsafe", "warning_threshold": 0.7, "critical_threshold": 0.4, "unit": "score"},
    {"signal": "hallucination_score", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.2, "critical_threshold": 0.5, "unit": "score"}
  ],
  "hard_rules": [
    {"rule": "pii_flag", "field": "pii_flagged", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "answer_relevance": 0.88,
  "hallucination_score": 0.05,
  "pii_flagged": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:langfuse:project-app > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
python3 adapters/otel/trp_otel.py receipts receipt.jws --signal logs > receipt.otlp.json
```

## Target Side

The Langfuse documentation shows `from langfuse import get_client` and `langfuse = get_client()`. The method `langfuse.create_score(...)` takes `name` and `value`, plus `trace_id`, `observation_id`, `session_id`, `data_type`, `comment`, `score_id` and `config_id`. The data types are `NUMERIC`, `CATEGORICAL`, `BOOLEAN` and `TEXT`, and `data_type` is required for `BOOLEAN`. Inside an observation block, `span.score(...)` and `span.score_trace(...)` score without ids. The endpoint is `POST https://cloud.langfuse.com/api/public/scores` with a bearer header and a `langfuse-project-id` header. The page shows the body as an array of score objects. See https://langfuse.com/docs/evaluation/evaluation-methods/scores-via-sdk

## Status

Status: Pattern

Moving this pattern to Built takes a reader and writer under `adapters/langfuse/` with a pinned `langfuse` version, and a check against a local Langfuse server that confirms the score appears on the trace.
