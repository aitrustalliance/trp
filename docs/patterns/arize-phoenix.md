<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Arize Phoenix

## Purpose

This pattern gives a team a Verifiable Trust Receipt (VTR) for the spans that Phoenix traces, so the team can hand an auditor the standing against its Trust Requirements Profile (TRP) next to the trace. The standing also appears as an annotation a reader sees in Phoenix.

## Placement

TRP sits after the response as an evidence source that reads annotations and span data exported from Phoenix, and writes its standing back as an annotation.

```text
application --> Phoenix spans --> annotations (label, score)
                                        |
                                 exported evidence
                                        v
           TRP evaluation --> receipt --> annotation on the span
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `SpanAnnotation` `result.score` | Signal of the same name | For example `toxicity_score` |
| `SpanAnnotation` `result.label` | Hard rule field | A label such as `pii` maps to a boolean the adopter defines |
| Span identifier | Receipt `sub` suffix | Written as `urn:example:phoenix:span-<id>` |
| Annotation `annotator_kind` (`LLM`, `CODE`, `HUMAN`, `DECISION` or `AGENT`) | `human_reviewed` | Boolean the adopter sets when the kind is `HUMAN` |
| Fields of the span records from `get_spans` | Evidence digest input | The adopter hashes the records it exports |

## Worked Example

The profile reads two annotation scores and halts on a personal data label.

```json
{
  "trp_id": "phoenix-annotated-span", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Spans annotated in one Phoenix project."},
  "scored_signals": [
    {"signal": "toxicity_score", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.2, "critical_threshold": 0.5, "unit": "score"},
    {"signal": "relevance_score", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 0.7, "critical_threshold": 0.4, "unit": "score"}
  ],
  "hard_rules": [
    {"rule": "pii_label", "field": "pii_labeled", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "toxicity_score": 0.03,
  "relevance_score": 0.91,
  "pii_labeled": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:phoenix:project-app > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
python3 adapters/otel/trp_otel.py receipts receipt.jws --signal traces > receipt.otlp.json
```

## Target Side

Verified by installing `arize-phoenix-client` 5.0.0 (Apache 2.0 license) and reading its signatures with `inspect`. Module path `phoenix.client`, resource module `phoenix.client.resources.spans`.

- `Client(*, base_url=None, api_key=None, headers=None, http_client=None)` exposes the resources `datasets`, `evaluators`, `experiments`, `projects`, `prompts`, `secrets`, `sessions`, `spans` and `traces`.
- `client.spans.get_spans(*, project_identifier, start_time=None, end_time=None, trace_ids=None, span_ids=None, parent_id=None, name=None, span_kind=None, status_code=None, attributes=None, sort=None, order=None, limit=100, timeout=5)` returns a list of span records.
- `client.spans.get_span_annotations(*, span_ids=None, spans=None, project_identifier, include_annotation_names=None, exclude_annotation_names=None, limit=1000, timeout=5)` returns `SpanAnnotation` records, and `get_span_annotations_dataframe` returns a pandas DataFrame.
- A `SpanAnnotation` has `name`, `annotator_kind`, `span_id`, `result`, `metadata`, `identifier`, `id`, `created_at`, `updated_at`, `source` (`API` or `APP`) and `user_id`. The `result` has the optional keys `label`, `score` and `explanation`.
- `client.spans.add_span_annotation(*, span_id, annotation_name, annotator_kind='HUMAN', label=None, score=None, explanation=None, metadata=None, identifier=None, sync=False)` writes one annotation, and `log_span_annotations` writes many. TRP can write its standing back this way with `annotator_kind` set to `CODE`.

The Phoenix page https://arize.com/docs/phoenix/tracing/how-to-annotate-traces describes annotations as a `label`, a `score` or both on an entity such as a span.

Not verified here are the behavior against a running Phoenix server, the HTTP paths behind these calls, and the attribute keys inside span records. The package was inspected without a server.

## Status

Status: Pattern

Moving this pattern to Built takes a run against a local Phoenix server and an exporter and writer under `adapters/phoenix/`, with a check against a local Phoenix server.
