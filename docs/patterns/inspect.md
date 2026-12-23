<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Inspect Pattern

## Purpose

An Inspect evaluation log becomes a pre-deployment evidence pack, with a Trust Requirements Profile (TRP) standing and a Verifiable Trust Receipt (VTR) that states the score and the share of samples that finished.

## Placement

```text
 inspect eval ... --> logs/*.eval --> read_eval_log() --> adapter --> evidence.json
 Hooks.on_task_end(TaskEnd.log) -----------------------^
                                           tools/evaluate.py --> receipt.jws
```

TRP sits after the task. Inspect keeps the task, solver and scorer, and the profile states the score a model must reach.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `EvalLog.status` | `inspect_log_status` | One of `started`, `success`, `cancelled` or `error` |
| `EvalMetric.value` of one metric in `results.scores[].metrics` | `inspect_accuracy` | The metric name depends on the scorer, so each profile names its own |
| `results.completed_samples` over `results.total_samples` | `inspect_completed_ratio` | Proposed field |
| `EvalLog.eval` task and model identifiers | `_source` | Names the run for the reader |

The evidence field names are defined by this pattern and no adapter writes them.

## Worked Example

The profile blocks startup unless the log status is `success` and warns below an accuracy of 0.9. The evidence is what an adapter computes from one log.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "inspect",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A model evaluated with the Inspect framework."},
  "scored_signals": [
    {"signal": "inspect_accuracy", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 0.9, "critical_threshold": 0.7, "on_missing": "incomplete"},
    {"signal": "inspect_completed_ratio", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 0.99, "critical_threshold": 0.9, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "log_status_not_success", "field": "inspect_log_status", "condition": "not_equals", "value": "success", "action": "block_startup"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "inspect_accuracy": 0.93,
  "inspect_completed_ratio": 1.0,
  "inspect_log_status": "success"
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:model:inspect-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the task.

## Target Side

`read_eval_log(log_file, header_only=False, ...)` in `inspect_ai/log/_file.py` (inspect-ai 0.3.297) returns an `EvalLog`. `EvalLog` has `status`, `eval`, `results`, `stats` and `error`, and `EvalResults` has `total_samples`, `completed_samples` and `scores`, a list of `EvalScore` whose `metrics` map names to `EvalMetric` with a `value`. The command line has an `eval` command (`inspect_ai/_cli/eval.py`).

In process, `Hooks` in `inspect_ai/hooks/_hooks.py`, exported from `inspect_ai.hooks`, is a base class registered with `@hooks(name=..., description=...)`. It defines `on_task_start`, `on_task_end`, `on_sample_end` and others, and `TaskEnd` carries the `log`. The class docstring says Inspect wraps each hook in a try and except, so a hook failure never stops the evaluation and a hook cannot refuse anything.

```python
from inspect_ai.hooks import Hooks, hooks

@hooks(name="trp_evidence", description="Writes TRP evidence for each finished task")
class TRPEvidence(Hooks):
    async def on_task_end(self, data):
        write_evidence(data.log)
```

`write_evidence` is the adapter function and does not exist yet.

## Status

Status: Pattern

Moving to Built takes `adapters/inspect/inspect_trp.py` with `write_evidence` and the hook above, a profile, a fixture log from a real `inspect eval` with a mock model, and `tests/inspect_check.py` modeled on `tests/garak_check.py`. Nothing here was run, and the interfaces were read in inspect-ai 0.3.297.
