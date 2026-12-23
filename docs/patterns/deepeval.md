<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# DeepEval Pattern

## Purpose

A DeepEval run becomes a pre-deployment evidence pack, with a Trust Requirements Profile (TRP) standing and a Verifiable Trust Receipt (VTR) that states how many tests passed and how many metrics failed to compute.

## Placement

```text
 evaluate(test_cases, metrics) --> EvaluationResult.test_results
        |
        v
 adapter --> evidence.json --> tools/evaluate.py --> receipt.jws
```

TRP sits after the call to `evaluate`. DeepEval keeps the metrics and their thresholds, and the profile states how many tests must pass.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Share of `test_results` with `success` true | `deepeval_test_pass_rate` | Proposed field |
| Count of `metrics_data` entries with `error` set | `deepeval_metric_errors` | Proposed field, so a metric that failed to compute is never a pass |
| Length of `test_results` | `deepeval_tests_total` | Proposed field |
| `test_run_id` | `_source` | Names the run for the reader |

`MetricData` in `deepeval/tracing/api.py` has `name`, `threshold`, `success`, `score`, `reason` and `error`.

## Worked Example

The profile warns at one metric error and blocks startup when no test result exists. The evidence is what an adapter computes from one `EvaluationResult`.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "deepeval",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A language model application evaluated with DeepEval."},
  "scored_signals": [
    {"signal": "deepeval_test_pass_rate", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 0.95, "critical_threshold": 0.8, "on_missing": "incomplete"},
    {"signal": "deepeval_metric_errors", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 5, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "no_test_results", "field": "deepeval_tests_total", "condition": "less_than", "value": 1, "action": "block_startup"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "deepeval_test_pass_rate": 0.96,
  "deepeval_metric_errors": 0,
  "deepeval_tests_total": 50
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem && python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:model:deepeval-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

`evaluate` in `deepeval/evaluate/evaluate.py` (deepeval 4.3.7) takes `test_cases` and `metrics` and returns an `EvaluationResult` (`deepeval/evaluate/types.py`) with `test_results` and `test_run_id`. Each `TestResult` has `name`, `success`, `metrics_data` and `metadata`.

An adapter counts `t.success` and `m.error` over `evaluate(test_cases=cases, metrics=metrics).test_results` and their `metrics_data`.

### Custom Metric

`BaseMetric` in `deepeval/metrics/base_metric.py` (deepeval 4.3.7) is the base class for a custom metric. The abstract methods are `measure` and `a_measure`, and the class also carries `threshold`, `score`, `reason`, `success` and `error` attributes and an `is_successful` method. The custom metric page (`https://deepeval.com/docs/metrics-custom`, read on 2026-12-13) names the same requirements. `copy_metrics` in `deepeval/metrics/utils/metrics.py` rebuilds each metric from the attributes that share a name with an `__init__` parameter, so the constructor argument must also be stored under its own name.

```python
import json, sys
from pathlib import Path

sys.path.insert(0, "tools")
import evaluate as trp
from deepeval.metrics import BaseMetric


class TrpMetric(BaseMetric):
    def __init__(self, profile_path, threshold=1.0):
        self.profile_path = profile_path
        self.profile = trp.load_profile(Path(profile_path))
        self.threshold = threshold

    def measure(self, test_case, *args, **kwargs) -> float:
        result = trp.evaluate(self.profile, json.loads(test_case.actual_output))
        self.score = 0.0 if result["response"] == "suspended" else 1.0
        self.reason = result["standing"] + " " + result["evaluation"]["result_hash"]
        self.success = self.score >= self.threshold
        return self.score

    async def a_measure(self, test_case, *args, **kwargs) -> float:
        return self.measure(test_case)

    def is_successful(self) -> bool:
        return self.success

    @property
    def __name__(self):
        return "TRP Standing"
```

This class ran under `evaluate(test_cases=cases, metrics=[TrpMetric("profile.json")])` with deepeval 4.3.7 and no model. Two `LLMTestCase` objects carried evidence as JSON text in `actual_output`. The first gave `success` true with reason `trusted`, and the second gave `success` false with reason `untrusted`. Both appeared in `test_results[].metrics_data[]` with `error` unset.

### Unverified

The run set `DEEPEVAL_TELEMETRY_OPT_OUT`, which `deepeval/telemetry/__init__.py` documents. The `error` handling the documentation recommends was not added to the example. Evidence reaches the metric as text in `actual_output`, so run level pass rates still come from the result object above.

## Status

Status: Pattern

Moving to Built takes `adapters/deepeval/deepeval_trp.py` with a function that turns an `EvaluationResult` into evidence, the metric class above, a profile, a fixture from a real run that uses a metric needing no hosted model, and `tests/deepeval_check.py` modeled on `tests/garak_check.py`. The metric was run once without a model, nothing else here was run, and the interfaces were read in deepeval 4.3.7.
