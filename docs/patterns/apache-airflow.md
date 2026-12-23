<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Apache Airflow Pattern

## Purpose

A task in an Apache Airflow directed acyclic graph (Dag) fails when its output does not meet a Trust Requirements Profile (TRP), and every standing it reached is kept as a Verifiable Trust Receipt (VTR) next to the Dag run.

## Placement

```text
 task --> execute --> post_execute(context, result) --> evaluate.py profile.json evidence.json
                              | raise AirflowFailException if standing is untrusted
                              +--> vtr_emit.py --> receipt.jws
```

The check runs inside the task after the operator returns. A raised exception stops the task from succeeding and downstream tasks do not start.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `result` argument of `post_execute` | `airflow_null_ratio`, `airflow_rows_loaded` | The operator returns a summary and the function writes it as evidence |
| `context` of the task instance | `_source` | Names the Dag and the task for the reader |

The evidence field names are defined by this pattern. The summary the operator returns is the operator's own code.

## Worked Example

The profile halts on an empty load and warns on a null ratio above 0.02. The evidence is the summary one task returns.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "apache-airflow",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A task in an Apache Airflow Dag that produces data or a model."},
  "scored_signals": [
    {"signal": "airflow_null_ratio", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "on_missing": "incomplete"},
    {"signal": "airflow_rows_loaded", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 1000, "critical_threshold": 100, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "empty_load", "field": "airflow_rows_loaded", "condition": "less_than", "value": 1, "action": "halt"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "airflow_null_ratio": 0.004,
  "airflow_rows_loaded": 52000
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:pipeline:airflow-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the task.

## Target Side

The task software development kit (SDK) in `apache-airflow-task-sdk` 1.4.1 documents `pre_execute` and `post_execute` on every operator in `airflow/sdk/bases/operator.py`. The docstring says `pre_execute` receives a context dictionary and raising an exception prevents the task from being executed. `post_execute` receives the context and the task result, and raising an exception prevents the task from succeeding. `AirflowFailException` is defined in `airflow/sdk/exceptions.py`. The operator also takes `on_execute_callback`, `on_success_callback`, `on_failure_callback` and `on_retry_callback`.

```python
import json
import subprocess
from airflow.sdk.exceptions import AirflowFailException

def trp_post_execute(context, result):
    with open("evidence.json", "w") as f:
        json.dump(result, f)
    out = subprocess.run(["python3", "tools/evaluate.py", "profile.json", "evidence.json"], capture_output=True, text=True, check=True)
    if json.loads(out.stdout)["standing"] == "untrusted":
        raise AirflowFailException("TRP standing untrusted")

# PythonOperator(task_id="load", python_callable=load, post_execute=trp_post_execute)
```

How Airflow 3 imports `AirflowFailException` for user code and the operator class path were not checked here.

## Status

Status: Pattern

Moving to Built takes `adapters/airflow/airflow_trp.py` with the function above, a profile, a receipt writer that stores the signed token as a task artifact, and `tests/airflow_check.py` that runs a real task through the SDK's test runner. That runner was not inspected. Nothing here was run, and the interfaces were read in apache-airflow-task-sdk 1.4.1.
