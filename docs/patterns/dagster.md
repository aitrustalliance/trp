<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Dagster Pattern

## Purpose

A Dagster asset check states the Trust Requirements Profile (TRP) standing of an asset, and a blocking check stops downstream assets from running when the standing fails. The metadata carries the result digest of the Verifiable Trust Receipt (VTR).

## Placement

```text
 asset --> @asset_check(blocking=True) --> evaluate.py profile.json evidence.json
                 | AssetCheckResult(passed, severity, metadata)
                 +--> vtr_emit.py --> receipt.jws
```

TRP runs inside the check. Dagster keeps the asset graph and the check result, and the profile states what the asset must satisfy.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Row count of the materialized asset | `dagster_rows` | Proposed field |
| Share of null values in the asset | `dagster_null_ratio` | Proposed field |
| Standing and `result_hash` from the evaluator | `AssetCheckResult.metadata` | Keys are display labels and values are strings, numbers, lists or dictionaries |
| Standing meets `required_standing` | `AssetCheckResult.passed` | A band at or better than `minimum_acceptable_band` |

The two evidence fields come from code the operator writes, and the check is the place that calls the evaluator.

## Worked Example

The profile halts on an empty asset and warns on a null ratio above 0.02. The evidence is the summary the check builds from one asset.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "dagster",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A Dagster asset that produces data or a model."},
  "scored_signals": [
    {"signal": "dagster_null_ratio", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "on_missing": "incomplete"},
    {"signal": "dagster_rows", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 1000, "critical_threshold": 100, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "empty_asset", "field": "dagster_rows", "condition": "less_than", "value": 1, "action": "halt"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "dagster_null_ratio": 0.004,
  "dagster_rows": 52000
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:pipeline:dagster-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the asset.

## Target Side

`asset_check` in `dagster/_core/definitions/decorators/asset_check_decorator.py` (dagster 1.13.33) takes `asset`, `name`, `blocking`, `additional_ins` and `description`. `AssetCheckResult` has `passed`, `asset_key`, `check_name`, `metadata`, `severity` and `description`, and `AssetCheckSeverity` has `WARN` and `ERROR`. The module `hook_decorator.py` also defines `success_hook` and `failure_hook`.

```python
import json
import subprocess
from dagster import AssetCheckResult, AssetCheckSeverity, asset_check

@asset_check(asset="orders", blocking=True)
def trp_standing():
    with open("evidence.json", "w") as f:
        json.dump(summarize_orders(), f)
    out = subprocess.run(["python3", "tools/evaluate.py", "profile.json", "evidence.json"], capture_output=True, text=True, check=True)
    result = json.loads(out.stdout)
    return AssetCheckResult(passed=result["standing"] != "untrusted", severity=AssetCheckSeverity.ERROR,
                            metadata={"standing": result["standing"], "result_hash": result["evaluation"]["result_hash"]})
```

`summarize_orders` is the operator's code. What `blocking=True` blocks, and whether the names import from the top level `dagster` package, were not checked here.

## Status

Status: Pattern

Moving to Built takes `adapters/dagster/dagster_trp.py` with a check factory that takes a profile path and a summary function, and `tests/dagster_check.py` that materializes a real asset and its check in process. Nothing here was run, and the interfaces were read in dagster 1.13.33.
