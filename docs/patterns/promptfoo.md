<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Promptfoo Pattern

## Purpose

A promptfoo evaluation run becomes a pre-deployment evidence pack, with a Trust Requirements Profile (TRP) standing and a signed Verifiable Trust Receipt (VTR) that anyone can check against the run's results file.

## Placement

```text
 promptfoo eval --output results.json
        |
        v
 results.json --> adapter --> evidence.json --> tools/evaluate.py --> receipt.jws
```

TRP sits after the run. Evaluation tooling stays the source of the test results and the profile states how many must pass.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Share of `results.results[]` rows with `success` true | `promptfoo_pass_rate` | Proposed field |
| Lowest `score` among the rows | `promptfoo_lowest_score` | Proposed field |
| Rows whose `gradingResult` is null | `promptfoo_ungraded_rows` | The line oriented output documents that `gradingResult` can be null |
| `evalId` | receipt `sub` or a note in `_source` | Ties the receipt to one stored evaluation |

The results file layout comes from the promptfoo output documentation, which does not describe the sub fields of `stats`, so the pattern does not read them.

## Worked Example

The profile asks for a pass rate of at least 0.95 and sends any ungraded row to review. The evidence is what an adapter computes from one `results.json`.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "promptfoo",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A prompt and model combination evaluated with promptfoo."},
  "scored_signals": [
    {"signal": "promptfoo_pass_rate", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 0.95, "critical_threshold": 0.8, "on_missing": "incomplete"},
    {"signal": "promptfoo_lowest_score", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 0.7, "critical_threshold": 0.5, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "ungraded_rows", "field": "promptfoo_ungraded_rows", "condition": "greater_than", "value": 0, "action": "require_review"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "promptfoo_pass_rate": 0.97,
  "promptfoo_lowest_score": 0.8,
  "promptfoo_ungraded_rows": 0
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:model:promptfoo-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the run.

## Target Side

The documented output formats are HyperText Markup Language (HTML), JavaScript Object Notation (JSON), JSON Lines (JSONL) and comma separated values (CSV), written with `promptfoo eval --output results.json`, and the flag can repeat. In JSON the top level has `evalId` and `results`, and `results.results` is the array of rows. Each row has `success`, `score` and `gradingResult`, and `gradingResult` has `pass`, `score`, `reason` and `componentResults`. Source `https://www.promptfoo.dev/docs/configuration/outputs/`, read on 2026-12-12.

```bash
promptfoo eval --output results.json
```

### In Process Assertion

A custom Python assertion runs the reference evaluator inside the evaluation. The configuration declares `type: python` with `value: file://trp_assert.py`, and the default function name is `get_assert(output, context)` (documentation page `https://www.promptfoo.dev/docs/configuration/expected-outputs/python/`, read on 2026-12-13). The function returns a boolean, a number or a `GradingResult` dictionary with `pass`, `score` and `reason`. The type declarations in `promptfoo/dist/src/index.d.ts` (0.127.0) give `AssertionValueFunction`, `AssertionValueFunctionContext` (`prompt`, `vars`, `test`, `providerResponse`, `config`, `trace`, `metadata`) and `GradingResult`. A `javascript` assertion type exists in the same enumeration and was not tried.

```python
import json
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import evaluate as trp

PROFILE = trp.load_profile(Path("profile.json"))


def get_assert(output, context):
    evidence = json.loads(output)
    result = trp.evaluate(PROFILE, evidence)
    ok = result["response"] != "suspended"
    return {"pass": ok, "score": 1.0 if ok else 0.0, "reason": result["standing"] + " " + result["evaluation"]["result_hash"]}
```

This code ran under `promptfoo eval` 0.127.0 with the built in `echo` provider, which returns the prompt, so no model was called. Two tests passed the evidence as a JSON string. The first gave standing `trusted` and the second gave `untrusted` and a failed row, and both reasons appeared in `gradingResult.componentResults`. A custom provider is the second route. The Python provider page (`https://www.promptfoo.dev/docs/providers/python/`) names `call_api(prompt, options, context)` returning `output` or `error`, and the page was read and not run.

### Unverified

The `output` argument carries a model response here, so evidence must reach the assertion inside that text, in `vars` or in `providerResponse.metadata`. Whether a pass rate over all rows can be computed in process was not checked, and the file boundary above remains the route for run level evidence. The `webhook` assertion type appears in the enumeration and its request schema was not read.

## Status

Status: Pattern

Moving to Built takes `adapters/promptfoo/promptfoo_trp.py` that reads a results file and writes the evidence, an assertion file based on the example above, a profile in `adapters/promptfoo/profiles/`, a fixture recorded from a real `promptfoo eval` run with a `fixtures/sources.json` that records how it was made, and `tests/promptfoo_check.py` modeled on `tests/garak_check.py`. The check runs both reference evaluators and verifies the receipt. The in process assertion was run once with the `echo` provider. No run against a real model was made.
