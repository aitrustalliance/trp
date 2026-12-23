<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# DSPy Pattern

## Purpose

A DSPy program gets a Verifiable Trust Receipt (VTR) that covers the tool calls and failures it made in one run, judged against a Trust Requirements Profile (TRP) after the run.

## Placement

```text
 dspy.configure(callbacks=[TRPCallback()])
 program --> Tool.__call__ --> on_tool_start / on_tool_end --> counters
 run ends --> evidence.json --> tools/evaluate.py --> receipt
```

DSPy callbacks observe and cannot stop a call, so this pattern produces evidence and a receipt per run. A gate that refuses calls would wrap the tool function itself.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `on_tool_start` count | `steps_per_task` | One increment for each `call_id` |
| `on_tool_end` with `exception` set | `tool_error_rate` | Errors divided by finished calls |
| `instance` name in `on_tool_start` | `unapproved_tool_called` | Compared with an approved list kept by the callback |

These fields are defined by this pattern and no adapter writes them. They use the same names as the gate fields in `adapters/gate/trp_gate.py` so one profile serves both.

## Worked Example

The profile asks for a review when a tool outside the approved list runs. The evidence is the summary a callback writes at the end of a run.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "dspy",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Tool and model calls made by a DSPy program."},
  "scored_signals": [
    {"signal": "steps_per_task", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 20, "critical_threshold": 40, "on_missing": "incomplete"},
    {"signal": "tool_error_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.25, "critical_threshold": 0.5, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "unapproved_tool_called", "field": "unapproved_tool_called", "condition": "is_true", "action": "require_review"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "steps_per_task": 6,
  "tool_error_rate": 0.1667,
  "unapproved_tool_called": false
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:dspy-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the summary and issue one receipt for the run.

## Target Side

`BaseCallback` in `dspy/utils/callback.py` (dspy 3.5.0) defines `on_tool_start(self, call_id, instance, inputs)` and `on_tool_end(self, call_id, outputs, exception=None)`, along with `on_lm_start`, `on_lm_end`, `on_module_start` and `on_module_end`. Its docstring says callbacks are set globally with `dspy.configure(callbacks=[...])` or locally on a component. `with_callbacks` catches exceptions that a callback raises and logs a warning, so a callback cannot refuse a call.

```python
import dspy
from dspy.utils.callback import BaseCallback

class TRPCallback(BaseCallback):
    def __init__(self, approved):
        self.approved, self.calls, self.errors, self.unapproved = approved, 0, 0, False
    def on_tool_start(self, call_id, instance, inputs):
        self.calls += 1
        self.unapproved = self.unapproved or getattr(instance, "name", None) not in self.approved
    def on_tool_end(self, call_id, outputs, exception=None):
        self.errors += exception is not None

dspy.configure(callbacks=[TRPCallback({"search"})])
```

That the `Tool` instance exposes `name` was not checked here.

## Status

Status: Pattern

Moving to Built takes `adapters/frameworks/dspy_trp.py` with the callback above and a function that writes the evidence file, a row in `adapters/frameworks/README.md`, an extra in `pyproject.toml` and `tests/frameworks/dspy_check.py` that runs a real `dspy.ReAct` program against a fixed language model. The evidence field names must be settled first, and a refusing gate for DSPy tools needs a second pattern around the tool function. Nothing here was run, and the interfaces were read in dspy 3.5.0.
