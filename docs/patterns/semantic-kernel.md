<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Semantic Kernel Pattern

## Purpose

Every function a Semantic Kernel kernel invokes gets a Trust Requirements Profile (TRP) decision before it runs and a Verifiable Trust Receipt (VTR) after it. A refused function never runs.

## Placement

```text
 model --function call--> kernel filter(FUNCTION_INVOCATION)
                              |  await next(context)  <-- skipped on refusal
                              +--> TRP gate --> decisions.jsonl, receipts.jws
```

The gate runs as a function invocation filter registered on the kernel. The filter decides whether to call `next`.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `context.function.fully_qualified_name` and `context.arguments` | `unapproved_tool_called` | The name has the form `plugin-function`, such as `tools-add`, and the arguments object is a `dict` subclass |
| Tool name | `unapproved_tool_called` | True when the name is missing from `approved_tools` in the policy |
| Number of calls so far | `steps_per_task` | The gate counts calls in its session file |
| Tool result marked as an error | `tool_error_rate` | Errors divided by results, from `check_result(..., failed=)` |
| Text of the tool result | `secret_in_tool_result` | True when the gate finds a credential in the text |

The gate computes these fields in `Gate.call_evidence` and `Gate.result_evidence` in `adapters/gate/trp_gate.py`. The policy file has the keys described in `adapters/mcp/README.md`.

## Worked Example

The profile below states two scored signals and two hard rules for tool calls. The evidence is what the gate measures for one call and its result.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "semantic-kernel",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Function calls made through a Semantic Kernel kernel."},
  "scored_signals": [
    {"signal": "steps_per_task", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 20, "critical_threshold": 40, "on_missing": "incomplete"},
    {"signal": "tool_error_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.25, "critical_threshold": 0.5, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "unapproved_tool_called", "field": "unapproved_tool_called", "condition": "is_true", "action": "halt"},
    {"rule": "secret_in_tool_result", "field": "secret_in_tool_result", "condition": "is_true", "action": "require_review"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "steps_per_task": 4,
  "tool_error_rate": 0.0,
  "unapproved_tool_called": false,
  "secret_in_tool_result": false
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:semantic-kernel-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The gate signs one receipt for each call and each result when `receipts` and `receipt_key` are set, one compact signed token per line in `receipts.jws`. The commands above evaluate one evidence object by hand and issue a receipt for it.

## Target Side

`Kernel` inherits `add_filter` and a `filter` decorator from `KernelFilterExtension` (`semantic_kernel/filters/kernel_filters_extension.py`, semantic-kernel 1.48.0). A filter is `async def f(context, next)`, and `FilterTypes` has `FUNCTION_INVOCATION` and `AUTO_FUNCTION_INVOCATION` for function calls and `PROMPT_RENDERING` for prompts. The docstring of `FunctionInvocationContext` says a filter can set `result`, and `AutoFunctionInvocationContext` has a `terminate` flag.

```python
import sys
sys.path.insert(0, "adapters/frameworks")
from _common import make_gate, texts_of
from semantic_kernel.filters import FilterTypes
from semantic_kernel.functions import FunctionResult

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="semantic-kernel", receipts="receipts.jws", receipt_key="issuer.pem")

@kernel.filter(FilterTypes.FUNCTION_INVOCATION)
async def trp_filter(context, next):
    d = gate.check_call(context.function.fully_qualified_name, dict(context.arguments))
    if not d.allowed:
        context.result = FunctionResult(function=context.function.metadata, value=d.reason)
        return
    await next(context)
    r = gate.check_result(d, texts_of(context.result.value if context.result else None))
    if r.withheld:
        context.result = FunctionResult(function=context.function.metadata, value=r.reason)
```

## Status

Status: Pattern

Moving to Built takes `adapters/frameworks/semantic_kernel_trp.py` with `trp_filter(gate)`, a row in the table of `adapters/frameworks/README.md`, an extra in `pyproject.toml` and `tests/frameworks/semantic_kernel_check.py`. That check runs the real framework with a fixed model turn so it needs no key or network, and it shows that a refused call never runs and that every receipt verifies with `vtr/tools/vtr_verify.py`. A job in `.github/workflows/ci.yml` runs it on every push. The filter in this file was run against semantic-kernel 1.48.0 with a native plugin and no model, where an approved function returned its value and an unapproved function never ran. The interfaces were read in semantic-kernel 1.48.0. The check must also cover the auto function invocation filter, whose `terminate` flag stops the calling loop.
