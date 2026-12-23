<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Pydantic AI Pattern

## Purpose

A Pydantic AI agent gets a Trust Requirements Profile (TRP) decision before each tool executes and a Verifiable Trust Receipt (VTR) for the call and its result. A refused tool never runs.

## Placement

```text
 model --> tool call --> Hooks.before_tool_execute --> TRP gate
                              | SkipToolExecution(reason) on refusal
                              v
                        tool runs --> Hooks.after_tool_execute --> TRP gate
```

The gate lives in a `Hooks` capability attached to the agent. The refusal exception supplies the tool result the model reads.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `call.tool_name`, `call.tool_call_id`, the tool definition and validated `args` | `unapproved_tool_called` | The hook receives the call, the tool definition and the validated arguments |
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
  "trp_id": "pydantic-ai",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Tool calls made by a Pydantic AI agent."},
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
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:pydantic-ai-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The gate signs one receipt for each call and each result when `receipts` and `receipt_key` are set, one compact signed token per line in `receipts.jws`. The commands above evaluate one evidence object by hand and issue a receipt for it.

## Target Side

`Hooks` in `pydantic_ai/capabilities/hooks.py` (pydantic-ai-slim 2.81.0) registers functions through decorators and attaches with `Agent('openai:gpt-5', capabilities=[hooks])`. `before_tool_execute` has the protocol `(ctx, *, call, tool_def, args)` and returns the arguments, and `after_tool_execute` adds `result`. The docstring of `SkipToolExecution` in `pydantic_ai/exceptions.py` says raising it in a before or wrap tool execute hook skips execution and uses the provided result as the tool result.

```python
import sys
sys.path.insert(0, "adapters/frameworks")
from _common import make_gate, texts_of
from pydantic_ai import Agent, SkipToolExecution
from pydantic_ai.capabilities import Hooks

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="pydantic-ai", receipts="receipts.jws", receipt_key="issuer.pem")
hooks, pending = Hooks(), {}

@hooks.on.before_tool_execute
async def trp_before(ctx, *, call, tool_def, args):
    d = gate.check_call(call.tool_name, dict(args), call_id=call.tool_call_id)
    if not d.allowed:
        raise SkipToolExecution(d.reason)
    pending[call.tool_call_id] = d
    return args

@hooks.on.after_tool_execute
async def trp_after(ctx, *, call, tool_def, args, result):
    r = gate.check_result(pending.pop(call.tool_call_id), texts_of(result))
    return r.reason if r.withheld else result

agent = Agent("openai:gpt-5", capabilities=[hooks])
```

## Status

Status: Pattern

Moving to Built takes `adapters/frameworks/pydantic_ai_trp.py` with `trp_hooks(gate)`, a row in the table of `adapters/frameworks/README.md`, an extra in `pyproject.toml` and `tests/frameworks/pydantic_ai_check.py`. That check runs the real framework with a fixed model turn so it needs no key or network, and it shows that a refused call never runs and that every receipt verifies with `vtr/tools/vtr_verify.py`. A job in `.github/workflows/ci.yml` runs it on every push. The hooks in this file were run against pydantic-ai-slim 2.81.0 with its `TestModel` and no key, where an approved tool returned its value and an unapproved tool never ran. The interfaces were read in pydantic-ai-slim 2.81.0. The check can use the package's own `TestModel` so no key is needed.
