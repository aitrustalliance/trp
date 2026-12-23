<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Microsoft Agent Framework Pattern

## Purpose

A Microsoft Agent Framework agent gets a Trust Requirements Profile (TRP) decision before each function runs and a Verifiable Trust Receipt (VTR) for it. A refused function never runs and the model reads the reason.

## Placement

```text
 Agent(middleware=[TRPFunctionMiddleware()])
     model --> FunctionMiddleware.process(context, call_next)
                  |  call_next() skipped on refusal
                  +--> TRP gate --> decisions.jsonl, receipts.jws
```

The gate is function middleware, so it sees each function call and its result. The separate `adapters/msagt` adapter reads records from the Microsoft Agent Governance Toolkit and does not intercept calls.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `context.function.name` and `context.arguments` | `unapproved_tool_called` | The arguments are normalized before the middleware runs for schema compatible calls |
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
  "trp_id": "microsoft-agent-framework",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Function calls made by a Microsoft Agent Framework agent."},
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
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:microsoft-agent-framework-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The gate signs one receipt for each call and each result when `receipts` and `receipt_key` are set, one compact signed token per line in `receipts.jws`. The commands above evaluate one evidence object by hand and issue a receipt for it.

## Target Side

`FunctionMiddleware` in `agent_framework/_middleware.py` (agent-framework-core 1.27.0) is an abstract class with `async def process(self, context, call_next)`. Its docstring says an ordinary exception becomes a tool error result and the loop continues, `MiddlewareTermination` stops the loop and may substitute a result, and `MiddlewareFailure` aborts the run and propagates to the caller. `FunctionInvocationContext` has `function`, `arguments`, `metadata` and `result`. `Agent(client=client, name="assistant", middleware=[...])` attaches it. All three names import from `agent_framework`.

```python
import sys
sys.path.insert(0, "adapters/frameworks")
from _common import make_gate, texts_of
from agent_framework import FunctionMiddleware, MiddlewareTermination

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="microsoft-agent-framework", receipts="receipts.jws", receipt_key="issuer.pem")

class TRPFunctionMiddleware(FunctionMiddleware):
    async def process(self, context, call_next):
        d = gate.check_call(context.function.name, dict(context.arguments))
        if not d.allowed:
            raise MiddlewareTermination(d.reason, result=d.reason)
        await call_next()
        r = gate.check_result(d, texts_of(context.result))
        if r.withheld:
            context.result = r.reason
```

The docstring warns that argument repair middleware must run before security middleware, so list the gate after any repair step.

## Status

Status: Pattern

Moving to Built takes `adapters/frameworks/microsoft_agent_framework_trp.py` with `trp_middleware(gate)`, a row in the table of `adapters/frameworks/README.md`, an extra in `pyproject.toml` and `tests/frameworks/microsoft_agent_framework_check.py`. That check runs the real framework with a fixed model turn so it needs no key or network, and it shows that a refused call never runs and that every receipt verifies with `vtr/tools/vtr_verify.py`. A job in `.github/workflows/ci.yml` runs it on every push. No code in this file was run against the framework, and the interfaces were read in agent-framework-core 1.27.0. A halt decision should raise `MiddlewareFailure`, and the check must cover that path.
