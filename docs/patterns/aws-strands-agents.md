<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Strands Agents Pattern

## Purpose

A Strands Agents agent from Amazon Web Services (AWS) gets a Trust Requirements Profile (TRP) decision before each tool call and a Verifiable Trust Receipt (VTR) for it. A cancelled call never runs and the model reads the reason.

## Placement

```text
 Agent(hooks=[TRPHooks(gate)])
     BeforeToolCallEvent --> TRP gate --> event.cancel_tool = reason
     tool runs
     AfterToolCallEvent  --> TRP gate --> receipts.jws
```

The gate registers callbacks for the before and after tool events. Setting `cancel_tool` on the before event stops the call.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `event.tool_use` name and input | `unapproved_tool_called` | `tool_use` is a typed dictionary with `name`, `input`, `toolUseId` and `reasoningSignature` |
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
  "trp_id": "aws-strands-agents",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Tool calls made by a Strands Agents agent."},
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
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:strands-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The gate signs one receipt for each call and each result when `receipts` and `receipt_key` are set, one compact signed token per line in `receipts.jws`. The commands above evaluate one evidence object by hand and issue a receipt for it.

## Target Side

`BeforeToolCallEvent` in `strands/hooks/events.py` (strands-agents 1.69.0) has `selected_tool`, `tool_use`, `invocation_state` and `cancel_tool`. The docstring says a message set in `cancel_tool` cancels the call and goes into a tool result with an error status, and `True` uses a default message. `AfterToolCallEvent` has `result`, a `ToolResult` with `content`, `status` and `toolUseId`, and a separate `exception`. `HookProvider.register_hooks(self, registry)` and `registry.add_callback(event_type, callback)` are in `strands/hooks/registry.py`, and `Agent` takes `hooks`.

```python
import sys
sys.path.insert(0, "adapters/frameworks")
from _common import make_gate, texts_of
from strands.hooks import AfterToolCallEvent, BeforeToolCallEvent, HookProvider

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="strands", receipts="receipts.jws", receipt_key="issuer.pem")
pending = {}

class TRPHooks(HookProvider):
    def register_hooks(self, registry, **kwargs):
        registry.add_callback(BeforeToolCallEvent, self.before)
        registry.add_callback(AfterToolCallEvent, self.after)
    def before(self, event):
        use = event.tool_use
        d = gate.check_call(use["name"], use["input"], call_id=use["toolUseId"])
        if d.allowed:
            pending[use["toolUseId"]] = d
        else:
            event.cancel_tool = d.reason
    def after(self, event):
        d = pending.pop(event.tool_use["toolUseId"], None)
        if d is None:
            return
        failed = event.exception is not None or event.result["status"] == "error"
        r = gate.check_result(d, texts_of(event.result["content"]), failed=failed)
        if r.withheld:
            event.result = {"content": [{"text": r.reason}], "status": "error", "toolUseId": event.tool_use["toolUseId"]}
```

`_can_write` in `AfterToolCallEvent` lists `result` and `retry` as writable, which lets a withheld result replace `event.result`.

## Status

Status: Pattern

Moving to Built takes `adapters/frameworks/strands_trp.py` with `TRPHooks(gate)`, a row in the table of `adapters/frameworks/README.md`, an extra in `pyproject.toml` and `tests/frameworks/strands_check.py`. That check runs the real framework with a fixed model turn so it needs no key or network, and it shows that a refused call never runs and that every receipt verifies with `vtr/tools/vtr_verify.py`. A job in `.github/workflows/ci.yml` runs it on every push. No code in this file was run against the framework, and the interfaces were read in strands-agents 1.69.0. The check must show that the replaced result reaches the model.
