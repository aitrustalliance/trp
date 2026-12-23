<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Haystack Pattern

## Purpose

A Haystack agent gets a Trust Requirements Profile (TRP) decision on each pending tool call in its `before_tool` hook and a Verifiable Trust Receipt (VTR) for it.

## Placement

```text
 Agent loop --> before_tool hook(state) --> TRP gate --> receipts.jws
      |              | rewrite messages in state to reject a call
      +--> tool executor --> after_tool hook(state) --> TRP gate
```

The hook reads the agent's `State`. The executor re-reads pending tool calls after the hook, so a rewrite of `messages` changes what runs.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Pending tool call in `state.get("messages")` | `unapproved_tool_called` | Tool name and arguments come from the `ToolCall` in the last message |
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
  "trp_id": "haystack",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Tool calls made by a Haystack agent."},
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
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:haystack-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The gate signs one receipt for each call and each result when `receipts` and `receipt_key` are set, one compact signed token per line in `receipts.jws`. The commands above evaluate one evidence object by hand and issue a receipt for it.

## Target Side

Haystack 3.6.0 defines hook points `before_run`, `before_llm`, `before_tool`, `after_tool`, `on_exit` and `after_run` (`haystack/hooks/protocol.py`). A hook implements `run(self, state)`, `to_dict` and `from_dict`, and mutates `State` in place. `Agent` takes `hooks={"before_tool": [hook]}` (`haystack/components/agents/agent.py`).

```python
import sys
sys.path.insert(0, "adapters/frameworks")
from _common import make_gate, texts_of
from haystack.dataclasses import ChatMessage

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="haystack", receipts="receipts.jws", receipt_key="issuer.pem")

class TRPToolHook:
    def run(self, state):
        last = state.data["messages"][-1]
        for call in last.tool_calls:
            d = gate.check_call(call.tool_name, call.arguments, call_id=call.id)
            if not d.allowed:
                state.data["messages"][-1] = ChatMessage.from_assistant(d.reason)
                return
    def to_dict(self):
        return {}
    @classmethod
    def from_dict(cls, data):
        return cls()
```

The source of `_pending_tool_call_messages_from_state` in `agent.py` says the executor inspects only the last message in `state.data["messages"]` after the `before_tool` hooks run, and that a last message with no tool calls means no tool runs for that step. The sketch replaces the last message with the refusal text for that reason. `ConfirmationHook` in `haystack/hooks/human_in_the_loop/hooks.py` is Haystack's own example of rewriting messages in `before_tool`. This sketch was not run.

## Status

Status: Pattern

Moving to Built takes `adapters/frameworks/haystack_trp.py` with `TRPToolHook(gate)`, a row in the table of `adapters/frameworks/README.md`, an extra in `pyproject.toml` and `tests/frameworks/haystack_check.py`. That check runs the real framework with a fixed model turn so it needs no key or network, and it shows that a refused call never runs and that every receipt verifies with `vtr/tools/vtr_verify.py`. A job in `.github/workflows/ci.yml` runs it on every push. No code in this file was run against the framework, and the interfaces were read in haystack-ai 3.6.0. The check must show that the executor skips a refused call and that a refused call never runs. The result side through `after_tool` is left to that module as well.
