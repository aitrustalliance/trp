<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# LangGraph Pattern

## Purpose

A LangGraph run gets a Verifiable Trust Receipt (VTR) for every tool call and result, judged against a Trust Requirements Profile (TRP) before the tool runs. A pause for a person also lands in the decision log as review evidence.

## Placement

```text
 model --tool call--> ToolNode(wrap_tool_call) --> tool
                          |
                          +--> TRP gate --> decisions.jsonl, receipts.jws
 graph --interrupt--> GraphCallbackHandler.on_interrupt --> gate.log
```

The gate sits inside the `ToolNode` wrapper, so a refused call never reaches the tool. The interrupt callback only observes and writes a record.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `ToolCallRequest.tool_call` name and args | `unapproved_tool_called` | The wrapper reads `request.tool_call` as `adapters/frameworks/langchain_trp.py` does |
| Tool name | `unapproved_tool_called` | True when the name is missing from `approved_tools` in the policy |
| Number of calls so far | `steps_per_task` | The gate counts calls in its session file |
| Tool result marked as an error | `tool_error_rate` | Errors divided by results, from `check_result(..., failed=)` |
| Text of the tool result | `secret_in_tool_result` | True when the gate finds a credential in the text |
| `GraphInterruptEvent.interrupts` | `graph_interrupts_open` (proposed) | Count of open interrupts, written by the callback |

The gate computes these fields in `Gate.call_evidence` and `Gate.result_evidence` in `adapters/gate/trp_gate.py`. The policy file has the keys described in `adapters/mcp/README.md`. `graph_interrupts_open` is defined by this pattern and no adapter writes it.

## Worked Example

The profile below states two scored signals and two hard rules for tool calls. The evidence is what the gate measures for one call and its result.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "langgraph",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Tool calls made by a LangGraph graph."},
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
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:langgraph-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The gate signs one receipt for each call and each result when `receipts` and `receipt_key` are set, one compact signed token per line in `receipts.jws`. The commands above evaluate one evidence object by hand and issue a receipt for it.

## Target Side

The repository already ships the `ToolNode` interception as `trp_wrap_tool_call(gate)` in `adapters/frameworks/langchain_trp.py`. The source of `langgraph-prebuilt` 1.1.3 shows `ToolNode.__init__` taking `wrap_tool_call` and `awrap_tool_call` (`langgraph/prebuilt/tool_node.py`).

```python
import sys
sys.path.insert(0, "adapters/frameworks")
from langchain_trp import make_gate, trp_wrap_tool_call
from langgraph.prebuilt import ToolNode

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="langgraph", receipts="receipts.jws", receipt_key="issuer.pem")
node = ToolNode(tools, wrap_tool_call=trp_wrap_tool_call(gate))
```

The graph level hook is `GraphCallbackHandler` in `langgraph/callbacks.py` (langgraph 1.3.3). Its docstring says instances go through `config["callbacks"]`, and it defines `on_interrupt(self, event: GraphInterruptEvent)` and `on_resume(self, event: GraphResumeEvent)`. `GraphInterruptEvent` carries `run_id`, `status`, `checkpoint_id`, `checkpoint_ns` and `interrupts`.

## Status

Status: Pattern

Tool interception is Built in `adapters/frameworks/langchain_trp.py` and checked by `tests/frameworks/langchain_check.py`. Moving the rest of this pattern to Built takes a `GraphCallbackHandler` subclass that appends an interrupt record to the decision log, plus a case in that check that runs a graph with `interrupt` and confirms the record. The callback code was not written or run here, and the callback signatures were read in langgraph 1.3.3.
