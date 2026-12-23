<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# LlamaIndex Pattern

## Purpose

A LlamaIndex agent gets a Verifiable Trust Receipt (VTR) for every tool call, judged against a Trust Requirements Profile (TRP) before the tool function runs. Callbacks add a record of every function call event.

## Placement

```text
 agent --> FunctionTool(fn=gated(fn)) --> TRP gate --> real fn
                                             |
                                             +--> decisions.jsonl, receipts.jws
 BaseCallbackHandler.on_event_start/on_event_end --> observe only
```

The gate wraps the function that `FunctionTool` calls. LlamaIndex callback handlers observe events and the pattern uses them for records only.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `FunctionTool` name and keyword arguments | `unapproved_tool_called` | The wrapper passes the tool name and arguments to `gate.check_call` |
| Tool name | `unapproved_tool_called` | True when the name is missing from `approved_tools` in the policy |
| Number of calls so far | `steps_per_task` | The gate counts calls in its session file |
| Tool result marked as an error | `tool_error_rate` | Errors divided by results, from `check_result(..., failed=)` |
| Text of the tool result | `secret_in_tool_result` | True when the gate finds a credential in the text |
| `CBEventType.FUNCTION_CALL` event payload | `steps_per_task` | A handler can count events when the wrapper is not in place |

The gate computes these fields in `Gate.call_evidence` and `Gate.result_evidence` in `adapters/gate/trp_gate.py`. The policy file has the keys described in `adapters/mcp/README.md`.

## Worked Example

The profile below states two scored signals and two hard rules for tool calls. The evidence is what the gate measures for one call and its result.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "llamaindex",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Tool calls made by a LlamaIndex agent."},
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
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:llamaindex-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The gate signs one receipt for each call and each result when `receipts` and `receipt_key` are set, one compact signed token per line in `receipts.jws`. The commands above evaluate one evidence object by hand and issue a receipt for it.

## Target Side

`FunctionTool.from_defaults` takes `fn`, `name`, `description` and `fn_schema` (`llama_index/core/tools/function_tool.py`, llama-index-core 0.14.26), so a wrapper around `fn` runs on every call.

```python
import functools
import sys
sys.path.insert(0, "adapters/frameworks")
from _common import make_gate, texts_of
from llama_index.core.tools import FunctionTool

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="llamaindex", receipts="receipts.jws", receipt_key="issuer.pem")

def gated(name, fn):
    @functools.wraps(fn)
    def run(**kwargs):
        d = gate.check_call(name, kwargs)
        if not d.allowed:
            return d.reason
        out = fn(**kwargs)
        r = gate.check_result(d, texts_of(out))
        return r.reason if r.withheld else out
    return run

tool = FunctionTool.from_defaults(fn=gated("search", search), name="search")
```

`BaseCallbackHandler` in `llama_index/core/callbacks/base_handler.py` requires `on_event_start`, `on_event_end`, `start_trace` and `end_trace`, and `CBEventType` in `callbacks/schema.py` has a `FUNCTION_CALL` member. Both only observe. With `functools.wraps`, `from_defaults` builds the same argument schema as for the bare function.

## Status

Status: Pattern

Moving to Built takes `adapters/frameworks/llamaindex_trp.py` with `trp_tool(gate, name, fn)`, a row in the table of `adapters/frameworks/README.md`, an extra in `pyproject.toml` and `tests/frameworks/llamaindex_check.py`. That check runs the real framework with a fixed model turn so it needs no key or network, and it shows that a refused call never runs and that every receipt verifies with `vtr/tools/vtr_verify.py`. A job in `.github/workflows/ci.yml` runs it on every push. The wrapper in this file was run against llama-index-core 0.14.26 with two `FunctionTool` objects and no model, where the approved tool returned its value and the unapproved tool never ran. The interfaces were read in llama-index-core 0.14.26.
