<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Mastra Pattern

## Purpose

A Mastra agent, which is written in TypeScript, gets a Trust Requirements Profile (TRP) decision on each tool result and a Verifiable Trust Receipt (VTR) for it, using the Node.js reference evaluator in `tools/evaluate.js`.

## Placement

```text
 Agent(tools) --> tool.execute --> Processor.processToolResult
                                        | write evidence.json
                                        v
                          node tools/evaluate.js profile.json evidence.json
                                        | standing -> abort() or pass
```

The shared Python gate does not run in Node.js, so the processor computes the evidence fields and calls the Node.js evaluator as a child process. The result hook runs after the tool, so a gate that stops a call before it runs wraps `execute` of the tool.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `toolName` in `processToolResult` | `unapproved_tool_called` | Compared with an approved list kept by the processor |
| `stepNumber` | `steps_per_task` | Zero based, so add one |
| `result` | `secret_in_tool_result` | The processor scans the serialized result text |
| `toolCallId` | receipt `input_digest` input | Digest of the tool name and arguments, as the gate computes it |

Evidence fields use the same names as the gate fields in `adapters/gate/trp_gate.py`. The scan for secrets has to be written in TypeScript, since `secrets_in` in the gate is Python.

## Worked Example

The profile below states two scored signals and two hard rules for tool calls. The evidence is what the gate measures for one call and its result.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "mastra",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Tool calls made by a Mastra agent."},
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
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:mastra-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands run the Python reference evaluator on the same files the Node.js evaluator reads, and `tests/cross_evaluator_check.py` is the repository's check that both agree.

## Target Side

Mastra 1.89.0 (`@mastra/core`, Apache-2.0) exports `./processors`, `./agent`, `./tools` and `./evals`. The `Processor` interface in `dist/processors/index.d.ts` has optional methods `processInput`, `processInputStep`, `processOutputStep`, `processOutputResult` and `processToolResult`. `ProcessToolResultArgs` carries `stepNumber`, `toolName`, `toolCallId`, `args` and `result`, and the type comment says the hook does not fire when `tool.execute()` throws. `ProcessorContext.abort(reason?, options?)` returns `never`. The agent options list `inputProcessors` and `outputProcessors` (`dist/agent/types.d.ts`). `createTool` takes `id`, `description`, `inputSchema` and `execute` (`dist/tools/tool.d.ts`).

```ts
import type { Processor } from "@mastra/core/processors";
import { spawnSync } from "node:child_process";

export const trp: Processor<"trp"> = {
  id: "trp",
  processToolResult({ toolName, stepNumber, result, abort }) {
    // build evidence, write evidence.json, then run the Node.js evaluator
    const out = spawnSync("node", ["tools/evaluate.js", "profile.json", "evidence.json"]);
    if (JSON.parse(out.stdout.toString()).standing === "untrusted") abort("TRP standing untrusted");
  },
};
```

Where a processor passed in `outputProcessors` runs for tool results, and which list takes a processor with `processToolResult`, was not verified here.

## Status

Status: Pattern

Moving to Built takes a Node.js package under `adapters/mastra/` with the processor and an `execute` wrapper, a profile, a fixture that runs a real `Agent` with a mock model, and a check script in `tests` that shows a refused call never runs and that the receipt verifies with `vtr/tools/vtr_verify.js`. The repository has no Node.js adapter yet, so the layout needs a decision from the maintainers first. The code above was not run, and the interfaces were read in the type declarations of 1.89.0.
