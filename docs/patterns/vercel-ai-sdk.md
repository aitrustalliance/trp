<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Vercel AI SDK Pattern

## Purpose

An application built on the Vercel AI software development kit (SDK), which is written in TypeScript, gets a Trust Requirements Profile (TRP) decision for each tool call through the SDK's tool approval setting and a Verifiable Trust Receipt (VTR) for it.

## Placement

```text
 generateText / streamText(toolApproval, onToolExecutionStart/End)
        | tool call
        v
 toolApproval fn --> node tools/evaluate.js --> 'approved' | 'denied' | 'user-approval'
        | receipt: node/python vtr_emit.py
```

The approval function runs before the tool executes and its answer decides the call. The Node.js reference evaluator computes the standing from evidence the function builds.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| `toolCall` in the approval function | `unapproved_tool_called` | Tool name compared with an approved list |
| `onToolExecutionStart` event | `steps_per_task` | A counter kept by the application |
| `onToolExecutionEnd` event with an error | `tool_error_rate` | Errors divided by finished calls |
| Tool output in the end event | `secret_in_tool_result` | The application scans the output text |

Evidence fields use the same names as the gate fields in `adapters/gate/trp_gate.py`. The SDK has no Python side, so the application writes the evidence.

## Worked Example

The profile below states two scored signals and two hard rules for tool calls. The evidence is what the gate measures for one call and its result.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "vercel-ai-sdk",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "Tool calls made through the Vercel AI SDK."},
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
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:vercel-ai-sdk-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate and sign one evidence object. In an application the approval function would run `tools/evaluate.js` on the same files.

## Target Side

The `ai` package 7.1.5 (Apache-2.0) declares `toolApproval?: ToolApprovalConfiguration` in the options of `generateText` and `streamText`, and again in the `ToolLoopAgent` settings (`dist/index-rvUAbHsi.d.ts`). The configuration is either one function or a map from tool name to a status or function. A status is `'approved'`, `'denied'`, `'user-approval'` or `'not-applicable'`, or an object with `type` and an optional `reason`. The generic function receives `toolCall`, `tools`, `toolsContext` and `runtimeContext`. The same file declares the callbacks `onToolExecutionStart` and `onToolExecutionEnd`, with the older names `experimental_onToolCallStart` and `OnToolCallFinishEvent`.

```ts
import { generateText } from "ai";
import { spawnSync } from "node:child_process";

const result = await generateText({
  model, tools, prompt,
  toolApproval: ({ toolCall }) => {
    // write evidence.json for toolCall, then run the Node.js evaluator
    const out = spawnSync("node", ["tools/evaluate.js", "profile.json", "evidence.json"]);
    const standing = JSON.parse(out.stdout.toString()).standing;
    return standing === "trusted" ? "approved" : { type: "denied", reason: "TRP standing " + standing };
  },
});
```

Whether the function may be asynchronous and the exact return type were read in the type declarations only, and the code was not run.

## Status

Status: Pattern

Moving to Built takes the same Node.js package layout as the Mastra pattern, a profile, a fixture that drives `generateText` with the SDK's mock language model, and a check that shows a denied call never runs. The code above was not run. The interfaces were read in the type declarations of `ai` 7.1.5, and the SDK changes names between major versions, so the version must be pinned.
