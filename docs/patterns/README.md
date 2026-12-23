<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Integration Design Patterns

Each file in this directory describes how a Trust Requirements Profile (TRP) works with one outside tool. A pattern uses only interfaces that exist in this repository, which are the profile in `schema/trp.schema.json`, the evidence, the reference evaluator `tools/evaluate.py`, the gate in `adapters/gate/trp_gate.py`, the Verifiable Trust Receipt (VTR) tools in `vtr/tools` and the OpenTelemetry export in `adapters/otel/trp_otel.py`.

## Sections

Every pattern has the same six sections.

| Section | Content |
|---|---|
| Purpose | What the adopter gets |
| Placement | Where TRP sits relative to the target, with a text diagram |
| Evidence Mapping | A table from the target's data to TRP evidence fields |
| Worked Example | A profile and an evidence sample that validate against the schema, with the commands that evaluate them and issue a receipt |
| Target Side | How the target is configured or extended, with the documentation page that was read |
| Status | The line `Status: Pattern` and what moving it to Built takes |

## Starting Point

[UNIVERSAL.md](UNIVERSAL.md) is the universal design pattern. It connects a profile to a platform you own or to a third-party platform with no TRP integration, and it comes with `universal/minimal_integration.py`. Read it first and use a target file below when the platform appears in a table.

## Batch One Patterns

The Extension Point column reports what the target's documentation confirmed when these files were written. A value of Not Verified means the file describes the integration at the boundary only.

| Target | Kind | Placement | Extension Point |
|---|---|---|---|
| [LiteLLM](litellm.md) | Model gateway | Custom guardrail at the gateway | Verified |
| [Portkey](portkey.md) | Model gateway | Webhook guardrail check | Verified |
| [Kong AI Gateway](kong-ai-gateway.md) | Model gateway | Log reader, optional proxy and Custom Guardrail service | Partly Verified, Custom Guardrail body shape not documented |
| [Cloudflare AI Gateway](cloudflare-ai-gateway.md) | Model gateway | Log reader, Workers binding and optional proxy | Partly Verified, no custom check hook in Guardrails |
| [Agent Router (formerly Envoy AI Gateway)](agent-router.md) | Model gateway | Proxy in front and telemetry reader | Partly Verified, route level external service attachment unconfirmed |
| [NVIDIA NeMo Guardrails](nemo-guardrails.md) | Guardrail library | Custom action in a flow | Verified |
| [Guardrails AI](guardrails-ai.md) | Guardrail library | Custom validator on a guard | Verified, documented Guard.use form failed in 0.11.0 |
| [Llama Guard](llama-guard.md) | Safety classifier | Consumer of classifier output | Partly Verified, template wording summarized only |
| [Lakera Guard](lakera-guard.md) | Screening service | Consumer of the screening response | Verified |
| [Langfuse](langfuse.md) | Observability | Score reader and score writer | Verified |
| [Arize Phoenix](arize-phoenix.md) | Observability | Annotation reader and writer | Verified against the installed client |
| [MLflow](mlflow.md) | Observability | Assessment writer | Verified |
| [Weights And Biases Weave](weights-and-biases-weave.md) | Observability | Scorer on a call | Verified |
| [Datadog LLM Observability](datadog-llm-observability.md) | Observability | Evaluation writer | Verified |
| [Open Policy Agent](open-policy-agent.md) | Policy engine | Policy input | Verified |
| [Cedar](cedar.md) | Policy language | Authorization request context | Verified, command line context flag unread |

## Batch Two Patterns

These files describe how the Trust Requirements Profile (TRP) and Verifiable Trust Receipt (VTR) reference tools attach to 25 targets. Every file has the status Pattern, which means no adapter ships for it yet. Evidence field names marked proposed are defined by the pattern and no code writes them. Product names keep their own spelling, so AWS stands for Amazon Web Services, AI for artificial intelligence, SDK for software development kit and ROS for Robot Operating System.

The Basis column states what the documentation or source confirmed.

| Target | File | Extension Point | Basis |
| :-- | :-- | :-- | :-- |
| LangGraph | [langgraph.md](langgraph.md) | Verified | `ToolNode(wrap_tool_call=...)` and `GraphCallbackHandler.on_interrupt`, read in source |
| LlamaIndex | [llamaindex.md](llamaindex.md) | Verified | `FunctionTool.from_defaults(fn=...)` wrapper, run against the package |
| Semantic Kernel | [semantic-kernel.md](semantic-kernel.md) | Verified | Kernel function invocation filter, run against the package |
| Haystack | [haystack.md](haystack.md) | Verified | Agent `before_tool` hook, read in source and not run |
| DSPy | [dspy.md](dspy.md) | Verified for observation | `BaseCallback.on_tool_start` and `on_tool_end` observe only |
| Pydantic AI | [pydantic-ai.md](pydantic-ai.md) | Verified | `Hooks` capability with `SkipToolExecution`, run against the package |
| Mastra | [mastra.md](mastra.md) | Verified | `Processor.processToolResult` and `abort`, read in type declarations |
| Vercel AI SDK | [vercel-ai-sdk.md](vercel-ai-sdk.md) | Verified | `toolApproval` option, read in type declarations |
| Microsoft Agent Framework | [microsoft-agent-framework.md](microsoft-agent-framework.md) | Verified | `FunctionMiddleware.process`, read in source and not run |
| AWS Strands Agents | [aws-strands-agents.md](aws-strands-agents.md) | Verified | `BeforeToolCallEvent.cancel_tool`, read in source and not run |
| promptfoo | [promptfoo.md](promptfoo.md) | Verified | Custom Python assertion `get_assert`, run against promptfoo 0.127.0 with the `echo` provider |
| PyRIT | [pyrit.md](pyrit.md) | Verified for scoring | `MessageTrueFalseScorer` subclass run against pyrit 1.2.1, not run inside an attack |
| DeepEval | [deepeval.md](deepeval.md) | Verified | `BaseMetric` subclass run under `evaluate` in deepeval 4.3.7 |
| Inspect | [inspect.md](inspect.md) | Verified for observation | `Hooks.on_task_end` observes only, read in source |
| Databricks Unity Catalog | [databricks-unity-catalog.md](databricks-unity-catalog.md) | Partly verified | System tables and the Statement Execution request, from the documentation, no workspace queried |
| Snowflake | [snowflake.md](snowflake.md) | Partly verified | `ACCESS_HISTORY` columns, database role and connector names, no account queried |
| OpenLineage | [openlineage.md](openlineage.md) | Verified | `OpenLineageClient.emit` and facets, read in source and not run |
| Apache Airflow | [apache-airflow.md](apache-airflow.md) | Verified | Operator `post_execute`, read in source and documentation strings |
| Dagster | [dagster.md](dagster.md) | Verified | `asset_check` and `AssetCheckResult`, read in source |
| Zapier | [zapier.md](zapier.md) | Verified for the custom action | Custom app `create` run with `createAppTester` in zapier-platform-core 19.4.0, not uploaded to Zapier |
| Vanta | [vanta.md](vanta.md) | Partly verified | Test list read request and response fields, from the documentation, no request sent |
| OneTrust | [onetrust.md](onetrust.md) | Partly verified | Entity search and schema read requests, from the full OpenAPI document, no request sent |
| ServiceNow | [servicenow.md](servicenow.md) | Partly verified | Table application programming interface parameters, from the documentation, no request sent |
| ROS 2 | [ros-2.md](ros-2.md) | Partly verified | Lifecycle messages, `LifecycleNode` callbacks and `rosbag2_py` reader read in GitHub source, not run on ROS 2 |
| LeRobot | [lerobot.md](lerobot.md) | Verified | `RobotActionProcessorStep` and `Robot.send_action`, read in source and not run |

## Batch Two Verification

Each pattern was checked with `tools/evaluate.py`, `tools/evaluate.js` and the JavaScript Object Notation (JSON) Schema, and a receipt issued with `vtr/tools/vtr_emit.py` verified with `vtr/tools/vtr_verify.py`. The Semantic Kernel, LlamaIndex and Pydantic AI snippets were also run against the installed packages without a model. The promptfoo assertion, the PyRIT scorer, the DeepEval metric and the Zapier action were run against their installed packages. The ROS 2 bag reader was checked against a synthetic MCAP file only. All other target code was read in the package source or documentation and was not run.

## Commands

Every Worked Example uses these commands from the repository root.

| Command | Result |
|---|---|
| `python3 tools/evaluate.py profile.json evidence.json` | The standing, the response and the `result_hash` |
| `python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem` | A signing key |
| `python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json` | The public key set a verifier reads |
| `python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss <issuer> --sub <subject>` | A signed receipt on standard output |
| `python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json` | A check of the receipt against the profile and the evidence |
| `python3 adapters/otel/trp_otel.py receipts receipt.jws --signal logs` | The receipt as an OpenTelemetry log record |

## Status

All 41 target patterns and the universal pattern have the status Pattern. A pattern becomes Built when an adapter and a check that runs the real target exist in this repository.
