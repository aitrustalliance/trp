# Integrations

This file lists every integration of the Trust Requirements Profile (TRP) with the label that its evidence supports. Each entry has exactly one label. A label changes only when its evidence changes, and CI means continuous integration, the checks in `.github/workflows/ci.yml`.

## Labels

| Label | Meaning |
|---|---|
| Proven | Code in the repository, exercised in CI against the real system or its official test harness |
| Built | Code in the repository, tested against recorded fixtures |
| Pattern | A documented design pattern with a worked example and no maintained code |
| Planned | Listed, nothing published yet |

## Catalog

The column Pattern Doc stays empty until a pattern document for the entry is published.

| Name | Category | Label | What TRP Does There | Location | Evidence | Pattern Doc |
|---|---|---|---|---|---|---|
| Model Context Protocol (MCP) checkpoint | Agent Protocols | Proven | Judges tool calls and tool results in a proxy | `adapters/mcp/` | tests/mcp_checkpoint_sdk.py with the official MCP software development kit (SDK) 2.3.0 and tests/mcp_checkpoint_check.py, job Schema validation & evaluator conformance | |
| Agent2Agent (A2A) protocol | Agent Protocols | Proven | Judges each delegation and each returned answer | `adapters/a2a/` | tests/a2a_check.py, job A2A adapter with in-process a2a-sdk agents | |
| LangChain | Agent Frameworks | Proven | Judges tool calls and results in middleware | `adapters/frameworks/langchain_trp.py` | tests/frameworks/langchain_check.py, job Agent framework adapters (langchain) | |
| LangGraph | Agent Frameworks | Proven | Judges tool calls and results in the tool node | `adapters/frameworks/langchain_trp.py` | tests/frameworks/langchain_check.py, job Agent framework adapters (langchain) | `docs/patterns/langgraph.md` |
| OpenAI Agents SDK | Agent Frameworks | Proven | Judges tool calls and results in guardrails | `adapters/frameworks/openai_agents_trp.py` | tests/frameworks/openai_agents_check.py, job Agent framework adapters (openai_agents) | |
| Google Agent Development Kit (ADK) | Agent Frameworks | Proven | Judges tool calls and results in callbacks | `adapters/frameworks/google_adk_trp.py` | tests/frameworks/google_adk_check.py, job Agent framework adapters (google_adk) | |
| CrewAI | Agent Frameworks | Proven | Judges tool calls and results in hooks | `adapters/frameworks/crewai_trp.py` | tests/frameworks/crewai_check.py, job Agent framework adapters (crewai) | |
| AG2 | Agent Frameworks | Proven | Judges tool calls and results in middleware | `adapters/frameworks/ag2_trp.py` | tests/frameworks/ag2_check.py, jobs Agent framework adapters (ag2) and Installed wheel | |
| Temporal | Workflow | Proven | Judges activities in an inbound interceptor | `adapters/frameworks/temporal_trp.py` | tests/frameworks/temporal_check.py with the SDK development server, job Agent framework adapters (temporal) | |
| OpenTelemetry | Observability | Proven | Exports evaluations and receipts as spans and log records | `adapters/otel/` | tests/otel_sdk_check.py with opentelemetry-sdk and opentelemetry-proto 1.45.2, job OpenTelemetry export | |
| Open Security Controls Assessment Language (OSCAL) | Governance And Compliance | Proven | Exports profiles as OSCAL and imports OSCAL catalogs | `tools/trp_oscal.py`, `docs/oscal.md` | tests/oscal_check.py against the official OSCAL 1.2.3 schemas, job OSCAL export and import | |
| NVIDIA OpenShell | Sandboxes | Built | Writes a sandbox policy and reads sandbox records as evidence | `adapters/openshell/` | tests/openshell_check.py on documentation examples and a recorded live run, job NVIDIA OpenShell adapter | |
| Microsoft Agent Governance Toolkit | Governance And Compliance | Built | Reads audit records as evidence | `adapters/msagt/` | tests/msagt_check.py on recorded rows and documentation samples, job Evidence adapters | |
| garak | Evaluation And Red Teaming | Built | Reads scan reports as evidence | `adapters/garak/` | tests/garak_check.py on a recorded report, job Evidence adapters | |
| Cloud Security Alliance (CSA) Agent Registry | Governance And Compliance | Built | Reads agent records and trust profiles as evidence | `adapters/csa/` | tests/csa_check.py on specification examples, job Evidence adapters | |
| Drata | Governance And Compliance | Built | Reads control and framework status as evidence | `adapters/drata/` | tests/drata_check.py on documented response samples, job Evidence adapters | |
| Autonomous Action Runtime Management (AARM) | Governance And Compliance | Built | Reads AARM records as evidence and writes TRP results as AARM records | `adapters/aarm/`, `docs/aarm-alignment.md` | tests/aarm_check.py on documentation examples, job Evidence adapters | |
| n8n | Workflow | Built | Gates workflow items on a verdict from a gate | `integrations/n8n-node/` | integrations/n8n-node/test/trust-gate.test.ts against a stub gate, job n8n Trust Gate node | |
| Workload Authorization Grant (WAG) draft binding | Identity | Built | Draft rules that join a grant, a profile and a receipt | `docs/drafts/WAG_BINDING.md`, `docs/drafts/wag/` | tests/wag_binding_check.py on test vectors, job Schema validation & evaluator conformance | |
| TRP tools server for MCP | Agent Protocols | Built | Gives any MCP client tools that call the reference evaluator and the receipt verifier | `adapters/mcp_server/` | tests/mcp_server_check.py with the official MCP SDK 2.3.0 client, job Schema validation & evaluator conformance, step Check the TRP tools server for MCP with the official MCP SDK client | |
| OpenTelemetry ingest | Observability | Built | Reads OpenTelemetry traces as evidence | `adapters/otel/trp_otel_ingest.py` | tests/otel_ingest_check.py on recorded OTLP JSON fixtures, job OpenTelemetry export, steps Check the ingest with no OpenTelemetry package installed and Check the ingest with the OpenTelemetry SDK and receipt signing | |
| TRP Verify GitHub action | Workflow | Built | Evaluates evidence against a profile and verifies a receipt in a GitHub Actions job | `action.yml` | CI job TRP Verify action runs the action on the manufacturing-safety example, where healthy evidence with an ES256 receipt passes, emergency stop evidence fails the job, and emergency stop evidence passes with fail-on empty | |
| Secure Production Identity Framework for Everyone (SPIFFE) and the SPIFFE Runtime Environment (SPIRE) | Identity | Pattern | Reads workload identity as evidence | `INTEGRATIONS.md`, section SPIFFE / SPIRE | Worked profile examples, no maintained code | |
| AAuth | Identity | Pattern | Supplies the policy a person server applies to a mission | `INTEGRATIONS.md`, section AAuth | Described flow, no maintained code | |
| auth.md | Identity | Pattern | Publishes requirements next to the authentication file | `INTEGRATIONS.md`, section auth.md | Described flow and `spec/trust-json-discovery.md`, no maintained code | |
| World Wide Web Consortium (W3C) Verifiable Credentials and Decentralized Identifiers (DIDs) | Identity | Pattern | Reads values from credentials as evidence | `INTEGRATIONS.md`, section W3C Verifiable Credentials And DIDs | Worked signal example, no maintained code | |
| LlamaIndex | Agent Frameworks | Pattern | `FunctionTool.from_defaults(fn=...)` wrapper, run against the package | `docs/patterns/llamaindex.md` | Worked example in the pattern file, no maintained code | `docs/patterns/llamaindex.md` |
| Semantic Kernel | Agent Frameworks | Pattern | Kernel function invocation filter, run against the package | `docs/patterns/semantic-kernel.md` | Worked example in the pattern file, no maintained code | `docs/patterns/semantic-kernel.md` |
| Haystack | Agent Frameworks | Pattern | Agent `before_tool` hook, read in source and not run | `docs/patterns/haystack.md` | Worked example in the pattern file, no maintained code | `docs/patterns/haystack.md` |
| DSPy | Agent Frameworks | Pattern | `BaseCallback.on_tool_start` and `on_tool_end` observe only | `docs/patterns/dspy.md` | Worked example in the pattern file, no maintained code | `docs/patterns/dspy.md` |
| Pydantic AI | Agent Frameworks | Pattern | `Hooks` capability with `SkipToolExecution`, run against the package | `docs/patterns/pydantic-ai.md` | Worked example in the pattern file, no maintained code | `docs/patterns/pydantic-ai.md` |
| Mastra | Agent Frameworks | Pattern | `Processor.processToolResult` and `abort`, read in type declarations | `docs/patterns/mastra.md` | Worked example in the pattern file, no maintained code | `docs/patterns/mastra.md` |
| Vercel AI SDK | Agent Frameworks | Pattern | `toolApproval` option, read in type declarations | `docs/patterns/vercel-ai-sdk.md` | Worked example in the pattern file, no maintained code | `docs/patterns/vercel-ai-sdk.md` |
| Microsoft Agent Framework | Agent Frameworks | Pattern | `FunctionMiddleware.process`, read in source and not run | `docs/patterns/microsoft-agent-framework.md` | Worked example in the pattern file, no maintained code | `docs/patterns/microsoft-agent-framework.md` |
| AWS Strands Agents | Agent Frameworks | Pattern | `BeforeToolCallEvent.cancel_tool`, read in source and not run | `docs/patterns/aws-strands-agents.md` | Worked example in the pattern file, no maintained code | `docs/patterns/aws-strands-agents.md` |
| AG-UI | Agent Protocols | Planned | None | None | None | |
| LiteLLM | AI Gateways | Pattern | Custom guardrail at the gateway | `docs/patterns/litellm.md` | Worked example in the pattern file, no maintained code | `docs/patterns/litellm.md` |
| Portkey | AI Gateways | Pattern | Webhook guardrail check | `docs/patterns/portkey.md` | Worked example in the pattern file, no maintained code | `docs/patterns/portkey.md` |
| Kong AI Gateway | AI Gateways | Pattern | Log reader, optional proxy and Custom Guardrail service | `docs/patterns/kong-ai-gateway.md` | Worked example in the pattern file, no maintained code | `docs/patterns/kong-ai-gateway.md` |
| Cloudflare AI Gateway | AI Gateways | Pattern | Log reader, Workers binding and optional proxy | `docs/patterns/cloudflare-ai-gateway.md` | Worked example in the pattern file, no maintained code | `docs/patterns/cloudflare-ai-gateway.md` |
| Agent Router (formerly Envoy AI Gateway) | AI Gateways | Pattern | Proxy in front and telemetry reader | `docs/patterns/agent-router.md` | Worked example in the pattern file, no maintained code | `docs/patterns/agent-router.md` |
| NVIDIA NeMo Guardrails | Guardrails | Pattern | Custom action in a flow | `docs/patterns/nemo-guardrails.md` | Worked example in the pattern file, no maintained code | `docs/patterns/nemo-guardrails.md` |
| Guardrails AI | Guardrails | Pattern | Custom validator on a guard | `docs/patterns/guardrails-ai.md` | Worked example in the pattern file, no maintained code | `docs/patterns/guardrails-ai.md` |
| Llama Guard | Guardrails | Pattern | Consumer of classifier output | `docs/patterns/llama-guard.md` | Worked example in the pattern file, no maintained code | `docs/patterns/llama-guard.md` |
| Lakera Guard | Guardrails | Pattern | Consumer of the screening response | `docs/patterns/lakera-guard.md` | Worked example in the pattern file, no maintained code | `docs/patterns/lakera-guard.md` |
| promptfoo | Evaluation And Red Teaming | Pattern | Fails a test row when a custom Python assertion gets a failing TRP standing | `docs/patterns/promptfoo.md` | Worked example in the pattern file, no maintained code | `docs/patterns/promptfoo.md` |
| PyRIT | Evaluation And Red Teaming | Pattern | Scores each response with a true or false scorer that calls TRP | `docs/patterns/pyrit.md` | Worked example in the pattern file, no maintained code | `docs/patterns/pyrit.md` |
| DeepEval | Evaluation And Red Teaming | Pattern | Runs TRP as a custom metric inside an evaluation | `docs/patterns/deepeval.md` | Worked example in the pattern file, no maintained code | `docs/patterns/deepeval.md` |
| Inspect | Evaluation And Red Teaming | Pattern | `Hooks.on_task_end` observes only, read in source | `docs/patterns/inspect.md` | Worked example in the pattern file, no maintained code | `docs/patterns/inspect.md` |
| Langfuse | Observability | Pattern | Score reader and score writer | `docs/patterns/langfuse.md` | Worked example in the pattern file, no maintained code | `docs/patterns/langfuse.md` |
| Arize Phoenix | Observability | Pattern | Annotation reader and writer | `docs/patterns/arize-phoenix.md` | Worked example in the pattern file, no maintained code | `docs/patterns/arize-phoenix.md` |
| MLflow | Observability | Pattern | Assessment writer | `docs/patterns/mlflow.md` | Worked example in the pattern file, no maintained code | `docs/patterns/mlflow.md` |
| Weights and Biases Weave | Observability | Pattern | Scorer on a call | `docs/patterns/weights-and-biases-weave.md` | Worked example in the pattern file, no maintained code | `docs/patterns/weights-and-biases-weave.md` |
| Datadog | Observability | Pattern | Evaluation writer | `docs/patterns/datadog-llm-observability.md` | Worked example in the pattern file, no maintained code | `docs/patterns/datadog-llm-observability.md` |
| Open Policy Agent | Policy Engines | Pattern | Policy input | `docs/patterns/open-policy-agent.md` | Worked example in the pattern file, no maintained code | `docs/patterns/open-policy-agent.md` |
| Cedar | Policy Engines | Pattern | Authorization request context | `docs/patterns/cedar.md` | Worked example in the pattern file, no maintained code | `docs/patterns/cedar.md` |
| Databricks Unity Catalog | Data Platforms | Pattern | Reads audit and lineage system tables as evidence through the Statement Execution interface | `docs/patterns/databricks-unity-catalog.md` | Worked example in the pattern file, no maintained code | `docs/patterns/databricks-unity-catalog.md` |
| Snowflake | Data Platforms | Pattern | Polls access history views as evidence | `docs/patterns/snowflake.md` | Worked example in the pattern file, no maintained code | `docs/patterns/snowflake.md` |
| OpenLineage | Data Platforms | Pattern | `OpenLineageClient.emit` and facets, read in source and not run | `docs/patterns/openlineage.md` | Worked example in the pattern file, no maintained code | `docs/patterns/openlineage.md` |
| Apache Iceberg | Data Platforms | Planned | None | None | None | |
| Zapier | Workflow | Pattern | Gates a Zap with a custom app action that returns the TRP standing | `docs/patterns/zapier.md` | Worked example in the pattern file, no maintained code | `docs/patterns/zapier.md` |
| Make | Workflow | Planned | None | None | None | |
| Apache Airflow | Workflow | Pattern | Operator `post_execute`, read in source and documentation strings | `docs/patterns/apache-airflow.md` | Worked example in the pattern file, no maintained code | `docs/patterns/apache-airflow.md` |
| Dagster | Workflow | Pattern | `asset_check` and `AssetCheckResult`, read in source | `docs/patterns/dagster.md` | Worked example in the pattern file, no maintained code | `docs/patterns/dagster.md` |
| Vanta | Governance And Compliance | Pattern | Reads test status as evidence | `docs/patterns/vanta.md` | Worked example in the pattern file, no maintained code | `docs/patterns/vanta.md` |
| OneTrust | Governance And Compliance | Pattern | Reads AI inventory entities as evidence | `docs/patterns/onetrust.md` | Worked example in the pattern file, no maintained code | `docs/patterns/onetrust.md` |
| ServiceNow | Governance And Compliance | Pattern | Reads and writes approval records through the Table interface | `docs/patterns/servicenow.md` | Worked example in the pattern file, no maintained code | `docs/patterns/servicenow.md` |
| ROS 2 | Robotics | Pattern | Reads recorded bag files after a run as evidence | `docs/patterns/ros-2.md` | Worked example in the pattern file, no maintained code | `docs/patterns/ros-2.md` |
| LeRobot | Robotics | Pattern | `RobotActionProcessorStep` and `Robot.send_action`, read in source and not run | `docs/patterns/lerobot.md` | Worked example in the pattern file, no maintained code | `docs/patterns/lerobot.md` |
| OAuth 2.0 Token Exchange (Request for Comments 8693) | Identity | Planned | None | None | None | |
| CycloneDX and SPDX bills of materials | Supply Chain | Planned | None | `extensions/registry.json` reserves the key `x_provenance` | Key reserved, nothing published | |

## Adding An Integration

A contributor starts with a Planned row and moves it one label at a time.

1. Planned to Pattern. Publish a design pattern with a worked example, using real profile and evidence fields, and change the label to Pattern. Verify every third-party interface against its current documentation before writing it down, and state what is unverified.
2. Pattern to Built. Add the adapter or tool, add a test that runs it on recorded fixtures copied from the system's documentation or captured from a real run, add the test to a job in `.github/workflows/ci.yml`, and change the label to Built.
3. Built to Proven. Make the CI job install the real library or start the real service or its official test harness, run the integration against it, and change the label to Proven.

Every entry names its test file and CI job in the Evidence column. An entry whose CI job fails and stays red drops to Pattern, and the maintainer removes the code or marks it unmaintained until the job passes again. A contribution follows [CONTRIBUTING.md](CONTRIBUTING.md), and a new evidence adapter writes every field its rules inspect on every run, even when the value is false or zero, because Section 3.4 of the specification treats a missing hard rule field as inconclusive and marks the assessment incomplete.

## Integration Architecture

The Trust Requirements Profile (TRP) occupies the trust requirements layer of
the AI infrastructure stack and specifies the conditions under which an
interaction is acceptable. The protocols below handle identity,
authorization, evidence, and invocation, and TRP ties them together without
replacing any of them.

### Stack Position

```
┌─────────────────────────────────────────────────────────┐
│  Application / Orchestration Layer                      │
│  (Salesforce, ServiceNow, internal platforms)           │
├─────────────────────────────────────────────────────────┤
│  Trust Requirements Layer  ◄── TRP                      │
│  "Under what conditions is this interaction acceptable?" │
├─────────────────────────────────────────────────────────┤
│  Authorization Layer                                    │
│  (OAuth 2.1, AAuth, RBAC, ABAC)                        │
│  "What is this entity allowed to do?"                   │
├─────────────────────────────────────────────────────────┤
│  Identity Layer                                         │
│  (SPIFFE, DIDs, X.509, Login.gov)                       │
│  "Who or what is this entity?"                          │
├─────────────────────────────────────────────────────────┤
│  Transport Layer                                        │
│  (HTTPS, gRPC, MCP, A2A)                                │
│  "How do these entities communicate?"                   │
└─────────────────────────────────────────────────────────┘
```

Each layer answers a different question, and TRP answers whether an entity,
given who it is and what it is allowed to do, meets the trust requirements
for this interaction in this domain.

### Working Adapters

The adapters in `adapters/` put a TRP profile in the path of a running AI agent today. Each one connects a framework's own tool interception point to one shared gate in `adapters/gate/trp_gate.py`, which judges every tool call before it runs and every tool result before the model sees it, with the reference evaluator. A refused call never runs, and the model reads the reason as the tool's result.

| System | Interception Point | Adapter | Checked With |
|---|---|---|---|
| Any MCP client and server on stdio | A proxy the client starts in place of the server | `adapters/mcp/trp_mcp_checkpoint.py` | Official MCP Python SDK 2.3.0, official filesystem server 2.1.0 and fetch server 2026.10.28, protocol revision 2026-07-28 |
| LangChain | `AgentMiddleware.wrap_tool_call` | `adapters/frameworks/langchain_trp.py` | langchain 1.4.8 with a scripted model |
| LangGraph | `ToolNode(wrap_tool_call=...)` | `adapters/frameworks/langchain_trp.py` | langgraph 1.2.19 |
| OpenAI Agents SDK | Tool input and output guardrails | `adapters/frameworks/openai_agents_trp.py` | openai-agents 0.24.0 with a scripted model |
| Google ADK (Agent Development Kit) | Before and after tool callbacks | `adapters/frameworks/google_adk_trp.py` | google-adk 2.13.0 with a scripted model |
| CrewAI | Before and after tool call hooks | `adapters/frameworks/crewai_trp.py` | crewai 1.15.34 with a scripted model |
| AG2 | Tool execution middleware | `adapters/frameworks/ag2_trp.py` | ag2 1.2.2 with a scripted model |
| Temporal | Activity inbound interceptor | `adapters/frameworks/temporal_trp.py` | temporalio 1.36.0 with the SDK's development server |
| Any A2A (Agent2Agent protocol) agent | A delegate tool that judges each message before it is sent and each answer before it is used, and an `AgentExecutor` wrapper that judges each inbound task against its own profile and, when the receiver has it, the caller's referenced profile | `adapters/a2a/trp_a2a.py` | a2a-sdk 1.3.0 and A2A protocol 1.0, with in-process a2a-sdk agents |
| Any agent in an NVIDIA OpenShell sandbox | A sandbox policy written from the profile, and the sandbox supervisor's OCSF (Open Cybersecurity Schema Framework) records read back as evidence | `adapters/openshell/trp_openshell.py` | NVIDIA's OpenShell documentation examples, and a live run on OpenShell 0.1.8 where TRP agreed with the sandbox on 18 of 18 decisions, kept in `adapters/openshell/fixtures/live-run` |

The reference profile `adapters/mcp/profiles/mcp-tool-checkpoint.trp.json` covers unapproved tools, paths outside the workspace, unapproved domains, credentials in outbound arguments, sensitive data leaving the session, writes that need approval, credentials in tool results and planted instructions in tool results. Four scored signals set the session's standing, and a restricted session keeps reads and pauses writes, outbound calls and commands.

The A2A adapter uses the same gate for delegation between agents, judging each delegation as an outbound call to an approved agent and each returned task or message as a tool result. Its profile `adapters/a2a/profiles/a2a-delegation.trp.json` keeps every rule above and adds rules that withhold an answer whose receipts fail verification, refuse an inbound task that carries no authenticated identity and refuse an inbound task whose profile reference cannot be applied. `adapters/a2a/vtr_verifier.py` verifies those receipts with the Verifiable Trust Receipt (VTR) reference library and the keys the deployment trusts. The policy sets each one, and by default an answer whose receipts fail is withheld, and a task with no authenticated identity runs with the absence recorded in its evidence. A caller can hand its own TRP profile to the receiving agent through the A2A extension `https://aitrustalliance.com/ext/a2a/trp-ref/v1`, which carries the profile's id, version and digest. The receiving gate looks the profile up in its own store, checks the digest, judges the task against it and against its own profile, which stays a floor the caller cannot lower, and signs a receipt for each profile with the caller agent in `on_behalf_of`, one of which names the caller's profile in `trp_ref`.

Every adapter writes to the same decision log, one line of canonical JSON per decision, each line carrying the SHA-256 of the line before it. One session file can span several MCP servers and several frameworks, so content read through one cannot leave through another, and A2A delegations share the same session file. `adapters/mcp/README.md`, `adapters/frameworks/README.md` and `adapters/a2a/README.md` give the setup for each.


### Evidence Adapters

An evidence adapter reads the records another governance or testing system already writes and turns them into TRP evidence. Both reference evaluators and the VTR emitter then judge the subject against a profile. An evidence adapter sits outside the agent's tool path.

| System | Records Read | Adapter | Checked With |
|---|---|---|---|
| Microsoft Agent Governance Toolkit (AGT) flight recorder | `audit_log` rows with their policy verdicts and their chain and content hashes | `adapters/msagt/msagt_trp.py` | Every row `FlightRecorder` wrote in one run of toolkit 5.0.0 at commit 6b2e03f. The adapter verifies the chain hash and the content hash of each row |
| Microsoft Agent Governance Toolkit (AGT) audit and trust records | Agent OS and Agent Mesh audit entries with their policy decisions and hash chain, Studio trust score items | `adapters/msagt/msagt_trp.py` | Toolkit 5.0.0 documentation at commit 6b2e03f, samples copied verbatim |
| garak, NVIDIA's open source model scanner | `init`, `start_run setup`, `eval` and `completion` entries of a garak report | `adapters/garak/garak_trp.py` | A report garak 0.17.1 wrote for three probes against its `test.Repeat` generator |
| Cloud Security Alliance (CSA) Agent Registry | An agent record and the CSA Trust Profile the registry keeps for it, with the certification and what it found about each capability | `adapters/csa/csa_trp.py` | The Section 2 agent record example of the CSA Agent Registry Specification (draft of 2026-03-27) and a CSA Trust Profile built from the Section 3 field names |
| Drata | Controls, frameworks, monitoring tests and evidence items from the Drata API (Application Programming Interface) V2, read for the framework mapping status of the controls that cover an agent | `adapters/drata/drata_trp.py` | The 200 response samples of four operations in the Drata API (V2) reference, read on 2026-11-04 |
| Autonomous Action Runtime Management (AARM) | Signed receipts, normalized actions, decision records and decision telemetry events, with the five AARM decisions | `adapters/aarm/aarm_trp.py` | The JSON examples of the `aarm-dev/docs` repository at commit 8eff208, copied byte for byte, and copies signed by the documented method |

`adapters/msagt/README.md` lists what the toolkit documentation does not show yet, kill switch records among them. `adapters/garak/README.md` gives the garak signals and the example profile.

A CSA Trust Profile is the registry's certification record for one agent, and the CSA adapter reads it as evidence. A TRP profile states the requirements that evidence is judged against, so the two are different documents with different authors. `adapters/csa/README.md` lists what the CSA specification leaves undefined, the members of a capability assessment among them, and the starter TRP profile `adapters/csa/profiles/csa-registered-agent.trp.json`.

The AARM adapter also works the other way. It signs a VTR for each AARM record with the AARM decision as the action's outcome, and it writes a TRP evaluation as an AARM decision record. `docs/aarm-alignment.md` maps each AARM component onto TRP and VTR, and `adapters/aarm/README.md` lists what the AARM documentation leaves open.

The Drata adapter reads the controls, frameworks, monitoring tests and evidence items of the Drata API (V2) and writes the framework mapping status of the controls that cover an agent, with the state and age of their monitoring tests and evidence. `adapters/drata/README.md` lists the fields it reads and writes.

### Telemetry Export

`adapters/otel/trp_otel.py` writes each TRP evaluation and each Verifiable Trust Receipt as an OpenTelemetry span or log record in the JSON encoding of the OpenTelemetry Protocol (OTLP). A trust decision then lands in the tracing backend a team already runs, and `--trace-id` with `--parent-span-id` places it under the agent span it judged. Registered generative AI (GenAI) names carry four receipt members, and every other value sits under `trp.`. The exported attributes rebuild each receipt's claims to the receipt digest, and evidence values stay out of the export unless the caller asks for them.

| System | Signals | Adapter | Checked With |
|---|---|---|---|
| OpenTelemetry | Spans and log records in OTLP JSON, or spans through a `TracerProvider` of the OpenTelemetry software development kit (SDK) | `adapters/otel/trp_otel.py` | `opentelemetry-proto` 1.45.2 parses every golden file and `opentelemetry-sdk` 1.45.2 receives the spans. Names follow semantic conventions v1.45.0 and the GenAI conventions at commit 633cbb0 |

`adapters/otel/README.md` lists every attribute and the registered names the export reads and leaves out.

### OSCAL

`tools/trp_oscal.py` writes a TRP profile in the Open Security Controls Assessment Language (OSCAL) 1.2.3 of the National Institute of Standards and Technology (NIST), the format compliance tools use for control catalogs and baselines. Each scored signal and each hard rule becomes a control of a TRP-native OSCAL catalog, and an OSCAL profile imports that catalog. A profile that declares mappings in its `x_oscal` extension also imports the mapped controls of catalogs such as NIST Special Publication (SP) 800-53 Rev. 5 and the NIST AI Risk Management Framework (AI RMF), and gets an OSCAL mapping collection that states each relationship. The import reads the export back unchanged and turns NIST's own catalogs into TRP skeletons for a person to complete.

| System | Documents | Tool | Checked With |
|---|---|---|---|
| OSCAL 1.2.3 | Every document the export writes, and any catalog or profile the import reads | `tools/trp_oscal.py` | The official OSCAL 1.2.3 JSON schemas, with every TRP profile in the repository round tripped. NIST's SP 800-53 Rev. 5 and AI RMF 1.0 catalogs from `oscal-content` 1.6.0 import as skeletons, and so does its SP 800-53 LOW baseline |

`docs/oscal.md` documents the TRP namespace for OSCAL props, the encoding of every TRP member and the `x_oscal` extension.

### SPIFFE / SPIRE

SPIFFE (Secure Production Identity Framework for Everyone) assigns a
cryptographic identity to every workload, a URI like
`spiffe://example.com/service/evaluator` backed by an X.509 certificate
called a SPIFFE Verifiable Identity Document (SVID). It answers which piece of software is actually running, a separate
question from which human logged in.

TRP consumes SPIFFE identity as evidence, and a hard rule can require that the
calling workload present a valid SVID before the interaction proceeds. A
scored signal can track certificate freshness, as below.

```json
{
  "rule": "workload-identity-required",
  "field": "spiffe_id_verified",
  "condition": "is_true",
  "action": "block_startup"
}
```

```json
{
  "signal": "svid_age_seconds",
  "weight": 10,
  "direction": "higher_is_unsafe",
  "warning_threshold": 3600,
  "critical_threshold": 86400,
  "unit": "seconds",
  "reason": "Stale workload certificates indicate rotation failure."
}
```

A valid SVID proves identity without proving that the workload meets
healthcare governance thresholds or manufacturing safety requirements. TRP
carries those requirements, and SPIFFE provides one category of evidence.

### AAuth

Dick Hardt's AAuth protocol (the same author behind OAuth 2.0) replaces
bearer tokens with keypair-signed HTTP requests for agent authorization.
Agents propose "missions" describing what they intend to do, and a person
server brokers human consent.

The protocol explicitly notes that "missions are not a policy language"
(Appendix B.3.5). Missions are natural-language descriptions evaluated by
humans or AI. TRP provides the machine-readable, deterministic policy
language that AAuth chose not to build.

A person server receives an agent's mission, fetches the applicable TRP
profile, evaluates the agent's evidence against it, and approves or denies
the mission based on standing.

### auth.md

WorkOS publishes auth.md as an open protocol for agent authentication
discovery. A service places a markdown file at its domain root describing
how agents should authenticate, with OAuth 2.1 flows, Identity Assertion JWT Authorization Grant (ID-JAG)
token exchange
and dynamic client registration.

`auth.md` answers how to authenticate and `trust.json` answers what trust
requirements apply after authentication, so side by side on the same domain
they give agents a complete discovery surface.

```
1. Agent encounters a service
2. Fetches auth.md -> authenticates
3. Fetches trust.json -> discovers trust requirements
4. Evaluates its evidence against the applicable TRP profile
5. If authenticated AND trusted: proceed
```

A valid OAuth token proves identity and says nothing about whether the agent
meets the compliance and safety requirements for the interaction it
requests, which `trust.json` carries.

See `spec/trust-json-discovery.md` for the full specification.

### Model Context Protocol (MCP)

MCP is an open protocol for AI models to invoke tools, access resources,
and receive structured context from external services. An MCP server can
publish a TRP profile describing what it requires of callers, such as the
following.

```json
{
  "trp_id": "mcp-tool-invocation",
  "scope": {
    "intended_use": "Trust requirements for agents invoking tools on this MCP server."
  },
  "hard_rules": [
    {
      "rule": "agent-identity-required",
      "field": "agent_identity_verified",
      "condition": "is_false",
      "action": "halt"
    }
  ],
  "scored_signals": [
    {
      "signal": "invocation_rate_per_minute",
      "weight": 20,
      "direction": "higher_is_unsafe",
      "warning_threshold": 60,
      "critical_threshold": 300,
      "reason": "Excessive invocation rate indicates runaway agent behavior."
    },
    {
      "signal": "data_classification_level",
      "weight": 30,
      "direction": "higher_is_unsafe",
      "warning_threshold": 2,
      "critical_threshold": 4,
      "reason": "Tools accessing highly classified data require elevated trust."
    }
  ]
}
```

MCP defines how tools are invoked and TRP defines the conditions under which
invocation is acceptable, so an MCP server evaluates the client's evidence
before granting tool access.

The MCP checkpoint in `adapters/mcp` enforces a TRP profile from the other
side, in front of any server, with no change to the client or the server. See
Working Adapters above.

### W3C Verifiable Credentials And DIDs

Verifiable Credentials (VCs) are cryptographically signed claims about a subject,
issued by a trusted authority. A VC attesting to a compliance certification
or a model evaluation result is a natural evidence artifact for TRP.

The evaluator does not need to understand VC internals and consumes a value
extracted from the credential, like the number of days since a Health
Insurance Portability and Accountability Act (HIPAA) certification was
issued, as below.

```json
{
  "signal": "hipaa_certification_age_days",
  "weight": 25,
  "direction": "higher_is_unsafe",
  "warning_threshold": 180,
  "critical_threshold": 365,
  "unit": "days",
  "reason": "HIPAA compliance certification must be current."
}
```

VCs carry claims, and TRP specifies the thresholds those claims must meet
and what happens when they fall short.

### Google A2A

A2A handles communication and delegation between AI agents
across organizational boundaries. When Agent A delegates to Agent B, both
agents can evaluate each other against published TRP profiles before
delegation proceeds.

TRP handles the trust contract, meaning the conditions under which Agent A
will delegate to Agent B and the conditions under which Agent B will accept.
The profile runs both ways, enabling bilateral trust without manual
negotiation by either operator.

The A2A adapter in `adapters/a2a` enforces a TRP profile on both sides of a
delegation today. The caller's gate judges each delegation before it is sent
and each answer before it is used, and checks any receipts the remote agent
returns. The remote agent's gate judges each inbound task, with the caller's
identity taken from the remote's own authentication, as Section 7 of the A2A
specification places it. See Working Adapters above.

### Evidence Composition

A single TRP evaluation can draw on multiple evidence sources. A profile for an AI agent accessing healthcare data might require the
following evidence.

- Workload identity via SPIFFE (is this the production instance?)
- Authorization via AAuth (has the person approved this mission?)
- Compliance via Verifiable Credential (is the HIPAA certification current?)
- Bias evaluation via model card (is demographic parity within threshold?)
- Operational metrics via monitoring (is latency acceptable?)

Each comes from a different protocol and system, and TRP composes them into
a single, deterministic trust decision.
