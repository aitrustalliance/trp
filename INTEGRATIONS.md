# Integration Architecture

The Trust Requirements Profile (TRP) occupies the trust requirements layer of
the AI infrastructure stack and specifies the conditions under which an
interaction is acceptable. The protocols below handle identity,
authorization, evidence, and invocation, and TRP ties them together without
replacing any of them.

## Stack Position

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

## Working Adapters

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
| Any A2A (Agent2Agent protocol) agent | A delegate tool that judges each message before it is sent and each answer before it is used, and an `AgentExecutor` wrapper that judges each inbound task | `adapters/a2a/trp_a2a.py` | a2a-sdk 1.3.0 and A2A protocol 1.0, with in-process a2a-sdk agents |
| Any agent in an NVIDIA OpenShell sandbox | A sandbox policy written from the profile, and the sandbox supervisor's OCSF (Open Cybersecurity Schema Framework) records read back as evidence | `adapters/openshell/trp_openshell.py` | NVIDIA's OpenShell documentation examples, and a live run on OpenShell 0.1.8 where TRP agreed with the sandbox on 18 of 18 decisions, kept in `adapters/openshell/fixtures/live-run` |

The reference profile `adapters/mcp/profiles/mcp-tool-checkpoint.trp.json` covers unapproved tools, paths outside the workspace, unapproved domains, credentials in outbound arguments, sensitive data leaving the session, writes that need approval, credentials in tool results and planted instructions in tool results. Four scored signals set the session's standing, and a restricted session keeps reads and pauses writes, outbound calls and commands.

The A2A adapter uses the same gate for delegation between agents, judging each delegation as an outbound call to an approved agent and each returned task or message as a tool result. Its profile `adapters/a2a/profiles/a2a-delegation.trp.json` keeps every rule above and adds two, one that withholds an answer whose receipts fail verification and one that refuses an inbound task that carries no authenticated identity. `adapters/a2a/vtr_verifier.py` verifies those receipts with the Verifiable Trust Receipt (VTR) reference library and the keys the deployment trusts. The policy sets each one, and by default an answer whose receipts fail is withheld, and a task with no authenticated identity runs with the absence recorded in its evidence.

Every adapter writes to the same decision log, one line of canonical JSON per decision, each line carrying the SHA-256 of the line before it. One session file can span several MCP servers and several frameworks, so content read through one cannot leave through another, and A2A delegations share the same session file. `adapters/mcp/README.md`, `adapters/frameworks/README.md` and `adapters/a2a/README.md` give the setup for each.


## Evidence Adapters

An evidence adapter reads the records another governance or testing system already writes and turns them into TRP evidence. Both reference evaluators and the VTR emitter then judge the subject against a profile. An evidence adapter sits outside the agent's tool path.

| System | Records Read | Adapter | Checked With | Status |
|---|---|---|---|---|
| Microsoft Agent Governance Toolkit (AGT) flight recorder | `audit_log` rows with their policy verdicts and their chain and content hashes | `adapters/msagt/msagt_trp.py` | Every row `FlightRecorder` wrote in one run of toolkit 5.0.0 at commit 6b2e03f. The adapter verifies the chain hash and the content hash of each row | Proven |
| Microsoft Agent Governance Toolkit (AGT) audit and trust records | Agent OS and Agent Mesh audit entries with their policy decisions and hash chain, Studio trust score items | `adapters/msagt/msagt_trp.py` | Toolkit 5.0.0 documentation at commit 6b2e03f, samples copied verbatim | Built |
| garak, NVIDIA's open source model scanner | `init`, `start_run setup`, `eval` and `completion` entries of a garak report | `adapters/garak/garak_trp.py` | A report garak 0.17.1 wrote for three probes against its `test.Repeat` generator | Proven |
| Cloud Security Alliance (CSA) Agent Registry | An agent record and the CSA Trust Profile the registry keeps for it, with the certification and what it found about each capability | `adapters/csa/csa_trp.py` | The Section 2 agent record example of the CSA Agent Registry Specification (draft of 2026-03-27) and a CSA Trust Profile built from the Section 3 field names | Built |
| Drata | Controls, frameworks, monitoring tests and evidence items from the Drata API (Application Programming Interface) V2, read for the framework mapping status of the controls that cover an agent | `adapters/drata/drata_trp.py` | The 200 response samples of four operations in the Drata API (V2) reference, read on 2026-11-04 | Built |
| Autonomous Action Runtime Management (AARM) | Signed receipts, normalized actions, decision records and decision telemetry events, with the five AARM decisions | `adapters/aarm/aarm_trp.py` | The JSON examples of the `aarm-dev/docs` repository at commit 8eff208, copied byte for byte, and copies signed by the documented method | Built |

Built means the adapter converts the documented formats and passes its checks on samples copied from the documentation. Proven means it passes on records captured from a running system. `adapters/msagt/README.md` lists what the toolkit documentation does not show yet, kill switch records among them. `adapters/garak/README.md` gives the garak signals and the example profile.

A CSA Trust Profile is the registry's certification record for one agent, and the CSA adapter reads it as evidence. A TRP profile states the requirements that evidence is judged against, so the two are different documents with different authors. `adapters/csa/README.md` lists what the CSA specification leaves undefined, the members of a capability assessment among them, and the starter TRP profile `adapters/csa/profiles/csa-registered-agent.trp.json`.

The AARM adapter also works the other way. It signs a VTR for each AARM record with the AARM decision as the action's outcome, and it writes a TRP evaluation as an AARM decision record. `docs/aarm-alignment.md` maps each AARM component onto TRP and VTR, and `adapters/aarm/README.md` lists what the AARM documentation leaves open.

Drata documents no format for the records of its AI Agent Governance product, among them the agent inventory, the decisions of its MCP Proxy, the Trust Ladder stage of each policy, the trust score and the drift flags. The Drata adapter therefore reads the general API objects that carry framework mapping status. Its starter TRP profile `adapters/drata/profiles/drata-governed-agent.trp.json` requires the agent records as well, so a receipt built from public Drata records alone reports the assessment as incomplete or as not meeting the profile. `adapters/drata/README.md` lists the TRP fields that wait on a documented source.

## Telemetry Export

`adapters/otel/trp_otel.py` writes each TRP evaluation and each Verifiable Trust Receipt as an OpenTelemetry span or log record in the JSON encoding of the OpenTelemetry Protocol (OTLP). A trust decision then lands in the tracing backend a team already runs, and `--trace-id` with `--parent-span-id` places it under the agent span it judged. Registered generative AI (GenAI) names carry four receipt members, and every other value sits under `trp.`. The exported attributes rebuild each receipt's claims to the receipt digest, and evidence values stay out of the export unless the caller asks for them.

| System | Signals | Adapter | Checked With |
|---|---|---|---|
| OpenTelemetry | Spans and log records in OTLP JSON, or spans through a `TracerProvider` of the OpenTelemetry software development kit (SDK) | `adapters/otel/trp_otel.py` | `opentelemetry-proto` 1.45.2 parses every golden file and `opentelemetry-sdk` 1.45.2 receives the spans. Names follow semantic conventions v1.45.0 and the GenAI conventions at commit 633cbb0 |

`adapters/otel/README.md` lists every attribute and the registered names the export reads and leaves out.

## OSCAL

`tools/trp_oscal.py` writes a TRP profile in the Open Security Controls Assessment Language (OSCAL) 1.2.3 of the National Institute of Standards and Technology (NIST), the format compliance tools use for control catalogs and baselines. Each scored signal and each hard rule becomes a control of a TRP-native OSCAL catalog, and an OSCAL profile imports that catalog. A profile that declares mappings in its `x_oscal` extension also imports the mapped controls of catalogs such as NIST Special Publication (SP) 800-53 Rev. 5 and the NIST AI Risk Management Framework (AI RMF), and gets an OSCAL mapping collection that states each relationship. The import reads the export back unchanged and turns NIST's own catalogs into TRP skeletons for a person to complete.

| System | Documents | Tool | Checked With |
|---|---|---|---|
| OSCAL 1.2.3 | Every document the export writes, and any catalog or profile the import reads | `tools/trp_oscal.py` | The official OSCAL 1.2.3 JSON schemas, with every TRP profile in the repository round tripped. NIST's SP 800-53 Rev. 5 and AI RMF 1.0 catalogs from `oscal-content` 1.6.0 import as skeletons, and so does its SP 800-53 LOW baseline |

`docs/oscal.md` documents the TRP namespace for OSCAL props, the encoding of every TRP member and the `x_oscal` extension.

## SPIFFE / SPIRE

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

## AAuth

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

## auth.md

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

## Model Context Protocol (MCP)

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

## W3C Verifiable Credentials And DIDs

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

## Google A2A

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

## Evidence Composition

A single TRP evaluation can draw on multiple evidence sources. A profile for an AI agent accessing healthcare data might require the
following evidence.

- Workload identity via SPIFFE (is this the production instance?)
- Authorization via AAuth (has the person approved this mission?)
- Compliance via Verifiable Credential (is the HIPAA certification current?)
- Bias evaluation via model card (is demographic parity within threshold?)
- Operational metrics via monitoring (is latency acceptable?)

Each comes from a different protocol and system, and TRP composes them into
a single, deterministic trust decision.

## New Integrations

To connect a new evidence source to TRP, follow these steps.

1. Identify the evidence artifact your protocol produces (a certificate, a
   token, a signed claim, a metric).
2. Define TRP signals or hard rules that consume values extracted from that
   artifact.
3. Build an evidence adapter that extracts values from the protocol's native
   format and passes them to the evaluator.
4. Write every field your rules inspect on every run, even when the value is false or zero. Section 3.4 treats a missing hard rule field as inconclusive, which marks the assessment incomplete.
5. Validate using the conformance test suite.

Contributions of evidence adapters are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md).
