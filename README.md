[![CI](https://github.com/aitrustalliance/trp/actions/workflows/ci.yml/badge.svg)](https://github.com/aitrustalliance/trp/actions/workflows/ci.yml) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE) [![Spec](https://img.shields.io/badge/Spec-v0.7.0_Draft-orange.svg)](spec/trp-spec.md) [![Release](https://img.shields.io/badge/Release-v0.7.0-blue.svg)](https://github.com/aitrustalliance/trp/releases) [![Schema](https://img.shields.io/badge/Schema-Draft_2020--12-green.svg)](schema/trp.schema.json) [![Conformance](https://img.shields.io/badge/Conformance-128%2F128_passing-brightgreen.svg)](tests/run_conformance.py) [![Evaluators](https://img.shields.io/badge/Evaluators-Python_%7C_Node.js-blue.svg)](tools/) [![Cross--evaluator](https://img.shields.io/badge/Cross--evaluator-verified-brightgreen.svg)](.github/workflows/ci.yml) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22099403.svg)](https://doi.org/10.5281/zenodo.22099403)

# Trust Requirements Profile (TRP)

**An open standard for stating and verifying the trust requirements of AI and autonomous systems.**

The promise of AI, from breakthroughs in medicine to broad economic opportunity, depends on trust. The question is whether we solve standardization and interoperability across the AI ecosystem, or leave it fragmented inside a handful of closed platforms. Trust is the enablement layer for a broad and inclusive AI economy, yet today the greatest developments in AI are concentrated in fewer than ten companies. That creates technical uncertainty, economic co-dependence, and concentrates risk in a way that narrows who can participate. Trust cannot be solved in a vacuum. This is the Trust Gap: the absence of shared, open infrastructure for declaring and verifying trust across the AI ecosystem. Ecosystems are built on standards, primitives, and collaborative development among all participants.

Remarkable research and transformational capabilities are sitting on the sidelines, waiting for a trusted path to mainstream use. At the same time, companies reshape their AI strategies around cost, access, control, and ownership of their data, models, weights, and infrastructure. We believe open standards that invite greater investment, sovereign development, and collaborative innovation open the door to economic inclusion and human flourishing. Open trust standards are the pathway to democratized access and adoption of the world's most promising technology.

Trust infrastructure is the foundation of the AI economy. TRP is the standard that lets every part of the AI ecosystem operate with openly shared and enforced trust requirements, opening the door to more participants and to inference that is more specialized, more efficient, and closer to the value creators. We are building and recruiting into an open ecosystem to put the promise of AI within everyone's reach, starting with the foundational Trust Requirements Profile (TRP) standard.

Trust requirements for AI will be defined with or without an open standard. Without an open standard, authority over those requirements follows resources and utility comes second. TRP exists to prevent that outcome.

Specification version 0.7.0, public working draft. Field names and normative requirements may still change before 1.0.

Licensed under the Apache License 2.0. Copyright 2026 Striv AI.

---

## Technical Overview

A Trust Requirements Profile (TRP) is a universal trust taxonomy and machine-readable contract that specifies the operating requirements and trust boundaries for any subject, system, agent, model, workflow, or data source in a given domain, along with the criteria that decide its standing. A domain expert authors the profile. Any qualified evaluation source reads that contract, assesses a subject against it, and produces a standing.

The standard defines the profile and the requirements it carries, along with the vocabulary of outcomes. Any qualified evaluation source can assess against a profile, so one source can serve any domain by loading a different profile, and independent implementations interoperate because they share the format. Practitioners who understand a domain are best positioned to define what trustworthy behavior means in it.

TRP follows a document-based governance model: simple, declarative, machine-readable documents that carry trust requirements across organizational boundaries, the same pattern that has proven most durable for coordination at scale.

A TRP states what trust requires and how outcomes are expressed, in a form any machine can read and verify. It is defined tightly enough that any conforming evaluation source acting on the same profile reaches the same result, which makes trust checkable and portable across the ecosystem with no dependence on one vendor's tooling. The standard is open, and the engines and services built on it to act on a profile form the ecosystem.

## The Trust Requirements Layer

Trust is not a property of any single part of the stack. It lives in the interactions between parts: between a model and the data it draws on, between a workflow and the service it calls, and between an agent and the system it acts upon. Each of these is a point where one element must trust another to do what is required and stay within bounds. Identity establishes who or what each party is, and authorization defines what it may access. Still, neither describes the terms of the interaction itself, and neither leaves a shared record of whether those terms were met.

A trust requirement is that missing piece: a portable contract of interaction requirements that any two parties can read, describing how they are allowed to interact and holding the evidence of whether they did. It is not limited to behavior, and it is not limited to agents. A profile can specify what may pass between parties (payload), where it may go (region), how long it may run (dwell time), the ceilings it must stay under (limits such as token counts), and how far conditions may drift before the interaction is no longer trusted (drift tolerance), along with whatever else a domain demands. The requirements run both ways, so each side knows what it is agreeing to and is measured against the same terms. That is what makes trust portable across the whole stack instead of something argued over at every boundary.

A trust requirement cannot belong to any single platform. When the definition of a trusted interaction lives inside one company's system, every other participant has to trust that company, and the record is the company's to shape. Good intentions do not change this, so the problem is structural. A large part of the trust gap in AI comes from trust being compartmentalized inside individual platforms and fragmented into private formats and protocols that cannot agree across parties. An open standard confronts that fragmentation and breaks platform lock-in. The core problem is trust orchestration, ensuring every party in an interaction can prove it met the requirements, and TRP is built to solve it. TRP integrates with identity, authorization and enforcement systems, and it must be open because it depends on shared agreement across the ecosystem.

## Zero Trust

Security teams that run zero trust already work with the parts TRP defines. National Institute of Standards and Technology (NIST) Special Publication (SP) 800-207, *Zero Trust Architecture*, decides each request for a resource at a policy decision point and enforces that decision at a policy enforcement point, and its tenets call for access set by dynamic policy and for monitoring the integrity and security posture of every asset. TRP applies that model to the interactions between models, agents, data, services and the people they act for, and it adds a signed record of each decision that a party outside the enterprise can check.

| Zero Trust Term | In TRP |
| :-- | :-- |
| Identity | TRP takes identity from the identity systems a team already runs, such as workload identity for services and single sign-on for people. A profile states what a subject must do once its identity is known. |
| Custody | Evidence stays with the party that collected it, and signing keys stay with the evaluation source that issues receipts. A Verifiable Trust Receipt (VTR) carries only digests of the profile and the evidence, and the issuer publishes its public keys, so a relying party can check a decision without taking custody of the evidence or the keys. |
| Policy | The profile is the policy. It states the signals to measure, their thresholds, the hard rules that stop a subject outright and the standing a subject must reach, in a data document any evaluation source can load. |
| Continuous Monitoring | Scored signals are measured against their thresholds on every assessment, and drift watches the trend of chosen signals across a window of assessments, so a subject sliding toward an unsafe state is flagged while its values are still in range. |
| Policy Decision Point | The evaluation source plays the part of the policy decision point. It assesses a subject against the profile and assigns a standing from the bands the profile declares. Each standing can be issued as a VTR that anyone with the issuer's public key can verify, and a party that also has the profile and the evidence can run the evaluation again and get the same answer. Enforcement stays with the systems that act on the standing, which play the part of the policy enforcement point. |

Requirements are set locally by whoever has authority over the interaction. A government sets them for a regulated activity, a company for its own systems and suppliers, a user for the agents that act for that person, and a compliance framework for every organization that adopts it. TRP is agnostic about who authors a profile. Each profile names its authority and can name its author, and a relying party decides whose requirements it accepts.

## Repository Contents

```
spec/
  trp-spec.md                                    the specification
  trust-json-discovery.md                        trust.json discovery protocol specification
schema/trp.schema.json                           the JSON Schema a profile validates against
examples/
  trust.json                                     example trust.json discovery file
  manufacturing-safety/trp.json                  reference profile: collaborative robot cell safety
  healthcare-data-governance/trp.json            reference profile: AI processing of protected health information
tools/
  evaluate.py                                    reference evaluator (Python)
  evaluate.js                                    reference evaluator (Node.js)
  trp_oscal.py                                   OSCAL 1.2.3 export and import of TRP profiles
  README.md                                      evaluator documentation and usage
tests/
  run_conformance.py                             conformance test suite
  cross_evaluator_check.py                       Python and Node.js evaluators must give the same output
  profiles/valid/                                profiles that must pass schema validation
  profiles/invalid/                              profiles that must fail schema validation
  evidence/                                      evidence samples with expected evaluation outcomes
  README.md                                      test suite documentation
vtr/                                             Verifiable Trust Receipt v0.6: spec, schema, signer, verifiers, test vectors
adapters/
  gate/trp_gate.py                               one TRP gate for AI agent tool calls and results
  mcp/                                           TRP checkpoint in front of any MCP server, with its profile and policies
  frameworks/                                    LangChain, LangGraph, OpenAI Agents SDK, Google ADK, CrewAI and AG2 adapters
  a2a/                                           TRP gate on both sides of an A2A delegation, with its profile and policy
  otel/                                          OpenTelemetry export of evaluations and receipts as spans and log records
tests/mcp_checkpoint_check.py, tests/frameworks/ adapter checks against real frameworks and servers
tests/a2a_check.py                               A2A adapter checks against in-process a2a-sdk agents
tests/otel_check.py, tests/otel_sdk_check.py     OpenTelemetry export checks against golden files and the OpenTelemetry packages
tests/oscal_check.py                             OSCAL export checked against the official schemas and NIST's own catalogs
fixtures/oscal/                                  official OSCAL 1.2.3 schemas and NIST OSCAL content, vendored with provenance
.github/workflows/ci.yml                         CI pipeline: runs on every push and PR
INTEGRATIONS.md                                  working adapters and integration architecture with SPIFFE, AAuth, MCP, VCs, A2A
docs/
  authoring-guide.md                             step-by-step guide to writing your first TRP profile
  oscal.md                                       how a TRP profile travels in OSCAL, and the x_oscal extension
CONTRIBUTING.md                                  how to contribute profiles and spec changes
GOVERNANCE.md                                    stewardship model and decision process
ROADMAP.md                                       project direction and planned work
CHANGELOG.md                                     release history
SECURITY.md                                      vulnerability reporting policy
requirements.txt                                 Python dependencies
LICENSE                                          Apache License 2.0
```

## Getting Started

Read the specification in `spec/` for the full field-by-field definition. For a hands-on walkthrough, see the [Profile Authoring Guide](docs/authoring-guide.md), which takes you from an empty file to a validated, evaluator-tested profile in nine steps. Then look at the reference profiles in `examples/` to see the format in use across two domains.

- **Manufacturing safety** (`examples/manufacturing-safety/trp.json`) covers a collaborative robot cell with scored signals for human distance, robot speed, vibration, temperature, model confidence, and data quality, plus hard rules for emergency stop, exclusion zone breach, safety certification status and critically poor data quality.
- **Healthcare data governance** (`examples/healthcare-data-governance/trp.json`) covers an AI system processing protected health information, with scored signals for de-identification confidence, consent coverage, subgroup performance gaps, and access log completeness, plus hard rules for a verified Health Insurance Portability and Accountability Act (HIPAA) basis, institutional review board (IRB) status, external sharing without a data use agreement and review status for training on protected health information.

To check a profile against the schema, use any standard JSON Schema validator (Draft 2020-12).

```bash
pip install jsonschema
python -c "import json,jsonschema; jsonschema.Draft202012Validator(json.load(open('schema/trp.schema.json'))).validate(json.load(open('examples/manufacturing-safety/trp.json')))"
```

No output means the profile is valid.

To evaluate data against a profile, use the TRP Reference Evaluator.

```bash
# Generate a sample with safe default values
python3 tools/evaluate.py examples/manufacturing-safety/trp.json --generate-sample > sample.json

# Evaluate the sample against the profile
python3 tools/evaluate.py examples/manufacturing-safety/trp.json sample.json
```

The evaluator loads the profile, checks hard rules, scores signals against thresholds, tracks drift, and assigns a standing from the profile's declared bands. See `tools/README.md` for full documentation.

## Use TRP In A Running Agent

`adapters/` connects a TRP profile to the agent frameworks and protocols teams already run. Put the MCP checkpoint in front of any MCP server, or add the adapter for LangChain, LangGraph, the OpenAI Agents SDK, Google ADK, CrewAI or AG2. Each one judges every tool call before it runs and every tool result before the model sees it. The A2A (Agent2Agent protocol) adapter does the same for delegation between agents. It judges each message before it goes to another agent and each answer before the caller uses it. [INTEGRATIONS.md](INTEGRATIONS.md) lists each adapter and the versions it was checked against.

```bash
python adapters/mcp/trp_mcp_checkpoint.py \
  --policy adapters/mcp/policies/filesystem.json --log decisions.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem@2.1.0 fixtures/mcp-workspace
```

## Conformance Testing

Conformance has two levels. A *valid* profile satisfies the structural and referential rules in the specification and validates against the schema. A *conformant* profile is a valid profile whose values reflect the requirements of a real domain and were set by a qualified author. Validation is automatic, and whether a valid profile is also conformant is a judgment for the authoring authority and any reviewing body. A validator does not make that call. See the specification for the full definitions.

The repository includes a conformance test suite that validates all profiles against the schema, verifies that intentionally malformed profiles are correctly rejected, and checks that the reference evaluator produces deterministic results for known inputs.

```bash
pip install -r requirements.txt
python tests/run_conformance.py --verbose
```

`python tests/cross_evaluator_check.py` runs both reference evaluators on every test and example profile against every evidence sample and requires the same output and the same `result_hash`. The GitHub Actions CI pipeline runs both on every push and pull request. See `tests/README.md` for the full test inventory and instructions for adding new test cases.

## Governance

Striv AI authored TRP and stewards the core, including the decision to promote extensions into it, during the standard's formative stage. Stewardship transfers to the AI Trust Alliance, an independent nonprofit standards body, once the Alliance's governance is formalized. The Ohio State University is a founding participant. [GOVERNANCE.md](GOVERNANCE.md) describes the stewardship model and the transfer to the Alliance. Openness under this standard covers the TRP core and its published profiles. Implementations built on it may be licensed however their authors choose.

## Your Contribution

The defining technology of our time is being designed and distributed now, and the standards that decide access and interoperability will set the boundaries of the AI economy and shape its impact. Trust between every participant and every layer of that economy is the most critical challenge facing the AI industry and its greatest opportunity.

Join a growing consortium of leaders, industry practitioners, academic and technical researchers, and those driven to bring the power of autonomy to novel challenges. Bring your technical depth, your industry expertise, or the perspective only your vantage point can offer. What you help build stays open to everyone, and your work remains your own.

To take part, see [CONTRIBUTING.md](CONTRIBUTING.md) for how to submit profiles, propose spec changes, or improve tooling. Profiles you contribute carry their own author, version, license, and taxonomy, so your work stays attributed, versioned, and yours.

TRP is a foundational element of the trust infrastructure the AI economy requires.

## Status

This is an early public draft. It is complete enough to author and validate profiles against, and unfinished enough that field names and requirements will likely change before 1.0. See [ROADMAP.md](ROADMAP.md) for planned work. Feedback from practitioners at any and all levels is our top priority.

## License

Released under the Apache License 2.0. Individual profiles carry their own license field.
