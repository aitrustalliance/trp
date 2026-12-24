[![TRP](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Faitrustalliance%2Ftrp%2Ftrp-badge%2Ftrp-badge.json)](https://github.com/aitrustalliance/trp) [![CI](https://github.com/aitrustalliance/trp/actions/workflows/ci.yml/badge.svg)](https://github.com/aitrustalliance/trp/actions/workflows/ci.yml) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE) [![Spec](https://img.shields.io/badge/Spec-v0.8.0_Draft-orange.svg)](spec/trp-spec.md) [![Release](https://img.shields.io/badge/Release-v0.8.0-blue.svg)](https://github.com/aitrustalliance/trp/releases) [![Schema](https://img.shields.io/badge/Schema-Draft_2020--12-green.svg)](schema/trp.schema.json) [![Conformance](https://img.shields.io/badge/Conformance-245%2F245_passing-brightgreen.svg)](tests/run_conformance.py) [![Evaluators](https://img.shields.io/badge/Evaluators-Python_%7C_Node.js-blue.svg)](tools/) [![Cross--evaluator](https://img.shields.io/badge/Cross--evaluator-verified-brightgreen.svg)](.github/workflows/ci.yml) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22099403.svg)](https://doi.org/10.5281/zenodo.22099403)

# Trust Requirements Profile (TRP)

**An open standard for stating and verifying the trust requirements of AI and autonomous systems.**

The promise of AI, from breakthroughs in medicine to broad economic opportunity, depends on trust, and the question is whether we solve standardization and interoperability across the AI ecosystem or leave it fragmented inside a handful of closed platforms. Trust is the enablement layer for a broad and inclusive AI economy, yet today the greatest developments in AI are concentrated in fewer than ten companies, and that concentration of risk creates technical uncertainty and economic co-dependence that narrow who can participate. Trust cannot be solved in a vacuum, and the absence of shared, open infrastructure for declaring and verifying trust across the AI ecosystem is the Trust Gap. Ecosystems are built on shared standards and primitives developed collaboratively among all participants.

Remarkable research and new capabilities are sitting on the sidelines, waiting for a trusted path to mainstream use. At the same time, companies reshape their AI strategies around cost, access, control, and ownership of their data, models, weights, and infrastructure. We believe open trust standards that invite greater investment and sovereign, collaborative development open the door to economic inclusion and human flourishing through democratized access to and adoption of the world's most promising technology.

Trust infrastructure is the foundation of the AI economy, and TRP is the standard that lets every part of the AI ecosystem operate with openly shared and enforced trust requirements, opening the door to more participants and to more specialized, efficient inference closer to the value creators. We are building and recruiting into an open ecosystem to put the promise of AI within everyone's reach, starting with the foundational Trust Requirements Profile (TRP) standard.

Trust requirements for AI will be defined with or without an open standard, and without one, authority over those requirements follows resources and utility comes second, which is the outcome TRP exists to prevent.

Specification version 0.9.0, public working draft. Field names and normative requirements may still change before 1.0.

Licensed under the Apache License 2.0. Copyright 2026 The TRP Authors

---

## Quick Start

The `trp` command copies starter profiles, evaluates evidence, verifies receipts and runs a recorded demo, all from one install with no setup.

```shell
uvx --from "trust-requirements-profile[receipts]" trp demo
uvx --from trust-requirements-profile trp init --list
```

The package is on the Python Package Index (PyPI) as `trust-requirements-profile` and on npm as `@aitrustalliance/trp`. From a source checkout, run `python tools/trp_cli.py COMMAND`.

[docs/QUICKSTART.md](docs/QUICKSTART.md) takes you from install to a signed and verified receipt.

The `trp demo` command runs offline and shows one owner profile honored by three platforms that each sign their own receipt, then a region move, a model family swap, a receipt from an issuer the profile does not list, a receipt signed with an unlisted key and a tampered receipt, all checked on your machine. Signature checks need the `receipts` extra, which installs the `cryptography` package. The command exits nonzero when any expected outcome fails, and `--out DIR` writes the profile, evidence, receipts and public keys so you can rerun `trp verify` by hand.

```shell
trp init --list                                     list the starter packs
trp init --template nist-ai-rmf                     copy a pack into a profile you own
trp evaluate PROFILE EVIDENCE                       evaluate evidence against a profile
trp verify RECEIPT --jwks JWKS                      verify a Verifiable Trust Receipt
trp verify-set PROFILE RECEIPT... --keys ISSUERS    verify receipts from several issuers against one owner profile
```

`trp verify` and `trp verify-set` pass the relying party options of `vtr/tools/vtr_verify.py` through under the same names. Both take `--now`, `--max-age`, `--clock-skew`, `--key-status`, `--tsa-cert`, `--require-timestamp`, `--require-inclusion`, `--transparency-keys`, `--require-pq` (refuse a receipt with no valid ML-DSA signature), `--require-attested-mode` with `--attesters` and `--mode-attestations`, and `--nonce-store`, which needs `--max-age`. `trp verify` also takes `--require-nonce` and `--expect-nonce`, and `trp verify-set` also takes `--subject`, `--policy`, `--admissions` and `--grants` for delegated trust. [vtr/README.md](vtr/README.md) describes each option.

Starter packs for the EU AI Act, the NIST AI Risk Management Framework, ISO/IEC 42001, MCP tool servers, coding agents, customer support agents, AI procurement questionnaires and post-quantum readiness are listed in [packs/README.md](packs/README.md). Each is a starting point marked as a draft.

### New In 0.9.0

- Upstream controls, Section 17 of the specification and [docs/UPSTREAM_CONTROLS.md](docs/UPSTREAM_CONTROLS.md). Assurance levels, model lineage, the self-modification boundary, proliferation bounds, halt and revocation, attested compute and action bounds act before a receipt exists, and each control gap has a draft pack and a guide.
- Open weight deployments, Section 3.10 and [docs/OPEN_WEIGHTS.md](docs/OPEN_WEIGHTS.md). One rule requires the signed, the evaluated and the loaded weight digests to match.
- Profile composition. `extends` takes an array of base profiles, and `trp compose PROFILE --coverage` writes the consolidated profile and prints which framework clauses each requirement covers.
- A pack catalog. `packs/index.json` and `packs/catalog.html` list each pack with its identifier, version, review level and digest, and `trp init --search`, `--tag`, `--framework` and `--show` read them.
- Multi-pack init. `trp init --pack NAME --pack NAME --id COMPANY_ID` writes a company profile that extends each pack by `trp_id`, `version` and `digest`. `--catalog FILE` and `--pack-path DIR` add catalogs and pack folders.

## Technical Overview

A Trust Requirements Profile (TRP) is a universal trust taxonomy and machine-readable contract that specifies the operating requirements and trust boundaries for any subject, system, agent, model, workflow, or data source in a given domain, along with the criteria that decide its standing. A domain expert authors the profile, and any qualified evaluation source reads that contract and assesses a subject against it to produce a standing.

The standard defines the profile and the requirements it carries, along with the vocabulary of outcomes. Any qualified evaluation source can assess against a profile, so one source can serve any domain by loading a different profile, and independent implementations interoperate because they share the format. Practitioners who understand a domain are best positioned to define what trustworthy behavior means in it.

TRP follows a document-based governance model, in which declarative, machine-readable documents carry trust requirements across organizational boundaries, the same pattern that has proven most durable for coordination at scale.

A TRP states what trust requires and how outcomes are expressed, in a form any machine can read and verify. It is defined tightly enough that any conforming evaluation source given the same profile and the same signal values assigns the same band and response under Section 3.8 of the specification, which makes trust checkable and portable across the ecosystem with no dependence on one vendor's tooling. The standard is open, and the engines and services built on it to act on a profile form the ecosystem.

## The Trust Requirements Layer

Trust lives in the interactions between parts of the stack, such as between a model and the data it draws on, or between a workflow or agent and the service or system it acts upon. Each of these is a point where one element must trust another to do what is required and stay within bounds. Identity establishes who or what each party is and authorization defines what it may access, but neither describes the terms of the interaction itself or leaves a shared record of whether those terms were met.

A trust requirement is a portable contract of interaction requirements that any two parties can read, describing how they are allowed to interact and recording the evidence of whether they did, and it covers more than behavior and more than agents. A profile can specify what may pass between parties (payload), where it may go (region), how long it may run (dwell time), the ceilings it must stay under (limits such as token counts), and how far conditions may drift before the interaction is no longer trusted (drift tolerance), along with whatever else a domain demands. The requirements run both ways, so each side knows what it is agreeing to and is measured against the same terms, and trust becomes portable across the stack instead of something argued over at every boundary.

A trust requirement cannot belong to any single platform. When the definition of a trusted interaction lives inside one company's system, every other participant has to trust that company and the record is the company's to shape, a structural problem that good intentions do not change. A large part of the trust gap in AI comes from trust being compartmentalized inside individual platforms and fragmented into private formats and protocols that cannot agree across parties. An open standard confronts that fragmentation and breaks platform lock-in. TRP is built to solve the core problem of trust orchestration, which is letting every party in an interaction prove it met the requirements. TRP integrates with identity, authorization and enforcement systems, and it must be open because it depends on shared agreement across the ecosystem.

## Zero Trust

Security teams that run zero trust already work with the parts TRP defines. National Institute of Standards and Technology (NIST) Special Publication (SP) 800-207, *Zero Trust Architecture*, decides each request for a resource at a policy decision point and enforces that decision at a policy enforcement point, and its tenets call for access set by dynamic policy and for monitoring the integrity and security posture of every asset. TRP applies that model to the interactions between models, agents, data, services and the people they act for, and it adds a signed record of each decision that a party outside the enterprise can check.

| Zero Trust Term | In TRP |
| :-- | :-- |
| Identity | TRP takes identity from the identity systems a team already runs, such as workload identity for services and single sign-on for people. A profile states what a subject must do once its identity is known. |
| Custody | Evidence stays with the party that collected it, and signing keys stay with the evaluation source that issues receipts. A Verifiable Trust Receipt (VTR) carries only digests of the profile and the evidence, and the issuer publishes its public keys, so a relying party can check a decision without taking custody of the evidence or the keys. |
| Policy | The profile is the policy. It states the signals to measure, their thresholds, the hard rules that stop a subject outright and the standing a subject must reach, in a data document any evaluation source can load. |
| Continuous Monitoring | Scored signals are measured against their thresholds on every assessment. A profile can also declare a drift window over chosen signals. In 0.8.0 the reference evaluators report the drift block and always set `drift_detected` to false, so drift does not yet change a standing. |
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
packs/                                           starter packs and index.json, copied by trp init
tools/
  evaluate.py                                    reference evaluator (Python)
  evaluate.js                                    reference evaluator (Node.js)
  trp_oscal.py                                   OSCAL 1.2.3 export and import of TRP profiles
  trp_cli.py                                     the trp command, init, evaluate, verify and demo
  README.md                                      evaluator documentation and usage
tests/
  run_conformance.py                             conformance test suite
  cross_evaluator_check.py                       Python and Node.js evaluators must give the same output
  cli_check.py                                   trp command checks from a source checkout and an installed wheel
  profiles/valid/                                profiles that must pass schema validation
  profiles/invalid/                              profiles that must fail schema validation
  evidence/                                      evidence samples with expected evaluation outcomes
  README.md                                      test suite documentation
vtr/                                             Verifiable Trust Receipt v0.6 and v0.7: spec, schema, signer, verifiers, test vectors
conformance/                                     command line contract, harness and levels for independent evaluators and verifiers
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
.github/workflows/ci.yml                         CI pipeline: runs on every push to main and every pull request against main
INTEGRATIONS.md                                  working adapters and integration architecture with SPIFFE, AAuth, MCP, VCs, A2A
docs/
  authoring-guide.md                             step-by-step guide to writing your first TRP profile
  comparison/receipts.md                         field-by-field comparison of the VTR with published receipt formats
  oscal.md                                       how a TRP profile travels in OSCAL, and the x_oscal extension
  IMPLEMENTING.md                                guide to writing an independent evaluator or verifier and reporting its conformance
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

The evaluator loads the profile, checks hard rules, scores signals against thresholds and assigns a standing from the profile's declared bands. See `tools/README.md` for full documentation.

## Agent Adapters

`adapters/` connects a TRP profile to the agent frameworks and protocols teams already run. Put the Model Context Protocol (MCP) checkpoint in front of any MCP server, or add the adapter for LangChain, LangGraph, the OpenAI Agents SDK, Google ADK, CrewAI or AG2. Each one judges every tool call before it runs and every tool result before the model sees it. The A2A (Agent2Agent protocol) adapter does the same for delegation between agents, judging each message before it goes to another agent and each answer before the caller uses it. [INTEGRATIONS.md](INTEGRATIONS.md) is the catalog of every integration, each with one label for the evidence behind it.

```bash
python adapters/mcp/trp_mcp_checkpoint.py \
  --policy adapters/mcp/policies/filesystem.json --log decisions.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem@2.1.0 fixtures/mcp-workspace
```

## Conformance Testing

Conformance has two levels. A *valid* profile satisfies the structural and referential rules in the specification and validates against the schema. A *conformant* profile is a valid profile whose values reflect the requirements of a real domain and were set by a qualified author. Validation is automatic, and whether a valid profile is also conformant is a judgment for the authoring authority and any reviewing body. See the specification for the full definitions.

The repository includes a conformance test suite that validates all profiles against the schema, verifies that intentionally malformed profiles are correctly rejected, and checks that the reference evaluator produces deterministic results for known inputs.

```bash
pip install -r requirements.txt
python tests/run_conformance.py --verbose
```

`python tests/cross_evaluator_check.py` runs both reference evaluators on every test and example profile against every evidence sample and requires the same output and the same `result_hash`. The GitHub Actions CI pipeline runs both on every push and pull request. See `tests/README.md` for the full test inventory and instructions for adding new test cases.

## GitHub Action

The repository root carries a composite action that evaluates evidence against a profile and, when a receipt and key set are given, verifies the Verifiable Trust Receipt (VTR). The step fails when either command exits with a non-zero status, which covers an unreadable or invalid profile, invalid evidence and a receipt that does not verify. The step also fails when the evaluation's response is listed in `fail-on`, which by default covers `suspended` and `revoked`, so a halted hard rule or a failing standing stops the job.

| Input | Required | Meaning |
| --- | --- | --- |
| `profile` | yes | Path to the profile JSON file |
| `evidence` | yes | Path to the evidence JSON file |
| `receipt` | no | Path to the receipt file |
| `jwks` | no | Path to the JSON Web Key Set (JWKS) file with the issuer keys |
| `fail-on` | no | Comma-separated responses that fail the job, default `suspended,revoked`. An empty string reports without failing |
| `python-version` | no | Python version to install, default `3.12` |

Receipt verification runs only when both `receipt` and `jwks` are set. It checks the receipt digests against the supplied profile and evidence.

```yaml
name: TRP Verify
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aitrustalliance/trp@v0.9.1
        with:
          profile: trp.json
          evidence: evidence.json
          receipt: receipt.jws
          jwks: jwks.json
```

[docs/ACTION.md](docs/ACTION.md) lists every input, the permissions and a workflow to copy.

## Governance

The AI Trust Alliance stewards the TRP core, including the decision to promote extensions into it. Jared Worley founded the Alliance and approves specification changes until the Alliance is incorporated with its own governance, and no date for incorporation is set. The Ohio State University is a founding participant. [GOVERNANCE.md](GOVERNANCE.md) describes the stewardship model and discloses the founder's commercial interest. Openness under this standard covers the TRP core and its published profiles, and implementations built on it may be licensed however their authors choose.

## Your Contribution

The defining technology of our time is being designed and distributed now, and the standards that decide access and interoperability will set the boundaries of the AI economy and shape its impact. Trust between every participant and every layer of that economy is the most critical challenge facing the AI industry and its greatest opportunity.

Join a growing consortium of leaders, industry practitioners, academic and technical researchers, and those driven to bring the power of autonomy to novel challenges. Bring your technical or industry expertise and the perspective only your vantage point can offer. What you help build stays open to everyone, and your work remains your own.

To take part, see [CONTRIBUTING.md](CONTRIBUTING.md) for how to submit profiles, propose spec changes, or improve tooling. Profiles you contribute carry their own author, version, license, and taxonomy.

The English text of the specification is normative, and [docs/TRANSLATIONS.md](docs/TRANSLATIONS.md) explains how to contribute a translation.

## Status

This is an early public draft, complete enough to author and validate profiles against and unfinished enough that field names and requirements will likely change before 1.0. See [ROADMAP.md](ROADMAP.md) for planned work. Feedback from practitioners at any level is our top priority.

## License

Released under the Apache License 2.0. Individual profiles carry their own license field.

<!-- mcp-name: io.github.aitrustalliance/trp -->
