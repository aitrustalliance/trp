# AARM Alignment

AARM, the Autonomous Action Runtime Management specification, defines a runtime system that intercepts each action an AI agent takes and decides it before it runs, with a signed receipt for every action. This document maps AARM onto TRP (Trust Requirements Profile) version 0.6 and VTR (Verifiable Trust Receipt) version 0.6. It reads AARM from the `aarm-dev/docs` repository at commit `8eff208` of 2026-05-25, whose site calls itself the AARM/CSA Specification v1.0, and from the paper arXiv 2602.09433v1. `adapters/aarm` implements the mapping, and `adapters/aarm/fixtures/sources.json` records the sources and their licenses.

The two work at different points. AARM decides one action at the moment an agent attempts it. TRP states the requirements a subject is judged against as a data document, and VTR records one judgment so that anyone holding the profile and the evidence can make it again. An AARM receipt can be TRP evidence, and a TRP evaluation can be one more input to an AARM policy decision point.

## Components

| AARM Component | Its Job In AARM | TRP Or VTR Counterpart | Relationship |
|---|---|---|---|
| Action Mediation Layer | Intercepts every tool invocation and normalizes it to one action schema | The TRP gate in `adapters/gate` and the MCP checkpoint, with the VTR claims `tool` and `input_digest` | The same interception point. The adapter turns an AARM action into the VTR `tool` claim and binds its parameters by digest |
| Context Accumulator | Keeps session state such as prior actions, data classifications, tool outputs and the original request | The TRP evidence object, and `drift` over a window of assessments | AARM keeps the context and TRP judges the values an adapter draws from it. TRP leaves the method of collecting context to the evaluation source |
| Policy Engine, the decision point | Returns one of five decisions from the action and its context under the active policy set, the same decision for the same inputs | A TRP profile read by an evaluation source, such as the reference evaluators in `tools/` | The AARM policy set is configuration inside one deployment. A TRP profile is a published document with its own authority, author, version and license, and its standing is computed the same way by two evaluators that share no code |
| Policy Engine, the enforcement point | Forwards, blocks, edits, pauses or suspends the action | The hard rule actions, from `halt` to `require_review`, and the response bands, from `full` to `revoked` | TRP names the action an enforcement layer applies and leaves enforcement to it. The adapter maps each AARM decision to a VTR outcome |
| Approval Service | Routes a `STEP_UP` to people and records who approved | `require_review` and the VTR `escalation` claim | A decided approval becomes `escalation` with `approved` or `denied` |
| Deferral Service | Suspends a `DEFER` until context arrives, with a bounded timeout | An incomplete assessment under TRP Sections 3.3 and 3.4 | TRP reports missing evidence as incomplete and never as a pass. The export writes an incomplete assessment as `DEFER` |
| Receipt Generator | Signs a record that binds the action, the requester, the policy reference, the decision and the outcome | VTR | Both are signed and verifiable offline. The section below compares what each binds |
| Telemetry Exporter | Streams events to security monitoring platforms | `adapters/otel`, the OpenTelemetry export of evaluations and receipts | Both send records to the monitoring a team already runs |
| Conformance requirements and tests | R1 to R9 at two levels, assessed through a conformance service for organizations on an allow list | The TRP conformance suite, the cross-evaluator check, the VTR test vectors and the adapter checks | Both define what conformance means. The TRP and VTR checks run from the repository with no account, and anyone can run them |

## Decisions

| AARM Decision | VTR `outcome` On Import | TRP Evaluation That Exports As It |
|---|---|---|
| `ALLOW` | `allow` | A standing that meets the profile with the response `full` |
| `MODIFY` | `allow` | None, since TRP has no outcome that edits an action |
| `DENY` | `stop` | A met `halt` or `block_startup` rule, or a standing that does not meet the profile |
| `STEP_UP` | `escalate` | A met `require_review` rule, or a standing that meets the profile with the response `restricted` |
| `DEFER` | `escalate` | An incomplete assessment |

The AARM decision stays in the evidence as `aarm_decision`, which `evidence_digest` binds, and in the VTR `evaluators` claim when the receipt names its policy version.

## Receipts

| AARM Receipt Member | VTR Claim | Note |
|---|---|---|
| `action.tool`, `action.operation` | `tool` | `name` and `target` |
| `action.parameters` | `input_digest` | A digest, so no parameter value enters the receipt |
| `requester_context.agent` | `agent` | |
| `requester_context.human` | `principal` | The adapter leaves it out, since VTR asks for pairwise identifiers where a relying party needs no stable one |
| `decision.result` | `outcome`, `evaluators` | |
| `decision.policy` | `evaluators` | The AARM `hash` covers a policy in a format AARM leaves to each implementation, so it is no VTR digest |
| `approval` | `escalation` | |
| `receipt_id`, `execution`, `delegation_chain` and `context.context_hash` | No claim | The evidence carries `receipt_id` and the fields the adapter derives from `execution` and `delegation_chain`, all bound through `evidence_digest`. The context hash stays in the AARM receipt |
| `signature` | The JWS signature of the receipt | Both sign. VTR signs RFC 8785 canonical claims, and the AARM documentation signs Python's `json.dumps` with sorted keys |

## TRP Coverage Beyond AARM

**Recomputation by an independent evaluator** A VTR binds by digest the profile and the evidence it was judged on, and it binds the evaluator output by digest too. A verifier that has the profile and the evidence runs either reference evaluator again and must get the same result digest, standing, per-requirement results and coverage, which is check 8 of VTR Verification. AARM requires its decision point to be deterministic, and its receipt binds a policy version or hash and should bind a context hash or a log pointer. AARM shows an illustrative policy syntax and lets each implementation evaluate rules and intent alignment with its own engine, which may use embeddings. It defines no format for the context snapshot either, so a third party has no defined way to run a decision again from a receipt.

**Profile digests** `trp_ref.digest` is the SHA-256 of the RFC 8785 canonical form of the profile as published, so an issuer cannot later claim a different profile under the same identifier and version. AARM defines no serialization for its policy hash, so two implementations of one policy can give two hashes.

**Standing bands** A TRP profile declares ordered bands, each with a severity and a response. It also names the minimum band it accepts, so a relying party compares the standing of a subject across profiles without knowing band names. A VTR adds coverage, the share of requirements checked. AARM decides each action within its session and defines no graded standing for an agent that a relying party could compare across deployments.

**Requirement sets from many parties** A TRP profile is a document any authority publishes with its own `authority`, author, version and license, and `trust.json` discovery lets each service publish the profiles that apply to it. One agent can be judged against the profiles of an operator, a regulator, an insurer and the service it calls, each in its own receipt. An AARM policy set is the configuration of the organization that deploys the AARM system.

**Every endpoint beyond agents** A TRP subject can be an agent, a model, a user, a dataset, a workflow, a route or a service, as `scope.subject_type` lists. The dataset admission example judges a dataset before training. AARM covers the actions of AI agents at runtime.

## Candidate Additions

These come from AARM and have no counterpart in TRP or VTR yet. Each is a candidate for a later version, and none is part of this change.

- **An outcome for an edited action** VTR `outcome` has no value for an action that ran with changed parameters. AARM `MODIFY` lets an action run with changed parameters, and the adapter can only report it as `allow`. A `modify` outcome with a digest of the edited input would record it.
- **A deferral outcome and its resolution** VTR reports `DEFER` as `escalate`, which implies a person decides. AARM resolves a deferral by gathering context under a bounded timeout and signs a follow-up receipt for the resolution. A `defer` outcome and a claim that names the deferred receipt from its resolution would record both.
- **Delegation chains** AARM binds each link of a delegation chain with its scope and its validity period. VTR has `principal` and `on_behalf_of` with no chain and no validity period. A delegation claim would let a verifier check that the authority covered the action.
- **Approver identity assurance** The AARM approval record says whether the approver's identity was verified. VTR `escalation.decided_by` names the approver and says nothing about how the identity was established.
- **Conformance of enforcement points** AARM states requirements for the runtime system itself, such as interception before execution with no fail-open mode and a bounded timeout on every pause. TRP requires an enforcement layer to apply the action of a met rule and says nothing else about the layer, such as acting before execution or failing closed. The gate in `adapters/gate` acts before execution with no normative text behind it.
- **Intent drift evidence** AARM recommends tracking the distance between the original request and each action. A TRP profile can score such a value today. A registered evidence name for it would let profiles from different authors read the same field.

## Sources

| Source | Version | License |
|---|---|---|
| `aarm-dev/docs` repository | Commit `8eff208b98786b2c9a578b26cb7eaca440ec4020`, 2026-05-25 | MIT License. `LICENSE.txt` carries the notice Copyright (c) 2023 Mintlify, and `README.md` says the specification is published under the MIT License |
| arXiv 2602.09433 | Version 1, 2026-02-10, by Herman Errico | CC BY 4.0, as the arXiv HTML rendering states |

This document copies no AARM prose. The repository's `index.mdx` says AARM is now part of the Cloud Security Alliance Agentic Control Plane Initiative and links a Cloud Security Alliance post dated 2026-04-29. That post was not read for this document.
