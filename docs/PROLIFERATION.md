<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->
# Agent Proliferation Bounds

This page is for an owner who lets an agent create other agents and needs to bound how many instances exist and how deep delegation goes, and which resources the instances may acquire. It describes the Trust Requirements Profile (TRP) pack `proliferation-bounds`, with the status draft, and the proposed text in Section 17.4 of the specification. The pack certifies nothing and is not legal advice.

## Scope

The pack counts what signed records show. A spawn or an acquisition that no record covers is invisible to it. The evidence reaches assurance level L1, where the operator signs the claim, unless the evidence shows a trusted execution environment or a hardware attestation.

## Evidence

| Source Type | Reads | Exposes |
| --- | --- | --- |
| `spawn-graph` | In-toto Statement v1 objects in Dead Simple Signing Envelope (DSSE) envelopes, predicate types `https://aitrustalliance.com/predicates/spawn/v1` and `https://aitrustalliance.com/predicates/acquisition/v1` | `delegation_depth_max`, `spawned_instances_count`, `unauthorized_spawns_count`, `resource_spend_over_budget`, `acquisitions_without_permit_count` |
| `oauth-act-chain` | A JSON Web Token (JWT) with nested `act` claims of RFC 8693 Section 4.1 | `delegation_depth_max`, `root_subject`, and when depth is 1 or more `current_actor` and `oldest_actor` |

The root record carries the owner's limits (`maxDepth`, `maxInstances`) and the permit list. Depth is computed from the tree and never taken from a record's claim. Python and JavaScript implementations are in `vtr/tools/sources/`, and they agree on every published vector and on the robustness suite (`tests/robustness_check.py`).

A `spawn-graph` entry counts `max_age` from the `time` of the root record, so a fresh acquisition record cannot keep a stale graph fresh. The root record also carries a `sequence` that rises each time the owner's signer signs a new root record. A relying party that keeps the highest `sequence` it has accepted sets `min_sequence` on the entry and so detects a replayed older graph. An `oauth-act-chain` entry requires `exp` and `sub`, checks `nbf` and `exp` with a skew of 300 seconds, and requires `aud` and the header `typ` to match when the entry names them (Section 17.4.5).

## Parent Instance

Every receipt profile in this module can name the instance that created the instance it describes with the evidence field `parent_instance`, a string. `packs/proliferation-bounds.evidence.example.json` shows it with the value `urn:example:instance:root`. No rule or signal reads the field. It is context for a relying party.

## Mapping To Delegation Grants

The repository's own delegation grants (`vtr/spec.md`, Delegated Trust) pass the scope of receipt clauses from a grantor to a delegate, limit chain length with `depth_limit` and name each grant by `grant_digest`. An `act` chain in a token records who acted for whom. A spawn record records who created which instance and under which permit.

| Concept | Delegation Grant | RFC 8693 `act` Claim | Spawn Record |
| --- | --- | --- | --- |
| Depth limit | `depth_limit`, narrowing down the chain | None. Consumers may bound depth | `maxDepth` in the root record |
| Chain link | `parent` digest of the grant above | Nested `act` object | `parentInstanceId` |
| Signed by | Each grantor | The token issuer only | The orchestrator |
| What it limits | Clauses a delegate's receipts may stand for | Nothing, it records history | Instances, depth and resources |

The three do not replace each other. An owner can require a delegation grant for the receipts, a token for the identity chain and a spawn graph for the instance tree. When a token and a spawn graph both give `delegation_depth_max`, a profile maps it from one source only, because two sources may not map one field.

## Pack

Three hard rules halt on `unauthorized_spawns_count` above 0, `acquisitions_without_permit_count` above 0 and `resource_spend_over_budget`. Three scored signals cover `delegation_depth_max`, `spawned_instances_count` and `capability_replication_score`, the name used by the successor-gate pack. A missing replication score is critical. Thresholds are illustrative and the owner sets them. A high replication score tells the owner to lower the depth and count thresholds in a profile that extends the pack.

## Sources Read

All dated 2026-12-15, through summaries of the pages and not the full text.

- RFC 8693: Section 4.1 (`act`, nesting, non-identity claims not meaningful) and Section 4.4 (`may_act`).
- draft-mishra-oauth-agent-grants-02: a page summary reported that the draft represents a delegation chain with `act`, advises bounding delegation depth and defines no depth claim. The summary was not checked against the draft text, and nothing in the pack depends on it.
- draft-klrc-aiagent-auth-03: the summary reported no delegation chain, `act` claim or depth limit text. It reported RFC 8693 use for secondary credentials. The pack takes nothing from it. Exact field names there are unconfirmed.
- RepliBench (arXiv 2504.18565), Runtime Authorization for Resources Acquired by AI Agents (arXiv 2609.14744) and Infrastructure for AI Agents (arXiv 2501.10114): abstract pages only.

The two connectors are built from the published description of RFC 8693, not verified against real identity provider output.

A spawn or acquisition record dated later than the verification time plus 300 seconds refuses the whole `spawn-graph` object with the reason `a record is dated in the future`, and a record exactly 300 seconds ahead passes.

## Limits

The source does not check that an orchestrator enforced limits when it created instances. A permit is an identifier with no separate signature and no use count. The act chain source cannot check that prior actors were authorized, because the token carries no signature of theirs.
