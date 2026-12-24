<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# OWASP Agentic Risks Coverage

The OWASP GenAI Security Project published the [Top 10 for Agentic Applications for 2026](https://genai.owasp.org/agentic-applications-2026/), ten risks numbered ASI01 to ASI10. This page maps each risk to the parts of the Trust Requirements Profile (TRP) that address it. TRP states requirements and checks evidence against them, and it detects nothing on its own, so coverage depends on the evidence a deployment supplies and on running the gate.

Coverage levels mean the following.

- **Direct** TRP has a control written for this risk, with a pack and an evidence source type or the gate.
- **Partial** TRP limits the damage or requires evidence about the risk, and the risk itself needs another control.
- **Limited** TRP touches one aspect of the risk only.

## Mapping

| Risk | Coverage | TRP Controls | Gap |
| --- | --- | --- | --- |
| ASI01 Agent Goal Hijack | Partial | The gate in `adapters/gate` checks each tool call before it runs and each result before the model sees it, and it flags a tool result that contains phrases written to redirect the model. Action Bounds (Section 17.8) cap what a hijacked agent can execute. A profile can require adversarial test results as scored signals, for example from the garak adapter in `adapters/garak` | The gate's phrase patterns catch common wording only, and new wording passes them |
| ASI02 Tool Misuse And Exploitation | Direct | The gate and the MCP (Model Context Protocol) checkpoint in `adapters/mcp`. Action Bounds (Section 17.8) with signed approvals from listed keys within `approval_max_age`. The packs `coding-agent`, `mcp-tool-server` and `action-bounds` | A tool the gate never sees stays outside the check |
| ASI03 Identity And Privilege Abuse | Partial | Delegation grants and delegation chains (Section 16.3). The `oauth-act-chain` evidence source type reads delegation depth from the RFC 8693 `act` claim (Section 17.4). `accepted_sources` and `trust_anchors` decide whose assessment counts (Section 3.7) | TRP relies on an identity system to authenticate the agent and issue credentials |
| ASI04 Agentic Supply Chain Vulnerabilities | Direct for models, partial for tools | `model-signing` evidence and digest matching for open weights (Section 3.10). Model Lineage (Section 17.2). Attested Compute (Section 17.6). Profiles and packs pinned by digest through `extends` (Section 7) | Tools, plug-ins and datasets are covered only where a profile requires evidence about them |
| ASI05 Unexpected Code Execution | Partial | The gate refuses commands under the restricted response. The Self-Modification Boundary (Section 17.3) covers an agent changing its own code, prompts, tools or configuration. The `coding-agent` pack requires approval for high-impact actions | TRP does not sandbox code |
| ASI06 Memory And Context Poisoning | Limited | The Self-Modification Boundary covers a memory or prompt file when the owner lists it as a frozen or allowed surface. The gate remembers content read from sensitive paths as fingerprints and checks results against them | TRP has no control for retrieval stores, embeddings or summaries |
| ASI07 Insecure Inter-Agent Communication | Partial | The A2A (Agent2Agent) adapter in `adapters/a2a` puts the gate between agents and verifies receipts from the other agent. Receipts and delegation grants are signed and checked against keys the relying party keeps | Transport security and message authentication stay with the protocol in use |
| ASI08 Cascading Failures | Direct | Halt and Revocation (Section 17.5) with quorum, liveness tokens, quiescence and `expected_descendants`. Proliferation Bounds (Section 17.4). Receipt sets checked across parties (Section 16.2) | Detecting the first fault depends on the evidence supplied |
| ASI09 Human-Agent Trust Exploitation | Limited | An approval counts only when it is signed by a listed key within `approval_max_age` (Section 17.8), so an approval cannot be forged or replayed | TRP does not address how an agent persuades or misleads a person |
| ASI10 Rogue Agents | Direct | Proliferation Bounds (Section 17.4) report unauthorized spawns. Halt and Revocation (Section 17.5). Self-Modification Boundary (Section 17.3). Action Bounds (Section 17.8). Response bands move a subject to restricted, suspended or revoked authority (Section 3.7) | Behavior that looks legitimate one action at a time needs evidence across many actions |

## Packs

`trp init --tag agents --framework OWASP` lists the packs whose requirements cite OWASP sources. Most of those citations point to the OWASP Top 10 for Large Language Model Applications, and the agentic risk numbers above are not yet cited in pack requirements.
