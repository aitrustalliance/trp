<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Starter Packs

This folder holds a free library of starter packs, each a Trust Requirements Profile (TRP). A pack is a published, versioned base profile that another profile references with `extends` and can pin by digest. An early adopter copies one into a project as a template, fills in evidence from the systems that produce it, and evaluates the result with a reference evaluator.

## Status

Every pack listed below is a starting point with the status "draft". None of them is legal advice, a certification, or a statement that a system complies with a law or a standard. Each pack names the official documents its author read, the retrieval date, and the documents the author could not read, in the `x_pack` member of the profile. A qualified reviewer must check each rule against the official text before anyone relies on a pack.

Signal thresholds in these profiles are illustrative values. The source documents do not set them, and each deployment sets its own.

## Packs

| Name | Description |
| --- | --- |
| `eu-ai-act-high-risk` | Obligations of a provider of a high-risk AI system under Regulation (EU) 2024/1689, Articles 9 through 15 and 72. |
| `nist-ai-rmf` | The Govern, Map, Measure and Manage functions of the National Institute of Standards and Technology (NIST) AI Risk Management Framework 1.0. |
| `iso-42001` | Management system clauses 4 through 10 of the International Organization for Standardization (ISO) and International Electrotechnical Commission (IEC) standard 42001:2023, for an operated AI system. |
| `mcp-tool-server` | A Model Context Protocol (MCP) server exposed to agents, with pinned versions, no inline secrets, a tool allowlist and receipts. |
| `coding-agent` | An autonomous coding agent with a sandbox, limits on network egress, human review of merges and secret scanning. |
| `customer-support-agent` | A customer support agent with escalation to a human, personal data handling and refusal of out-of-scope actions. |
| `procurement-ai-questionnaire` | The questions buyers ask AI vendors, answered once as requirements with an evidence reference for each answer. |
| `post-quantum-readiness` | The signing and key exchange algorithms a repository names, the weak ones among them, committed private keys and a migration path to the post-quantum algorithms of NIST FIPS 203, 204 and 205. The evidence comes from a cryptography inventory the owner builds by hand or with any tool. |

The file `index.json` lists every pack with its name, title, description, file and status.

## Files

Each pack has two files.

- `NAME.trp.json` is the profile. It validates against `schema/trp.schema.json`, and both reference evaluators accept it.
- `NAME.evidence.example.json` is one evidence file that meets the profile. It shows which field names an evidence source fills and what kind of value each takes.

Every hard rule and scored signal carries an `x_source` member that cites the article, section, clause or control by its number, and an `x_evidence` member that describes what a real evidence source supplies.

## Use

1. Copy a pack into your project with `trp init --template NAME`. The copy is a template. It drops the `x_pack` member, takes the `trp_id` `my-` followed by the `trp_id` of the pack unless `--id` names one, and is written to `TRP_ID.trp.json` unless `--out` names a file.
2. Replace the example evidence with values from your own systems. A missing field makes the standing "does_not_meet", so supply every field the profile names.
3. Run `trp evaluate` with the profile and the evidence file.

A rule that does not apply to your system takes the passing value, and you record the reason in your own evidence records.

## Check

`python3 tests/packs_check.py` validates every pack against the schema, runs both reference evaluators on each pack with its example evidence, confirms that Python and JavaScript compute the same pin for each pack, and confirms that each index entry resolves and each pack carries the draft status and a source URL.
