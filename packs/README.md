<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Pack Library

This folder holds a free library of packs. A pack is a published, versioned base profile that a Trust Requirements Profile (TRP) references with `extends` and inherits live, pinned by digest. A digest is a SHA-256 hash of the pack content, so a pinned reference fails when the pack changes.

## Status

Every pack listed below has the status "draft". None of them is legal advice, a certification, or a statement that a system complies with a law or a standard. Each pack names the official documents its author read, the retrieval date, and the documents the author could not read, in the `x_pack` member of the profile. A qualified reviewer must check each rule against the official text before anyone relies on a pack.

Signal thresholds in these profiles are illustrative values. The source documents do not set them, and each deployment sets its own.

## Pack Or Template

The same file serves two adoption modes, and the word names the mode.

| Mode | Command | Result |
| --- | --- | --- |
| Pack | `trp init --pack NAME --pack NAME --id COMPANY_ID` | A company profile that extends each pack by `trp_id`, `version` and `digest`. The packs stay live and the digest pins them. |
| Template | `trp init --template NAME` | A copy of one pack without its `x_pack` member. You own the copy and nothing records where it came from. |

```shell
trp init --pack nist-ai-rmf --pack iso-42001 --id acme --name "Acme Corporation"
trp init --template eu-ai-act-high-risk --id acme-eu --out acme-eu.trp.json
```

The first command writes `acme.trp.json`, prints the coverage table of `trp compose --coverage` and prints the next command to run. It refuses to overwrite a file unless you pass `--force`.

## Publisher Namespaces

A pack identifier has the form `urn:trp:pack:PUBLISHER:NAME`. The publisher and the name each use lowercase words joined by hyphens. Every pack in this folder has the publisher `aitrustalliance`. Another organization publishes under its own publisher, so two packs with the same name never share an identifier. `trp init` accepts a short name such as `nist-ai-rmf` or a full identifier, and refuses a short name that two publishers share.

## License Field

`x_pack.license` takes any Software Package Data Exchange (SPDX) license expression, for example `Apache-2.0`, `MIT OR Apache-2.0` or `LicenseRef-Example-Commercial` for a proprietary license. The checker reads the expression grammar and keeps no list of licenses. The packs in this folder carry `Apache-2.0`. No tool checks a license, reports usage or makes a network request.

## Digest Pinning

`trp pack digest FILE --pin` prints the pack digest as `sha256:` followed by 64 lowercase hexadecimal characters. An `extends` reference with that value in its `digest` member makes both reference evaluators refuse the profile when the base they resolve has another digest. `trp init --pack` writes the pin for you. Production profiles should pin every base.

## Extra Catalogs And Pack Paths

`packs/index.json` is the built-in catalog. A catalog is a JSON array of entries with the members `name`, `title`, `file`, `id`, `version`, `digest` and an optional `source`, an `https://` URL where the pack can be obtained. `trp init` reads more catalogs with `--catalog FILE` and finds pack files in folders named with `--pack-path DIR`. Both options repeat.

```shell
trp init --catalog vendor/index.json --pack-path vendor/packs --pack nist-ai-rmf --pack example-commercial --id acme
```

The command checks the digest of each pack file against its catalog entry and refuses a file that differs. When an entry has a `source` and no local file exists, the command prints the source and asks you to download the file into a `--pack-path` folder, because it makes no network request. Two catalogs may not list the same identifier at the same version with different digests. The folder of each extra pack goes to `trp compose` as a `--base-dir`, and `trp init` prints the full command.

## Available Packs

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
| `open-weight-deployment` | One open weight model deployed by an organization that did not train it, with provenance of the weight files, independent evaluation of those exact files, runtime containment and monitoring. Written for Section 3.10 of the specification, added in 0.9.0. |
| `successor-gate` | A model whose lineage from a signed parent model is checked before it loads, with human approvals and an accepted evaluation harness. Section 17.2 of the specification. Draft. |
| `self-modification-boundary` | An agent that can change its own code, prompts, tools or configuration, with a signed manifest of allowed surfaces, a signed chain of modifications and a frozen evaluation harness. Section 17.3 of the specification. Draft. |
| `proliferation-bounds` | A limit on how many agent instances an agent may create, how deep delegation may go and what resources its instances may acquire. Section 17.4 of the specification. Draft. |
| `halt-and-revocation` | A stop that works across organizations, with a signed halt feed, a liveness token and a quiescence certificate. Section 17.5 of the specification. Draft. |
| `attested-compute` | A workload whose operator supplies hardware attestation evidence, with a GPU attestation, a CPU trusted execution environment attestation and a minimum assurance level. Section 17.6 of the specification. Draft. |
| `action-bounds` | An agent whose actions reach the world through motor commands or tool calls, with a signed manifest of action classes and numeric bounds, a signed chain of the actions the recorder saw and counts of schema, range, rate, approval and plan breaks. Section 17.8 of the specification. Draft. |

The file `index.json` lists every pack with its name, title, description, file, status, identifier, version, review level, license, digest, tags, sectors, frameworks and requirement count. The command `python3 tools/pack_library.py` builds `index.json` and `catalog.html` from the packs, and the check fails when either file is stale. Open `catalog.html` in a browser to search by text, tag, sector, framework and review level. `docs/PACK_LIBRARY.md` describes the metadata, the review levels, how to extend a pack and how to contribute one.

## Files

Each pack has three files.

- `NAME.trp.json` is the profile. It validates against `schema/trp.schema.json`, and both reference evaluators accept it.
- `NAME.evidence.example.json` is one evidence file that meets the profile. It shows which field names an evidence source fills and what kind of value each takes.
- `NAME.expected.json` is the expected standing and the result of every rule and signal for that evidence.

Every hard rule and scored signal carries an `x_source` member that cites the article, section, clause or control by its number, and an `x_evidence` member that describes what a real evidence source supplies.

## Use

1. Find a pack with `trp init --search TERM`, `--tag`, `--framework` or `--show NAME`.
2. Adopt it as a pack with `trp init --pack NAME --id COMPANY_ID` or as a template with `trp init --template NAME`.
3. Replace the example evidence with values from your own systems. A missing field makes the standing "does_not_meet", so supply every field the profile names.
4. Run `trp evaluate` with the profile and the evidence file.

A rule that does not apply to your system takes the passing value, and you record the reason in your own evidence records.

## Check

`python3 tests/packs_check.py` validates every pack and its `x_pack` metadata against the schemas, runs both reference evaluators on each pack with its example evidence and compares the result with `NAME.expected.json`, confirms that the committed index and catalog equal what the packs produce, and confirms that each pack carries the draft status and a source URL. It also signs reviews with a temporary key to test the review rules.
