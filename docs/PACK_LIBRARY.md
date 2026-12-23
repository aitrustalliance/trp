<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Pack Library

The pack library is the folder `packs/`. A pack is a published, versioned base profile that a Trust Requirements Profile (TRP) references with `extends` and inherits live, pinned by digest. The same published file serves as a template, which is a starter copy that `trp init --template` makes and that the adopter owns afterward with no link back. Each pack is one JavaScript Object Notation (JSON) file with the metadata in its `x_pack` member, so the pack is the single source of truth for everything the library shows about it.

## Files

| Path | Content |
| --- | --- |
| `packs/NAME.trp.json` | The profile. It validates against `schema/trp.schema.json`. |
| `packs/NAME.evidence.example.json` | One evidence file that meets the profile. |
| `packs/NAME.expected.json` | The expected standing and the result of every requirement for that evidence. |
| `packs/index.json` | The generated catalog index, one entry for each pack with its identifier, version, license and digest. |
| `packs/catalog.html` | The generated catalog, one self-contained page with no external request. |
| `packs/reviews/` | Signed reviews and the reviewer key sets. |
| `schema/x-pack.schema.json` | The schema of `x_pack`. |
| `schema/pack-review.schema.json` | The schema of the claims a review signs. |

Run `python3 tools/pack_library.py` after any change to a pack. The command rewrites `index.json` and `catalog.html`, and `python3 tests/packs_check.py` fails when either file differs from what the packs produce. Open `packs/catalog.html` in a browser to search by text, tag, sector, framework and review level, and to read the crosswalk and the sources of each pack.

## Find A Pack

The `trp` command searches the same data.

```
trp init --list
trp init --search quantum
trp init --tag agents --framework OWASP
trp init --show iso-42001
```

Add `--catalog FILE` to read a catalog index in addition to the built-in one, and `--pack-path DIR` to name a folder that holds pack files. Both repeat, and every search reads every catalog. `--search` matches every word of the term against the name, title, description, tags, sectors and framework names without regard to case. `--tag` matches a whole tag, and `--framework` matches part of a framework name. Filters combine, and the command exits with status 1 when nothing matches. `--show NAME` prints the requirements, the crosswalk, the review level and the sources of one pack.

## Adopt A Pack

A pack has two adoption modes.

| Mode | Command | Result |
| --- | --- | --- |
| Pack | `trp init --pack NAME --pack NAME --id COMPANY_ID` | A new company profile whose `extends` array names each pack by `trp_id`, `version` and `digest`, with an empty company layer. The packs stay live, so a change to a pack reaches the company profile only after the digest pin is updated. |
| Template | `trp init --template NAME` | A copy of one pack without its `x_pack` member. The copy is yours, and nothing in it records where it came from. |

`--pack` repeats. After it writes the file, the command prints the coverage table of `trp compose --coverage` and the next command to run. Refer to a pack by its short name, such as `nist-ai-rmf`, by `NAME@VERSION`, or by its full identifier. A short name that two publishers share is refused, and the full identifier removes the doubt. `--pack` and `--template` exclude each other. `--id` sets the `trp_id` of the new profile and defaults to `my-company` with `--pack` and to `my-` plus the pack's `trp_id` with `--template`, so a copy never shadows the pack it came from. `--out FILE` names the output, which defaults to `COMPANY_ID.trp.json`, and `--force` overwrites an existing file. `trp init` with no mode copies the default pack.

After either mode:

1. Replace the example evidence with values from your own systems. A missing field makes the standing `does_not_meet`.
2. Run `trp evaluate FILE evidence.json`.

Every pack is a starting point. None of them is legal advice, a certification or a statement that a system complies with a law or a standard. Signal thresholds are illustrative unless the pack says otherwise.

## Metadata

The `x_pack` member of a pack carries these fields. The schema in `schema/x-pack.schema.json` states the exact shape.

| Field | Content |
| --- | --- |
| `id` | The stable identifier, `urn:trp:pack:PUBLISHER:NAME`. The publisher and the name each use lowercase words joined by hyphens, and the checker refuses anything else. Every pack in this repository has the publisher `aitrustalliance`. The identifier never changes when the pack is edited or renamed. |
| `version` | The semantic version of the pack, equal to the `version` of the profile. A change to a rule, a signal, a threshold or a condition raises the minor or major version, and a wording fix raises the patch version. |
| `status` | `draft` until a valid expert review of the current digest exists, then `expert reviewed`. |
| `license` | A Software Package Data Exchange (SPDX) license expression for the license on the pack content. Any expression passes, such as `MIT OR Apache-2.0` or `LicenseRef-Example-Commercial` for a proprietary license. The checker reads the grammar and keeps no list of licenses. Packs of the `aitrustalliance` publisher in this repository carry `Apache-2.0`, the license of the repository. |
| `source` | Optional. An `https://` URL where the pack can be obtained outside this repository. The catalog index copies it, and no tool requests it. |
| `maintainers` | The people or groups who answer questions about the pack and accept changes to it. |
| `tags` | Lowercase words with hyphens that describe the pack. |
| `sectors` | The sectors the pack applies to, such as `software` or `cross-industry`. |
| `crosswalk` | For each outside framework, its name, its version and the clause or control identifiers that each requirement covers. |
| `extends` | The parent pack, with `id` and `version`, when the profile refines another pack. |
| `review` | The review level the signed reviews support, `draft`, `community_reviewed` or `expert_reviewed`. |
| `retrieved`, `sources`, `not_read`, `threshold_basis`, `not_legal_advice` | Where the author read each source, the date, what the author did not read and how the thresholds were chosen. |

Every rule and signal also carries `x_source`, which cites the clause by number, and `x_evidence`, which describes what a real evidence source supplies.

### Crosswalk

The crosswalk is an array. Each entry names a framework and the version of that framework the identifiers refer to, and lists mappings from a requirement to its identifiers.

```json
{
  "framework": "ISO/IEC 42001",
  "version": "2023",
  "mappings": [
    { "requirement": "clause_5_2_ai_policy_established", "identifiers": ["Clause 5.2"] }
  ]
}
```

A requirement is a hard rule or a scored signal of the same profile, and the check refuses a requirement that the profile does not define. An entry exists only where a source named in `x_pack.sources` states the clause. An empty array means the author has not written a mapping yet, and the catalog says so. Nobody adds a clause number from memory.

### Canonical Form And Digests

The pack digest is the Secure Hash Algorithm 256 (SHA-256) hash of the profile in the JSON Canonicalization Scheme (JCS) form of RFC 8785. The profile first loses `x_pack.review` and `x_pack.status`, because both members record the outcome of reviews and a review cannot sign the record of itself. Everything else counts, including the sources and the crosswalk. Reviews and the default output of `trp pack digest` write the hash as base64url text without padding, the form the rest of TRP uses for profiles. A digest pin on an `extends` reference and the `digest` of a catalog entry write the same hash as `sha256:` followed by 64 lowercase hexadecimal characters.

```
trp pack digest packs/iso-42001.trp.json
trp pack digest packs/iso-42001.trp.json --pin
```

### Catalog Entries

`packs/index.json` is generated from the packs. Each entry has `name`, `title`, `description`, `file`, `status`, `id`, `version`, `level`, `license`, `digest`, `tags`, `sectors`, `frameworks`, `requirements` and `reviews`, and an optional `source` that comes from `x_pack.source`. The `digest` is required and is the pack digest in the `sha256:` form. The catalog page shows the source when an entry has one.

Another publisher writes a catalog index of the same shape for packs under another license, and a user reads it with `--catalog`. The index lists each pack file by name and digest, and the file sits beside the index or in a folder named with `--pack-path`. When the command resolves a listed pack from a local file, it computes the digest of the file and refuses the pack when the catalog lists another digest. An entry that has a `source` and no local file makes the command print the source and ask the user to download the file into a `--pack-path` folder. The command, like both evaluators, makes no network request, checks no license and sends nothing anywhere.

Two catalogs, or two entries of one catalog, must not list the same pack identifier at the same version with different digests. The command refuses that case and names both digests.

## Upstream Control Packs

Six packs cover the upstream controls of Section 17 of the specification. Each one is a draft starter pack, and `docs/UPSTREAM_CONTROLS.md` describes the controls.

| Pack | Content | Status |
| --- | --- | --- |
| `successor-gate` | A model whose lineage from a signed parent model is checked before it loads, with human approvals and an accepted evaluation harness. Section 17.2 of the specification. | Draft |
| `self-modification-boundary` | An agent that can change its own code, prompts, tools or configuration, with a signed manifest of allowed surfaces, a signed chain of modifications and a frozen evaluation harness. Section 17.3 of the specification. | Draft |
| `proliferation-bounds` | A limit on how many agent instances an agent may create, how deep delegation may go and what resources its instances may acquire. Section 17.4 of the specification. | Draft |
| `halt-and-revocation` | A stop that works across organizations, with a signed halt feed, a liveness token and a quiescence certificate. Section 17.5 of the specification. | Draft |
| `attested-compute` | A workload whose operator supplies hardware attestation evidence, with a GPU attestation, a CPU trusted execution environment attestation and a minimum assurance level. Section 17.6 of the specification. | Draft |
| `action-bounds` | An agent whose actions reach the world through motor commands or tool calls, with a signed manifest of action classes and numeric bounds, a signed chain of the actions the recorder saw and counts of schema, range, rate, approval and plan breaks. Section 17.8 of the specification. | Draft |

## Review Levels

| Level | Meaning |
| --- | --- |
| Draft | No valid review of the current digest exists. Every pack starts here. |
| Community Reviewed | At least one valid review at this level or above names the current digest. The reviewer checked at least one requirement against its sources. |
| Expert Reviewed | A valid review at this level names the current digest, covers every rule and signal, and states the qualification of the reviewer. |

The displayed level of a pack is the highest level that its valid reviews support. A review is valid when its signature verifies under a key of the named reviewer, its pack identifier and version match, its digest equals the current pack digest, and its scope names only requirements and sources that the pack has. Editing a pack changes the digest, so every earlier review stops counting and the level falls back to the highest level that a later review supports, which is Draft when none exists.

The value `draft` stays in `status`, in `index.json` and in the catalog until a valid expert review exists. A community review does not change it.

The library does not verify the qualification a reviewer states, and the reviewer identifier is whatever key set `packs/reviews/reviewers.json` lists. Maintainers decide which reviewer key sets to add, and a reader decides how much to trust the named reviewer.

## Reviews

A review is a signed statement over the pack digest. It is a compact JSON Web Signature (JWS) with the header type `trp-pack-review+jwt` and the claims of `schema/pack-review.schema.json`.

| Claim | Content |
| --- | --- |
| `review_version` | `1` |
| `iss` | The reviewer identifier, which names a key set in `reviewers.json`. |
| `pack`, `pack_version` | The `id` and `version` of the pack. |
| `digest` | The pack digest. |
| `level` | `community_reviewed` or `expert_reviewed`. |
| `reviewer` | `name` and `qualification`, the reviewer's own statement of what makes them qualified. |
| `reviewed_on` | The date of the review. |
| `scope` | `checked`, an array of entries with a `requirement` and the `sources` (uniform resource locators, URLs, from `x_pack.sources`) that the reviewer checked it against. An empty `sources` array means the requirement has no outside source and the reviewer judged it as a pack requirement. |
| `iat` | The signing time in Unix seconds. |

The review reuses the signing function, the opening function, the key set format and the key validity window of the Verifiable Trust Receipt mode attestation in `vtr/tools/vtr.py`. A mode attestation names an enforcement point and a receipt issuer, so its claims cannot carry a pack digest or a scope, and a new header type with its own claims was needed. The signature algorithm is ES256, the Elliptic Curve Digital Signature Algorithm over P-256 with SHA-256, as for a receipt.

### Where Reviews Live

Review files sit at `packs/reviews/NAME/REVIEWER-DATE.jws`, one compact JWS per file. The file `packs/reviews/reviewers.json` maps each reviewer identifier to a key set.

```json
{
  "https://example.org/reviewers/alex": { "keys": [ { "kty": "EC", "crv": "P-256", "x": "...", "y": "...", "kid": "..." } ] }
}
```

### Sign And Verify

A reviewer creates a P-256 key with `python3 vtr/tools/vtr_emit.py --new-key es256 > reviewer.pem`, prints the public key set with `python3 vtr/tools/vtr_emit.py --jwks reviewer.pem`, publishes that key set in a pull request that edits `reviewers.json`, and writes a JSON file with the parts of the review that the tool does not fill.

```json
{
  "iss": "https://example.org/reviewers/alex",
  "level": "community_reviewed",
  "reviewer": { "name": "Alex Example", "qualification": "Internal auditor with lead auditor training for the AI management system standard" },
  "reviewed_on": "2026-12-20",
  "scope": { "checked": [ { "requirement": "clause_5_2_ai_policy_established", "sources": ["https://www.iso.org/standard/81230.html"] } ] }
}
```

```
trp pack review-sign iso-42001 --key reviewer.pem --review review.json --out packs/reviews/iso-42001/alex-2026-12-20.jws
trp pack review-verify iso-42001
```

`review-sign` adds the version, the pack identifier and version, the digest and the signing time, and refuses a scope that names an unknown requirement or source. `review-verify` prints every review file as valid or invalid with the reason, prints the level the valid reviews support and exits with status 1 when any file is invalid or the level declared in `x_pack.review.level` differs from the supported level. After the first valid review, a maintainer sets `review.level` and `status` to match, which leaves the digest unchanged.

## Extend A Pack

A profile refines a pack with the `extends` member of the profile specification. The child names the parent by `trp_id` and `version`, inherits every field, overrides scalars, adds signals and rules, and never removes a parent signal or rule. The reference evaluators resolve the parent from the packs folder or from a folder given with `--base-dir`. A reference may add a `digest`, the `sha256:` form of the pack digest, and both evaluators then refuse the profile when the base they resolve has another digest. Production profiles should pin every base.

```json
{
  "trp_id": "eu-ai-act-high-risk-tightened",
  "spec_version": "0.8",
  "version": "0.1.0",
  "name": "EU AI Act High-Risk Provider Obligations, Tightened Review Cadence",
  "extends": { "trp_id": "eu-ai-act-high-risk", "version": "0.1.0" }
}
```

A child that joins the library also carries its own `x_pack`, with a new `id`, its own `version`, `tags`, `sectors` and `sources`, and an `extends` member that gives the parent `id` and `version`. A review of the parent never applies to the child, because the digest differs. The child needs its own review, and its crosswalk lists only the requirements it adds or changes.

## Contribute

1. Open an issue that proposes the pack. State the name, the intended use, the boundary of the system it covers, and the sources you will read.
2. Read the sources. Use the official text of a law, standard or specification, and record for each source the URL, the retrieval date and what you read and how. Record every source you could not read in `not_read`. A source behind a paywall counts as read only for the parts you saw.
3. Write `NAME.trp.json`. Give every rule and signal an `x_source` that cites the clause by number and an `x_evidence` that describes what a real source supplies. Mark thresholds that the sources do not set as illustrative in `threshold_basis`.
4. Fill `x_pack`. Set `review.level` to `draft` and `status` to `draft`. Write crosswalk entries only for clauses that your sources state.
5. Write the test files described below.
6. Run `python3 tools/pack_library.py` and `python3 tests/packs_check.py`.
7. Open a pull request. A maintainer checks the files and the sources, and merges the pack as a draft.

A pack that depends on an outside source you could not read says so in `not_read`, and a reviewer who has access can then check it.

### Test Files

`NAME.evidence.example.json` is one evidence file that meets the profile. Every field the profile names appears once, with a value of the right type, and fields that start with an underscore are notes.

`NAME.expected.json` records the outcome of evaluating that evidence.

```json
{
  "evidence": "NAME.evidence.example.json",
  "standing": "meets",
  "response": "full",
  "hard_rules": { "rule_name": "satisfied" },
  "signals": { "signal_name": "ok" }
}
```

Each hard rule is `satisfied`, `triggered` or `inconclusive`, and each signal is `ok`, `warning`, `critical` or `missing`. `tests/packs_check.py` runs both reference evaluators on the evidence and compares each result with this file.

## Review Rubric

A reviewer answers each question for every requirement in the scope and signs only when every answer is yes. A requirement that fails goes back to the author as an issue.

| Check | Question |
| --- | --- |
| Source | Does the cited clause exist at the cited number in the edition the pack names, and did the reviewer read that text? |
| Fidelity | Does the requirement ask for what the clause asks for, with no added duty and no missing condition? |
| Evidence | Can a real system produce the evidence field with the stated type and meaning? |
| Condition | Does the rule condition and action fire in the right direction, and does the signal direction match the risk? |
| Threshold | Does the pack mark each value the source leaves open as illustrative and give its basis? |
| Scope | Do the boundary and the out of scope list describe what the pack covers? |
| Crosswalk | Does each identifier name a clause that the mapped requirement covers? |
| Gaps | Does `not_read` list what the author did not read, and does it match what the reviewer found? |

A community review needs at least one requirement in scope, and the reviewer should not be a maintainer of the pack. An expert review needs every rule and signal in scope, and the reviewer states a qualification that fits the subject, such as legal practice in the jurisdiction for a law, certified audit practice for a standard, security engineering practice for a technical specification or cryptography practice for an algorithm list. The scope lists the sources the reviewer used for each requirement, so a reader sees which text backs each answer.
