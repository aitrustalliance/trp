# CSA Agent Registry Evidence Adapter

`csa_trp.py` reads an agent's record from a registry that follows the Cloud Security Alliance (CSA) Agent Registry Specification, together with the CSA Trust Profile the registry keeps for that agent, and writes TRP (Trust Requirements Profile) evidence. Both reference evaluators and the VTR (Verifiable Trust Receipt) emitter then judge the agent against a TRP profile such as `profiles/csa-registered-agent.trp.json`. The adapter reads the specification as published at <https://labs.cloudsecurityalliance.org/agentic/agentic-agent-registry-specification-v1/>, a draft white paper dated 2026-03-27 and read on 2026-11-04.

## Two Different Profiles

A CSA Trust Profile and a TRP profile are unrelated documents that share a word, and the adapter reads the first and writes evidence for the second.

| | CSA Trust Profile | TRP Profile |
|---|---|---|
| Defined by | Section 3 of the CSA Agent Registry Specification | `spec/trp-spec.md` in this repository |
| Describes | One agent's certification and what the assessment found about its capabilities | The requirements a relying party sets for a kind of subject at a point of use |
| Written by | A certification authority, through `PUT /v1/agents/{agentId}/trust-profile` | A domain expert who authors requirements |
| Role here | Evidence the adapter reads | The rules the evaluators apply to that evidence |

The documentation in this directory says CSA Trust Profile for the registry's record and TRP profile for a document under `spec/trp-spec.md`, and never shortens either one.

## Use

```bash
python adapters/csa/csa_trp.py adapters/csa/fixtures/agent-profile-contract-review-referenced.json \
  --trust-profile adapters/csa/fixtures/trust-profile-contract-review.json \
  --trust-profile-url https://registry.example.com/trust-profiles/contract-review-prod \
  --as-of 2026-11-05T00:00:00Z > evidence.json
python tools/evaluate.py adapters/csa/profiles/csa-registered-agent.trp.json evidence.json
node tools/evaluate.js adapters/csa/profiles/csa-registered-agent.trp.json evidence.json
python vtr/tools/vtr_emit.py --profile adapters/csa/profiles/csa-registered-agent.trp.json --evidence evidence.json \
  --key issuer.pem --iss https://evaluator.example.com --sub spiffe://acme-corp.internal/agents/contract-review/prod > receipt.jws
```

`--trust-profile-url` names the URL the caller fetched the CSA Trust Profile from. The specification gives no member inside a CSA Trust Profile that names its agent, so the adapter binds the two by comparing that URL with the agent record's `trustProfileRef`. `--as-of` is the time the certification is judged at, and the default is now. The adapter exits 2 with a message on standard error when a file is not a JSON object.

## Records Read

| Record | Fields Read | Source | Status |
|---|---|---|---|
| Agent record | Every field of the Section 2 table, checked against its type. `status`, `trustProfileRef`, `capabilities` and `lastModifiedTimestamp` feed the evidence | Section 2, Agent Profile Schema | Built |
| CSA Trust Profile | `certificationStatus`, `certificationDate`, `certificationExpiry`, `evaluatedCapabilities`, `knownLimitations`, `certificationConditions`, `recertificationTriggers`, `aiCaiqRef`, `iso42001CertRef`, `trustProfileVersion` | Section 3, Trust Profiles | Built |

Built means the adapter reads the formats as the specification documents them and passes its checks on the specification's own example and on records built from its field tables. No record from a running registry was available, so neither format is Proven yet.

## Evidence Written

| Field | Type | Meaning | Written When |
|---|---|---|---|
| `csa_record_problems` | number | Mandatory fields missing from the agent record, plus fields of the wrong type or value | Always |
| `csa_trust_profile_referenced` | boolean | The agent record carries a `trustProfileRef` that is a URI (Uniform Resource Identifier) | Always |
| `csa_agent_status` | string | `active`, `suspended`, `deprecated` or `revoked` | `status` is one of those |
| `csa_agent_active` | boolean | `status` is `active` | `status` is one of those |
| `csa_capabilities_declared` | number | Entries in the agent record's `capabilities` | `capabilities` passes its check |
| `csa_trust_profile_problems` | number | CSA Trust Profile fields of the wrong form | A CSA Trust Profile is given |
| `csa_trust_profile_ref_matches` | boolean | `--trust-profile-url` equals the agent record's `trustProfileRef` | The URL is given |
| `csa_certification_status` | string | `certificationStatus` | It is one of the four documented values |
| `csa_certification_level` | number | 0 for `none` and 1 for `level1_self_assessment`, with 2 for `level2_iso42001` or `level2_valid_ai_ted` | Same |
| `csa_certification_expired` | boolean | `--as-of` is at or after `certificationExpiry` | `certificationExpiry` is a Coordinated Universal Time (UTC) date |
| `csa_certification_days_remaining` | number | Days from `--as-of` to `certificationExpiry`, negative once it passes | Same |
| `csa_record_modified_after_certification` | boolean | The agent record's `lastModifiedTimestamp` is after `certificationDate` | Both are valid |
| `csa_capabilities_assessed` | number | Entries in `evaluatedCapabilities` | It is an array |
| `csa_capabilities_contradicted` | number | Assessments whose result is `contradicted` | Same |
| `csa_capabilities_unverified` | number | Assessments whose result is `unverified` | Same |
| `csa_capability_assessments_unreadable` | number | Assessments with no single documented result | Same |
| `csa_capabilities_verified_ratio` | number | Assessments whose result is `verified`, divided by all assessments | At least one assessment |
| `csa_capabilities_unassessed` | number | Declared capabilities beyond the number assessed | Both counts are known |
| `csa_known_limitations` | number | Entries in `knownLimitations` | It is a list |
| `csa_certification_conditions` | number | Entries in `certificationConditions` | It is a list |
| `csa_recertification_triggers` | number | Entries in `recertificationTriggers` | It is a list |

A field is left out only when the records carry nothing to compute it from, and a TRP profile that declares it then reports the assessment incomplete. `_source` identifies the adapter with its specification and the agent and lists each problem by field name. The evidence never copies `ownerEmail` or any other record value outside the fields above, which fits the pseudonymization option Section 7 describes for `ownerEmail`.

## Specification Gaps

- The Section 3 table gives field names and descriptions with no types. The adapter reads `certificationDate` and `certificationExpiry` as UTC dates, taking a bare date as the start of that day, so a certification lapses at 00:00 UTC on its expiry date. A time must carry `Z` or a zero offset.
- The specification lists the CapabilityAssessment results `verified`, `partially_verified`, `unverified` and `contradicted` and names no member for them. The adapter reads an entry's result as the one documented value among its top-level string members, and counts an entry with none or several as unreadable.
- No member of a CapabilityAssessment names the capability it assessed, so `csa_capabilities_unassessed` compares counts. A record that swaps one capability for another with the same count shows no gap there, and `csa_record_modified_after_certification` catches that change through `lastModifiedTimestamp`.
- `recertificationTriggers` names five categories in prose and gives them no identifiers. The adapter counts the entries and judges an elapsed certification period from `certificationExpiry` and a changed record from `lastModifiedTimestamp`.
- `vcProof` is the proof block of a World Wide Web Consortium (W3C) Verifiable Credential. The adapter does not read it, so it confirms neither the issuer nor the integrity of a CSA Trust Profile. A relying party that needs that assurance verifies the credential before it runs the adapter.
- `CertificationRef`, `knownLimitations` entries and `certificationConditions` entries have no documented members, so the adapter counts them and reads nothing inside them.

## Starter Profile

`profiles/csa-registered-agent.trp.json` halts an agent the registry no longer lists as active and blocks startup when the certification has lapsed or contradicted a capability. It sends the agent to review when the record has no `trustProfileRef`, when the CSA Trust Profile came from another URL, when the record changed after certification or when either record has problems. Scored signals cover the certification level, the days until the certification lapses, the share of capabilities verified and the capabilities declared beyond those assessed. The number of known limitations carries weight 0, so it is reported for review and never moves the band. The specification's example alone has no `trustProfileRef`, so under this TRP profile it does not meet the requirements.

## Fixtures

| File | Kind | Source |
|---|---|---|
| `fixtures/agent-profile-contract-review.json` | Specification example | The Section 2 example, rebuilt leaf by leaf as `fixtures/sources.json` records |
| `fixtures/agent-profile-contract-review-referenced.json` | Derived | The example with `trustProfileRef` added at a placeholder URL |
| `fixtures/trust-profile-contract-review.json` | Built | The Section 3 field names with values written for the check, since the specification shows no CSA Trust Profile |
| `fixtures/sources.json` | Provenance | Where and when the specification was read, and each fixture's digest and copy method |

The web fetch tool that read the specification reports page content in its own words and declined to copy the example block verbatim. The fixture rebuilds the example from the 41 values the tool reported, and a second fetch confirmed eight of those values as written, `agentId` and both timestamps among them. The whitespace and key order of the original are not confirmed.

## Checks

```bash
pip install jsonschema cryptography && python tests/csa_check.py
```

The check validates the starter TRP profile against the TRP schema and the fixtures against their recorded digests. It runs the adapter on 25 cases. Two are the specification's example and the certified agent, and the other 23 vary them, among them an expired certification and a certification on the day it lapses. Other variants cover a missing `status`, malformed timestamps and identifiers, a malformed CSA Trust Profile, a contradicted capability and a CSA Trust Profile fetched from another URL. For each case both evaluators must write the same output and the receipt must verify in the Python and Node.js verifiers. The check also confirms no case copies the owner's email address into the evidence.
