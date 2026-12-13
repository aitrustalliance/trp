# Drata Evidence Adapter

`drata_trp.py` reads Drata API (Application Programming Interface) V2 responses for the controls, frameworks, monitoring tests and evidence that cover an artificial intelligence (AI) agent and writes TRP (Trust Requirements Profile) evidence. Both reference evaluators and the VTR (Verifiable Trust Receipt) emitter then judge the agent against a TRP profile such as `profiles/drata-governed-agent.trp.json`, and anyone with the profile and the evidence can recompute the result a receipt carries and check its signature against the issuer's public key.

## Sources

The adapter reads the objects the Drata API (V2) reference documents with sample responses, from four operations: List Controls, List Frameworks, List Monitoring Tests and List Evidence Items. Those objects carry the framework mapping status Drata reports for the controls that cover the agent, with their monitoring tests and evidence.

The values that name `AGENT` in the API reference, such as the `AGENT` event category and the `AGENT` monitoring test type, sit beside device and personnel values, and Drata's help center describes installing the Drata Agent on Windows and Ubuntu Linux computers. The adapter takes them to mean the Drata Agent for devices and ignores them.

`fixtures/sources.json` lists every page read with its retrieval date and what it carried, and the pages that could not be read with the reason.

## Use

```bash
python adapters/drata/drata_trp.py \
  --controls controls.json --frameworks frameworks.json \
  --monitoring-tests monitoring-tests.json --evidence drata-evidence.json \
  --framework-tag ISO420012023 --as-of 2026-11-05T00:00:00Z > trp-evidence.json
python tools/evaluate.py adapters/drata/profiles/drata-governed-agent.trp.json trp-evidence.json
node tools/evaluate.js adapters/drata/profiles/drata-governed-agent.trp.json trp-evidence.json
python vtr/tools/vtr_emit.py --profile adapters/drata/profiles/drata-governed-agent.trp.json \
  --evidence trp-evidence.json --key issuer.pem --iss https://evaluator.example.com \
  --sub spiffe://example.com/agents/support-agent > receipt.jws
```

Each file is the JavaScript Object Notation (JSON) body of one response from the operator's Drata workspace. A paginated response takes one flag for each page, and `--framework-tag` repeats for each framework. `--as-of` is the time in Coordinated Universal Time (UTC) the records are judged at, and the default is now. The adapter exits 2 with a message on standard error when a file is not a JSON object, when no response is given, when `--as-of` is not a time in UTC or when a framework tag would select monitoring tests or evidence with no controls to select them by.

| Flag | Operation | Query Parameters The Adapter Needs |
|---|---|---|
| `--controls` | `GET /workspaces/{workspaceId}/controls` | `expand[]` with `flags`, `frameworkTags`, `requirements`, `testIds` and `evidenceIds` |
| `--frameworks` | `GET /workspaces/{workspaceId}/frameworks` | None |
| `--monitoring-tests` | `GET /workspaces/{workspaceId}/monitoring-tests` | `expand[]` with `controls` |
| `--evidence` | `GET /workspaces/{workspaceId}/evidence` | `expand[]` with `controls` |

## Selection

`--framework-tag` selects the frameworks whose `tag` matches and the controls whose `frameworkTags` or `requirements[].frameworkTag` match. It then selects the monitoring tests and evidence items that name a selected control by `code`. With no tag every record counts. The framework tag enumeration of the API reference carries these tags for AI frameworks.

| Tag | Framework |
|---|---|
| `ISO420012023` | ISO/IEC 42001:2023, the AI management system standard of the International Organization for Standardization (ISO) and the International Electrotechnical Commission (IEC) |
| `NISTAI` | An AI framework of the National Institute of Standards and Technology (NIST), going by the tag name |
| `AIUC_1`, `AIUC_1_26Q3`, `AIUC_1_26Q4` | AIUC-1, the AI agent standard of the Artificial Intelligence Underwriting Company (AIUC), with two tags whose names suggest 2026 quarterly releases |

## Records Read

| Record | Fields Read | Status |
|---|---|---|
| Control | `id`, `code`, `archivedAt`, `frameworkTags`, `requirements[].frameworkTag`, `flags.isReady`, `flags.hasOwner`, `flags.hasEvidence`, `flags.isMonitored`, `testIds.failing`, `evidenceIds.invalidExternalEvidenceIds`, `evidenceIds.invalidReportIds` | Built |
| Framework | `id`, `tag`, `isReady`, `isEnabled`, `numInScopeRequirements`, `numReadyInScopeRequirements` | Built |
| Monitoring test | `id`, `checkResultStatus`, `checkStatus`, `draft`, `lastPassedAt`, `controls[].code` | Built |
| Evidence item | `id`, `status`, `renewalScheduleType`, `renewalDate`, `controls.data[].code` | Built |

Built means the adapter reads the formats as the API reference documents them and passes its checks on the reference's own samples and on records edited from them. No response from a running Drata workspace was available, so no format is Proven yet.

## Evidence Written

| Field | Type | Meaning | Written When |
|---|---|---|---|
| `drata_record_problems` | number | Problems in the records, from a missing or malformed field to a record that cannot be selected, each named in `_source.problems` | Always |
| `drata_controls_selected` | number | Selected controls that are not archived | Controls are given and readable |
| `drata_controls_archived` | number | Selected controls with an `archivedAt` time | Same |
| `drata_controls_ready_ratio` | number | Selected controls with `flags.isReady` true, divided by all selected controls | At least one control is selected and each has a readable `isReady` |
| `drata_controls_not_ready` | number | Selected controls with `flags.isReady` false | Same |
| `drata_controls_without_owner` | number | Selected controls with `flags.hasOwner` false | Each selected control has a readable flag |
| `drata_controls_without_evidence` | number | Selected controls with `flags.hasEvidence` false | Same |
| `drata_controls_unmonitored` | number | Selected controls with `flags.isMonitored` false | Same |
| `drata_controls_with_failing_tests` | number | Selected controls with an entry in `testIds.failing` | Each selected control has a readable `testIds` |
| `drata_controls_with_invalid_evidence` | number | Selected controls with an entry in either invalid evidence list | Each selected control has a readable `evidenceIds` |
| `drata_frameworks_selected` | number | Selected frameworks | Frameworks are given and readable |
| `drata_framework_tags_missing` | number | Tags given with `--framework-tag` that no framework carries | Same |
| `drata_frameworks_disabled` | number | Selected frameworks with `isEnabled` false | Each selected framework has a readable `isEnabled` |
| `drata_frameworks_not_ready` | number | Selected frameworks with `isReady` false | Each selected framework has a readable `isReady` |
| `drata_framework_requirements_ready_ratio` | number | `numReadyInScopeRequirements` summed over the selected frameworks, divided by `numInScopeRequirements` summed the same way | Both counts are readable and the sum in scope is above 0 |
| `drata_tests_selected` | number | Selected monitoring tests that are not drafts | Tests are given and readable, and the controls are readable when a tag is given |
| `drata_tests_enabled` | number | Selected tests whose `checkStatus` is `ENABLED` | Each selected test has a documented `checkStatus` |
| `drata_tests_failed` | number | Selected tests whose `checkResultStatus` is `FAILED` | Each selected test has a documented `checkResultStatus` |
| `drata_tests_errored` | number | Selected tests whose `checkResultStatus` is `ERROR` | Same |
| `drata_tests_passed_ratio` | number | Enabled tests whose `checkResultStatus` is `PASSED`, divided by all enabled tests | At least one test is enabled |
| `drata_test_pass_age_days_max` | number | Days from the oldest `lastPassedAt` among the passed enabled tests to `--as-of` | At least one enabled test passed and each has a readable `lastPassedAt` |
| `drata_evidence_selected` | number | Selected evidence items | Evidence is given and readable, and the controls are readable when a tag is given |
| `drata_evidence_not_ready` | number | Selected items whose `status` is `NEEDS_ARTIFACT`, `EXPIRED`, `TEST_ERROR`, `TEST_FAILED`, `TEST_UNUSED`, `TEST_DISABLED` or `TEST_DELETED` | Each selected item has a documented `status` |
| `drata_evidence_expired` | number | Selected items whose `status` is `EXPIRED` or whose `renewalDate` is at or before `--as-of` | Each item has a documented `status` and schedule, and each item with a schedule has a readable `renewalDate` |
| `drata_evidence_days_to_renewal_min` | number | Days from `--as-of` to the earliest `renewalDate`, negative once it passes | Same, with at least one item on a renewal schedule |

A field is left out only when the records carry nothing to compute it from, and a TRP profile that declares it then reports the assessment incomplete. `_source` identifies the adapter and the API reference it follows, the framework tags, the records read, the selected control codes and each problem by field name. The evidence never copies an owner's name or email address or any other record value outside the fields above.

## Documentation Gaps

- The API reference gives response samples and no response schema, so the adapter takes types from the samples. It takes the allowed values of each status field from the filter parameters of the list operations, and those of `renewalScheduleType` from the request body the evidence operations document.
- The Get Control sample writes `flags.isReady` and `flags.hasTicket` as the string `"true"` and the other flags as JSON booleans. The adapter reads a flag from a boolean or from the strings `"true"` and `"false"`.
- The control sample has `flags.hasOwner` false while `owners` lists an owner, and it carries an `archivedAt` time. The adapter reads the flag and treats any `archivedAt` time as archived, so the sample control alone is never selected.
- The monitoring test sample has a `checkResultStatus` of `PASSED` and a `failedSince` time. The adapter reads neither `failedSince` nor `monitorInstances`.
- The reference does not say whether `lastPassedAt` is the latest passing run or the latest change to a pass. The adapter reads it as the latest pass, so a test that passes on every run with an old `lastPassedAt` reads as stale.
- A control's `id` is a string in the Controls sample and a number inside monitoring tests and evidence items, and the reference does not say which identifier `testIds` lists. The adapter links records by control `code` and counts `testIds.failing` entries without resolving them.
- The reference does not define a framework's `isReady` or say whether evidence `renewalDate` is a date or a time. The Evidence sample gives a bare date, which the adapter reads as the start of that day in UTC.
- The responses carry no signature, so the adapter cannot confirm they came from the operator's workspace. A relying party that needs that assurance fetches them itself with a read-only API key.

## Starter Profile

`profiles/drata-governed-agent.trp.json` is an enforcing profile. It blocks startup when no control is selected, when a named framework is missing from the workspace or when evidence has expired. It sends the agent to review on a disabled framework or on record problems. Scored signals cover the share of controls ready, the framework mapping status, the share of tests passing, the age of the oldest pass and the days until evidence renews.

## Fixtures

| File | Kind | Source |
|---|---|---|
| `fixtures/controls-list.json` | Documentation sample | 200 response sample of List Controls, whose record equals the Get Control sample |
| `fixtures/frameworks-list.json` | Documentation sample | 200 response sample of List Frameworks |
| `fixtures/monitoring-tests-list.json` | Documentation sample | 200 response sample of List Monitoring Tests, whose record equals the Get Monitoring Test sample |
| `fixtures/evidence-list.json` | Documentation sample | 200 response sample of List Evidence Items |
| `fixtures/sources.json` | Provenance | Where each fixture came from and how it was copied, with every page read or left unread |

The web fetch tool that read the reference reports page content in its own words and does not copy a JSON sample verbatim, and the network proxy of the build environment refused a direct download from developers.drata.com. Each fixture rebuilds its sample leaf by leaf from the values the tool reported, and a second fetch confirmed the values `fixtures/sources.json` lists for it. Eight leaves are left out, each a string the tool reported only by its opening words or an email address the page hides behind a script, and `fixtures/sources.json` names each one. The whitespace and key order of the originals are not confirmed.

## Checks

```bash
pip install jsonschema cryptography && python tests/drata_check.py
```

The check validates the starter TRP profile against the TRP schema and the fixtures against their recorded digests and leaf counts. It runs the adapter on 40 cases, among them the documentation samples together and under two framework tags, a current workspace, stale data such as evidence on its renewal date or a test that last passed 10 days ago, and malformed or missing fields across all four record kinds. For each case both evaluators must write the same output and the receipt must verify in the Python and Node.js verifiers. The check also confirms that no case copies an owner's name into the evidence and that a receipt stops verifying once its evidence is edited. The run makes 501 checks.
