<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Vanta Pattern

## Purpose

The test results that Vanta keeps for an organization become a Trust Requirements Profile (TRP) evidence pack, with a Verifiable Trust Receipt (VTR) that states how many tests need attention on the day a customer asks.

## Placement

```text
 Vanta API  GET /v1/tests --> adapter --> evidence.json --> tools/evaluate.py --> receipt.jws
 Vanta API  PUT /v1/resources/<type>  <-- private integration pushes the standing
```

TRP reads Vanta through the application programming interface (API). The same adapter shape as `adapters/drata` applies, since both read documented compliance records and write evidence.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Count of tests with `status` equal to `NEEDS_ATTENTION` | `vanta_tests_needs_attention` | Proposed field |
| Oldest `lastTestRunDate` | `vanta_oldest_test_run_age_days` | Proposed field, days to the as-of time |
| Length of the test list | `vanta_tests_total` | Proposed field, so an empty read never passes |
| `remediationStatusInfo.status` equal to `OVERDUE` | `vanta_remediations_overdue` (proposed) | Not in the example profile |

A test has `status` values `OK`, `DEACTIVATED`, `NEEDS_ATTENTION`, `IN_PROGRESS`, `INVALID` and `NOT_APPLICABLE`. Test objects carry an owner name and email address, which an adapter must leave out of evidence, as `adapters/drata/drata_trp.py` does.

## Worked Example

The profile warns at one test needing attention and sends an empty read to review. The evidence is what an adapter computes from the test list.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "vanta",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "An organization whose compliance tests run in Vanta."},
  "scored_signals": [
    {"signal": "vanta_tests_needs_attention", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 5, "on_missing": "incomplete"},
    {"signal": "vanta_oldest_test_run_age_days", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 7, "critical_threshold": 30, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "no_tests_read", "field": "vanta_tests_total", "condition": "less_than", "value": 1, "action": "require_review"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "vanta_tests_needs_attention": 0,
  "vanta_oldest_test_run_age_days": 2.0,
  "vanta_tests_total": 86
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:organization:vanta-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the organization.

## Target Side

The extension point for pushing data is documented for private integrations only. The Vanta pages state that `GET /v1/tests` on `https://api.vanta.com` takes `pageSize` (1 to 100), `pageCursor` and filters including `statusFilter`, `frameworkFilter`, `controlFilter` and `integrationFilter`. The token comes from `POST /oauth/token` with the `client_credentials` grant, lasts one hour, and the token endpoint allows five requests a minute. An integration pushes the full current state of its resources with `PUT /v1/resources/<type>`, and the `CustomResource` kind is available to private integrations only. The page for integrations names no endpoint for evidence uploads. Sources `https://developer.vanta.com/api-reference/tests/list-tests.md`, `https://developer.vanta.com/docs/concepts/integrations` and `https://developer.vanta.com/reference`, read on 2026-12-13.

The schema of a custom resource and the filters' accepted values were not read. Credentials stay with the operator and never enter a profile or evidence file.

### Read Path

`GET https://api.vanta.com/v1/tests` (`https://developer.vanta.com/api-reference/tests/list-tests.md`, read on 2026-12-13) uses a bearer token. Query parameters are `pageSize` (default 10, 1 to 100), `pageCursor`, `statusFilter`, `frameworkFilter`, `integrationFilter`, `controlFilter`, `ownerFilter`, `categoryFilter` and `isInRollout`. The `statusFilter` values are `OK`, `DEACTIVATED`, `NEEDS_ATTENTION`, `IN_PROGRESS`, `INVALID` and `NOT_APPLICABLE`. Each item of `results.data` has `id`, `name`, `lastTestRunDate`, `latestFlipDate`, `description`, `failureDescription`, `remediationDescription`, `version`, `category`, `integrations`, `status`, `deactivatedStatusInfo`, `remediationStatusInfo` (`status`, `soonestRemediateByDate`, `itemCount`) and `owner` (`id`, `displayName`, `emailAddress`). `results.pageInfo` has `endCursor`, `hasNextPage`, `hasPreviousPage` and `startCursor`. The `remediationStatusInfo.status` values are `DISABLED`, `DUE_SOON`, `INVALID`, `IN_PROGRESS`, `NA`, `NEEDS_WORK`, `OVERDUE` and `PASS`.

The failing tests guide (`https://developer.vanta.com/docs/guides/query-test-results-and-filter-for-failing-resources.md`, read on 2026-12-13) pages with `pageCursor` until `hasNextPage` is false, and lists the failing resources of one test with `GET https://api.vanta.com/v1/tests/{testId}/entities`, which takes `entityStatus`, `pageSize` and `pageCursor`. Each entity has `id`, `entityStatus`, `displayName`, `responseType`, `deactivatedReason`, `lastUpdatedDate` and `createdDate`. The Vanta Gov host `https://api.vanta-gov.com` serves the same path.

No request was sent. The scope for the read call was not confirmed. Credentials stay with the operator and never enter a profile or evidence file.

## Status

Status: Pattern

Moving to Built takes `adapters/vanta/vanta_trp.py` that reads saved test list responses as `adapters/drata/drata_trp.py` reads Drata responses, a profile, a fixture copied from a real response with a source record, and `tests/vanta_check.py` modeled on `tests/drata_check.py`. Pushing the standing back needs a private integration and a custom resource schema. No Vanta account was used for this pattern.
