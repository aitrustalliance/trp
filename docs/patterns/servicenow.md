<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# ServiceNow Pattern

## Purpose

A deployment waits for an approved ServiceNow record, and the Trust Requirements Profile (TRP) standing it earns is written back to that record with the digest of the Verifiable Trust Receipt (VTR), so the change history shows the evidence behind the approval.

## Placement

```text
 GET /now/table/{tableName} --> adapter --> evidence.json --> tools/evaluate.py --> receipt.jws
 PATCH /now/table/{tableName}/{sys_id} <-- standing and receipt digest written to the record
```

TRP reads and writes through the ServiceNow Table application programming interface (API). ServiceNow keeps the approval flow and TRP supplies the evidence check.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Approval state field of the record | `servicenow_change_approved` | Proposed field, the field name depends on the table |
| Age of the record from its creation field | `servicenow_change_age_days` | Proposed field |
| `sys_id` | `_source` | Lets a reader open the record |

The Table API page does not list table or field names, so the operator chooses the table and maps its fields.

## Worked Example

The profile blocks startup unless the record is approved and warns on a record older than 30 days. The evidence is what an adapter computes from one record.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "servicenow",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A change to an AI system that a ServiceNow record governs."},
  "scored_signals": [
    {"signal": "servicenow_change_age_days", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 30, "critical_threshold": 90, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "change_not_approved", "field": "servicenow_change_approved", "condition": "is_false", "action": "block_startup"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "servicenow_change_age_days": 4,
  "servicenow_change_approved": true
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:system:servicenow-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the change.

## Target Side

The Table API page (`https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html`, read on 2026-12-13) documents `POST /now/table/{tableName}` to create a record, `GET /now/table/{tableName}` to retrieve records, and `PATCH` or `PUT /now/table/{tableName}/{sys_id}` to update one, with a versioned form `/api/now/{api_version}/table/{tableName}`.

### Read Request

`GET` takes these query parameters.

| Parameter | Documented Behavior |
| :-- | :-- |
| `sysparm_query` | Encoded query with `=`, `!=`, `LIKE`, `STARTSWITH`, `ENDSWITH`, `^` for and, `^OR`, `ORDERBY` and `ORDERBYDESC`, and names, operators and values are case sensitive |
| `sysparm_fields` | Comma separated fields to return, invalid names are ignored and the default is all fields |
| `sysparm_limit` | Maximum records, default 10000 |
| `sysparm_offset` | Starting index, default 0 |
| `sysparm_display_value` | `true`, `false` or `all`, default `false` |
| `sysparm_exclude_reference_link` | Omits links for reference fields when true |

The page also lists `sysparm_no_count`, `sysparm_query_category`, `sysparm_query_no_domain`, `sysparm_suppress_pagination_header` and `sysparm_view`. The documented example `GET https://instance.servicenow.com/api/now/table/problem?sysparm_limit=1` returns a top level `result` array of records, and a request for one record returns `result` as one object.

### Write Request

`PATCH /now/table/{tableName}/{sys_id}` takes a JSON body of name and value pairs for the fields to update, and the page says fields with the prefix `sys_` are typically not updatable. Its query parameters are `sysparm_display_value`, `sysparm_fields`, `sysparm_input_display_value`, `sysparm_query_no_domain` and `sysparm_view`. The response is a `result` object with the updated record, and the header `X-no-response-body` set to true suppresses the body. The documented status codes are 200, 400 and 404. The default `Accept` and `Content-Type` are `application/json`.

### Authentication And Roles

The cURL examples use basic authentication with `--user`, and the page says the calling user needs sufficient roles on the table. It names the role `query_no_domain_table_api` for the domain parameter.

### Unverified

The field that carries an approval state is the operator's mapping and was not confirmed. The Change Management API and the ServiceNow inventory interface for artificial intelligence (AI) assets were not read. A fetch of the Change Management API page needed an approval that no one gave, so the attempt stopped. No instance was reachable, so no request ran.

## Status

Status: Pattern

Moving to Built takes `adapters/servicenow/servicenow_trp.py` that reads a saved record response and writes the evidence, a profile, a fixture copied from a real instance with a source record, and `tests/servicenow_check.py` modeled on `tests/drata_check.py`. The table, its approval field and the authentication choice for the instance must be settled first. No ServiceNow instance was used for this pattern.
