<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# OneTrust Pattern

## Purpose

An artificial intelligence (AI) system that deploys must appear exactly once in the OneTrust inventory, and the Trust Requirements Profile (TRP) standing it earns goes back to OneTrust as a task for the owner, with the Verifiable Trust Receipt (VTR) digest attached.

## Placement

```text
 POST /api/ai-governance/v1/entities/search --> adapter --> evidence.json --> tools/evaluate.py
 standing needs review --> POST /api/ai-governance/v1/tasks (owner works the task)
```

TRP reads the inventory and writes tasks through the OneTrust AI governance application programming interface (API). OneTrust keeps the inventory and the workflow.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Number of entities the search returns for the system name | `onetrust_matching_entities` | Proposed field, so a duplicate entry shows up |
| At least one entity returned | `onetrust_entity_registered` | Proposed field |
| `entityId` of the match | `_source` | Lets a reader open the entry |

The attributes of an entity come from schemas the tenant defines (`GET /api/ai-governance/v1/aig-schemas`), so attribute level evidence needs a tenant specific mapping that this pattern does not give.

## Worked Example

The profile blocks startup for a system missing from the inventory and warns at two matching entries. The evidence is what an adapter computes from one search.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "onetrust",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "An AI system registered in the OneTrust AI governance inventory."},
  "scored_signals": [
    {"signal": "onetrust_matching_entities", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 2, "critical_threshold": 3, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "not_registered", "field": "onetrust_entity_registered", "condition": "is_false", "action": "block_startup"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "onetrust_matching_entities": 1,
  "onetrust_entity_registered": true
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:system:onetrust-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the system.

## Target Side

The OneTrust OpenAPI document for AI governance (`https://developer.onetrust.com/onetrust/openapi/ai-governance.json`, downloaded and parsed in full on 2026-12-13) lists 20 paths under `/api/ai-governance/v1`. They include `POST /entities` to create an entity, `POST /entities/search` to get full details, `GET /entities/{entityId}`, `PATCH /entities/{entityId}`, `POST /tasks`, `GET /tasks/{taskId}`, `PUT /tasks/{taskId}`, `POST /links` and `POST /assignments/entities/{entityId}/types/{type}/stage` to change a workflow stage.

### Read Path

The only security scheme is `OAUTH2` with the client credentials flow and token address `https://{hostname}/api/access/v1/oauth/token`. The scopes are `AI_GOVERNANCE`, `AI_GOVERNANCE_READ` and `AI_GOVERNANCE_WRITE`, and the search operation accepts any of the three. The server address is `https://{hostname}`, and the document lists hosts such as `app.onetrust.com` and `app-eu.onetrust.com`.

`POST /entities/search` takes the query parameters `page`, `size`, `sort` and `entityTypeName`, and a JSON body of `EntityListRequest` with the optional members `context`, `queryRequest` and `requestedFields`. `queryRequest` is an `EntityQueryRequest` whose `criteria` has `filters` and `fullText` (at most 500 characters). Each filter has `field`, `operator` and `value`, and the operators are `EQUAL_TO`, `NOT_EQUAL_TO`, `GREATER_THAN`, `GREATER_THAN_EQUAL_TO`, `LESS_THAN`, `LESS_THAN_EQUAL_TO` and `BETWEEN`. `requestedFields` has `mode` (`select_all`, `ignore_all` or `specific`) and `fields`. The 200 response is a `Page` with `totalElements`, `totalPages`, `size`, `number` and `content`, so `totalElements` supplies `onetrust_matching_entities`.

Schema reads are `GET /aig-schemas` (a list of schemas), `GET /schemas-attributes/names/{schemaName}` (the attributes of one schema), `GET /entities/{entityId}` (with `entityTypeId` or `entityTypeName` as query parameters) and `POST /entity-types/search` (paged). No request was sent, and valid `field` names for filters come from the tenant schemas that these reads return.

## Status

Status: Pattern

Moving to Built takes `adapters/onetrust/onetrust_trp.py` that reads a saved search response and writes the evidence, a profile, a fixture copied from a real tenant with a source record, and `tests/onetrust_check.py` modeled on `tests/drata_check.py`. A tenant must supply the filter field names first. No OneTrust tenant was used for this pattern.
