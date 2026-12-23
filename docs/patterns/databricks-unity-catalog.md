<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Databricks Unity Catalog Pattern

## Purpose

The lineage that Databricks Unity Catalog records for a training table becomes a Trust Requirements Profile (TRP) evidence pack, with a Verifiable Trust Receipt (VTR) that states which source tables fed the table and how recent the record is.

## Placement

```text
 Unity Catalog --> system.access.table_lineage --> SQL query
                                                      |
                                    adapter --> evidence.json --> tools/evaluate.py --> receipt.jws
```

TRP sits outside the platform and queries the documented system tables. The profile lists which source tables are acceptable.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Distinct `source_table_full_name` not on the approved list, for one `target_table_full_name` | `uc_unapproved_source_tables` | Proposed field, the approved list lives in the adapter configuration |
| Age of the newest `event_time` | `uc_lineage_newest_age_hours` | Proposed field |
| Row count of the query | `uc_lineage_rows` | Proposed field, so an empty record never reads as a pass |
| `created_by`, `entity_type`, `entity_id` | `_source` | Names who or what produced the lineage, kept for the reader |

The lineage table also has `source_path`, `target_path`, `statement_id` and `direct_access`, which this pattern does not read. `system.access.audit` has `event_time`, `service_name`, `action_name`, `user_identity`, `request_params` and `response`, and a second adapter field set could count audit events the same way.

## Worked Example

The profile accepts no unapproved source and sends an empty lineage record to review. The evidence is what an adapter computes from one query.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "databricks-unity-catalog",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A model or pipeline whose data lineage Databricks Unity Catalog records."},
  "scored_signals": [
    {"signal": "uc_unapproved_source_tables", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 3, "on_missing": "incomplete"},
    {"signal": "uc_lineage_newest_age_hours", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 24, "critical_threshold": 72, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "no_lineage_rows", "field": "uc_lineage_rows", "condition": "less_than", "value": 1, "action": "require_review"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "uc_unapproved_source_tables": 0,
  "uc_lineage_newest_age_hours": 3.5,
  "uc_lineage_rows": 42
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:model:unity-catalog-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the table.

## Target Side

Unity Catalog exposes no callback to an outside service in the documents read, so the adapter pulls the lineage table with a query. The lineage page lists 26 columns for `system.access.table_lineage`, including `source_table_full_name`, `target_table_full_name`, `created_by`, `event_time` (timestamp), `entity_type`, `entity_run_id`, `statement_id` and `direct_access` (boolean). The audit table is `system.access.audit`. Sources `https://docs.databricks.com/aws/en/admin/system-tables/lineage` and `https://docs.databricks.com/aws/en/admin/system-tables/audit-logs`, read on 2026-12-12 and 2026-12-11.

```sql
SELECT COUNT(*) AS lineage_rows, MAX(event_time) AS newest, COLLECT_SET(source_table_full_name) AS sources
FROM system.access.table_lineage
WHERE target_table_full_name = 'main.models.training_set'
```

### Two Documented Read Routes

The Statement Execution application programming interface (API) is `POST /api/2.0/sql/statements`. The request needs `statement` and `warehouse_id`, and takes optional `catalog`, `schema`, `row_limit`, `wait_timeout` (`0s`, or 5 to 50 seconds, default `10s`), `format` (`JSON_ARRAY` by default), `disposition` and `parameters` (named markers only). The response has `statement_id`, `status.state` (`PENDING`, `RUNNING`, `SUCCEEDED`, `FAILED`, `CANCELED`, `CLOSED`), `manifest.schema` and `result.data_array`. A failed statement returns HTTP 200 with state `FAILED`, so the adapter checks `status.state`. Source `https://docs.databricks.com/api/workspace/statementexecution/executestatement`, read on 2026-12-13. The page did not name the authorization header.

The Python connector `databricks-sql-connector` 4.11.0 exposes `databricks.sql.connect(server_hostname, http_path, access_token=None, **kwargs)`, a `Connection` with `cursor` and `close`, and a `Cursor` with `execute`, `fetchall` and `fetchmany`. These names came from the installed package, and no connection was opened.

### Access And Events

The system tables page (`https://docs.databricks.com/aws/en/admin/system-tables/`, read on 2026-12-13) says an account admin who is also a metastore admin has access by default. Other users need `USE CATALOG` on `system` plus `USE SCHEMA` and `SELECT` on the system schemas, and the tables are read only. It gives a streaming read of a system table as `spark.readStream.option("skipChangeCommits", "true").table("system.billing.usage")` on Databricks Runtime 16.4 or later. That example uses a billing table, and the same read of `system.access.table_lineage` was not confirmed. The page names no push event for lineage rows, so polling is the only confirmed route.

### Unverified

Which compute type may query system tables is not stated on the pages read. The authorization header of the Statement Execution API, the system schema enablement call and the lag between a lineage event and its row were not found. No workspace was reachable, so no query ran.

## Status

Status: Pattern

Moving to Built takes `adapters/unity_catalog/unity_catalog_trp.py` that reads the query result as a JavaScript Object Notation (JSON) file and writes the evidence, a profile, a fixture of rows copied from a real workspace with a source record, and `tests/unity_catalog_check.py` modeled on `tests/drata_check.py`. The drata adapter in this repository also starts from recorded responses and states which formats are Proven. No workspace was queried for this pattern.
