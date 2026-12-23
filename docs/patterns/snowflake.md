<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Snowflake Pattern

## Purpose

The access history that Snowflake records for a pipeline becomes a Trust Requirements Profile (TRP) evidence pack, with a Verifiable Trust Receipt (VTR) that states whether the pipeline read only the objects its profile approves.

## Placement

```text
 Snowflake --> SNOWFLAKE.ACCOUNT_USAGE.ACCESS_HISTORY --> SQL query
                                                             |
                           adapter --> evidence.json --> tools/evaluate.py --> receipt.jws
```

TRP sits outside the platform and reads the documented view. The view has a latency of up to 180 minutes, so the profile bounds the age of the newest row.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Objects in `base_objects_accessed` outside the approved list | `snowflake_unapproved_objects_read` | Proposed field, the element layout of the column was not read |
| Age of the newest `query_start_time` | `snowflake_newest_query_age_hours` | Proposed field |
| Row count for the window | `snowflake_queries_in_window` | Proposed field |
| `user_name`, `invoker_identity` | `_source` | Names who ran the queries, kept for the reader |

The view also has `direct_objects_accessed`, `objects_modified`, `policies_referenced`, `query_id`, `parent_query_id`, `root_query_id`, `event_source`, `additional_properties` and `agents_info`, which this pattern does not read.

## Worked Example

The profile accepts no unapproved object and sends an empty window to review. The evidence is what an adapter computes from one query.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "snowflake",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A model or pipeline that reads data held in Snowflake."},
  "scored_signals": [
    {"signal": "snowflake_unapproved_objects_read", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 3, "on_missing": "incomplete"},
    {"signal": "snowflake_newest_query_age_hours", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 6, "critical_threshold": 24, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "no_access_history", "field": "snowflake_queries_in_window", "condition": "less_than", "value": 1, "action": "require_review"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "snowflake_unapproved_objects_read": 0,
  "snowflake_newest_query_age_hours": 4.0,
  "snowflake_queries_in_window": 118
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:model:snowflake-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the pipeline.

## Target Side

Snowflake pushes nothing to an outside service for this view, so the adapter pulls it with a query. The `ACCESS_HISTORY` page lists the columns `query_id`, `query_start_time`, `user_name`, `direct_objects_accessed`, `base_objects_accessed`, `objects_modified`, `object_modified_by_ddl`, `policies_referenced`, `parent_query_id`, `root_query_id`, `event_source`, `additional_properties`, `invoker_identity` and `agents_info`. It states a latency of up to 180 minutes, retention of one year and a requirement of Enterprise Edition or higher. Each `base_objects_accessed` element has `objectDomain`, `objectName` and `objectId`, with accessed columns in a nested `columns` array of `columnId` and `columnName`. Source `https://docs.snowflake.com/en/sql-reference/account-usage/access_history`, read on 2026-12-12.

```sql
SELECT query_id, query_start_time, user_name, base_objects_accessed
FROM SNOWFLAKE.ACCOUNT_USAGE.ACCESS_HISTORY
WHERE query_start_time >= DATEADD(day, -1, CURRENT_TIMESTAMP())
```

### Documented Read Route

The Python connector page (`https://docs.snowflake.com/en/developer-guide/python-connector/python-connector-example`, read on 2026-12-13) shows `snowflake.connector.connect(...)` with `account`, `user`, `password`, `warehouse`, `database` and `schema` among its arguments, then `conn.cursor()`, `cur.execute(...)`, and `fetchone`, `fetchmany` and `fetchall`. `DictCursor` is imported from `snowflake.connector` and read by column name. The installed `snowflake-connector-python` 5.4.0 exposes `connect`, `DictCursor` and a cursor class with `execute`, `fetchone`, `fetchmany` and `fetchall`. No connection was opened.

### Access And Events

The database roles page (`https://docs.snowflake.com/en/sql-reference/snowflake-db-roles`, read on 2026-12-13) maps `ACCESS_HISTORY` to the `GOVERNANCE_VIEWER` database role of the `SNOWFLAKE` database. It says only `OWNERSHIP` can grant `SNOWFLAKE` database roles, and its one grant example uses `GRANT DATABASE ROLE OBJECT_VIEWER TO ROLE CAN_VIEWMD;`. The same form with `GOVERNANCE_VIEWER` is an inference and the page does not show it.

An alert (`https://docs.snowflake.com/en/user-guide/alerts`) runs `CREATE ALERT` with a `SCHEDULE` and an `IF( EXISTS( SELECT ... ))` condition, and its action can call `SYSTEM$SEND_SNOWFLAKE_NOTIFICATION` or `SYSTEM$SEND_EMAIL`. The page says an alert on new data cannot use joins, and the page was not checked for whether the condition may select from `ACCESS_HISTORY`. A webhook notification integration (`https://docs.snowflake.com/en/sql-reference/sql/create-notification-integration-webhooks`) takes `WEBHOOK_URL`, `WEBHOOK_SECRET`, `WEBHOOK_BODY_TEMPLATE` and `WEBHOOK_HEADERS`, and allows only Slack, Microsoft Teams, PagerDuty, Jira automation and ServiceNow addresses. A custom TRP service therefore cannot receive that webhook, and polling is the confirmed route.

### Unverified

The alert condition against `ACCESS_HISTORY`, the `GRANT` form for `GOVERNANCE_VIEWER` and the connector `connect` argument list in 5.4.0 were not checked. No account was reachable, so no query ran.

## Status

Status: Pattern

Moving to Built takes `adapters/snowflake/snowflake_trp.py` that reads the query result as a JavaScript Object Notation (JSON) file and writes the evidence, a profile, a fixture of rows copied from a real account with a source record, and `tests/snowflake_check.py` modeled on `tests/drata_check.py`. The element layout of `base_objects_accessed` must be read from a real row first. No account was queried for this pattern.
