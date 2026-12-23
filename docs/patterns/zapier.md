<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Zapier Pattern

## Purpose

A Zapier workflow gets a Trust Requirements Profile (TRP) standing before it takes an action such as a refund, and the Verifiable Trust Receipt (VTR) goes back into Zapier so people see the standing where they already work.

## Placement

```text
 Zap trigger --> Webhooks by Zapier: POST --> operator service around tools/evaluate.py
                                                       | standing + receipt in the response
 operator service --> Webhooks by Zapier: Catch Hook --> second Zap (notify, ticket)
```

TRP sits behind a small service that the operator writes, since the repository has no network service. Zapier keeps the workflow and the people who read the result.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Amount field of the triggering record | `zap_action_amount` | Proposed field, the operator names the Zap field |
| Approval field of the triggering record | `zap_approval_recorded` | Proposed field |
| Request time and Zap name | `_source` | Names the workflow for the reader |

Zapier step data differs by app, so the mapping from a step to an evidence field belongs to the operator.

## Worked Example

The profile warns when the amount passes 500 and sends a missing approval to review. The evidence is what the service builds from one Zap run.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "zapier",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A Zapier workflow that acts for a team."},
  "scored_signals": [
    {"signal": "zap_action_amount", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 500, "critical_threshold": 2000, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "approval_missing", "field": "zap_approval_recorded", "condition": "is_false", "action": "require_review"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "zap_action_amount": 120,
  "zap_approval_recorded": true
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:workflow:zapier-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the run. The service would return the standing and the receipt in its response.

## Target Side

Webhooks by Zapier lists the triggers Catch Raw Hook, Catch Hook and Retrieve Poll, and the actions Custom Request and the methods `GET`, `POST` and `PUT`. Catch Hook triggers when a request reaches a Zapier web address, and Catch Raw Hook passes the unparsed body, up to 2 megabytes, with the headers. The `POST` and `PUT` actions send data as a form or as JavaScript Object Notation (JSON). Source `https://help.zapier.com/hc/en-us/articles/8496083355661`, read on 2026-12-12. The article does not say how Catch Hook parses a body, so a Zap that receives a receipt should use Catch Raw Hook and parse the JSON itself.

### Custom App Action

A custom app gives the Zap a named action with typed input fields, which the Webhooks route lacks. The `zapier-platform-core` 19.4.0 type declarations (`types/schemas.generated.d.ts`) define a `Create` with `key`, `noun`, `display` and `operation`. `BasicCreateOperation` takes `perform` (a `Request` or a function), `inputFields`, `outputFields` and `sample`. The schema page `https://github.com/zapier/zapier-platform/blob/main/packages/schema/docs/build/schema.md` was read on 2026-12-13 and requires `sample` in a create operation with exceptions, and exactly one of `perform` or `performBuffer`.

```javascript
const evaluateStanding = {
  key: 'evaluate_standing',
  noun: 'Standing',
  display: { label: 'Evaluate Standing', description: 'Sends evidence to the evaluator service.' },
  operation: {
    inputFields: [{ key: 'zap_action_amount', type: 'number', required: true }],
    perform: async (z, bundle) => {
      const res = await z.request({ url: 'https://evaluator.example.com/evaluate', method: 'POST', body: bundle.inputData });
      return res.data;
    },
    sample: { standing: 'trusted', response: 'full' },
  },
};
module.exports = { version: '1.0.0', platformVersion: require('zapier-platform-core').version, creates: { [evaluateStanding.key]: evaluateStanding } };
```

The action ran under `createAppTester(App)` from `zapier-platform-core` 19.4.0, called as `tester(App.creates.evaluate_standing.operation.perform, { inputData })`. The request went to a local Python service that called the reference evaluator with the profile above. Passing evidence returned `trusted` with response `full` and failing evidence returned `untrusted` with response `suspended`. The test ran with the fields of the promptfoo profile and the snippet shows a field of this pattern, so the shown field names were not themselves run.

The Filter step (`https://help.zapier.com/hc/en-us/articles/8496276332557`, read on 2026-12-13) stops the Zap unless a condition on earlier step data passes, so a Zap can stop on a `response` value of `suspended`.

### Unverified

Publishing or privately sharing the app, the authentication scheme the service needs and the Zapier runtime limits on `perform` were not read, and the app was not uploaded to Zapier. The `Custom Request` action and Code by Zapier were not examined. Whether a Webhooks `POST` step exposes the response body to later steps was not checked.

## Status

Status: Pattern

Moving to Built takes `adapters/zapier/zapier_trp.py` as a small service with one route that accepts the JSON from a `POST` action, writes evidence, runs the evaluator and returns the standing and the receipt, and `tests/zapier_check.py` that calls the route with recorded bodies. A recorded Zap run and its sources record are needed first, and the service needs its own authentication. No Zap was built for this pattern.
