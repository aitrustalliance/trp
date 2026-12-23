<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Portkey

## Purpose

This pattern lets an adopter run its Trust Requirements Profile (TRP) as a Portkey guardrail check, so every gated request leaves a Verifiable Trust Receipt (VTR) that the adopter can show a customer or an auditor. The adopter keeps the evaluation and the signing key on its own servers.

## Placement

TRP sits behind the gateway as a webhook guardrail check. Portkey calls the adopter's endpoint before the request goes on, and the endpoint evaluates and signs.

```text
client --> Portkey gateway --> model provider
               |
   before_request_hooks (default.webhook)
               v
   adopter endpoint --> TRP evaluation --> receipt
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `checks[].parameters.webhookURL` | Address of the adopter endpoint | Configuration, not evidence |
| `forwardHeaders` entry `traceparent` | `--trace-id` and `--parent-span-id` of `trp_otel.py` | Ties the receipt span to the request trace |
| `deny` set to `true` or `false` | Hard rule `action` | `halt` for deny and `require_review` otherwise, chosen by the adopter |
| `on_fail` feedback `value` and `weight` | Not mapped | Feedback stays in Portkey |
| Webhook body fields `request.json`, `request.text`, `provider`, `requestType` and `metadata` | Evidence digest input | The adopter hashes these and derives evidence fields from them |
| Reply field `verdict` | Standing returned to Portkey | `true` when the standing meets the profile, otherwise `false` |

## Worked Example

The profile halts on personal data in a request and watches the block rate and the webhook timeout rate.

```json
{
  "trp_id": "portkey-request-guard", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Requests that pass a Portkey guardrail check before reaching a model."},
  "scored_signals": [
    {"signal": "blocked_request_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "unit": "ratio"},
    {"signal": "webhook_timeout_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.01, "critical_threshold": 0.05, "unit": "ratio"}
  ],
  "hard_rules": [
    {"rule": "pii_in_request", "field": "pii_in_request", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "blocked_request_rate": 0.003,
  "webhook_timeout_rate": 0.0,
  "pii_in_request": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:portkey:workspace-3 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
python3 adapters/otel/trp_otel.py receipts receipt.jws --trace-id 4bf92f3577b34da6a3ce929d0e0e4736 --parent-span-id 00f067aa0ba902b7
```

## Target Side

Verified sources.

- Raw guardrail configuration. https://portkey.ai/docs/product/guardrails/creating-raw-guardrails-in-json shows a `before_request_hooks` entry with `type` set to `guardrail` and an `id`, then a `checks` list where each check has an `id` such as `default.regexMatch` or `default.webhook` plus `parameters`. The entry also takes `deny`, `async`, `sequential`, `on_success` and `on_fail`.
- Webhook request body. https://portkey.ai/docs/product/guardrails/bring-your-own-guardrails says the gateway sends a POST with `Content-Type: application/json`. The body has `request` (`json`, `text`, `isStreamingRequest`, `isTransformed`), `response` (`json`, `text`, `statusCode`, `isTransformed`, empty for a before request hook), `provider`, `requestType` (`chatComplete`, `complete` or `embed`), `metadata` and `eventType` (`beforeRequestHook` or `afterRequestHook`).
- Webhook response body. The required field is `verdict`, a boolean that is `true` when no violation was found. The optional `transformedData` object can carry `request` or `response` and replaces the whole body when present. The default timeout is 3000 milliseconds, and a timeout results in `verdict: true`.
- Webhook parameters. `webhookURL`, `headers`, `timeout`, `failOnError`, `forwardHeaders` and `executeOnProxy`.
- Source check. The open source gateway file https://github.com/Portkey-AI/gateway/blob/main/plugins/default/webhook.ts posts the plugin context with `eventType` added and the request headers removed, reads `verdict` and `transformedData.request.json` or `transformedData.response.json` from the reply, and defaults the timeout to 3000 milliseconds. The file agrees with the documentation page on these points. The file was read only to line 120.

Not verified here are the behavior of `failOnError` on a live gateway and the precise `metadata` content.

## Status

Status: Pattern

Moving this pattern to Built takes a recorded webhook request from a running gateway, and an endpoint under `adapters/portkey/` with a check that posts a recorded request and compares the receipt digest.
