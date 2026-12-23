<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Kong AI Gateway

## Purpose

This pattern gives an adopter a Verifiable Trust Receipt (VTR) for the traffic that crosses Kong AI (artificial intelligence) Gateway, built from the gateway's own usage records. The adopter shows a buyer the Trust Requirements Profile (TRP) and the signed standing for each reporting window.

## Placement

TRP sits at the boundary as an evidence source that reads Kong log output after the fact, as an optional proxy placed in front of the Kong route, and as the external service that Kong's AI Custom Guardrail plugin calls on each request and response.

```text
client --> TRP proxy (optional) --> Kong AI Gateway --> model provider
                                          |
                                  log plugin output
                                          v
                       TRP evaluation --> receipt
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `ai.proxy.usage.input_tokens` in the log record | `prompt_tokens_per_request` | The adopter averages per request over the window |
| `ai.proxy.payload.request` and `ai.proxy.payload.response` when enabled | Evidence digest input | Kept by the adopter and never copied into a receipt |
| `config.route_type` | Receipt `sub` suffix | Names the route kind in the subject |
| `ai.proxy.meta.request_model` or `config.model.name` | `unapproved_model_used` | Boolean the adopter computes against an approved list |
| `config.llm_format` | Not mapped | Format setting stays in Kong |

## Worked Example

The profile caps prompt size and error rate for a route and halts on a model outside the approved list.

```json
{
  "trp_id": "kong-model-route", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Model traffic on one Kong route over one reporting window."},
  "scored_signals": [
    {"signal": "prompt_tokens_per_request", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 4000, "critical_threshold": 12000, "unit": "tokens"},
    {"signal": "error_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "unit": "ratio"}
  ],
  "hard_rules": [
    {"rule": "unapproved_model", "field": "unapproved_model_used", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "prompt_tokens_per_request": 820,
  "error_rate": 0.004,
  "unapproved_model_used": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:kong:route-chat > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

Verified in the Kong documentation (pages read, field names as the pages give them).

- AI Custom Guardrail plugin (requires Kong Gateway 3.14 or later, an AI Gateway Enterprise feature, and AI Proxy configured first). It sends request and response content to a third-party HTTP guardrail service that allows or blocks it. Named fields are `config.params`, `config.request` (URL, body, headers, query parameters, authentication), `config.response.block`, `config.response.block_message`, `config.functions`, `config.metrics` and `config.custom_metrics`. Lua expressions can use `$(source)` (`INPUT` or `OUTPUT`), `$(conf)`, `$(content)` and `$(resp)`. The page's example blocks on a reply field named `action` with `config.response.block` set to `$(resp.action)`. The page does not document the request or response body shape, which the adopter sets in `config.request`. See https://developer.konghq.com/plugins/ai-custom-guardrail/
- AI Gateway audit log reference. Usage sits under `ai.proxy.usage` (`input_tokens`, `output_tokens`, `total_tokens`, `cost`, `time_to_first_token`), model data under `ai.proxy.meta` (`request_model`, `response_model`, `provider_name`, `llm_latency`, `request_mode`), and optional bodies under `ai.proxy.payload.request` and `ai.proxy.payload.response`. Guardrail plugins add objects such as `ai.proxy.aws-guardrails`, `ai.proxy.custom-guardrail` and `ai.proxy.lakera-guard`, plus `guardrail_triggered` (`blocked_content`, `block_source`, `block_direction`). The page states that its tables and its examples differ in nesting, so a live log needs a check before an adapter relies on a path. See https://developer.konghq.com/ai-gateway/ai-audit-log-reference/
- HTTP Log plugin ships records to an endpoint with `config.http_endpoint`, `config.method`, `config.content_type` and `config.custom_fields_by_lua`. Its record has `service`, `route`, `request`, `response`, `latencies`, `consumer`, `started_at` and `upstream_status`. The page does not mention the `ai` section. See https://developer.konghq.com/plugins/http-log/
- AI Prompt Guard plugin matches `user` messages against allow and deny regular expressions and returns 400 on a block. It makes no outside call. See https://developer.konghq.com/plugins/ai-prompt-guard/
- AI Request Transformer plugin sends the request body to a configured model with a `prompt` as the system message. It uses `config.llm` and calls a model, not a rule service. See https://developer.konghq.com/plugins/ai-request-transformer/
- Custom plugins use Plugin Development Kits in Lua, Go, Python and JavaScript, with phases including `access`, `header_filter`, `body_filter` and `log`. See https://developer.konghq.com/gateway/entities/plugin/

Not verified here are the JSON request and response bodies of the Custom Guardrail call, the exact block response a client receives, the Enterprise license terms, and any behavior on a live gateway. The fetched pages were read through a summarizing fetch tool, so field names need a second check against the configuration reference pages.

## Status

Status: Pattern

Moving this pattern to Built takes a recorded Kong log that confirms the `ai` nesting, the Custom Guardrail body shape, and a reader under `adapters/kong/` with a check against that recording.
