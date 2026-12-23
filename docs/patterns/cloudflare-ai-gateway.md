<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Cloudflare AI Gateway

## Purpose

This pattern gives an adopter a Verifiable Trust Receipt (VTR) for each reporting window of traffic through Cloudflare AI (artificial intelligence) Gateway, so the adopter can hand a buyer a signed standing against its Trust Requirements Profile (TRP) next to the gateway's own logs.

## Placement

TRP sits at the boundary as an evidence source that reads gateway logs through a Workers binding or an export, or as a service in front of the gateway address.

```text
client --> TRP proxy (optional) --> Cloudflare AI Gateway --> model provider
                                              |
                                   exported logs
                                              v
                           TRP evaluation --> receipt
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| Log fields for status and token usage | `error_rate` | The logging page lists prompt, response, provider, timestamp, status, token usage, cost, duration and user agent without exact key names |
| Guardrails evaluations shown in gateway logs (Beta) | `guardrail_flag_rate` | The adopter counts flagged requests over the window, and error codes 2016 and 2017 mark blocks |
| Custom metadata from the `cf-aig-metadata` header | Receipt `sub` | The adopter chooses the key that names the subject |
| Logpush destination | Source of the evidence file | Destination types are not verified here |
| Request cost | Not mapped | Cost stays in the gateway |

## Worked Example

The profile watches the guardrail flag rate and error rate and halts when a provider outside the approved list appears.

```json
{
  "trp_id": "cloudflare-gateway-window", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Model traffic through one Cloudflare gateway over one reporting window."},
  "scored_signals": [
    {"signal": "guardrail_flag_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "unit": "ratio"},
    {"signal": "error_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "unit": "ratio"}
  ],
  "hard_rules": [
    {"rule": "provider_outside_list", "field": "provider_outside_list", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "guardrail_flag_rate": 0.005,
  "error_rate": 0.01,
  "provider_outside_list": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:cloudflare:gateway-main > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

Verified in the Cloudflare documentation, read through a summarizing fetch tool.

- Logging lists prompt, response, provider, timestamp, status, token usage, cost, duration and user agent. When a data loss prevention policy matches, the log adds the action (`FLAG` or `BLOCK`), the policies, profiles and entries matched, and the check (`REQUEST`, `RESPONSE` or both). Logpush is linked without field details. See https://developers.cloudflare.com/ai-gateway/observability/logging/
- Guardrails checks content hazards S1 to S14 with Llama Guard 3 8B (`@cf/meta/llama-guard-3-8b`) and prompt injection P1 with Prompt Guard 2 86M (`@cf/meta/prompt-guard-2-86m`). One policy applies per gateway and each category is set to Flag, Block or Ignore. A blocked prompt returns error code 2016 and a blocked response returns 2017. The page does not document a custom or external check, so TRP cannot act as a hook inside Guardrails. See https://developers.cloudflare.com/ai-gateway/features/guardrails/
- Workers binding methods are `env.AI.run(model, inputs, options)` with `options.gateway` carrying `id`, `skipCache`, `cacheTtl`, `cacheKey`, `collectLog` and `metadata`. `env.AI.gateway(id)` returns an instance with `getLog(logId)`, `patchLog(logId, data)` and `getUrl(provider)`. `patchLog` takes optional `feedback`, `score` and `metadata`. A Worker can call `getLog` to read a log and run its own check, or call a TRP service before `env.AI.run`. See https://developers.cloudflare.com/ai-gateway/integrations/worker-binding-methods/
- Custom metadata uses the header `cf-aig-metadata` with a JSON object of up to 10 entries and 12,288 bytes, with string, number or boolean values. Keys that start with `cf.` are reserved. See https://developers.cloudflare.com/ai-gateway/observability/custom-metadata/
- The API reference lists six log operations (list, detail, patch, delete, request and response bodies) at https://developers.cloudflare.com/api/resources/ai_gateway/subresources/logs/ without paths or fields in the text read.

Not verified here are the Logpush field layout, the log API paths and the `AiGatewayLog` type fields.

## Status

Status: Pattern

Moving this pattern to Built takes the log API paths and the Logpush field layout, confirmed against a recorded export, and a reader under `adapters/cloudflare/` with a check against a recorded log export.
