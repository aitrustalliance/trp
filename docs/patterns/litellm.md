<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# LiteLLM

## Purpose

This pattern gives an adopter a signed Verifiable Trust Receipt (VTR) for every model call that crosses the LiteLLM proxy, so the adopter can hand an auditor or a buyer proof that each call met the Trust Requirements Profile (TRP) in force. Teams that already route all model traffic through the proxy add no new hop.

## Placement

TRP sits at the gateway as a custom guardrail. The guardrail runs before the call with input type `request` and after the response with input type `response`, and it evaluates evidence the proxy already has.

```text
client --> LiteLLM proxy --> model provider
               |   ^
    pre_call / post_call guardrail
               v   |
        TRP evaluation --> receipt (compact signed JSON Web Signature)
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `inputs["model"]` | `unapproved_model_used` | Boolean the guardrail computes against a list of approved models |
| `input_type` (`request` or `response`) | Selects the evidence sample | One sample and one receipt per phase |
| `request_data["metadata"]["user_api_key_team_id"]` | Receipt `sub` | Written as `urn:example:litellm:team-<id>` |
| `guardrail_information` in the logging payload | `guardrail_block_rate` | Share of calls in a window where another guardrail blocked |
| `inputs["tool_calls"]` | Gate `check_call` input | Shape of each entry is not verified here |

## Worked Example

The profile requires approved models and watches two rates. The evidence is one window of proxy traffic for one team.

```json
{
  "trp_id": "litellm-gateway-call", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Model calls routed through one LiteLLM proxy."},
  "scored_signals": [
    {"signal": "guardrail_block_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "unit": "ratio"},
    {"signal": "fallback_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.1, "critical_threshold": 0.3, "unit": "ratio"}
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
  "guardrail_block_rate": 0.004,
  "fallback_rate": 0.02,
  "unapproved_model_used": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:litellm:team-7 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

LiteLLM documents a base class `CustomGuardrail` in `litellm.integrations.custom_guardrail`. A subclass implements `apply_guardrail(inputs, request_data, input_type, logging_obj=None)` and returns `inputs`. The guardrail blocks by raising an exception and masks by editing `texts` or `tool_calls`. The `config.yaml` file registers it under `guardrails:` with `guardrail_name` and `litellm_params` with `guardrail: custom_guardrail.myCustomGuardrail` and `mode`, where `mode` is `pre_call`, `during_call` or `post_call`. The method builds the evidence and runs `evaluate.profile_from_dict` and `evaluate.evaluate` from `tools/evaluate.py`. It raises when the standing is worse than the profile's minimum band. See https://docs.litellm.ai/docs/proxy/guardrails/custom_guardrail

## Status

Status: Pattern

Moving this pattern to Built takes a guardrail module under `adapters/litellm/` with a pinned LiteLLM version, and a check in `tests/` that runs the real proxy with a fixed model response and compares the receipt digest with a golden file.
