<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Guardrails AI

## Purpose

This pattern wraps a Trust Requirements Profile (TRP) as a Guardrails artificial intelligence (AI) validator, so each guarded model output produces a Verifiable Trust Receipt (VTR) that an adopter can hand to an auditor or a buyer.

## Placement

TRP sits after the response as a custom validator on a guard. The guard calls the validator with the output text and a metadata dictionary, and the validator passes or fails on the standing.

```text
application --> model --> output text
                           |
           Guard().use(TrpValidator, on_fail=...)
                           v
         validator --> TRP evaluation --> receipt
                           |
                 PassResult or FailResult
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `value` passed to the validator | Evidence digest input | The adopter derives `contains_unapproved_claim` from it |
| `metadata` dictionary | Receipt `sub` and run labels | The caller puts the subject in `metadata` |
| `FailResult(error_message=...)` | Rule identifiers from `hard_rules_triggered` | Message names the rule that fired |
| `on_fail` action | Hard rule `action` | The adopter aligns `halt` with an exception and `require_review` with a refusal |
| Hub validator results | `validator_fail_rate` | Share of outputs that another validator failed |

## Worked Example

The profile halts on an unapproved claim and watches the validator failure rate and the output length.

```json
{
  "trp_id": "guardrails-ai-output", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Model outputs checked by one Guardrails AI guard."},
  "scored_signals": [
    {"signal": "validator_fail_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.03, "critical_threshold": 0.15, "unit": "ratio"},
    {"signal": "avg_output_length_chars", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 4000, "critical_threshold": 12000, "unit": "chars"}
  ],
  "hard_rules": [
    {"rule": "unapproved_claim", "field": "contains_unapproved_claim", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "validator_fail_rate": 0.01,
  "avg_output_length_chars": 950,
  "contains_unapproved_claim": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:guardrails:guard-summary > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

The Guardrails AI documentation shows `Guard().use(RegexMatch, regex=..., on_fail=OnFailAction.EXCEPTION)` and `guard.validate(text)`, which raises on failure. A custom validator uses `@register_validator(name="...", data_type="string")`. The function form has the signature `(value, metadata: Dict) -> ValidationResult`. The class form subclasses `Validator` with `on_fail` in `__init__`, and its check sits in `_validate(self, value, metadata: Dict) -> ValidationResult`. A validator returns `PassResult()` or `FailResult(error_message=...)`, and a custom validator must exist before the guard is created. The command `guardrails start --config=./config.py` serves guards over a Flask service. Inspection of the installed `guardrails-ai` 0.11.0 package shows the imports `from guardrails import Guard, OnFailAction, register_validator, Validator` and `from guardrails.validators import PassResult, FailResult, ValidationResult`. `OnFailAction` has the members `REASK`, `FIX`, `FILTER`, `REFRAIN`, `NOOP`, `EXCEPTION`, `FIX_REASK` and `CUSTOM`. In that version `Guard.use(*validator_spread, validators=[], on='output')` takes validator instances, so the `on_fail` setting goes into the validator constructor (`Validator.__init__(self, on_fail=None, **kwargs)`), and the call `Guard().use(RegexMatch, regex=..., on_fail=...)` shown on the page raised a `TypeError` for `on_fail` in this run. `RegexMatch` is a hub validator that `from guardrails.hub import RegexMatch` did not find without a hub install, and the hub install was not tried. `Guard.validate(llm_output, *args, **kwargs)` returns a `ValidationOutcome`. `register_validator(name, data_type, has_guardrails_endpoint=False)` is the decorator signature. See https://www.guardrailsai.com/docs/how_to_guides/custom_validators and https://github.com/guardrails-ai/guardrails

## Status

Status: Pattern

Moving this pattern to Built takes a validator under `adapters/guardrails_ai/` with verified imports and a pinned package version, and a check in `tests/` that runs a guard on fixed outputs and compares the receipt digest.
