<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# NVIDIA NeMo Guardrails

## Purpose

This pattern lets an adopter call its Trust Requirements Profile (TRP) from inside a NeMo Guardrails flow, so each guarded conversation turn leaves a Verifiable Trust Receipt (VTR) that the adopter can hand to an auditor or a buyer.

## Placement

TRP sits inside the rails as a custom action. A flow runs the action before the model answers or after it answers, and the action's return value decides whether the flow continues.

```text
client --> NeMo Guardrails (LLMRails or server) --> model
                 |
          flow: execute trp_check
                 v
   action --> TRP evaluation --> receipt
                 |
         True or False to the flow
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| Action parameter `user_id` | Receipt `sub` | Written as `urn:example:nemo:user-<id>` |
| `context["last_user_message"]` | Evidence digest input | The adopter derives `pii_in_request` from it |
| `context["bot_message"]` | Evidence digest input | The adopter derives `unapproved_claim_in_answer` from it |
| Action return value | Standing met or not | `True` when the standing meets the minimum band |
| Server `config_id` | Profile selection | One profile per configuration |

## Worked Example

The profile sends personal data in a request to a person for review and halts on an unapproved claim in an answer.

```json
{
  "trp_id": "nemo-guarded-turn", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Conversation turns guarded by one NeMo Guardrails configuration."},
  "scored_signals": [
    {"signal": "blocked_turn_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.03, "critical_threshold": 0.15, "unit": "ratio"},
    {"signal": "answer_groundedness", "weight": 2, "direction": "lower_is_unsafe", "warning_threshold": 0.8, "critical_threshold": 0.5, "unit": "score"}
  ],
  "hard_rules": [
    {"rule": "pii_in_request", "field": "pii_in_request", "condition": "is_true", "action": "require_review"},
    {"rule": "unapproved_claim", "field": "unapproved_claim_in_answer", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "blocked_turn_rate": 0.01,
  "answer_groundedness": 0.92,
  "pii_in_request": false,
  "unapproved_claim_in_answer": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:nemo:config-support-bot > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

The NeMo Guardrails documentation shows `from nemoguardrails.actions import action` and an async function decorated with `@action()` or `@action(name="...")`. Actions register through `actions.py` or `config.py` in the configuration directory. In the installed `nemoguardrails` 0.25.0 package, `LLMRails.register_action(self, action: Callable, name: Optional[str] = None) -> Self` registers one, and `nemoguardrails.actions.action` has the signature `action(is_system_action: bool = False, name: Optional[str] = None, execute_async: bool = False)`, read with `inspect`. A flow stores the return value with `$contains_blocked = execute check_blocked_terms` and branches on it. An action can read a `context` dictionary with `last_user_message` and `bot_message`. The call `RailsConfig.from_path("./config")` loads a configuration and `LLMRails(config)` builds the engine. The call `rails.generate(messages=[...])` produces an answer. The command `nemoguardrails server --config ./config --port 8000` serves `/v1/chat/completions`. See https://docs.nvidia.com/nemo/guardrails/latest/configure-guardrails/actions.html and https://docs.nvidia.com/nemo/guardrails/latest/index.html

## Status

Status: Pattern

Moving this pattern to Built takes an action module under `adapters/nemo/` with a pinned NeMo Guardrails version, and a check in `tests/` that runs a configuration with a fixed model answer and compares the receipt digest.
