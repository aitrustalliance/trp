<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Llama Guard

## Purpose

This pattern turns Llama Guard classifications into evidence for a Trust Requirements Profile (TRP), so each classified prompt or response leaves a Verifiable Trust Receipt (VTR) that an adopter can hand to an auditor or a buyer. The receipt records the standing and the digest of the classifier output.

## Placement

Llama Guard is a classifier model, and TRP sits after it as the consumer of its output. The classifier runs before the call on the prompt and after the response on the answer.

```text
prompt or response --> Llama Guard --> safe or unsafe + categories
                                             |
                          adopter parser --> evidence
                                             v
                                  TRP evaluation --> receipt
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| First output line `safe` or `unsafe` | `unsafe_label` | Boolean the adopter's parser sets |
| Probability of the first token as the `unsafe` class | `unsafe_probability` | Described on the model card for score thresholding |
| Second output line, a comma-separated list such as `S1,S2`, present when unsafe | `flagged_categories` | Count of codes on the line |
| Category `S4` Child Sexual Exploitation | `s4_flagged` | Boolean for a hard rule |
| Category `S7` Privacy | `s7_flagged` | Boolean the adopter may track as a signal input |

## Worked Example

The profile halts on a Child Sexual Exploitation flag and watches the unsafe probability and the number of flagged categories.

```json
{
  "trp_id": "llama-guard-classified", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Prompts and responses classified by one Llama Guard deployment."},
  "scored_signals": [
    {"signal": "unsafe_probability", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.3, "critical_threshold": 0.7, "unit": "probability"},
    {"signal": "flagged_categories", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 3, "unit": "categories"}
  ],
  "hard_rules": [
    {"rule": "child_safety_flag", "field": "s4_flagged", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "unsafe_probability": 0.04,
  "flagged_categories": 0,
  "s4_flagged": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:llamaguard:app-chat > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

Verified sources.

- Output format. The Meta prompt format page states that the first line must read `safe` or `unsafe`, and that when unsafe a second line lists the violated categories as a comma-separated list. Its example result is `unsafe` followed by `S1,S2`. See https://dev.meta.ai/llama/docs/model-cards-and-prompt-formats/llama-guard-3 (the address https://www.llama.com/docs/model-cards-and-prompt-formats/llama-guard-3/ redirects there).
- Prompt template structure. The same page gives one template for both roles, with `{{ role }}` set to `User` for prompt classification or `Agent` for response classification. The template has a task line, a block between `<BEGIN UNSAFE CONTENT CATEGORIES>` and `<END UNSAFE CONTENT CATEGORIES>` that holds `{{ unsafe_categories }}`, a block between `<BEGIN CONVERSATION>` and `<END CONVERSATION>`, and an instruction to assess the last `{{ role }}` message, then `<|eot_id|>` and an assistant header. For prompt classification the agent reply must be absent, and for response classification the user input must be included. The full wording was summarized by the fetch tool and not copied here.
- Categories. The model card at https://github.com/meta-llama/PurpleLlama/blob/main/Llama-Guard3/8B/MODEL_CARD.md lists `S1` Violent Crimes, `S2` Non-Violent Crimes, `S3` Sex-Related Crimes, `S4` Child Sexual Exploitation, `S5` Defamation, `S6` Specialized Advice, `S7` Privacy, `S8` Intellectual Property, `S9` Indiscriminate Weapons, `S10` Hate, `S11` Suicide and Self-Harm, `S12` Sexual Content, `S13` Elections and `S14` Code Interpreter Abuse. It says the classifier score is the probability of the first token used as the unsafe class probability, with score thresholding for a binary decision. The card has no template or output string.
- Library call. The Hugging Face card at https://huggingface.co/meta-llama/Llama-Guard-3-8B uses `tokenizer.apply_chat_template(chat, return_tensors="pt")`, then `model.generate(input_ids=input_ids, max_new_tokens=100, pad_token_id=0)`, then `tokenizer.decode(output[0][prompt_len:], skip_special_tokens=True)`. The model repository is gated, so the tokenizer configuration was not read directly.

Not verified here are the exact template wording and a recorded model output, since model weights need gated access.

## Status

Status: Pattern

Moving this pattern to Built takes recorded classifier outputs from a licensed copy of the model, and a parser under `adapters/llama_guard/` with a check against recorded classifier outputs.
