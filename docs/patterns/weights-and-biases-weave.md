<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Weights And Biases Weave

## Purpose

This pattern runs a Trust Requirements Profile (TRP) as a Weave scorer, so each traced call carries a standing next to its inputs and outputs and the adopter can hand an auditor or a buyer the matching Verifiable Trust Receipt (VTR).

## Placement

TRP sits after the response as a scorer applied to a call. The scorer reads the call's output and evaluates it, then returns a dictionary of results that Weave attaches to the call.

```text
application --> @weave.op function --> Call (inputs, output)
                                           |
                          call.apply_scorer(TrpScorer())
                                           v
                 TRP evaluation --> receipt, dictionary of results
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `Call` output | Evidence digest input | The adopter derives `unapproved_claim` from it |
| Scorer return dictionary | Standing, `result_hash`, rule identifiers | Dictionary the adopter builds from the evaluator output |
| Call identifier | Receipt `sub` suffix | Written as `urn:example:weave:call-<id>` |
| Other scorer results on the call | `scorer_fail_rate` | Share of calls where another scorer failed |
| Op name | Profile selection | One profile per op |

## Worked Example

The profile halts on an unapproved claim in an output and watches the scorer failure rate and the output length.

```json
{
  "trp_id": "weave-scored-call", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Calls of one traced function in a Weave project."},
  "scored_signals": [
    {"signal": "scorer_fail_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.03, "critical_threshold": 0.15, "unit": "ratio"},
    {"signal": "output_length_tokens", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1500, "critical_threshold": 4000, "unit": "tokens"}
  ],
  "hard_rules": [
    {"rule": "unapproved_claim", "field": "unapproved_claim", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "scorer_fail_rate": 0.01,
  "output_length_tokens": 420,
  "unapproved_claim": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:weave:project-app > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

The Weave scorer documentation says a custom scorer inherits from `weave.Scorer` and defines a method named `score`, decorated with `@weave.op`, that returns a dictionary. A function scorer uses `@weave.op` alone. Calling an op with `.call()` returns the result and a `Call` object, and `await call.apply_scorer(MyScorer())` runs a scorer on it. The page mentions a guide on guardrails and gives no names for it. The address that was requested, weave-docs.wandb.ai, redirected to docs.coreweave.com and this pattern cites the redirected page. See https://docs.coreweave.com/products/wandb/weave/guides/evaluation/scorers

## Status

Status: Pattern

Moving this pattern to Built takes a scorer under `adapters/weave/` with a pinned `weave` version, and a check that runs one traced call with a fixed output and compares the receipt digest.
