<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Cedar

## Purpose

This pattern passes a Trust Requirements Profile (TRP) standing into a Cedar authorization request as context, so a policy can permit an action only when the principal's standing meets the profile, and the adopter can hand an auditor the Verifiable Trust Receipt (VTR) behind the decision.

## Placement

TRP sits ahead of the authorization request as a source of context values. The Cedar documentation names context as the place for transient details that help the decision.

```text
application --> TRP evaluation --> receipt
      |                  |
      |           standing, response
      v                  v
  authorization request (principal, action, resource, context)
      |
  Allow or Deny, with the determining policies
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| Principal UID such as `User::"jane"` | Receipt `sub` | Written as `urn:example:cedar:user-jane` |
| Action UID | Receipt `tool.name` | Present when the receipt comes from the gate |
| Resource UID | Receipt `tool.target` | Present when the receipt comes from the gate |
| Context `standing` and `response` | Evaluator `standing` and `response` | The adopter's schema declares both |
| Determining policies | Adopter's log | Stored beside the receipt |

## Worked Example

The profile halts on an unidentified principal and watches the deny rate and the age of the evaluation.

```json
{
  "trp_id": "cedar-gated-action", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Actions whose authorization policy requires a standing in the request context."},
  "scored_signals": [
    {"signal": "deny_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.05, "critical_threshold": 0.2, "unit": "ratio"},
    {"signal": "evaluation_age_minutes", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 30, "critical_threshold": 120, "unit": "minutes"}
  ],
  "hard_rules": [
    {"rule": "principal_unidentified", "field": "principal_unidentified", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "deny_rate": 0.02,
  "evaluation_age_minutes": 4,
  "principal_unidentified": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:cedar:app-reports > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

Verified sources.

- Request shape. https://docs.cedarpolicy.com/auth/authorization.html says a request has a principal, an action, a resource and a context, where the first three are entity references and the context is a record. The response is `Allow` or `Deny` with diagnostics. The determining policies are the satisfied `permit` policies on an allow and the satisfied `forbid` policies on a forbid denial, with an empty list when nothing matched. Errors list the policy identifier and the error detail.
- Entity and context JSON. https://docs.cedarpolicy.com/auth/entities-syntax.html gives entities as an array of objects with `uid` (`type` and `id`), `parents` and `attrs`, plus optional `tags`. Context is one JSON object with the same value syntax as `attrs`, and policies read it as `context.<key>`.
- Command line. The README at https://github.com/cedar-policy/cedar shows `cargo run --bin cedar authorize` with `--policies`, `--entities`, `--principal`, `--action` and `--resource`. The README text read does not mention a context flag, and the Cedar tools page failed to load, so the way to pass context on the command line is unverified. The Rust crate is added with `cargo add cedar-policy` and documented at https://docs.rs/cedar-policy/latest/cedar_policy/, which was not read.
- Python call, from the installed `cedarpy` 4.12.2 package, a Python binding that the Cedar repository does not publish (its repository is k9securityio/cedar-py). `cedarpy.is_authorized(request, policies, entities, schema=None, verbose=False)` takes a request dict with `principal`, `action`, `resource` and `context`. Each of the first three is a string such as `'User::"alice"'` or a dict with `type` and `id`. It returns an `AuthzResult` with `decision` (`Decision.Allow` or `Decision.Deny`), `allowed`, `diagnostics` (`reasons`, `errors`, `id_annotations_by_reason`), `correlation_id` and `metrics`.
- Run check. This pattern's own check ran one policy, `permit(principal == User::"jane", action == Action::"view", resource == Photo::"p1") when { context.standing == "good" };`, with an empty entity list. A request with `context` `{"standing": "good"}` returned `Allow` with the reason `policy0`, and with `"bad"` returned `Deny`.

Not verified here are the Rust call signatures, the command line context flag, and schema validation of the standing attribute.

## Status

Status: Pattern

Moving this pattern to Built takes a schema that declares the `standing` and `response` context attributes and a policy example under `adapters/cedar/`, with a check that runs fixed requests and compares the decisions.
