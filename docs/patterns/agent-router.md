<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Agent Router

Former name Envoy AI Gateway.

## Purpose

This pattern gives an adopter a Verifiable Trust Receipt (VTR) for each reporting window of model traffic through Agent Router, formerly Envoy AI (artificial intelligence) Gateway, so the adopter can hand a buyer a signed standing against its Trust Requirements Profile (TRP). The evaluation and the signing key stay outside the cluster.

## Placement

TRP sits at the boundary as a service in front of the gateway address, as an evidence source that reads gateway telemetry after the fact, and as a candidate Envoy external authorization or external processing service.

```text
client --> TRP proxy --> Agent Router --> model provider
                |                  |
          TRP evaluation      telemetry export
                |                  |
             receipt <---- evidence file
```

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
|---|---|---|
| `AIGatewayRoute` name | Receipt `sub` suffix | Names the route in the subject |
| `AIServiceBackend` name | `unapproved_backend_used` | Boolean the adopter computes against an approved list |
| `BackendSecurityPolicy` presence | `backend_without_security_policy` | Boolean the adopter computes from the cluster configuration |
| `gen_ai.server.request.duration` | `p95_latency_ms` | The adopter computes the 95th percentile and converts units |
| `gen_ai.client.token.usage` with `gen_ai.token.type` and `gen_ai.request.model` | Token counts per model | Labels identify the model and token type |
| Request counts by outcome | `error_rate` | No error metric name was read in the documentation, so the adopter derives it from its own telemetry |

## Worked Example

The profile blocks startup when a backend runs without a security policy and watches error rate and latency.

```json
{
  "trp_id": "envoy-gateway-route", "spec_version": "0.7", "version": "0.1.0", "authority": "example.org",
  "scope": {"intended_use": "Model traffic on one Agent Router route over one reporting window."},
  "scored_signals": [
    {"signal": "error_rate", "weight": 2, "direction": "higher_is_unsafe", "warning_threshold": 0.02, "critical_threshold": 0.1, "unit": "ratio"},
    {"signal": "p95_latency_ms", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 4000, "critical_threshold": 10000, "unit": "ms"}
  ],
  "hard_rules": [
    {"rule": "backend_without_policy", "field": "backend_without_security_policy", "condition": "is_true", "action": "block_startup"}
  ],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 1}, {"band": "failing", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review"}
}
```

```json
{
  "error_rate": 0.006,
  "p95_latency_ms": 1800,
  "backend_without_security_policy": false
}
```

```bash
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:envoy:route-chat > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

## Target Side

Verified sources, read through a summarizing fetch tool.

- Rename. The README of https://github.com/envoyproxy/ai-gateway says Agent Router is the former Envoy AI Gateway, now an Agentic AI Foundation project with the same code, maintainers, release cadence and Apache 2.0 license. The repository moved to `theagentrouter/agent-router` and the website to theagentrouter.ai. The custom resource definitions and API group, the `aigw` command line tool, the `envoy-ai-gateway-system` namespace, images, Helm charts and the Go module path keep their names. The README does not mention `ext_proc` or an extension server.
- Architecture. https://theagentrouter.ai/docs/concepts/architecture/ says the data plane consists of Envoy Proxy and an AI Gateway external processor that handles AI requests, with Envoy Gateway as the control plane. The subpages on external processor functionality and traffic flow were not readable (the traffic flow page failed to load), so no hook for a user supplied processor is confirmed.
- Metrics. https://theagentrouter.ai/docs/capabilities/observability/metrics/ lists OpenTelemetry names `gen_ai.client.token.usage`, `gen_ai.server.request.duration`, `gen_ai.server.time_to_first_token` and `gen_ai.server.time_per_output_token`. Attributes include `gen_ai.operation.name`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.provider.name`, `gen_ai.backend` and `gen_ai.token.type`. Prometheus queries use underscored names such as `gen_ai_client_token_usage_sum`.
- Envoy external authorization. https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter says the filter calls an external gRPC or HTTP service, returns 403 on a denial, and sends a `CheckRequest`. The HTTP option uses `http_service` with `server_uri` (`uri`, `cluster`, `timeout`).
- Envoy external processing. https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter says the filter connects an external gRPC processor that can inspect and change headers, body and trailers, or return a new response. Envoy sends `ProcessingRequest` messages and the processor answers with `ProcessingResponse`.

Not verified here is whether Agent Router lets an adopter attach its own `ext_authz` or `ext_proc` service to a route, and the Agent Router documentation of its own processor. The Envoy filters exist, but the gateway's support for adding them is unconfirmed.

## Status

Status: Pattern

Moving this pattern to Built takes the Agent Router page that describes attaching an external service to a route, a recorded metrics export, and an adapter under `adapters/envoy/` with a check against that export.
