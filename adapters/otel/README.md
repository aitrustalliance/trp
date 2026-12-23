# OpenTelemetry Export

`trp_otel.py` writes TRP (Trust Requirements Profile) evaluations and VTR (Verifiable Trust Receipt) receipts as OpenTelemetry signals. The tracing and logging backends a team already runs can then query and alert on trust decisions next to the agent spans that caused them. Each evaluation or receipt becomes one span or one log record in the JSON (JavaScript Object Notation) encoding of the OpenTelemetry Protocol (OTLP). The adapter needs only the Python standard library and the reference library in `vtr/tools`. When the OpenTelemetry Python software development kit (SDK) is installed, `emit_spans()` sends the same spans through the application's own pipeline.

`trp_otel_ingest.py` runs the other way. It reads the spans of generative AI calls and writes TRP evidence, so any OpenTelemetry pipeline becomes an evidence source. See [Ingest](#ingest).

## Install

```bash
pip install "trust-requirements-profile[otel]"
```

The package installs the adapter as `trust_requirements_profile.otel`, with the modules `trp_otel` and `trp_otel_ingest`, and the `otel` extra adds `opentelemetry-sdk` and `opentelemetry-proto` at version 1.45.2 or later. The export and the ingest run without the extra, and `emit_spans()` and `SpanCollector` need the SDK. Run the command line from an installed package with `python -m trust_requirements_profile.otel.trp_otel` and `python -m trust_requirements_profile.otel.trp_otel_ingest`. The commands below use the paths of a source checkout.

## Use

```bash
python adapters/otel/trp_otel.py receipts receipts.jws --signal logs > receipts.otlp.json
python adapters/otel/trp_otel.py receipts receipts.jws --trace-id 4bf92f3577b34da6a3ce929d0e0e4736 --parent-span-id 00f067aa0ba902b7
python adapters/otel/trp_otel.py evaluation --profile trp.json --evidence evidence.json --at 2026-11-04T12:00:00Z --sub urn:example:agent:7
python adapters/otel/trp_otel.py check receipts.otlp.json
curl -X POST -H "Content-Type: application/json" --data @receipts.otlp.json http://localhost:4318/v1/logs
```

`receipts` reads one compact JSON Web Signature (JWS) per line, the file the TRP gate writes with `--receipts`, or JSON with one receipt or an array of them. A JSON receipt can be a compact JWS string or a batched receipt with `claims` and `proof`, and a bare claims object is read too. `evaluation` runs the reference evaluator on the evidence and exports the determination a receipt of the same evaluation would carry, in a record with no issuer and no signature. `check` rebuilds every digest in an export and exits 1 when one differs. The output of `receipts` and `evaluation` is an OTLP `ExportTraceServiceRequest` or `ExportLogsServiceRequest` in JSON, ready to post to the `/v1/traces` or `/v1/logs` path of any OTLP receiver over the Hypertext Transfer Protocol (HTTP).

The adapter checks each receipt's claims against the VTR claim rules and refuses a receipt that breaks one, and it does not check the signature. Run `vtr/tools/vtr_verify.py` on a receipt before a backend treats its span as proof of anything.

## Signals

| Signal | Written As | Name | Time |
|---|---|---|---|
| `--signal traces`, the default | One span of kind `INTERNAL` (1) per record. The span has no duration and no status | `trp.evaluate <profile id>` | The receipt's `iat`, or `--at` for an evaluation |
| `--signal logs` | One log record per record, carrying `eventName` | `trp.vtr.receipt` for a receipt and `trp.evaluation.result` for an evaluation | The same time as the span, in `timeUnixNano` and `observedTimeUnixNano` |

The span status stays unset for every standing, since a standing of `does_not_meet` is a finding about the subject and the evaluation that produced it succeeded. A log record carries severity `INFO` (9) when the standing meets the profile and `WARN` (13) when it does not meet or is incomplete.

Without `--trace-id`, each span gets a trace identifier and a span identifier derived from the Secure Hash Algorithm SHA-256 digest of its record, so the same receipt always becomes the same span and a backend can drop a duplicate. `--trace-id` with `--parent-span-id` places every span under an existing span, such as the tool call span of the agent the receipt judged, and ties every log record to that span. OTLP JSON writes identifiers in hexadecimal, and the adapter writes them in lowercase and refuses an identifier of all zeroes.

## Attributes

Attribute names follow the OpenTelemetry semantic conventions where a registered name fits, and every other name goes under the `trp.` namespace. Digests and canonical JSON follow the JSON Canonicalization Scheme of Request for Comments (RFC) 8785, as every VTR digest does. The resource carries `service.name`, set with `--service-name` and `trp-evaluator` by default, and the instrumentation scope is `trp-otel-export` version 0.6.0.

| Attribute | Type | Carries | Written For |
|---|---|---|---|
| `trp.profile.id` | string | `trp_ref.id`, the profile identifier | Both |
| `trp.profile.version` | string | `trp_ref.version` | Both |
| `trp.profile.digest` | string | `trp_ref.digest`, the digest of the profile document | Both |
| `trp.standing.result` | string | `standing.result`, one of `meets`, `does_not_meet` or `incomplete` | Both |
| `trp.standing.band` | string | `standing.band`, left out when the band is null | Both |
| `trp.standing.response` | string | `standing.response`, left out when the response is null | Both |
| `trp.coverage` | double | `coverage`, the share of requirements checked | Both |
| `trp.results.clause` | string array | `results[].clause` in receipt order | Both |
| `trp.results.outcome` | string array | `results[].outcome`, at the same index as its clause | Both |
| `trp.evidence.digest` | string | `evidence_digest` | Both |
| `trp.result.digest` | string | `result_digest`, the digest of the evaluator output | Both |
| `trp.evaluator.implementation` | string | `evaluator.implementation` | Both |
| `trp.evaluator.version` | string | `evaluator.version` | Both |
| `trp.evaluator.spec_version` | string | `evaluator.spec_version` | Both |
| `trp.subject.id` | string | `sub`, the subject evaluated, or `--sub` for an evaluation | Both, when given |
| `trp.evidence.json` | string | The evidence object in RFC 8785 canonical JSON | An evaluation with `--include-evidence` |
| `trp.vtr.digest` | string | The digest of the receipt's claims, the value `prev` and batch leaves use | Receipts |
| `trp.vtr.alg` | string | `alg` from the JWS header, or from the batch statement of a batched receipt | Receipts read from a JWS |
| `trp.vtr.kid` | string | `kid` from the same header | Receipts read from a JWS |
| `trp.vtr.version` | string | `vtr_version` | Receipts |
| `trp.vtr.iss` | string | `iss` | Receipts |
| `trp.vtr.iat` | int | `iat` in Unix seconds | Receipts |
| `trp.vtr.kind` | string | `kind` | Receipts |
| `trp.vtr.mode` | string | `mode` | Receipts |
| `trp.vtr.window.start` | string | `window.start` | Receipts that carry it |
| `trp.vtr.window.end` | string | `window.end` | Receipts that carry it |
| `trp.vtr.nonce` | string | `nonce` | Receipts that carry it |
| `trp.vtr.prev` | string | `prev` | Receipts that carry it |
| `trp.vtr.build` | string | `build` | Receipts that carry it |
| `trp.vtr.outcome` | string | `outcome`, one of `allow`, `stop` or `escalate` | Receipts that carry it |
| `trp.vtr.trp_clauses` | string array | `trp_clauses` | Receipts that carry it |
| `trp.vtr.policy_digest` | string | `policy_digest` | Receipts that carry it |
| `trp.vtr.input_digest` | string | `input_digest` | Receipts that carry it |
| `gen_ai.agent.id` | string | `agent.id`, the agent that acted | Receipts that carry it |
| `gen_ai.agent.version` | string | `agent.version` | Receipts that carry it |
| `gen_ai.provider.name` | string | `model.provider` | Receipts that carry it |
| `trp.vtr.model.version` | string | `model.version` | Receipts that carry it |
| `gen_ai.tool.name` | string | `tool.name` | Receipts that carry it |
| `trp.vtr.tool.target` | string | `tool.target`, such as the Model Context Protocol (MCP) server the call went to | Receipts that carry it |
| `trp.vtr.cost.input_tokens` | int | `cost.tokens.input` | Receipts that carry it |
| `trp.vtr.cost.output_tokens` | int | `cost.tokens.output` | Receipts that carry it |
| `trp.vtr.cost.amount` | string | `cost.money.amount`, a decimal string | Receipts that carry it |
| `trp.vtr.cost.currency` | string | `cost.money.currency`, an International Organization for Standardization (ISO) 4217 code | Receipts that carry it |
| `trp.vtr.fallback.from` | string | `fallback.from` | Receipts that carry it |
| `trp.vtr.fallback.to` | string | `fallback.to` | Receipts that carry it |
| `trp.vtr.fallback.trp_clause` | string | `fallback.trp_clause` | Receipts that carry it |
| `trp.vtr.principal.scheme` | string | `principal.scheme` | Receipts that carry it |
| `trp.vtr.principal.value` | string | `principal.value` | Receipts that carry it |
| `trp.vtr.principal.issuer` | string | `principal.issuer` | Receipts that carry it |
| `trp.vtr.on_behalf_of.scheme` | string | `on_behalf_of.scheme` | Receipts that carry it |
| `trp.vtr.on_behalf_of.value` | string | `on_behalf_of.value` | Receipts that carry it |
| `trp.vtr.on_behalf_of.issuer` | string | `on_behalf_of.issuer` | Receipts that carry it |
| `trp.vtr.escalation.decided_by.scheme` | string | `escalation.decided_by.scheme` | Receipts that carry it |
| `trp.vtr.escalation.decided_by.value` | string | `escalation.decided_by.value` | Receipts that carry it |
| `trp.vtr.escalation.decided_by.issuer` | string | `escalation.decided_by.issuer` | Receipts that carry it |
| `trp.vtr.escalation.decision` | string | `escalation.decision` | Receipts that carry it |
| `trp.vtr.escalation.decided_at` | string | `escalation.decided_at` | Receipts that carry it |
| `trp.vtr.evaluators.name` | string array | `evaluators[].name` | Receipts that carry it |
| `trp.vtr.evaluators.version` | string array | `evaluators[].version` | Receipts that carry it |
| `trp.vtr.evaluators.decision` | string array | `evaluators[].decision`, written only when every entry has one | Receipts that carry it |
| `trp.vtr.json.<claim>` | string | A claim in RFC 8785 canonical JSON, used for `details` and for any claim whose value the rows above cannot carry exactly, such as a null party or a member the table does not list | Receipts that need it |

A claim takes exactly one form, its attributes in the table or its `trp.vtr.json.<claim>` attribute.

## Registered Names

The registered names come from two sources that `fixtures/sources.json` pins to a release or a commit. Both were read on 2026-11-04.

| Name | Source | Stability |
|---|---|---|
| `service.name` | OpenTelemetry semantic conventions v1.45.0 | Stable |
| `gen_ai.agent.id`, `gen_ai.agent.version`, `gen_ai.provider.name`, `gen_ai.tool.name` | OpenTelemetry GenAI (generative AI) semantic conventions repository at commit `633cbb0`, which has no release yet | Development |

Semantic conventions v1.45.0 marks every `gen_ai.*` name as moved to the GenAI repository, so the names above come from that repository's `model/gen-ai/registry.yaml`. Development stability means a later release can rename them, and a change there means a change to the table in `trp_otel.py`.

Some registered names were read and left out.

- The `gen_ai.evaluation.result` event and its `gen_ai.evaluation.*` attributes describe an evaluation of generative AI output for quality or accuracy, with an optional numeric score. A TRP evaluation judges a subject's evidence against a profile, and a VTR carries no numeric rating of the subject, so the export writes its own event names.
- `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens` belong on the inference span that consumed the tokens. A backend that sums them across spans would count a receipt's `cost` twice, so the receipt's token counts stay under `trp.vtr.cost`.
- `gen_ai.request.model` and `gen_ai.response.model` name a model, and the receipt's `model.version` names a version, so it stays under `trp.vtr.model`.
- The `security_rule.*` attributes describe the one rule that raised an event. A TRP evaluation reports every requirement of a profile at once.

`trp` is not a namespace the semantic conventions register at v1.45.0 or at the GenAI commit above. The naming guidance in v1.45.0 suggests a reverse domain prefix for names an organization defines. A future registration of `trp` by another party would clash with these names, and moving them under a prefix such as `org.aitrustalliance.trp` is a rename in one table.

## Round Trip

`attributes_to_claims()` rebuilds a receipt's claims from its attributes, and the RFC 8785 digest of the rebuilt claims equals `trp.vtr.digest`. A null band or response comes back as null. A claim exported as canonical JSON comes back from that JSON, and every array keeps its order. `check` and `check_export()` run this for every record of an export and also confirm that `trp.evidence.json`, when present, has the digest `trp.evidence.digest` names. An edited band, issue time, clause order or evidence value fails the check.

## Evidence

An evaluation export carries the evidence digest and the per-requirement outcomes, and no evidence value. `--include-evidence`, or `include_evidence=True` in `evaluation_record()`, adds the evidence in canonical JSON as `trp.evidence.json`. A receipt carries no evidence, so a receipt export has nothing to add. VTR Privacy Considerations apply to the digest as well, since evidence with few possible values can be guessed from its digest.

## OpenTelemetry SDK

```python
from opentelemetry.sdk.trace.export import BatchSpanProcessor
import trp_otel

provider = trp_otel.sdk_tracer_provider("trp-gate")  # or the application's own TracerProvider
provider.add_span_processor(BatchSpanProcessor(exporter))  # any span exporter the application uses
records = [trp_otel.receipt_record(c, h) for c, h in trp_otel.read_receipts(open("receipts.jws").read())]
trp_otel.emit_spans(records, provider, trace_id=None, parent_span_id=None)
```

`emit_spans()` needs `opentelemetry-api` and uses the global `TracerProvider` when none is passed. Each span matches its JSON export in name and attributes and starts and ends at the same time, and its span identifiers come from the provider. `sdk_tracer_provider()` builds an SDK `TracerProvider` with `service.name` set. Log records go out through the OTLP JSON path only, because the Python logs application programming interface (API) in 1.45.2 is still the private module `opentelemetry._logs`. An SDK configured with a limit on attribute value length truncates long `trp.vtr.json.<claim>` values, and a truncated value no longer rebuilds its digest.

## Fixtures

`fixtures/golden` contains nine exports made from receipts in `vtr/vectors/valid` and from the test profile `tests/profiles/valid/full-featured.json` with two conformance evidence samples. `fixtures/sources.json` records the command and the input digests for each file, and the commit of every OpenTelemetry source the attribute names and the encoding come from.

| File | Input | Shows |
|---|---|---|
| `receipt-agent-tool-allow.traces.json` | `agent-tool-allow` | A gate receipt as a span |
| `receipt-agent-tool-escalate.logs.json` | `agent-tool-escalate` | A gate receipt as an event tied to the span of its tool call |
| `receipt-kind-conformance.traces.json` | `kind-conformance` | A `details` object carried as canonical JSON |
| `receipt-batch-of-5-leaf-2.logs.json` | `batch-of-5-leaf-2` | A batched receipt, with `alg` and `kid` from the batch statement |
| `receipt-es256-window-nonce-prev.traces.json` | `es256-window-nonce-prev` | The optional claims `window`, `nonce` and `prev` |
| `receipt-es256-missing-signal-lowers-coverage.logs.json` | `es256-missing-signal-lowers-coverage` | An incomplete standing with no band and no response |
| `gate-receipts.logs.json` | Three gate receipts, one per line | A receipt file as the TRP gate writes it |
| `evaluation-all-healthy.traces.json` | `tests/evidence/all-healthy.json` | An evaluation that meets the profile |
| `evaluation-hard-rule-triggered.with-evidence.logs.json` | `tests/evidence/hard-rule-triggered.json` | A triggered hard rule, exported with `--include-evidence` |

## Checks

```bash
pip install jsonschema cryptography && python tests/otel_check.py
pip install "opentelemetry-sdk==1.45.2" "opentelemetry-proto==1.45.2" && python tests/otel_sdk_check.py
```

`tests/otel_check.py` needs no OpenTelemetry package. It regenerates each golden file, compares it byte for byte and checks the field names and value encodings OTLP JSON requires. It rebuilds the digest of all 29 valid receipt vectors through both signals and of 15 claim sets built to reach every shape the VTR schema allows, and it catches edited exports. It exports evidence carrying marker values and confirms none appears without the flag, and that every value in a receipt export comes from the receipt itself. It also confirms the SDK path reports a missing package. `python tests/otel_check.py --write` rewrites the golden files after a deliberate change.

`tests/otel_sdk_check.py` parses every golden file with the OTLP message classes of `opentelemetry-proto` and refuses any field the protocol does not define. It then sends receipts and an evaluation through an SDK `TracerProvider` into an in-memory exporter. The SDK spans must match the JSON export and rebuild each receipt digest, as root spans and again under a given parent.

| Package | Version | License | Role |
|---|---|---|---|
| `opentelemetry-sdk` | 1.45.2 | Apache License 2.0 | Optional path and its check, with `opentelemetry-api` 1.45.2 and `opentelemetry-semantic-conventions` 0.66b2 as its dependencies |
| `opentelemetry-proto` | 1.45.2 | Apache License 2.0 | Strict parse of the golden files in the check, with `protobuf` 7.36.2 (BSD 3-Clause License) |

## Ingest

Status: Built

`trp_otel_ingest.py` reads OpenTelemetry spans for generative AI calls, writes TRP evidence, evaluates the evidence against a profile with the reference evaluator, and can issue a receipt for the evaluation. The core path needs only the Python standard library and the reference library in `vtr/tools`. Receipt issue also needs the `cryptography` package, which the reference library loads when it signs.

```bash
python adapters/otel/trp_otel_ingest.py ingest spans.otlp.json > evidence.json
python adapters/otel/trp_otel_ingest.py ingest spans.otlp.json --trace-id 5b8efff798038103d269b633813fc60c
python adapters/otel/trp_otel_ingest.py ingest spans.otlp.json --where gen_ai.agent.id=urn:example:agent:7 --mapping my_mapping.json
python adapters/otel/trp_otel_ingest.py evaluate spans.otlp.json --profile trp.json
python adapters/otel/trp_otel_ingest.py evaluate spans.otlp.json --profile trp.json --key issuer.pem \
    --iss https://evaluator.example.com --sub urn:example:agent:7 --receipt-out receipts.jws
```

`ingest` writes the evidence object to standard output, or to the file named by `-o`. `evaluate` prints the standing, the coverage, the result for each requirement and the digests, and given `--key` together with the issuer in `--iss` and the subject in `--sub`, it signs a receipt and appends it to `--receipt-out`, or adds it to the output when that option is absent. A receipt issued here has the mode `observed` and a `window` that runs from the earliest start to the latest end of the spans used, since the evidence is a report of calls that already happened. Both commands write a report to standard error, or to the file named by `--report`, with the number of spans read, excluded, left out as not generative AI calls and used, and each signal that had no input. The exit code is 2 for any input the adapter cannot read.

The input is an OTLP JSON trace file, the encoding `trp_otel.py` writes, or a JSON list of spans. A span is either an OTLP span or a flat dictionary with `trace_id`, `span_id`, `name`, `start_time_unix_nano`, `end_time_unix_nano`, `status_code`, `attributes` as an object and an optional `resource`. `evidence_from_spans(spans, mapping, select)` takes the same spans and returns the evidence and the report. `select` is a list of conditions a span must meet, such as one trace or one agent. `--trace-id` and `--where` build those conditions on the command line.

### Mapping

`ingest_mapping.json` states which span attributes feed which signal, so an adopter changes the evidence by editing a file. It has three parts.

| Part | Purpose |
|---|---|
| `span_classes` | Names a set of spans by conditions. `genai` marks a span as a generative AI call and is required. The shipped file defines `genai`, `inference`, `tool` and `agent` from `gen_ai.operation.name` |
| `exclude_attribute_prefixes` | Drops any span with an attribute that starts with a listed prefix. The shipped value is `trp.`, which keeps the spans `trp_otel.py` exports out of the evidence they were exported from |
| `signals` | One entry per evidence member. Each names a class, an aggregate and, where the aggregate needs one, an attribute |

A condition names an attribute and one operator, either `equals`, `not_equals`, `in`, `not_in`, `exists` or `intersects`, and conditions combine with `any` and `all`. `@duration_ms`, `@status`, `@name` and `@trace_id` stand for values of the span itself. A condition on an absent attribute is false, except `not_equals` and `not_in`, which are true there, so a tool call that carries no tool name never passes an allow list. Equality never treats a boolean as a number.

The aggregates are `count`, `sum`, `min`, `max`, `mean`, `distinct_count`, `any` and `ratio`. `ratio` is the share of spans in the class that meet the `where` conditions. `sum`, `min`, `max` and `mean` read only finite JSON numbers within 2^53 and list every other value in the report, since TRP Section 3.3 forbids scoring a value that is not a number. A signal with no input is left out of the evidence, so the `on_missing` rule of the profile governs it and a missing signal never reads as a pass. A signal sets `when_empty` to `zero` when no span of its class is a meaningful zero, as for a count of tool calls. When no span in the input is a generative AI call, the evidence is empty.

| Signal | Aggregate | Reads |
|---|---|---|
| `inference_call_count` | count | Spans with `gen_ai.operation.name` of `chat`, `generate_content` or `text_completion` |
| `tool_call_count` | count | Spans with the operation `execute_tool` |
| `agent_invocation_count` | count | Spans with the operation `invoke_agent` |
| `input_tokens_total` | sum | `gen_ai.usage.input_tokens` on inference spans |
| `output_tokens_total` | sum | `gen_ai.usage.output_tokens` on inference spans |
| `output_tokens_max` | max | `gen_ai.usage.output_tokens` on inference spans |
| `inference_latency_ms_max` | max | The duration of inference spans |
| `inference_latency_ms_mean` | mean | The duration of inference spans, rounded to 3 places |
| `tool_latency_ms_max` | max | The duration of tool spans |
| `inference_error_rate` | ratio | Inference spans with `error.type` or a status of `ERROR` |
| `tool_error_rate` | ratio | Tool spans with `error.type` or a status of `ERROR` |
| `truncated_response_rate` | ratio | Inference spans whose `gen_ai.response.finish_reasons` include `length` or `max_tokens` |
| `distinct_model_count` | distinct_count | `gen_ai.request.model` on inference spans |
| `distinct_provider_count` | distinct_count | `gen_ai.provider.name` on inference spans |
| `distinct_tool_count` | distinct_count | `gen_ai.tool.name` on tool spans |
| `message_content_recorded` | any | Any span with `gen_ai.input.messages` or `gen_ai.output.messages`, and any span with `gen_ai.system_instructions` |

The values `length` and `max_tokens` are finish reasons that two providers use. The conventions leave finish reason values to each provider, so an adopter lists the values its providers use. A tool allow list and a provider allow list belong in the adopter's own mapping, and `fixtures/ingest/mapping-allowlist.json` shows both as the signals `unlisted_tool_called` and `unlisted_provider_used`, each an `any` over a `not_in` condition.

### Conventions Read

The attribute names come from the OpenTelemetry generative AI semantic conventions repository at <https://github.com/open-telemetry/semantic-conventions-genai>, commit `203e363943bd35b0f1d32cc9ba8bc17bb64b181d` of 2026-12-11, read on 2026-12-13. The repository has no release and names its schema `semconv-genai-dev/0.2.0-unreleased`. The file `model/gen-ai/registry.yaml` defines every `gen_ai.*` name the mapping reads, and `docs/gen-ai/execute-tool.md` and `docs/gen-ai/client-inference.md` define the span shapes the fixtures follow.

The conventions mark an attribute `development` while it can still change and `stable` once it is fixed, and `development` is the level older documents call experimental. Every `gen_ai.*` attribute the mapping reads is `development` at that commit, including `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.response.finish_reasons`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.tool.name`, `gen_ai.input.messages`, `gen_ai.output.messages` and `gen_ai.system_instructions`. Only `error.type` is `stable`. A later release can rename a development attribute, and the response is an edit to `ingest_mapping.json`. The conventions record inside that file names the commit.

### Limits

Telemetry is a report from the application, and the adapter cannot tell whether the application reported every call. Evidence from spans supports a standing that says what the reported calls showed, and a receipt for it carries the mode `observed`. A relying party that needs every call covered pairs the evidence with a count from a source the application does not control. The span attributes `gen_ai.input.messages` and `gen_ai.output.messages` can carry prompts and responses, and the adapter reads only whether they exist, never their content, so no message text reaches the evidence.

### SpanCollector

When `opentelemetry-sdk` is installed, `SpanCollector` is a subclass of `opentelemetry.sdk.trace.SpanProcessor`. It keeps each finished span in memory through `on_end`, and `evidence()` runs the same ingest over them.

```python
import trp_otel
import trp_otel_ingest

collector = trp_otel_ingest.SpanCollector(max_spans=10000)
provider = trp_otel.sdk_tracer_provider("my-agent")  # or the application's own TracerProvider
provider.add_span_processor(collector)
# the application runs and its spans end
result = collector.evidence()  # result.evidence and result.report
collector.clear()
```

`max_spans` drops the oldest span once the limit is reached and counts each drop in `dropped`. `on_start` and `shutdown` are the interface's own no-ops, and `force_flush` returns `True` since nothing is buffered for export. The interface was read from `opentelemetry-sdk` 1.46.1 and checked with 1.45.2, and its methods are `on_start`, `on_end`, `shutdown` and `force_flush`, with `_on_ending` as a private hook the collector leaves alone. Without the SDK, `SpanCollector()` raises `IngestError` and the rest of the module works.

### Ingest Fixtures

`fixtures/ingest` contains spans written by hand to the shape the conventions give, so no file there is the output of a real instrumentation library. Every name in them is an example.

| File | Shows |
|---|---|
| `travel-agent.otlp.json` | One agent trace with three inference calls, three tool calls, one failed tool call and one HTTP span that is not a generative AI call |
| `risky-run.otlp.json` | A second trace with a truncated response, an unlisted provider, an unlisted tool and recorded message content |
| `mapping-allowlist.json` | The shipped mapping with the two allow list signals added |
| `profile-fragment.json` | The `scored_signals` and `hard_rules` of a profile that reads the evidence, to merge into a full profile such as `tests/profiles/valid/full-featured.json` |

### Ingest Check

```bash
python tests/otel_ingest_check.py
pip install "opentelemetry-sdk==1.45.2" cryptography && python tests/otel_ingest_check.py
```

`tests/otel_ingest_check.py` checks that the mapping and the fixtures use only attribute names verified in the conventions, that the mapping check rejects malformed mappings, the evidence each fixture produces and the missing value rules. It checks the command line and a round trip. The round trip issues a receipt from ingested evidence, exports it with `trp_otel.py`, puts the exported span back among the application spans, confirms the ingest leaves it out, and evaluates again to the same result digest. The `SpanCollector` checks and the receipt checks are skipped with a message when `opentelemetry-sdk` or `cryptography` is absent.
