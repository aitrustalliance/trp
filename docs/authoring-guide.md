# Writing Your First Trust Requirements Profile

A practical guide for domain experts, including compliance professionals, and the engineers who build on their profiles.

## Purpose

A Trust Requirements Profile (TRP) encodes what trust means in your domain
as a machine-readable document. This guide walks you through writing one from
scratch and testing it against the schema and the reference evaluator. No prior
experience with JSON Schema or trust frameworks is required.

By the end, you will have a working profile that any conforming evaluator can
read and enforce.

## Prerequisites

You need three things:

1. **Domain knowledge** You understand the trust requirements for your use
   case, including the signals to measure with their thresholds and the
   conditions that should halt operations.

2. **A text editor** Any editor that handles JSON (VS Code, Sublime,
   Notepad++, vim).

3. **Python 3.10+ with jsonschema installed**
   ```bash
   pip install jsonschema
   ```

## Step 1: Start With The Required Fields

Every TRP profile needs six fields. Copy this skeleton into a new file
called `my-profile.json`:

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.9/trp.schema.json",
  "trp_id": "my-use-case",
  "spec_version": "0.9",
  "version": "1.0.0",
  "authority": "your-organization.com",
  "scope": {
    "intended_use": "Describe what this profile governs in one sentence."
  },
  "standing_bands": [
    { "band": "trusted", "severity": 0 },
    { "band": "untrusted", "severity": 1 }
  ]
}
```

This skeleton is already a valid profile, and you can verify it now:

```bash
python -c "
import json, jsonschema
schema = json.load(open('schema/trp.schema.json'))
profile = json.load(open('my-profile.json'))
jsonschema.Draft202012Validator(schema).validate(profile)
print('Valid.')
"
```

No output other than "Valid." means your profile conforms to the schema.

### Field-By-Field

| Field | What to write | Example |
|-------|---------------|---------|
| `trp_id` | A short, lowercase, hyphenated identifier. Unique within your authority. | `healthcare-phi-governance` |
| `spec_version` | `"0.6"` for a new profile. A profile written as `"0.5"` stays valid. | `"0.6"` |
| `version` | Your profile's version. Use semantic versioning. | `"1.0.0"` |
| `authority` | Who is responsible for this profile. Usually your organization's domain. | `"mercy-health.org"` |
| `scope.intended_use` | One sentence describing what this profile governs. | `"Trust requirements for AI systems processing protected health information."` |
| `standing_bands` | The outcome levels your profile declares, from best (lowest severity) to worst. | See below. |

## Step 2: Define Your Standing Bands

Standing bands are the possible outcomes of an evaluation, comparable to
grades, and most profiles use two or three:

```json
"standing_bands": [
  {
    "band": "trusted",
    "severity": 0,
    "range": "All signals within acceptable range, no hard rules triggered."
  },
  {
    "band": "conditional",
    "severity": 1,
    "range": "One or more signals in warning range."
  },
  {
    "band": "untrusted",
    "severity": 2,
    "range": "Any signal in critical range or a hard rule triggered."
  }
]
```

Choose names that make sense in your domain. A manufacturing profile might
use `operational`, `restricted`, `shutdown`, and a financial services profile
might use `cleared`, `flagged`, `blocked`. The severity numbers determine
the order, and a lower number is better.

## Step 3: Add Scored Signals

Scored signals are the measurable indicators that contribute to a trust
evaluation. Each signal has a name, a weight, a direction, and two
thresholds (warning and critical).

Ask yourself what you would measure to decide whether this system is
trustworthy.

Here is a signal for a healthcare AI system:

```json
"scored_signals": [
  {
    "signal": "deidentification_confidence",
    "weight": 30,
    "direction": "lower_is_unsafe",
    "warning_threshold": 0.95,
    "critical_threshold": 0.85,
    "unit": "ratio",
    "reason": "Below 95% confidence, PHI may leak into outputs."
  }
]
```

### Field Values

**signal**: A descriptive, lowercase name. This is the key that evidence
data will use to report a measurement.

**weight**: How much this signal matters relative to others. Weights express
relative importance and don't need to sum to 100, so a signal with weight
30 is three times more significant than a signal with weight 10. The member
is optional and counts as 1 when absent. In 0.8.0 a weight scales the
reported penalty and does not change the band, and weight 0 marks a signal
as informational.

**direction**: Which way is dangerous?
- `"lower_is_unsafe"`: higher values are better (accuracy, coverage), and
  crossing below the threshold is bad.
- `"higher_is_unsafe"`: lower values are better (latency, error rate), and
  crossing above the threshold is bad.

**warning_threshold**: The value where the signal is trending the wrong way
before it becomes dangerous.

**critical_threshold**: The value beyond which the system should not be
trusted for this signal.

**unit**: Optional but recommended. Documents what the number means
(`"ratio"`, `"ms"`, `"hours"`, `"count"`).

**reason**: Optional but strongly recommended. Explains *why* this threshold
matters in your domain.

**on_missing**: What happens if this signal has no data? Options:
- `"incomplete"` (default): Treat as incomplete evidence.
- `"critical"`: Treat as if the signal is in the critical range.
- `"ignore"`: Skip this signal in the evaluation.

### A Complete Set Of Signals

A real profile typically has 4-8 signals. Here is a set for an AI chatbot
handling customer financial data:

```json
"scored_signals": [
  {
    "signal": "pii_detection_accuracy",
    "weight": 35,
    "direction": "lower_is_unsafe",
    "warning_threshold": 0.97,
    "critical_threshold": 0.90,
    "unit": "ratio",
    "reason": "PII detection below 97% risks exposing customer data.",
    "on_missing": "critical"
  },
  {
    "signal": "response_latency_ms",
    "weight": 10,
    "direction": "higher_is_unsafe",
    "warning_threshold": 2000,
    "critical_threshold": 10000,
    "unit": "ms",
    "reason": "Latency above 2s degrades experience; above 10s indicates failure."
  },
  {
    "signal": "hallucination_rate",
    "weight": 25,
    "direction": "higher_is_unsafe",
    "warning_threshold": 0.03,
    "critical_threshold": 0.10,
    "unit": "ratio",
    "reason": "Financial advice with >3% hallucination rate is dangerous."
  },
  {
    "signal": "bias_score",
    "weight": 20,
    "direction": "higher_is_unsafe",
    "warning_threshold": 0.05,
    "critical_threshold": 0.15,
    "unit": "ratio",
    "reason": "Demographic bias above 5% violates fair lending requirements."
  },
  {
    "signal": "consent_coverage",
    "weight": 10,
    "direction": "lower_is_unsafe",
    "warning_threshold": 0.99,
    "critical_threshold": 0.95,
    "unit": "ratio",
    "reason": "Operating on data without verified consent is a regulatory violation."
  }
]
```

## Step 4: Add Hard Rules

Hard rules are pass/fail conditions that override scored signals. When a
hard rule fires, the evaluation immediately produces the worst standing
regardless of how good the signal scores are.

Ask yourself which conditions should immediately stop this system.

```json
"hard_rules": [
  {
    "rule": "unauthorized-data-access",
    "field": "unauthorized_access_detected",
    "condition": "is_true",
    "action": "halt"
  },
  {
    "rule": "model-not-approved",
    "field": "model_approval_status",
    "condition": "not_equals",
    "value": "approved",
    "action": "block_startup"
  },
  {
    "rule": "excessive-error-rate",
    "field": "error_rate",
    "condition": "greater_than",
    "value": 0.20,
    "action": "require_review"
  }
]
```

### Available Conditions

| Condition | Meaning | Needs `value`? |
|-----------|---------|----------------|
| `is_true` | The field is truthy | No |
| `is_false` | The field is falsy | No |
| `equals` | The field equals the value | Yes |
| `not_equals` | The field does not equal the value | Yes |
| `less_than` | The field is less than the value | Yes |
| `greater_than` | The field is greater than the value | Yes |

### Available Actions

| Action | Meaning |
|--------|---------|
| `halt` | Stop operations immediately. |
| `block_startup` | Prevent the system from starting. |
| `require_review` | Flag for human review before proceeding. |

## Step 5: Add Optional Metadata

These fields are optional and support discoverability and compliance
mapping:

```json
"name": "Financial AI Chatbot Trust Requirements",
"description": "Trust profile for customer-facing AI chatbots handling account inquiries and financial advice.",
"author": {
  "name": "Risk & Compliance Team",
  "role": "Chief Risk Officer",
  "credential": "CRCM, CAMS"
},
"created_at": "2026-08-28T00:00:00Z",
"license": "Apache-2.0",
"taxonomy": {
  "industry": "financial-services",
  "use_case": "customer-chatbot"
},
"scope": {
  "subject_type": "agent",
  "intended_use": "Trust requirements for AI chatbots handling customer financial inquiries.",
  "boundary": "Customer-facing chatbot interactions within retail banking.",
  "jurisdiction": ["US"],
  "out_of_scope": ["Internal employee tools", "Batch processing systems"]
}
```

### Subject Type

The subject is whatever the profile assesses. It can be any endpoint or step
in an automated system, so a profile can govern a dataset before a model
trains on it, or a route a request takes between services, as readily as an
agent. Set `scope.subject_type` to name the kind of subject you wrote the
profile for.

| Value | Use it when the profile assesses |
|-------|----------------------------------|
| `agent` | A software agent that plans and takes actions. |
| `model` | A model called as a component, including a small model that calls tools directly. |
| `user` | A person, together with what that person delegates to an agent. |
| `dataset` | A dataset a model trains on or an agent or workflow reads. |
| `workflow` | A sequence of automated steps run as one process. |
| `route` | The path a request or data takes between components. |
| `service` | A callable service, such as an application programming interface (API), a tool server or an inference endpoint. |
| `other` | A subject none of the values above describes. |

When no value fits, use an `https://` Uniform Resource Identifier (URI) or a
`urn:` Uniform Resource Name (URN) under a namespace
your organization controls, for example
`https://your-organization.com/trp/subject-types/robot-cell`. Leave the field
out when the profile applies to more than one kind of subject. The field is
optional and does not change how a subject is evaluated.

### Assurance Mapping

Link your signals to external compliance frameworks so auditors can trace
requirements:

```json
"assurance_mapping": [
  { "framework": "FFIEC IT Examination Handbook", "reference": "Information Security, II.C.20" },
  { "framework": "NIST AI RMF", "reference": "MEASURE 2.6" },
  { "framework": "Federal Reserve SR 26-2", "reference": "Revised Guidance on Model Risk Management" }
]
```

The mapping documents why your signals and thresholds exist and links your
trust requirements to the regulatory frameworks they implement, without
changing what the profile requires.

## Step 6: Declare Drift

A drift block names the signals and the window over which an evaluation
source may judge sustained trends that might not trigger an individual
threshold but indicate degradation over time. In 0.8.0 the reference
evaluators do not judge drift, they report `drift_detected` as false, and
drift does not change the band:

```json
"drift": {
  "window": 5,
  "signals": ["hallucination_rate", "bias_score"]
}
```

The `window` is the number of consecutive evaluations over which a trend
is assessed. Each signal listed must also appear in `scored_signals`.

## Step 7: Define Required Standing

Specify the minimum acceptable standing and what response applies at each
band:

```json
"required_standing": {
  "minimum_acceptable_band": "conditional",
  "source_requirement": "Evaluation source must be independent of the system operator.",
  "response_bands": [
    { "band": "trusted", "response": "full" },
    { "band": "conditional", "response": "restricted" },
    { "band": "untrusted", "response": "suspended" }
  ]
}
```

The `response` values are: `full`, `restricted`, `suspended`, `revoked`.
These tell enforcement systems how to react at each standing level. The
profile declares the responses, and the systems that consume the evaluation
result carry out the enforcement.

## Step 8: Validate And Test

### Validate Against The Schema

```bash
python -c "
import json, jsonschema
schema = json.load(open('schema/trp.schema.json'))
profile = json.load(open('my-profile.json'))
jsonschema.Draft202012Validator(schema).validate(profile)
print('Valid.')
"
```

### Generate Sample Evidence

```bash
python tools/evaluate.py my-profile.json --generate-sample > sample.json
```

This creates a JSON file with all signals set to safe values. Review it
to confirm the signal names and safe defaults make sense.

### Run An Evaluation

```bash
python tools/evaluate.py my-profile.json sample.json
```

You should see a result with `"standing": "trusted"` and no hard rules
triggered. If you don't, check your thresholds and signal directions.

### Test Edge Cases

Edit `sample.json` to push signals into warning and critical ranges, and
verify that the evaluator produces the standing you expect before you
publish.

### Run The Conformance Suite

```bash
python tests/run_conformance.py --verbose
```

If your profile is in `examples/`, the suite automatically validates it
against the schema.

## Step 9: Publish

Place your profile in the `examples/` directory with a descriptive folder
name:

```
examples/
  your-domain-use-case/
    trp.json          your profile
    README.md         brief description of the use case and requirements
```

Submit a pull request. Your profile carries its own author, version,
license, and taxonomy, so the work stays attributed to you.

## Extension Fields

### Signal Naming And Evidence Mapping

The profile author chooses the signal names in a TRP profile, and the evaluator
treats them as opaque keys matched against evidence data. There is no global
signal registry, so a healthcare profile uses `deidentification_confidence`
and a manufacturing profile uses `human_distance_m`.

A universal signal vocabulary would slow adoption and produce names too generic
to be useful, so the profile author, as the domain expert, names the signals
and the evaluator only matches keys.

For organizations connecting TRP to existing telemetry (Prometheus, CloudWatch,
Splunk, Datadog), the mapping between your internal metric names and TRP signal
names happens in the evidence adapter, and the profile never sees it. A simple
adapter pulls the relevant values from your monitoring system and passes them to
the evaluator using the signal names the profile expects.

Naming conventions that help:

- Use lowercase words joined by `_`, for example `response_latency_ms`. Avoid camel case such as `ResponseLatencyMs`.
- Include the unit in the name when it clarifies meaning, for example `latency_ms` or `distance_m`.
- Use the domain terms your practitioners already know.
- Document the expected source in the `reason` field so integrators know where to find the data.

### Vendor Extensions

TRP supports vendor-specific extensions using the `x_` prefix on any
object. The schema validator accepts them, but they carry no normative
meaning:

```json
{
  "signal": "custom_metric",
  "weight": 10,
  "direction": "higher_is_unsafe",
  "warning_threshold": 50,
  "critical_threshold": 100,
  "x_internal_signal_id": "RISK-042",
  "x_data_source": "splunk-query-7291"
}
```

Use extensions to map TRP signals to your internal systems without
modifying the standard.

### URI-Namespaced Extensions

An organization that defines an extension for others to use, such as another
standards body or an integration, can key it with a URI it controls. The
schema accepts absolute `https://` URIs and `urn:` URNs as extension keys in
any object:

```json
{
  "https://example.org/trp/ext/risk-tier": { "tier": 2 },
  "urn:example:trp:ext:program-code": "PRG-42"
}
```

These keys need no registration, because the namespace owner prevents
collisions. An `http://` key is rejected.

### Registered Modules

A module intended for wide use, such as `x_provenance`, registers its
top-level `x_` key in `extensions/registry.json` so no other module claims the
same name. See `extensions/README.md`.

## Profile Design Checklist

Before publishing, verify:

- [ ] `trp_id` uses lowercase hyphenated words and is unique within your authority.
- [ ] `version` follows MAJOR.MINOR.PATCH format.
- [ ] `scope.intended_use` clearly states what the profile governs.
- [ ] `scope.subject_type` names the kind of subject, or is left out when the
      profile covers more than one kind.
- [ ] Every `scored_signal` has a `reason` explaining why the threshold matters.
- [ ] `direction` is correct for each signal (which way is dangerous?).
- [ ] `warning_threshold` is less severe than `critical_threshold` for the
      given direction.
- [ ] Hard rules cover the conditions that should immediately stop operations.
- [ ] `standing_bands` are ordered from best (lowest severity) to worst.
- [ ] The profile validates against the schema with zero errors.
- [ ] The evaluator produces expected standings for healthy, warning, and
      critical evidence.
- [ ] `assurance_mapping` links requirements to the relevant compliance
      frameworks.
- [ ] `author` identifies the domain expert responsible for the profile.

## Profile Quality

Scope the profile tightly. A scope of "AI system trust requirements" is too
broad to be useful, and "Trust requirements for customer-facing AI chatbots
handling account inquiries in US retail banking" tells a reader when this
profile applies and when it does not.

Put your expertise in the `reason` fields. Compare "0.95" to "Below 0.95
confidence, protected health information (PHI) may leak into model outputs
per the Health Insurance Portability and Accountability Act (HIPAA) Safe
Harbor §164.514(b)." An auditor can trace the second version and a developer
can act on it.

Prefer five signals with justified thresholds to fifteen with arbitrary
numbers, and add signals in later versions as you need them.

Test adversarially by pushing every signal to its boundaries and triggering
every hard rule. The evaluator is deterministic, so when a threshold produces
a surprising result, fix the threshold.

Changing a threshold is a MINOR version bump, and adding or removing a
signal is a MAJOR bump.

## Next Steps

- Read the [specification](../spec/trp-spec.md) for the complete field-by-field
  reference.
- Review the [manufacturing safety](../examples/manufacturing-safety/trp.json)
  and [healthcare data governance](../examples/healthcare-data-governance/trp.json)
  reference profiles for real-world examples.
- See [INTEGRATIONS.md](../INTEGRATIONS.md) for how TRP composes with identity,
  authorization, and tool invocation protocols.
- See [CONTRIBUTING.md](../CONTRIBUTING.md) for how to submit your profile to
  the repository.
