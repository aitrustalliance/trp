# Trust Requirements Profile (TRP)

Version 0.8.0 public working draft. Field names and normative requirements may change before 1.0.

Author: Jared Worley.
Steward: The AI Trust Alliance, founded and led by Jared Worley, who approves specification changes until the Alliance is incorporated with its own governance (see GOVERNANCE.md).
Copyright 2026 The TRP Authors
Licensed under Apache License 2.0.

## Conformance

The keywords MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are used as defined in RFC 2119 and RFC 8174.

There are two levels of conformance:

A valid TRP document satisfies structural and referential rules in Sections 2 through 4 and validates against the published JavaScript Object Notation (JSON) Schema (provided in the repository as a v0.8.0 draft, under review).

The JSON Schema is provided in the repository at `schema/trp.schema.json`. Any standard JSON Schema validator can check a profile against it. This validates the profile's structure and is separate from any assessment of a subject against the profile. An evaluation source assigns the standing and the response as Section 3.8 states, and the way it measures a signal value is out of scope for this standard.

A conformant profile is a valid Trust Requirements Profile (TRP) document whose values reflect the requirements of a real domain and are authored by a qualified author (Section 5).

A consumer MUST reject an invalid document. Whether a valid document is conformant is decided by the authoring authority and any reviewing body.

Section 16 defines conformance for the parties that use a profile. Each party claims one or more conformance classes. Each class has a stable identifier and lists the tests that prove it. A relying party that acts on receipts from several parties verifies them together as a receipt set (Section 16.2).

## Definitions

Assurance mapping: An optional note linking a profile's requirements to outside frameworks such as the National Institute of Standards and Technology (NIST) AI Risk Management Framework (AI RMF) or ISO/IEC 42001. It is informative and does not change what the profile requires (Section 10).

Author: The domain expert who writes and maintains a profile.

Authority: The party responsible for a profile. It is named in the profile and used to say who it came from and, when signing is used, to confirm it (Section 3.1).

Conformant: A valid profile whose values reflect a real domain and were set by a qualified author. Whether a valid profile is also conformant is a human judgment that no validator makes (see Conformance).

Domain: The area of use a profile is written for, for example, manufacturing safety or clinical workflow.

Conformance class: A role a party plays toward a profile, with the obligations and tests Section 16.1 states and a stable identifier the party can claim.

Drift: A declared window and set of signals for judging a steady trend toward an unsafe state across repeated checks, separate from the thresholds (Section 3.5). In 0.8.0 the reference evaluators do not judge drift and report `drift_detected` as false.

Evidence provider: A party that measures a subject and supplies the evidence an evaluation source reads (Section 16.1).

Evidence source: A receipt or attestation in another format that a profile accepts as the origin of named evidence fields, checked for its signature and its issuer before any field reaches an evaluation (Section 3.9).

Evaluation source: Any source that assesses a subject against a profile and produces a standing. This standard defines the profile the source reads and the standing it emits, and Section 3.8 defines how the source assigns a band and a response from the outcomes of the profile's signals and hard rules. The standard does not define how a source measures a signal value or judges drift.

Module: An extension of the TRP specification itself, with new fields, evidence types or conformance classes, declared as a critical extension, for example delegation (Sections 7, 7.1 and 16.3).

Intermediary: A party that delegates work for a subject to another party and passes the results on, such as an agent that sends a task to another agent over the Agent2Agent (A2A) protocol (Section 16.1).

Hard rule: A condition that is decisive on its own. If met, its action applies regardless of scored standing (Section 3.4).

Pack: A published, versioned base profile that a TRP references with `extends` and inherits live, pinned by digest (Sections 7 and 9).

Policy: The organization's own written rules. A profile that extends a pack encodes them as its own signals and rules (Section 7).

Profile: A TRP document that states the trust requirements that apply at a point of use.

Receipt issuer: The party whose key signs a Verifiable Trust Receipt for an evaluation (Section 16.1).

Receipt set: The receipts a relying party verifies together against one profile for one subject, from one or more issuers (Section 16.2).

Relying party: Any party that reads a profile, or a standing produced against it, to decide whether to trust or interact with the subject.

Template: A starter copy that `trp init` makes from a pack. The adopter owns it afterward with no link back to the source. The same published file serves as a pack or as a template, and the word names the adoption mode (Section 9).

Required party: A party whose receipt a profile or a relying party needs before a receipt set meets the profile (Sections 3.7 and 16.2).

Required standing: The minimum standing a profile requires of a subject (Section 3.7).

Scored signal: Something measurable a profile watches, with the points at which it becomes a concern or a problem. Scored signals feed into the standing. The profile lists them, and the evaluation source measures them (Section 3.3).

Severity: The rank of a standing band, where lower is better. It lets any reader order the bands without relying on their names (Section 3.6).

Standing: The labeled outcome of an assessment, drawn from the profile's declared bands, for example good, review, or failing.

Subject: Any endpoint or step in an automated system that is assessed against a profile. A subject can be a software agent, a model, a dataset, a workflow, a route or a service, and a model counts even when it is a small model that calls tools directly. A user is a subject too, and so is the agent acting for that user. The profile belongs to the domain or point of use, the subject is measured against it, and a profile can name the kind of subject it expects in `subject_type` (Section 3.2).

Valid: A TRP document that follows the structural rules in Sections 2 through 4 and passes the schema. This check is automatic (see Conformance).

## 1. Overview

A Trust Requirements Profile specifies the behavior expected of a subject in a given domain and is authored by a domain expert. A subject is any endpoint or step in an automated system, such as a software agent, a model, a dataset or a route, and it can be a person or the agent acting for that person. An evaluation source assesses the subject against the profile and produces a standing. Keeping the profile separate from the evaluation source means one source can serve any domain by loading a different profile, and the people who understand a domain define what expected and trustworthy behavior mean in it.

A TRP is a data document with no executable logic, and Section 3.8 defines how the outcomes of its signals and hard rules become a standing. The profile is the open, portable requirements contract, and assessment against it can come from any source.

This specification is a developing framework that defines a profile's structure, a machine-readable language for stating trust requirements. Each industry, and each organization within it, writes its own profiles to its own requirements.

## 2. Document Format

A TRP is a JSON object (RFC 8259). UTF-8 is REQUIRED. A string that contains a lone surrogate, half of a UTF-16 character pair with no partner, written as an escape such as `\ud800`, has no UTF-8 form, and a consumer MUST reject a profile or evidence that contains one. RFC 8259 leaves the meaning of an object that repeats a member name to each parser, and parsers differ on which value they keep, so a consumer MUST reject a profile or evidence in which any object repeats a member name. A conforming document MUST set `additionalProperties` to false at each defined object level except within the extension namespace (Section 7).

A TRP has these parts: identification and metadata, scope, scored signals, hard rules, drift definition, standing bands, required standing, and optional assurance mapping, integrity, and extensions.

Every document SHOULD declare `$schema`, the Uniform Resource Identifier (URI) of the JSON Schema it validates against, and `$id`, a stable URI for the profile.

## 3. Fields

### 3.1 Identification And Metadata

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| trp_id | string | 1 | MUST | Stable identifier, unique within its authoring authority. Pattern `[a-z0-9][a-z0-9-]*`. |
| spec_version | string | 1 | MUST | Version of this specification the document targets, for example 0.8. A profile that declares 0.5, 0.6 or 0.7 stays valid under 0.8. A consumer MUST reject a profile whose spec_version names a version it does not support. While the MAJOR version is 0 a MINOR version may break compatibility (Section 13), so this covers a MINOR version newer than the newest the consumer supports. |
| version | string | 1 | MUST | The profile's own version, MAJOR.MINOR.PATCH. A consumer MUST reject a profile whose MAJOR version it does not support. |
| name | string | 1 | SHOULD | Human-readable name. |
| description | string | 1 | SHOULD | Human-readable summary. |
| authority | string | 1 | MUST | Identifier of the party responsible for the profile. |
| author | object | 0..1 | SHOULD | The authoring domain expert: name, role, optional credential. |
| created_at | string (date-time) | 1 | SHOULD | RFC 3339 / ISO 8601 date-time timestamp of creation. Validated by the schema date-time format. |
| valid_from | string (date-time) | 0..1 | MAY | RFC 3339 date-time. The profile is not in force before this time. |
| valid_to | string (date-time) | 0..1 | MAY | RFC 3339 date-time. The profile is not in force after this time. If both are present, valid_to MUST be at or after valid_from. |
| license | string | 0..1 | SHOULD | License identifier for the profile, for example a Software Package Data Exchange (SPDX) identifier. |
| taxonomy | object | 1 | SHOULD | Classification: industry and use_case (Section 9). |

An evaluation source SHOULD report whether the profile is in force at the time of each assessment. A relying party that acts on an assessment made outside the window SHOULD treat the profile as not in force. An assessment of past evidence against a profile that has since expired remains possible, so the window does not make the profile invalid.

### 3.2 Scope

`scope` states where the profile applies and where it does not.

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| subject_type | string | 0..1 | MAY | The kind of subject the profile is written for. A value from the table below, or an absolute `https://` URI or a `urn:` Uniform Resource Name (URN) that names a kind defined by the organization that controls the namespace. Added in version 0.6. |
| intended_use | string | 1 | MUST | What the profile is for, written for a general reader. |
| boundary | string | 1 | SHOULD | The system or operational boundary the profile governs. |
| jurisdiction | array of string | 0..1 | MAY | Applicable jurisdictions or regulatory contexts. |
| out_of_scope | array of string | 1 | SHOULD | What the profile does not cover. |

`subject_type` takes one of these values.

| Value | Subject |
| :-- | :-- |
| agent | A software agent that plans and takes actions, including an agent acting for a user. |
| model | A model called as a component of a system. This includes a small model that calls tools directly with no agent framework around it. |
| user | A person who uses the system, together with the delegation under which an agent acts for that person. |
| dataset | A dataset or other data source that a model trains on or that an agent or workflow reads. |
| workflow | A sequence of automated steps run as one process. |
| route | A path a request or data takes between components, such as an application programming interface (API) route or the destination a model router picks. |
| service | A callable service, such as an API, a tool server, an inference endpoint or a database. |
| other | A subject that none of the values above describes. |

A profile about what a person may delegate to an agent names `user`. A profile about how the delegated agent behaves names `agent`. A profile written for more than one kind of subject omits `subject_type`.

`subject_type` describes the profile and does not change how a subject is assessed. When it is absent, the profile states no kind and applies to any subject its scope covers. A consumer that does not recognize a URI-namespaced value MUST treat it as `other` and MUST NOT reject the profile for it. Because the field is optional, a profile that omits it validates exactly as it did under version 0.5.

### 3.3 Scored Signals

`scored_signals` is an array. Each element is one measurable signal and the thresholds at which it becomes a concern or critical. A profile MUST declare at least one scored signal or at least one hard rule (Section 3.4), so that a profile always states a requirement a subject can fail.

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| signal | string | 1 | MUST | Name of the signal. Unique within the array. |
| weight | number | 0..1 | MAY | Relative importance, at least 0, and 1 when absent. A signal with weight 0 is informational. It is reported, and it never moves the band or makes the assessment incomplete, even when its value is in the critical range or it is missing with on_missing critical. A nonzero weight scales the reported penalty and does not change the band in 0.8.0 (Section 3.8). A profile that omits weight is evaluated as if it declared weight 1. |
| direction | string | 1 | MUST | lower_is_unsafe or higher_is_unsafe. |
| warning_threshold | number | 1 | MUST | Value at which the signal is a concern. |
| critical_threshold | number | 1 | MUST | Value at which the signal is critical, at least as far in the unsafe direction as warning_threshold. |
| unit | string | 0..1 | SHOULD | Unit of the signal. |
| reason | string | 0..1 | SHOULD | Why the signal matters. |
| on_missing | string | 0..1 | SHOULD | Behavior when the signal is absent from an assessment. ignore, critical, or incomplete. Default incomplete. |

When a declared signal is absent, its `on_missing` value governs. `ignore` drops it from that assessment. `critical` treats the absence as a critical condition. `incomplete` marks the assessment incomplete so that a relying party can tell it apart from a pass. The default is incomplete, so a silently missing signal never reads as good. This three-valued treatment follows the established three-valued runtime-monitoring semantics: satisfied, violated, and inconclusive.

The value of a scored signal in an assessment MUST be a finite JSON number. A boolean is never treated as a number, and text is never converted to one, so the text "0.5" is not a number. A value of any other type, which covers a string, a boolean, null, an object and an array, is a type mismatch, and so is a number the evaluation source cannot read as finite. An integer whose magnitude is greater than 2^53 is also a type mismatch, because many JSON parsers cannot represent it exactly and two evaluation sources could read it as different values. An evaluation source that encounters a type mismatch MUST NOT score the value and MUST treat the signal as inconclusive, the same as an absent signal, so its `on_missing` value governs. A signal whose `on_missing` value is critical stays a critical condition when its value is mistyped.

### 3.4 Hard Rules

`hard_rules` is an array of conditions that are decisive on their own. A hard rule is not weighed against scored signals, and if any hard rule is met, its action applies regardless of standing.

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| rule | string | 1 | MUST | Identifier, unique within the array. Pattern `[A-Za-z0-9][A-Za-z0-9_-]*`. |
| field | string | 1 | MUST | The evaluation input this rule inspects. |
| condition | string | 1 | MUST | is_true, is_false, equals, not_equals, less_than, or greater_than. |
| value | scalar | 0..1 | MUST when the condition needs an operand | The operand. Omitted for is_true and is_false. |
| action | string | 1 | MUST | halt, block_startup, or require_review. The action an enforcement layer MUST apply when the condition is met. |

When more than one hard rule is met in the same assessment, the most restrictive action applies. The actions are ordered, from most to least restrictive: halt, block_startup, require_review. All met rules SHOULD be recorded even though one action governs, so the full basis of the outcome is visible to a relying party. An evaluation source SHOULD report the governing action apart from the standing and its response, because a profile whose bands give a met rule no worse band would otherwise show a full response next to a met halt rule.

A condition is valid only for the operand type it applies to. A scalar value is a boolean, number, or string. An integer whose magnitude is greater than 2^53 is not a number for this purpose (Section 3.3), so as a field value it is a type mismatch and as a rule's value it makes the document malformed. is_true and is_false apply only to a boolean field and take no value. less_than and greater_than apply only to a numeric field and a numeric value. equals and not_equals apply to a boolean, number, or string and compare by exact match. Strings compare as exact sequences of Unicode code points with no normalization, so an equals rule does not fire on another spelling of the same text, such as an accent written as a separate combining character or a compatibility character. An author who blocks a value SHOULD write a not_equals rule on the one allowed value, which fires on every other spelling, and an evaluation source SHOULD emit strings in Unicode Normalization Form C (NFC). A profile MUST NOT pair a condition with an incompatible operand type, for example greater_than with a string. A document that does so is malformed and MUST be rejected. An evaluation source that encounters a type mismatch at assessment time, for example a field expected to be numeric that arrives as a string, MUST treat the rule as inconclusive and MUST NOT treat it as passed, consistent with the three-valued treatment in Section 3.3. The expected type of a field is the type its condition requires. For equals and not_equals it is the type of the rule's value, and a boolean is never treated as a number.

When the field a hard rule inspects is absent from an assessment, the evaluation source MUST treat the rule as inconclusive, and a missing input never counts as a passed rule.

An inconclusive hard rule marks the assessment incomplete, the same outcome as a scored signal whose on_missing value is incomplete. It does not apply the rule's action, because the condition was neither met nor shown to be unmet. The evaluation source SHOULD record each inconclusive rule and the reason, missing or type mismatch, so a relying party can tell an incomplete assessment apart from a pass.

### 3.5 Drift Definition

Drift describes a sustained trend toward an unsafe state across successive assessments. It is independent of the thresholds and does not require a crossing, so a signal may drift while its values remain within an acceptable range. Thresholds evaluate a signal's current value and drift evaluates its trend over the window, so either can flag a signal without the other.

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| window | integer | 1 | MUST | Number of consecutive samples over which a trend is assessed. Greater than 1. |
| signals | array of string | 1 | MUST | Signals monitored for drift. Each MUST also appear in scored_signals. |

The profile declares which signals to watch and over what window, and the evaluation source determines how a trend is judged over that window. In 0.8.0 the block is defined and the reference evaluators in `tools/` do not judge drift. They report `drift_detected` as false for every evaluation, and drift does not change the band (Section 3.8).

### 3.6 Standing Bands

`standing_bands` declares the vocabulary of standings and their order. Section 3.8 states how an evaluation source assigns one of them.

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| band | string | 1 | MUST | Band name, for example good, review, failing. Unique within the array. |
| severity | integer (0-10) | 1 | MUST | Ordinal rank from 0 to 10, lower is better, so consumers compare bands without hardcoding names. |
| range | string | 0..1 | MAY | Description of what falls in the band. |

Any artifact that reports a standing for a subject MUST use a band declared here.

### 3.7 Required Standing

`required_standing` specifies the minimum standing the profile requires of a subject and, optionally, the expected response for each observed band, and Section 3.8 states how the standing is determined.

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| minimum_acceptable_band | string | 1 | MUST | The lowest acceptable band. A subject whose standing is more severe than this band does not meet the requirement. MUST be a declared band. |
| source_requirement | string | 0..1 | SHOULD | Any requirement the profile places on the evaluation source, for example that it be independent or accredited. The standard does not name a source. A profile MAY require properties of one. |
| response_bands | array | 0..1 | MAY | The response expected at each observed band, applied to the subject's authorization to operate, using the vocabulary full, restricted, suspended, revoked. A profile declares only these four. An evaluation reports `unknown` as the response for a band that response_bands does not list, which means the band has no response. Section 3.8 states how a subject arrives at a band. |
| accepted_sources | array | 0..1 | MAY | The evaluation sources whose receipts a relying party accepts as proof that a subject meets this profile. Each entry names an `issuer`, the `iss` of a Verifiable Trust Receipt, and MAY list `keys`, the RFC 7638 thumbprints of the issuer keys accepted. Added in version 0.8. |
| required_parties | array | 0..1 | MAY | The parties that must each return a valid receipt for the same subject before a relying party treats a receipt set as meeting this profile (Section 16.2). Each entry carries a `party` label and the `issuers` whose receipts count for that party, as the text after this table states. Added in 0.8.0, see `CHANGELOG.md`. |
| trust_anchors | array | 0..1 | MAY | The issuers a relying party trusts to admit further receipt issuers. Each entry carries an `issuer`, the `iss` of the anchor, and a `key`, the RFC 7638 thumbprint of the one key whose admission statements the relying party accepts. Section 16.3 states how a chain of admission statements that starts at an anchor admits an issuer. Added in 0.8.0, see `CHANGELOG.md`. |
| max_receipt_age | integer | 0..1 | MAY | The greatest age in seconds, counted from a receipt's `iat`, at which a relying party accepts the receipt as fresh (Section 16.2). At least 1. Added in 0.8.0, see `CHANGELOG.md`. |

`response_bands` lets a profile express a graduated response, from full acceptance through restriction and suspension to revocation, while the hard rules in Section 3.4 remain the decisive switch. Section 3.8 states how an observed band is computed.

`accepted_sources` lets the owner of a profile decide whose assessment counts, with no vendor named in the standard and no central registry. Any evaluation source on any infrastructure can assess a subject and issue a receipt, and the profile owner chooses which of those receipts it accepts. A relying party that verifies a receipt against a profile with `accepted_sources` MUST refuse the receipt when its `iss` matches no entry. When every entry for that issuer lists `keys`, the relying party MUST also refuse a receipt signed with a key whose thumbprint is not listed. An issuer whose identifier is not an `https` URI publishes no key set for discovery, so its entry MUST list `keys`, which lets a relying party verify receipts from local and edge evaluators. When `accepted_sources` is absent, the receipts a relying party accepts are a matter of its own policy, as in version 0.7. The member does not change how a subject is assessed. `source_requirement` stays available for requirements a list of issuers cannot express, such as independence or accreditation.

`trust_anchors` lets the owner of a profile name a root of trust and leave the list of issuers to the anchor. An anchor signs admission statements that name further issuers, and an admitted issuer can sign statements of its own when the statement that admitted it allows. A relying party that verifies a receipt against a profile that lists `trust_anchors` accepts the receipt when `accepted_sources` lists the issuer and key or when a chain of admission statements that starts at an anchor admits them, and refuses the receipt otherwise (Section 16.3). `accepted_sources` keeps its meaning and its checks whether or not the profile lists `trust_anchors`. Each entry MUST carry a non-empty `issuer` and a `key` that matches the thumbprint pattern, and an entry MUST NOT carry another member.

`required_parties` and `max_receipt_age` state what a relying party needs before it treats receipts from several issuers as proof that a subject meets the profile, and Section 16.2 states how it decides. Each `required_parties` entry MUST carry `party`, a label unique within the array that matches `[A-Za-z0-9][A-Za-z0-9_-]*`, and `issuers`, one or more unique `iss` values of which any one counts for the party, so a party can rotate between evaluation sources. An entry MAY carry `class`, either `urn:trp:class:receipt-issuer`, the default, or `urn:trp:class:intermediary` (Section 16.1).

When the profile lists `accepted_sources` and no `trust_anchors`, every issuer a `required_parties` entry names MUST also appear in `accepted_sources`, so a party the owner requires is always a source the owner accepts, and a consumer MUST reject a profile that breaks this rule. A profile that lists `trust_anchors` MAY name a required party issuer that only a chain of admission statements admits, so a consumer applies the rule only to a profile without `trust_anchors`. A relying party MAY add required parties and MAY set a smaller maximum age. It never relaxes what the profile requires. Neither member changes how a subject is assessed.

### 3.8 Standing Assignment

An evaluation source that claims conformance to this version MUST assign the band and the response as this section states. Two sources given the same profile and the same signal values assign the same band and the same response.

**Band Order** The profile's bands sorted by ascending severity form the band order. The first band is the best band and the last band is the worst band. Severities are unique (Section 4), so the order is total. The middle band is the band at zero-based position n divided by 2, rounded down, where n is the number of bands. With 1 band the middle band is that band. With 2 bands it is the second, which is the worst band. With 3 bands it is the second. With an even count of 4 it is the third, the upper of the two central bands. With 5 bands it is the third.

**Conditions** A scored signal with weight 0 is informational and gives rise to none of the conditions below. For every other signal, and for every hard rule, the evaluation source finds these conditions.

- A triggered hard rule is a hard rule whose condition is met.
- A critical condition is a scored signal whose value is at or beyond its critical_threshold in the unsafe direction, or a scored signal that is absent or mistyped (Section 3.3) and whose on_missing is critical.
- An incomplete condition is a scored signal that is absent or mistyped and whose on_missing is incomplete, which is the default, or a hard rule that is inconclusive (Section 3.4).
- A warning condition is a scored signal whose value is more unsafe than its warning_threshold. A value equal to the warning_threshold is no warning condition.

A scored signal that is absent or mistyped and whose on_missing is ignore gives rise to no condition.

**Band Assignment** The evaluation source assigns the band of the first row that matches.

| Order | Condition | Assigned Band |
| :-- | :-- | :-- |
| 1 | Any triggered hard rule | Worst band |
| 2 | Any critical condition | Worst band |
| 3 | Any incomplete condition | Worst band |
| 4 | Any warning condition | Middle band |
| 5 | None of the above | Best band |

A triggered hard rule and a critical condition rank ahead of an incomplete condition, so missing evidence never moves a known violation to a different band. An incomplete assessment receives the worst band, and the source MUST record the absent or mistyped signals and the inconclusive hard rules so that a relying party can tell it apart from a violation. A verifiable receipt for an incomplete assessment carries no band, as the Verifiable Trust Receipt specification states.

**Response** The response follows the assigned band alone. It is the response that `required_standing.response_bands` gives that band. When the profile gives the band no response, the reference evaluators report the response as `unknown`. A triggered hard rule changes the response only through the worst band it assigns. The action of a triggered hard rule is reported apart from the response (Section 3.4).

**Weights** The weight of a scored signal, 1 when the profile omits it, multiplies the signal's severity into the penalty that the reference evaluators report for that signal. In this version a weight does not change the band. A warning condition on a signal with weight 1000 and a warning condition on a signal with weight 0.001 both assign the middle band, and no combination of weights moves a band. The reference evaluators report no aggregate score. A future version may use weights to assign a band. A profile author SHOULD NOT rely on weights to move a band, and SHOULD use thresholds and hard rules to express what the profile requires.

**Drift** The drift definition (Section 3.5) does not change the band in this version.

### 3.9 Evidence Sources

`evidence_sources` is an optional top-level array. Each entry names a receipt or attestation in another format that supplies one or more evidence fields, and the issuer and keys whose signature the owner accepts on it. A party that has the foreign object checks it as this section states, and only then copies the values it names into the evidence that an evaluation source reads. The format of the foreign object becomes an input to the profile, and the profile stays the requirement every party meets. A relying party that checks a `gaip-act-receipt` source also supplies the chain heads it knows from the service's daily anchors. Added in 0.8.0, see `CHANGELOG.md`.

| Member | Type | Req. | Description |
| :-- | :-- | :-- | :-- |
| source | string | MUST | A label for the source, unique within the array, matching `[A-Za-z0-9][A-Za-z0-9_-]*`. |
| type | string | MUST | The foreign format, one of the values in the table below. |
| issuer | string | MUST | The issuer the foreign object must name inside its signed content. |
| keys | array of string | MUST | The RFC 7638 thumbprints of the issuer keys accepted for this source. |
| fields | object | MUST | One or more members. Each member name is an evidence field, and its value is a selector, an RFC 6901 JSON Pointer into the signed content or, for `in-toto-svr` only, `property:NAME`. |
| max_age | integer | MAY | The greatest age in seconds of the foreign object, counted from the time it states. At least 1. |
| transparency | object | MAY | For `scitt-signed-statement` only. The `issuer` and the `keys` of the transparency service whose COSE Receipt must accompany the statement. |
| key_status | array of string | MAY | For `gaip-act-receipt` only. The values of the key set's `status` member that the owner accepts on the act log service's key. Default `["active"]`. |

| `type` | Format | Signed Content A Selector Reads | Issuer | Stated Time | Subject |
| :-- | :-- | :-- | :-- | :-- | :-- |
| `scitt-signed-statement` | A signed statement of the Supply Chain Integrity, Transparency, and Trust (SCITT) architecture, RFC 9943 Section 6, which is a COSE_Sign1 message of CBOR Object Signing and Encryption (COSE) under RFC 9052 Section 4.2, where CBOR is the Concise Binary Object Representation. A COSE Receipt follows RFC 9942 Section 5.2 | The payload, parsed as JSON | CBOR Web Token (CWT) Claims `iss`, label 1 of header parameter 15 | CWT Claims `iat`, label 6 | CWT Claims `sub`, label 2 |
| `in-toto-svr` | An in-toto Statement v1 whose predicate is the Simple Verification Result (SVR) at `https://in-toto.io/attestation/svr/v0.2`, in a Dead Simple Signing Envelope (DSSE) v1.0.2 | The Statement | `predicate.verifier.id` | `predicate.timeCreated` | Any `subject` entry's `name` or `uri` |
| `vaara-receipt` | A decision receipt of draft-sirkkavaara-vaara-receipt-15, Sections 3 and 4 | The signed payload of Section 3.2 | `issuerAsserted.iss` | `issuerAsserted.iat` | `issuerAsserted.sub` |
| `acta-receipt` | A receipt in the envelope shape of draft-farley-acta-signed-receipts-04, Sections 2 and 5 | `payload` | `payload.issuer_id`, equal to `signature.kid` | `payload.issued_at` | `payload.agent_id` |
| `gaip-act-receipt` | An act entry of draft-gaip-act-receipt-00, Sections 3 and 5, recorded by an act log service, with the hash chain records of Section 5.3 from the entry to a chain head | The entry without the members Section 5.1 leaves out of its digest | `brand`, the service's name (Section 3.3) | `recorded_at_utc` | `subject_sha256`, the SHA-256 of the subject in lower-case hexadecimal |

**Common Checks** A party that turns a foreign object into evidence MUST perform these checks in order and MUST treat the object as refused at the first one that fails.

1. Parse the object under its format. A JSON object that repeats a member name or carries a lone surrogate is refused (Section 2). A CBOR item with an indefinite length, an argument longer than its shortest form, a repeated map key, a map key that is neither an integer nor a text string, a floating point value or trailing bytes is refused.
2. Read the issuer from the signed content, as the table above names it, and confirm it equals the entry's `issuer`. The issuer is never read from unsigned parts of the object.
3. Select the verification key from the key set the relying party keeps for that issuer, never from the object itself, and confirm the key's RFC 7638 thumbprint is listed in the entry's `keys`. The key's own members are checked as the Envelope section of `vtr/spec.md` states.
4. Verify the signature under the format's own rules, given below.
5. When the entry sets `max_age`, confirm the object states a time that lies no more than 300 seconds after the verification time. The verification time minus the stated time MUST be at most `max_age`.
6. When the relying party names the subject it is assessing, confirm the object's subject equals it.
7. Compute the object's digest, the SHA-256 of its CBOR bytes for `scitt-signed-statement` and the digest of its RFC 8785 canonical form for the other types, each encoded as base64url without padding.

**Format Checks** Each format adds its own checks to step 4.

- `scitt-signed-statement` The object MUST be a COSE_Sign1 tagged 18. Its protected header MUST carry CWT Claims (label 15) with `iss` and `sub`, which RFC 9943 Section 6 requires, and a 32-byte `kid` (label 4) that is the RFC 7638 thumbprint of the signing key, as the SCITT And COSE Profile of `vtr/spec.md` states. `alg`, label 1, is ESP256 (-9) or ES256 (-7) for the Elliptic Curve Digital Signature Algorithm (ECDSA) with P-256 and SHA-256, or Ed25519 (-19) or EdDSA (-8), as RFC 9053 and RFC 9864 define them. The payload MUST be attached and its content type (label 3) MUST be `application/json` or end in `+json`. The signature MUST verify over the `Sig_structure` of RFC 9052 Section 4.4 with an empty external data field, and an ECDSA signature is the 64 bytes of R followed by S that RFC 9053 Section 2.1 defines. When the entry names `transparency`, the unprotected header MUST carry at least one COSE Receipt under label 394 that verifies under RFC 9942 Section 5.2.1. The receipt's protected header names `vds` 1, RFC9162_SHA256, and CWT Claims whose `iss` equals the transparency issuer, its key passes step 3 against the transparency `keys`, the inclusion proof under label -1 of `vdp`, label 396, leads from the entry to a root, and the receipt's signature verifies over that root. The entry is the signed statement re-encoded with an empty unprotected header in the preferred serialization of RFC 8949 Section 4.1, and its leaf hash follows RFC 9162 Section 2.1.1. RFC 9943 and RFC 9942 leave the entry to each transparency service, so this construction is this specification's choice and no deployed transparency service has confirmed it.
- `in-toto-svr` The object MUST be a DSSE envelope with a non-empty `signatures` array, and its `payload` and `payloadType` MUST be strings. `payloadType` MUST be `application/vnd.in-toto+json` or `application/vnd.in-toto.svr+json`, as the in-toto envelope layer states. At least one signature MUST verify over the pre-authentication encoding of the DSSE protocol, with standard or URL-safe base64 accepted as DSSE requires. DSSE leaves the signature format to the parties, so an ECDSA signature is accepted as 64 bytes of R followed by S or in the Distinguished Encoding Rules (DER) form of Abstract Syntax Notation One (ASN.1), and the `keyid` hint is never used to decide trust. The Statement MUST be parsed from the verified payload bytes, MUST carry `_type` `https://in-toto.io/Statement/v1`, a `subject` array whose entries each carry a `digest`, `predicateType` `https://in-toto.io/attestation/svr/v0.2`, and a predicate with `verifier.id`, `verifier.policies`, `timeCreated` and `properties`, as the SVR Parsing Rules and Fields require.
- `vaara-receipt` The object MUST be a decision receipt. An execution receipt carries no decision and is refused. A member Table 1 of the draft does not list is refused, as Section 3 requires. `version` MUST be 1. `alg` MUST be ES256, and an HS256 receipt is refused because Section 3.1 states that only a party with the shared secret can verify it. `issuerAsserted.alg` MUST equal `alg` before any key is tried (Section 3.1). The key is the one whose `kid` equals `issuerAsserted.secretVersion`, because Section 3.4 leaves that resolution to the parties. The lowercase hexadecimal `signature` MUST verify over the RFC 8785 form of the signed payload of Section 3.2. `decisionDerived.decision` MUST be a value Section 4 defines.
- `acta-receipt` The object MUST use the envelope shape with exactly `payload` and `signature`, and the flat shape is refused. `signature.alg` MUST be `EdDSA` or `ES256` (Section 5.9). The payload MUST NOT carry a `signature` member (Section 5.4) or a carried key as Section 8.5 defines it, and `payload.issuer_id` MUST equal `signature.kid` (Section 5.4). The key is the one whose `kid` equals `signature.kid`. The lowercase hexadecimal `sig` MUST verify over the RFC 8785 form of `payload` (Section 5.2). When the key carries `valid_from` or `valid_until`, `payload.issued_at` MUST fall inside that window (Section 5.6).

- `gaip-act-receipt` The object MUST be a bundle with exactly `entry`, the act entry as the service serves it, and `chain`, a non-empty array of hash chain records. `entry.schema_version` MUST be `gaip.act.v1` (Section 3). The entry's digest is the SHA-256, in lower-case hexadecimal, of its canonical JSON without the members Section 5.1 lists, and `entry.entry_sha256` MUST equal it. Section 5.1 defines canonical JSON as sorted keys with no spaces in UTF-8, which equals the RFC 8785 form for the ASCII keys and integer numbers that Section 3 defines, so the RFC 8785 form is used. `entry.signature` MUST name `alg` Ed25519 and `purpose` `gaip.act.entry_sha256.v1`. Its `signed_message` MUST equal `<purpose>:<entry_sha256>` with the computed digest in place of `<entry_sha256>`, and its base64url `sig` MUST verify as an Ed25519 signature over the ASCII bytes of that message (Section 5.2). The key is the one whose `kid` equals `signature.kid`, and that `kid` MUST equal the first sixteen lower-case hexadecimal characters of the SHA-256 of the raw public key (Section 5.2). Section 9 advises a verifier to check the key's status in the key set, so the key's `status` member MUST be a value the entry's `key_status` lists. The first chain record's `observation`, without the members Section 5.1 lists, MUST have the entry's digest. Each later record's `previous_record_sha256` MUST equal the SHA-256 of the canonical JSON of the record before it, taken over its `previous_record_sha256` and `observation`, and a record that also carries `record_sha256` MUST carry that value (Section 5.3). The digest of the last record MUST be one of the chain heads the relying party knows for the service from its daily anchors (Section 5.4). Section 5.4 does not define the format of an anchor document in the text read, so the relying party supplies the anchored chain heads it accepts as an input beside the key sets, and checking the anchor document itself is outside this section. The draft's Section 9 states that a record shows when the service signed an entry and does not show that the act happened, and a profile that maps an act log field reads it with that meaning.

**Fields** For an object that passes every check, each selector in `fields` is evaluated against the signed content the table names. A JSON Pointer that reaches text, `true`, `false` or a finite number whose magnitude is at most 2^53 sets the evidence field to that value. `property:NAME` sets the field to `true` when the SVR's `properties` lists NAME. A selector that reaches nothing, null or a structured value such as an object or an array sets no field. An SVR lists only passing properties, so a property it does not list leaves the field absent, and the field is never set to `false`.

**Failure** A source that is absent, or whose object fails any check, sets none of its fields. The profile's `on_missing` then governs each scored signal and each hard rule that reads such a field is inconclusive (Sections 3.3 and 3.4), so a refused foreign receipt never reads as a pass. A value the evidence provider wrote directly for a field any evidence source maps MUST be removed before the mapped values are added, so a provider can never stand in for a refused source. The party SHOULD add the member `x_evidence_sources` to the evidence, listing the `source`, `type`, `issuer` and digest of each object it accepted, so the evidence digest of a receipt covers the foreign objects the evaluation relied on.

**Profile Rules** A consumer MUST reject a profile in which two entries share a `source` label, two entries map the same field, a mapped field is neither a scored signal nor the `field` of a hard rule, `property:NAME` appears in an entry whose type is not `in-toto-svr`, `transparency` appears in an entry whose type is not `scitt-signed-statement`, or `key_status` appears in an entry whose type is not `gaip-act-receipt`. The member does not change how an evaluation source assigns a band. `vtr/tools/evidence_sources.py` and `vtr/tools/evidence_sources.js` implement this section, and `trp import-evidence` runs the Python version.

## 4. Referential Integrity

Any artifact that references a TRP does so by trp_id and version. A valid TRP document MUST satisfy:

Every signal named in drift is defined in scored_signals. Every band in required_standing, including response_bands, is defined in standing_bands. standing_bands severities are unique. Any standing reported against the profile is a declared band. Timestamps satisfy the ordering in Section 3.1.

A document that violates any of these is malformed and MUST be rejected.

## 5. Authoring And Qualification (Non-Normative)

The author sets threshold values and SHOULD reflect the real limits of the environment and applicable practice. Example values in this repository are illustrative and are not certified limits.

A TRP is meant to be read by a domain expert who is not a programmer. Write reason and scope fields in everyday words.

Authoring a sound profile is domain work, and the author block records who wrote a profile and their qualification, which a reviewing body MAY use when deciding whether a valid document is also conformant.

## 6. Non-Goals

A TRP does not specify how a signal value is measured, how drift is judged, how any action is enforced, or how profiles and outcomes are carried between parties, and leaves these to the evaluation source and the implementation. Section 3.8 defines how scored signals and hard rules become a band and a response, and Section 16.2 defines how a relying party judges a set of receipts once it has them.

A TRP states the requirements a subject is assessed against and works alongside the identity, credential, governance and security systems already in place. A subject's identity and credentials come from those systems, and so does the management of governance and security risk.

## 7. Extensibility

A profile MAY carry additional fields under an `x_` prefix or a URI-namespaced key, at the top level and inside any defined object. Consumers MUST ignore extension fields they do not recognize and MUST NOT treat an unrecognized extension as an error. Extensions MUST NOT change the meaning of the defined fields.

Two key forms are recognized, and both are accepted by the schema.

- An `x_` key is short and suits vendor fields and modules. Its name SHOULD use lowercase words joined by the `_` character. A module intended for wide use SHOULD register its top-level key in the extension registry at `extensions/registry.json` so two modules never claim the same name.
- A URI-namespaced key is an absolute `https://` URI or a `urn:` URN controlled by the organization that defines the extension, for example `https://example.org/trp/ext/risk-tier`. It needs no registration, because the namespace owner prevents collisions. Another standards body or integration that extends TRP SHOULD use this form.

A module that changes how a subject is assessed does so through an evidence adapter. The adapter reads the module's configuration from the profile and writes ordinary evidence values that the profile's scored signals and hard rules consume. The core evaluation semantics stay unchanged, and a consumer that does not know the module still reads the profile.

A profile MAY declare inheritance from a base profile via `extends`, giving a trp_id and version. A pack can serve as a base for a specific profile to refine. A consumer that does not support extends MUST reject a profile that uses it and MUST NOT ignore the base.

The `extends` object MAY carry a `digest` member. Added in 0.8.0. The value is the string `sha256:` followed by 64 lowercase hexadecimal characters, and it names the exact content of the base. The digest is the SHA-256 hash, over the RFC 8785 canonical form of the base profile as published, of the profile without `x_pack.review` and `x_pack.status`, because both members record review state and change no requirement. A consumer that resolves a reference with a `digest` computes the digest of the base it resolved, and it MUST reject the profile when the two differ, with a message that names the base as `trp_id@version`, the expected digest and the actual digest. The reference evaluators write it as `extends base digest mismatch: ID@VER expected D1 and found D2`. A reference with no `digest` behaves as before. A production profile SHOULD pin its base by digest, so that a base edited after review cannot change what the profile requires. A `digest` that is not `sha256:` and 64 lowercase hexadecimal characters is a type error, and the consumer rejects the profile before it resolves the base.

Inheritance resolves as follows:

- The child inherits all fields of the base.
- For single-valued fields, a value declared in the child replaces the base value. A field the child does not declare keeps the base value.
- For scored_signals and hard_rules, entries are matched by their identifier (signal name or rule). A child entry with the same identifier as a base entry replaces that entry. A child entry with a new identifier is added.
- A child MUST NOT remove a signal or rule declared in the base. Inheritance may add or override and never deletes, so a refinement cannot silently weaken a base profile.
- extends chains to a single base. A base that itself uses extends is resolved first, from the root down.

The list members `scored_signals` and `hard_rules` merge by identifier as described above, and `critical_extensions` merges as a union (Section 7.1). Every other member is single-valued, and a child member replaces the base member whole, so a child that declares `scope` or `standing_bands` supplies the complete object or array. A merged list keeps the base entries in their order, with each replaced entry in its original position, and then the new entries in the child's order.

### 7.2 Local Resolution

A consumer resolves `extends` before it evaluates a profile. The reference evaluators resolve it locally. They look up a base by `trp_id` and `version` in the JSON files under each folder named with `--base-dir`, in the order given, then under the folder that holds the profile, then in the `packs` folder packaged with the evaluator. They make no network request. A consumer MAY use other lookup methods, such as a registry or a signed store, and every method MUST apply the inheritance rules in Section 7.

A consumer MUST refuse a profile in each of these cases.

- The chain of `extends` reaches a profile it already visited, which is a cycle.
- No base is found for the `trp_id` and `version` named, or the base found carries a different `trp_id` or `version` than the reference names.
- The chain holds more than 16 bases.
- The `extends` reference carries a `digest` that differs from the digest of the base found.
- A profile in the chain breaks the rules for a valid profile.

A profile that uses `extends` inherits every member it leaves out, so a child may be as small as `trp_id`, `spec_version`, `version` and `extends`. Before resolution the reference evaluators check such a profile only for the members it declares. They check the type and shape of each declared member, the `extends` reference, `trp_id`, `version` and `spec_version`. They skip the required members the child may inherit, the rule that a profile declares at least one signal or rule, and the checks that follow a name to its declaration, because a child may name a band, a signal or an extension member that only its base declares. The schema applies the same rule. They check the resolved profile in full after resolution, including the required members, including the rules of Section 4 and the checks in Section 7.1. The resolved profile has no `extends` member, takes its `spec_version` from the child, and is the profile that is evaluated. The option `--resolve-only` prints the resolved profile in the RFC 8785 canonical form that Section 7 and `vtr/spec.md` use for digests, so a reader can inspect what was evaluated.

A result and a receipt identify the profile applied by the digest of the resolved profile. The reference evaluators write that digest as `evaluation.profile_digest`, and `vtr/spec.md` defines how a receipt carries it.

### 7.1 Critical Extensions

A profile MAY carry a top-level member `critical_extensions`, an array of one or more unique strings in the style of the `crit` header parameter in Section 4.1.11 of RFC 7515 (JSON Web Signature). Each entry names an extension member of the same profile that a consumer MUST understand before it relies on the profile. The version 0.7 rule stays in force for every extension the list leaves out, so a consumer ignores an unlisted extension it does not recognize.

- Each entry MUST name a member present at the top level of the same profile, and that member MUST be an `x_` key or a URI-namespaced key as defined in this section. An entry is invalid when it names a defined TRP member or any other key that is not an extension key, and when it names a key that is absent.
- A consumer that does not implement every listed extension MUST refuse the profile and MUST NOT ignore the list. A consumer refuses a profile in the same way as for any other invalid or unsupported profile, and a consumer that is a command line tool exits with code 2. The two reference evaluators implement no extensions, so they refuse every profile whose resolved form carries a valid `critical_extensions` member and report `critical extension not supported: <name>` for the first listed entry. They check the structure of the list first, so a malformed list reports its structural problem.
- The member does not change the evaluation result for a profile a consumer accepts. A listed extension still follows the rule above that extensions MUST NOT change the meaning of the defined fields.
- When a profile uses `extends`, the critical extensions of the resolved profile are the union of the base's list and the profile's own list, with the base entries first. A consumer that resolves `extends` applies the union before it checks that it implements every listed extension, and a name in the union MUST be present at the top level of the resolved profile. A profile's own list MAY name an extension member that only its base carries. The reference evaluators resolve `extends` (Section 7.2) and apply this rule to the resolved profile.

## 8. Integrity And Signing (Optional)

A profile MAY be signed by its authoring authority so a relying party can confirm it is unaltered and attributed. When signing is used, the signed content MUST be a canonical serialization of the profile, for example JSON Canonicalization Scheme (RFC 8785). Canonical serialization means writing the JSON in a single agreed-upon, byte-for-byte form, so two systems produce identical bytes for the same content, and a signature verifies on both. Without it, a trivial reformat would break the signature. The signature SHOULD use an established signed-document format, and the profile SHOULD record the verification key's algorithm and location.

Wherever this specification computes a digest, the canonical form is RFC 8785 (Sections 3.9, 7 and 7.2, and `vtr/spec.md`). This draft leaves only the signature envelope of a signed profile to the implementation, and expects to fix it in a later version.

## 9. Domain Taxonomy And Packs

A two-level taxonomy classifies profiles by industry, then by use_case. This organizes profiles the way an author looks for them and makes coverage gaps visible.

A pack is a profile populated for a class of environment, published for others to adopt through `extends` (Section 7) or to copy as a template. This release seeds the library with the starter packs in `packs/`, each marked as a draft, and with one worked reference example, manufacturing safety (see the example). The library grows by contribution across industries and use cases. Each pack carries its own author, version, license, and taxonomy, so a pack keeps its attribution and version history wherever it is shared.

A pack serves in one of two adoption modes, and the word names the mode. A profile that references the pack with `extends` inherits it live, and a `digest` on the reference pins its content. An adopter that copies the pack with `trp init` gets a template, a profile without the `x_pack` member under its own `trp_id`, which the adopter owns and which records nothing about its source.

## 10. Assurance Mapping (Optional)

A profile MAY carry an `assurance_mapping` array that relates its requirements to external frameworks, each entry naming a framework (for example, NIST AI RMF or ISO/IEC 42001) and a reference token. Mappings are informative and do not change the normative requirements.

## 11. Threat Model (Non-Normative)

The format is designed to reduce specific failure modes. A profile can be versioned and signed, so changes are visible and attributable, and optional signing binds a profile to its author. The on_missing policy makes the handling of a missing signal an explicit decision by the author, and severity ordering lets any consumer compare bands without shared names.

Out of scope for the format: how a subject is scored, how enforcement is carried out, and how artifacts are moved between parties.

The 0.8.0 features create these further threats. Receipt threats are in the Security Considerations section of `vtr/spec.md`, which covers key compromise and the time of a forged receipt, withheld receipts, the strength of an anchor chain, post-quantum signatures and mode attestation.

- **Collusion of evidence provider and evaluation source** One organization that operates both can report evidence and a judgment that agree. A profile can require receipts from several distinct parties (Section 16.2) and can state a `source_requirement` (Section 3.7), which raises the number of parties that must collude. The standard cannot detect one organization operating several parties, and that is not addressed in 0.8.0.
- **Profile substitution** A relying party that obtains a profile from an untrusted source can evaluate against weaker requirements. A receipt names the profile by digest, and an `extends` reference can pin its base by digest (Section 7). How a relying party learns the right digest, and a signature envelope for a profile (Section 8), are not addressed in 0.8.0.
- **Issuer key compromise** A holder of a stolen key signs receipts and chooses `iat`. A profile can pin issuer keys by thumbprint in `accepted_sources` (Section 3.7), and a relying party can check key validity windows, key status lists and time stamp tokens, which `vtr/spec.md` defines under Relying Party Checks and Trusted Time. A stolen key stays usable until a relying party learns of the compromise.
- **Replay across hosts** A relying party that runs several hosts can accept the same receipt once on each host. A nonce store (`vtr/spec.md`, Replay Store) refuses a second presentation on one host and a shared store extends it to several. A profile can bound age with `max_receipt_age` (Section 3.7). Replay of a receipt within its age across hosts without a shared store is not addressed in 0.8.0.
- **Stale base packs** A profile that extends a pack inherits whatever the base says when it is resolved, and a base edited after review changes what the profile requires. Pinning the base by `extends.digest` (Section 7) prevents the change, and a profile that does not pin its base is exposed to it.

## 12. Extending The Standard

This section states how the standard changes over time without fragmenting.

Stable core: The fields and rules in Sections 2 through 4 are the core. Every TRP has them, and they interoperate regardless of domain. The core changes rarely and only through a MAJOR version.

Profiles specialize the core: A pack, and any profile that extends it, adds domain-specific signals and rules on top of the core. A profile may require fields the core leaves optional and may tighten thresholds. A profile MUST NOT break the core or redefine a core field. Domain-specific complexity lives in profiles and the core stays general, so one standard serves every industry without a separate standard for each.

Extension points: New ideas enter at the declared extension points (Section 7), and the core stays unchanged. An industry can innovate in its own profiles and extensions without changing the standard and without permission. A generic consumer still reads the document because it ignores unknown extensions.

Promotion: When an extension proves broadly useful across many domains, the standard's governing body MAY promote it into the core in a later version, so the core learns from the edges.

Governance of the core: The stable core and the promotion decision are governed by the standard's steward, the AI Trust Alliance (see GOVERNANCE.md). Openness under this standard covers the TRP core and its published profiles. Implementations built on the TRP standard may be licensed however their authors choose.

## 13. Versioning And Change Policy

The specification and each profile use semantic versioning. Within 0.x, MINOR versions may introduce breaking changes. From 1.0, breaking changes increment the MAJOR version. A profile's MAJOR version is in its version and, where used, its `$id` so that a consumer can reject incompatible profiles. Non-breaking additions increment MINOR and remain compatible with consumers that ignore unknown fields. The repository file `docs/VERSIONING.md` sets out which changes count as breaking, the rules during 0.x and from 1.0, the deprecation rules and the support window.

## 14. License

This specification is released under the Apache License 2.0. Individual profiles carry their own license field.

## 15. Example

See `examples/manufacturing-safety/trp.json` for a complete, valid TRP for a manufacturing robot cell.

Example Fields:

- Identity and metadata: this is the manufacturing-safety profile, version 1.0.0, written against spec version 0.5, by a named author, under a stated license, classified under industry manufacturing and use case robot-cell-safety.
- Scope: it governs one collaborative robot cell operating near people, and it explicitly does not cover how the system is scored or how a halt is enforced.
- Scored signals: it watches human distance, robot speed, vibration, temperature, model confidence, and data quality, each with the point at which it becomes a concern, the point at which it becomes critical, and what to do if the signal is missing.
- Hard rules: an emergency stop, a person in the exclusion zone, an expired safety certification, or critically poor data each stop the system on their own, regardless of any score.
- Drift: the profile declares vibration and temperature over a window of five consecutive samples, and the evaluation source judges any trend toward an unsafe state. The reference evaluators report `drift_detected` as false.
- Standing bands: the system's overall standing is good, review, or failing, ordered by severity.
- Required standing: the system must maintain at least review standing, the evaluation source should be independent for audit or insurance use, and each band maps to a response from full down to suspended.

The goal of this specification is to establish a single, open way to communicate trust requirements that any domain can use and any evaluator can read, so trust and transparency across autonomous systems can live outside proprietary, closed systems.

## 16. Multi-Party Conformance

A profile is the one requirements document that every party around a subject conforms to. The owner writes it, evidence providers measure against it, evaluation sources judge against it, receipt issuers sign what was judged, intermediaries pass work and receipts along, and relying parties decide from the receipts. This section names each role as a conformance class with a stable identifier and the tests that prove it, and defines how a relying party verifies receipts from several parties against one profile. Receipts and attestations in other formats enter through evidence sources (Section 3.9). Added in 0.8.0, see `CHANGELOG.md`.

### 16.1 Conformance Classes

| Identifier | Class | Returns Receipts |
| :-- | :-- | :-- |
| `urn:trp:class:owner` | Profile author, the owner | No |
| `urn:trp:class:evidence-provider` | Evidence provider | No |
| `urn:trp:class:evaluation-source` | Evaluation source | No |
| `urn:trp:class:receipt-issuer` | Receipt issuer | Yes |
| `urn:trp:class:relying-party` | Relying party, the verifier | No |
| `urn:trp:class:intermediary` | Intermediary | Yes |

An identifier stays the same across versions of this specification, and a claim pairs it with the specification version whose tests the party passed. A party MAY claim several classes, and it claims a class only when it passes every test the class lists for the version it claims. A claim MAY appear in the `details` of a Verifiable Trust Receipt of kind `conformance`, as the members `conformance_class`, `spec_version`, `tests_passed` and `tests_failed`, or in a badge or listing that shows the identifier with the version. `tests/multi_party/classes.json` lists each class with its tests for programs to read, and `tests/multi_party_check.py` confirms that file agrees with this section. The two classes that return receipts are the values a `required_parties` entry may give as `class` (Section 3.7).

The identifiers use the `urn:trp:` prefix that the A2A adapter in this repository already uses for receipt subjects. This specification registers no Uniform Resource Name (URN) namespace, and a later version MAY move the identifiers to a registered namespace with a stated mapping.

#### 16.1.1 Owner

The owner writes the profile and publishes it. An owner that claims `urn:trp:class:owner` meets these requirements.

- It MUST publish only profiles that are valid under Sections 2 through 4 and pass the schema.
- It MUST identify each published profile by the reference a receipt carries in `trp_ref`, which ends in the digest of the resolved profile (Section 7.2), and MUST NOT publish two different documents under one `trp_id` and `version`.
- It MUST list in `required_parties` every party whose receipt it needs before a subject meets the profile, whenever more than one party returns receipts for one subject.
- It MUST list in `accepted_sources` every issuer that `required_parties` names, whenever it lists `accepted_sources` and lists no `trust_anchors`.
- It MUST pin each trust anchor by the thumbprint of one key, and it SHOULD name an anchor only when it controls or trusts the key that signs the admission statements (Section 16.3).
- It SHOULD set `max_receipt_age` when relying parties act on a running system.
- It SHOULD sign the profile (Section 8).

Tests that prove it are `tests/run_conformance.py`, which requires both reference evaluators to accept every valid profile and refuse every invalid or refused one, `tests/packs_check.py` for profiles that refine a pack and `tests/delegation_check.py` for the profiles that list `trust_anchors`.

#### 16.1.2 Evidence Provider

The evidence provider measures the subject and supplies the evidence. A provider that claims `urn:trp:class:evidence-provider` meets these requirements.

- It MUST supply evidence as a JSON object whose members are the profile's signal names and hard rule fields.
- It MUST write a scored signal value as a finite JSON number and a hard rule field value with the type its condition requires (Sections 3.3 and 3.4).
- It MUST leave a member out when it has no measurement for it, and MUST NOT write a default or an estimate in its place, so the profile's `on_missing` governs.
- It MUST NOT repeat a member name or write a lone surrogate (Section 2).
- It MUST supply the foreign object itself for each evidence source it relies on, and MUST NOT write a value for a field that an evidence source maps (Section 3.9).
- It SHOULD write strings in Unicode Normalization Form C (NFC).

Tests that prove it are `tests/scored_signal_types_check.py`, which shows that a mistyped value is never scored, and the foreign receipt vectors run by `tests/multi_party_check.py`, which show that a field reaches the evidence only from a verified source and that a value the provider writes for a mapped field is removed.

#### 16.1.3 Evaluation Source

The evaluation source assesses the subject against the profile. A source that claims `urn:trp:class:evaluation-source` meets these requirements.

- It MUST resolve `extends` as Section 7.2 states and evaluate the resolved profile.
- It MUST assign the band and the response as Section 3.8 states.
- It MUST treat an absent or mistyped value as Sections 3.3 and 3.4 state, so a missing value never counts as a pass.
- It MUST refuse a profile whose `spec_version` it does not support or whose `critical_extensions` name an extension it does not implement (Sections 3.1 and 7.1).
- It MUST read a field that an evidence source maps only from an object that passed every check of Section 3.9.
- It SHOULD report the governing action apart from the response, and whether the profile is in force (Sections 3.1 and 3.4).

Tests that prove it are `tests/run_conformance.py` for the evidence cases, `tests/cross_evaluator_check.py`, which requires an implementation to return the reference output member for member, `tests/packs_check.py` for resolution of `extends`, and the foreign receipt vectors in `tests/multi_party_check.py`.

#### 16.1.4 Receipt Issuer

The receipt issuer signs a Verifiable Trust Receipt for an evaluation. An issuer that claims `urn:trp:class:receipt-issuer` meets these requirements.

- It MUST sign each receipt as `vtr/spec.md` states, with a determination from a conforming evaluation source, and MUST bind `trp_ref` to the digest of the resolved profile.
- It MUST publish its key set as Key Discovery in `vtr/spec.md` states, or give it to relying parties when its identifier is not an `https` URI.
- It MUST sign a receipt for every evaluation a relying party asks it to sign, whatever the standing, and MUST NOT withhold an unfavorable receipt or replace it with a later one.
- It MUST chain each receipt for a subject to its previous receipt for that subject with `prev` whenever it returns more than one receipt for that subject in one set, so a relying party detects a withheld receipt (Section 16.2).
- It MUST name in `grant_digest` the grant that passes work to it whenever it signs a receipt as the delegate of an intermediary, and it MUST cover every clause the grant names (Section 16.3).
- It SHOULD echo a `nonce` that the relying party supplies.

Tests that prove it are `tests/vtr_check.py`, in which every receipt the issuer signs passes Verification in both reference verifiers, `tests/accepted_sources_check.py` and `tests/delegation_check.py`. The receipt set vector `chain-intact` proves the chaining requirement.

#### 16.1.5 Relying Party

The relying party verifies receipts and decides. A relying party that claims `urn:trp:class:relying-party` meets these requirements.

- It MUST perform every check of Verification in `vtr/spec.md` for which it has the input, including the check against `accepted_sources`.
- It MUST obtain the profile from a source it trusts and compare its digest with `trp_ref.digest`.
- It MUST NOT read a standing of `incomplete` as `meets`.
- It MUST verify the receipts it acts on as one receipt set under Section 16.2 whenever the profile names `required_parties` or it acts on receipts from more than one issuer, and MUST NOT treat a set whose result is other than `meets` as meeting the profile.
- It MUST apply Section 16.3 whenever the profile lists `trust_anchors` or a receipt carries a `grant_digest` claim, and MUST refuse a receipt whose chain fails any check there.
- It SHOULD count only receipts whose `mode` is `enforced`.

Tests that prove it are `tests/vtr_check.py`, which runs every vector in `vtr/vectors`, `tests/accepted_sources_check.py` and `tests/delegation_check.py`. The receipt set vectors in `tests/multi_party_check.py` prove the set requirement.

#### 16.1.6 Intermediary

The intermediary delegates work for a subject to other parties and passes the results on, as an agent does when it sends a task to another agent over A2A. An intermediary that claims `urn:trp:class:intermediary` meets these requirements.

- It MUST forward the reference of the owner's profile to each party it delegates to, as the A2A adapter's trp-ref extension does, so each delegate evaluates against the same profile.
- It MUST pass each delegate's receipts on unchanged beside its own, and MUST NOT drop or alter another party's receipt.
- It MUST NOT sign another party's receipt as its own.
- It MUST report a delegate that returned no receipt, or a receipt that failed its checks, as missing in what it passes on.
- It MUST NOT sign a receipt whose standing is `meets` for delegated work unless it verified the delegates' receipts as a set under Section 16.2 and the set met the profile.
- It MUST sign a delegation grant for each delegate whose receipts it wants counted under Section 16.3, with a scope that is a subset of the scope it received, an expiry that is not later than its own and a depth limit smaller than its own, and it MUST forward the grant, and the grants above it, with the reference of the owner's profile.
- It SHOULD name each delegate by the issuer identifier its receipts carry, so the owner or the relying party can list it in `required_parties`.

Tests that prove it are `tests/a2a_check.py`, which shows the caller forwarding the profile reference and the grants and the delegate judging against them, the receipt set vectors `intermediary-missing-delegate` and `intermediary-complete`, and `tests/delegation_check.py`, which signs chains of one to three grants and shows each widening, expiry, excess depth and missing link failing with its exact reason.

### 16.2 Receipt Sets

A relying party that depends on several parties for one subject receives a receipt from each and decides whether, together, they show that the subject meets one owner profile. Each receipt that arrives can verify on its own while the receipt of another party never arrives, so a check of one receipt at a time cannot see the most common failure. This section makes a missing receipt a failure of the set.

**Inputs** A relying party verifies a set with these inputs.

| Input | Description |
| :-- | :-- |
| Profile | The owner profile, resolved as Section 7.2 states |
| Receipts | Verifiable Trust Receipts, as compact JSON Web Signatures (JWS) or batched receipts, in the order received |
| Issuer keys | For each issuer, the key set the relying party keeps for it |
| Subject | The `sub` every counted receipt names |
| Verification time | The time of the check in Unix seconds |
| Relying party limits | Optional added required parties, an optional maximum receipt age, the accepted modes, which default to `enforced` alone, an optional period given as `not_before` and `not_after` in Unix seconds, and optionally the requirement of attested mode with the attesters it accepts (`vtr/spec.md`, Mode Attestation) |

**Properties** A set is `complete` when it has at least one required party and every required party returned at least one receipt that passed the receipt checks below other than freshness, with the receipts of each issuer forming one `prev` chain. A set is `consistent` when every receipt whose signature verifies names the reference of the resolved profile in `trp_ref`. A set is `fresh` when no receipt is older than the effective maximum age or dated more than 300 seconds after the verification time. The result reports each property as a boolean.

**Procedure** A relying party that claims `urn:trp:class:relying-party` MUST reach the result this procedure gives.

1. Resolve the profile and compute its reference, the `trp_ref` a receipt for it carries.
2. Form the required parties from the profile's `required_parties` followed by the relying party's. A relying party label that repeats another label is a malformed input. When neither names a party, each issuer that returned a receipt is a required party, so an empty set has no required party and is never complete.
3. Take the effective maximum age as the smaller of the profile's `max_receipt_age` and the relying party's maximum age. There is no age limit when neither sets one.
4. Give each receipt the status of the first row of this table that applies.

| Order | Status | Condition |
| :-- | :-- | :-- |
| 1 | `refused` | The claims cannot be read, or the relying party keeps no key set for the receipt's `iss` |
| 2 | `refused` | The receipt fails Verification checks 1 through 5 of `vtr/spec.md` under that key set |
| 3 | `inconsistent` | `trp_ref` differs from the profile's reference |
| 4 | `refused` | `accepted_sources` refuses the issuer or the signing key, as Verification check 6 states |
| 5 | `other_subject` | `sub` differs from the subject |
| 6 | `mode_not_accepted` | `mode` is not an accepted mode, or `mode` is `enforced`, the relying party requires attested mode and no valid mode attestation covers the receipt |
| 7 | `future` | `iat` is more than 300 seconds after the verification time |
| 8 | `stale` | The verification time minus `iat` exceeds the effective maximum age |
| 9 | `outside_period` | `iat` is before `not_before` or after `not_after` |
| 10 | `duplicate` | The digest of the claims equals that of an earlier receipt with status `accepted` |
| 11 | `accepted` | None of the rows above applies |

A relying party that gives a nonce store (`vtr/spec.md`, Replay Store) records each receipt that reaches row 11, and a receipt the store already recorded has the status `refused` in place of `accepted`.

5. For each issuer with two or more accepted receipts, confirm the receipts form one `prev` chain. They do when exactly one of them names no other receipt of the set in `prev` and no two of them name the same receipt. An issuer whose receipts break this has a chain gap, which shows that a receipt in the chain was withheld.
6. Give each required party the status of the first row of this table that applies.

| Order | Party Status | Condition |
| :-- | :-- | :-- |
| 1 | `chain_gap` | An issuer of the party has a chain gap |
| 2 | `missing` | The set contains no receipt from the party's issuers |
| 3 | `stale` | Every receipt from the party's issuers has status `stale` or `future` |
| 4 | `refused` | The set contains receipts from the party's issuers and none has status `accepted` |
| 5 | The worst standing | The worst standing among the party's accepted receipts, where `does_not_meet` is worse than `incomplete` and `incomplete` is worse than `meets`. A standing of `meets` gives the status `satisfied`, and each other standing gives a status of the same name |

7. Assign the result.

| Order | Result | Condition |
| :-- | :-- | :-- |
| 1 | `does_not_meet` | Any required party has status `does_not_meet` |
| 2 | `meets` | The set is complete, every required party has status `satisfied` and every receipt has status `accepted` or `duplicate` |
| 3 | `incomplete` | Every other case |
| None | No result | A relying party input other than a receipt is malformed, such as a repeated party label, and the verifier refuses the inputs |

A missing, refused, stale or chain-gapped party never gives `meets`, and neither does an incomplete standing. A receipt that is neither accepted nor a duplicate prevents `meets` even when it comes from no required party, because a relying party handed a receipt it cannot accept never sets it aside unseen. A known violation in an accepted receipt gives `does_not_meet` even when the set is incomplete, in the same way a triggered hard rule outranks missing evidence in Section 3.8. A duplicate counts once and never fills the place of another party. A receipt from a signed batch counts as the claims it carries.

**Result Object** The reference verifiers return this object, and both return the same bytes in RFC 8785 canonical form for the same inputs.

| Member | Meaning |
| :-- | :-- |
| `result` | The result of step 7 |
| `complete` | The property above |
| `consistent` | The property above |
| `fresh` | The property above |
| `profile` | The profile's reference, `{id, version, digest}` |
| `subject` | The subject |
| `verified_at` | The verification time |
| `max_receipt_age` | The effective maximum age, or `null` for no limit |
| `parties` | One `{party, class, issuers, source, status, receipts}` per required party, where `source` names the origin step 2 gives the party and `receipts` lists the indexes of its accepted receipts |
| `receipts` | One `{index, iss, digest, status, reason}` per receipt in the order received, where `digest` is the digest of its claims once its signature verifies |

The `reason` texts of the reference verifiers are informative.

**Agent2Agent** An A2A caller that delegates to an agent receives that agent's receipts, and the receipt verifier of the A2A adapter checks each one alone. When the owner profile names the orchestrating agent as a required party of class `urn:trp:class:intermediary` and each agent it delegates to as a required party, a set that lacks a delegate's receipt is incomplete, so a missing receipt in a delegation chain no longer goes unnoticed.

**Implementations** `verify_set` in `vtr/tools/vtr.py` and `verifySet` in `vtr/tools/vtr_verify.js` implement this section, with the `set` command of each verifier and `trp verify-set`. The vectors in `tests/multi_party/sets` are test data made with keys generated for them.

### 16.3 Delegated Trust And Delegation Chains

A flat list in `accepted_sources` names every issuer the owner accepts. It cannot say that one trusted party admits another, and it cannot say that an intermediary passed a bounded part of the work to a delegate. This section defines two signed objects that do. An admission statement lets a trust anchor that the profile names admit further issuers under limits, and a delegation grant lets an intermediary pass part of its own scope to a delegate, which can pass a narrower part on. Each object is a compact JSON Web Signature (JWS) in the form `vtr/spec.md` gives under Delegated Trust, which also lists the exact reasons a verifier returns. A profile and a receipt set that use neither object verify as before. Added in 0.8.0, see `CHANGELOG.md`.

#### 16.3.1 Trust Anchor Chains

**Admission Statement** An admission statement carries these members and no others.

| Member | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| vtr_version | string | 1 | MUST | `"0.7"` |
| iss | string | 1 | MUST | The admitting issuer, which is an anchor on the first statement of a chain |
| iat | integer | 1 | MUST | The issue time in Unix seconds |
| admits | array | 1..n | MUST | Entries `{issuer, keys}`. `issuer` is an `iss` the statement admits, and `keys` lists the RFC 7638 thumbprints of the keys admitted. An entry whose `issuer` is not an `https` URI MUST list `keys` |
| parent | string | 0..1 | MAY | The digest of the statement that admitted `iss`, absent on a statement an anchor signed |
| limits | object | 0..1 | MAY | The limits in the next table |

| Limit | Type | Meaning |
| :-- | :-- | :-- |
| subjects | array | The receipt `sub` values admitted, each an exact value or a prefix that ends in one `*` |
| modes | array | The receipt `mode` values admitted |
| not_before, not_after | integer | The earliest and latest receipt `iat` admitted, in Unix seconds |
| max_depth | integer | How many further statements may follow this one in a chain, from 0 to 8, and 0 when absent |

A pattern covers another pattern when the two are equal or when the first ends in `*` and the second starts with the text before that `*`.

**Procedure** A relying party that claims `urn:trp:class:relying-party` MUST reach the same result as this procedure whenever the profile lists `trust_anchors`. It keeps a key set for each anchor and each admitted issuer, and it has the admission statements it was given.

1. The flat list comes first. An issuer and key that `accepted_sources` lists are accepted, as Section 3.7 states.
2. Otherwise, the candidates are the statements whose `admits` names the issuer of the receipt, taken in ascending order of their digests. When there is no candidate, the receipt is refused with the reason of the flat list.
3. The chain of a candidate follows `parent` until a statement has none. A parent that was not given, or a statement that appears twice in the chain, fails the candidate.
4. The verifier checks each statement of the chain from the first. The signature MUST verify under the key set kept for `iss`, and the members MUST be the ones above. The first statement MUST be signed by an issuer and key that `trust_anchors` lists together. Every later statement MUST come from an issuer, and be signed by a key, that the statement above admits, and the statement above MUST have a `max_depth` of at least 1.
5. A later statement MUST NOT widen the limits of the statement above it. It widens `subjects` when it has a pattern that no pattern above covers or has no `subjects` where the statement above has them. It widens `modes` when it lists a mode the statement above omits or lists none where the statement above does. It widens a window when it opens earlier or closes later, or when it sets no bound where the statement above does. It widens `max_depth` when the value is larger than the value above minus 1.
6. The last statement MUST admit the issuer of the receipt and the key that signed it.
7. Every statement of the chain applies its limits to the receipt. The `sub` MUST match one pattern when `subjects` is present. The `mode` MUST be listed when `modes` is present, and the `iat` MUST lie in the window that `not_before` and `not_after` give.
8. The first candidate whose chain passes admits the receipt. When none passes, the receipt is refused with the reason the first candidate gave.

Two statements with the same payload have the same digest, and a verifier that is given both keeps the later one.

**Key Checks** The key that signed each statement MUST pass the key validity window of the receipt format (`nbf` and `exp` on the key) and, when the relying party supplies a signed key status list for the issuer of the statement, that list, each evaluated at the `iat` of the receipt that the chain admits. A key that was not yet valid, had expired or had been revoked at or before that `iat` fails the candidate with the exact reason of `vtr/spec.md`. A key set without a window and an issuer without a list pass.

#### 16.3.2 Delegation Chains

An intermediary that hands work to a delegate signs a delegation grant that names the delegate, the owner's profile, the clauses it passes on, an expiry and a depth limit. The delegate puts the digest of that grant in the `grant_digest` claim of its receipt. A delegate that hands work on signs a grant of its own that names the grant above it in `parent`.

**Delegation Grant** A delegation grant carries these members and no others.

| Member | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| vtr_version | string | 1 | MUST | `"0.7"` |
| iss | string | 1 | MUST | The grantor |
| iat | integer | 1 | MUST | The time the grant starts, in Unix seconds |
| exp | integer | 1 | MUST | The time the grant ends, later than `iat` |
| sub | string | 1 | MUST | The subject the delegated work concerns |
| delegate | string | 1 | MUST | The `iss` of the delegate's receipts |
| delegate_key | string | 0..1 | MAY | The thumbprint of the one key the delegate signs with. When present, receipts the delegate signs and grants it signs under this grant MUST use that key |
| trp_ref | object | 1 | MUST | The `{id, version, digest}` of the owner's profile |
| clauses | array | 1..n | MUST | The clauses passed on, such as `signal:error_rate` and `rule:no_pii`, without repeats and sorted in the order of the `results` of a receipt |
| depth_limit | integer | 1 | MUST | How many grants may follow this one in a chain, from 0 to 8 |
| parent | string | 0..1 | MAY | The digest of the grant above, absent on the first grant |

**Procedure** A relying party MUST reach the same result as this procedure for a receipt that carries `grant_digest`. It keeps a key set for every grantor and for the delegate, and it has the grants it was given.

1. The chain starts at the grant the receipt names and follows `parent` to a grant that has none. A grant or parent that was not given, or a grant that appears twice, fails the receipt.
2. The verifier checks each grant from the first. The signature MUST verify under the key set kept for `iss`, the members MUST be the ones above, `trp_ref` MUST equal the reference of the resolved profile and `sub` MUST equal the subject of the receipt.
3. The first grantor MUST be an issuer and key that the profile accepts. When the profile lists `accepted_sources` or `trust_anchors`, Section 16.3.1 decides and applies its limits to the receipt, and otherwise the grantor MUST be an issuer of a required party. The scope of the first grant MUST name only clauses the profile has, which are `signal:` or `rule:` followed by the name of a scored signal or hard rule.
4. Every later grant MUST come from the delegate of the grant above, signed by the key that grant names in `delegate_key` when it names one. The grant above MUST have a `depth_limit` of at least 1, and the `depth_limit` of the later grant MUST be smaller than the one above. Its scope MUST be a subset of the scope above, so a grant narrows the scope or keeps it and never widens it. Its `iat` MUST NOT be earlier, and its `exp` MUST NOT be later, than those of the grant above.
5. Every grant MUST be valid at the `iat` of the receipt, so that `iat` of the grant is not later and `exp` is not earlier.
6. The last grant MUST name the issuer of the receipt as `delegate`, and the key that signed the receipt as `delegate_key` when it names one.
7. The receipt MUST report an outcome other than `inconclusive` for every clause of the scope of the last grant, which is how the receipt covers the granted scope.

A receipt that fails a step is refused with the exact reason of `vtr/spec.md`, Delegated Trust.

**Receipt Sets** A receipt that passes the procedure has the status `accepted` and carries a `delegation` member in its entry of the result object, `{chain, root, scope}`, where `chain` lists the grant digests from the first, `root` is the first grantor and `scope` the clauses of the last grant. Each party that has the root among its issuers lists the indexes of those receipts as `delegates`. The members appear only when a receipt carries `grant_digest`, so a set without delegation returns the object of Section 16.2 unchanged.

A delegate receipt reports on its scope and does not stand for the party. It never fills the place of a required party, so the party of the first grantor still needs a receipt of its own. A delegate receipt with a `violated` outcome for a clause of its scope gives the set the result `does_not_meet`. Receipts from one delegate issuer MUST form one `prev` chain as Section 16.2 requires of any issuer, and a set whose delegate receipts have a gap is not complete. A delegate that is also a required party meets that party through its own receipts and not through delegated ones.

**Limits** The chain proves that signed grants narrow a scope and that each signer had the authority it passed on. It does not prove that the delegate measured honestly, and the first grantor's authority rests on the profile. A key status list covers a signing key only when the relying party supplies the list for that issuer, so a revocation the relying party never fetched breaks no chain.

**Other Work** The design draws on the delegation chains of draft-nelson-agent-delegation-receipts-15, in which a receipt links to its parent, a child scope is a strict subset of the parent scope (Section 8.5), a depth limit applies to issuance and verification (Section 8.6), and a verifier checks the key bound to the delegatee at each link (Section 8.7). It also draws on the passes of draft-izmaylov-agent-permission-receipts-02, in which each delegation lists actions that its writer lists, a validity that does not start earlier or end later than its writer's, and a depth that does not exceed the passes granted (Sections 5 to 7). The Agent Receipts specification version 0.7.0 links a child chain to a parent chain with `delegation` and defines no scope narrowing or depth limit in the sections read (Section 4.3.2 for the fields and Section 7.6 for the checks). The members, the digest naming, the clause scope and the result object here belong to this specification and copy none of those texts. The three texts were read through summaries of their published pages on 2026-12-13, so a reader who needs a section verbatim reads the draft.

**Key Checks** The key that signed each grant, the first grantor's included, passes the same key validity window and key status list check as the key of an admission statement, evaluated at the `iat` of the delegate's receipt, and fails the chain with the exact reason of `vtr/spec.md` when it was not yet valid, had expired or had been revoked at or before that `iat`. A receipt that carries `delegation` is a version 0.7 receipt, and a verifier refuses a version 0.5 or 0.6 receipt that carries it.

### 16.4 Other Receipt Formats

A profile stays the requirements document every party meets, whatever format a party's own records take. A receipt or attestation in another format enters an evaluation as an evidence source (Section 3.9), so the owner's requirement decides what it is worth, and a missing or refused one never reads as a pass. A Verifiable Trust Receipt can itself travel as a SCITT signed statement, as the SCITT And COSE Profile of `vtr/spec.md` describes. `docs/comparison/receipts.md` compares the Verifiable Trust Receipt with each published receipt format field by field.
