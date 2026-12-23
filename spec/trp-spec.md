# Trust Requirements Profile (TRP)

Version 0.9.0 public working draft. Field names and normative requirements may change before 1.0.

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

Module: An extension of the TRP specification itself, with new fields, evidence types or conformance classes, declared as a critical extension, for example provenance, delegation or open-weight evidence (Sections 7 and 7.1).

Pack: A published, versioned base profile that a TRP references with `extends` and inherits live, pinned by digest (Sections 7 and 9).

Policy: The organization's own written rules. The company layer of a TRP encodes them, and each rule may cite its policy clause (Section 7).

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

Template: A starter copy that `trp init` makes from a pack. The adopter owns it afterward with no link back to the source. The same published file serves as a pack or as a template, and the word names the adoption mode (Section 9).

Valid: A TRP document that follows the structural rules in Sections 2 through 4 and passes the schema. This check is automatic (see Conformance).

## 1. Overview

A Trust Requirements Profile specifies the behavior expected of a subject in a given domain and is authored by a domain expert. A subject is any endpoint or step in an automated system, such as a software agent, a model, a dataset or a route, and it can be a person or the agent acting for that person. An evaluation source assesses the subject against the profile and produces a standing. Keeping the profile separate from the evaluation source means one source can serve any domain by loading a different profile, and the people who understand a domain define what expected and trustworthy behavior mean in it.

A TRP is a data document with no executable logic, and Section 3.8 defines how the outcomes of its signals and hard rules become a standing. The profile is the open, portable requirements contract, and assessment against it can come from any source.

This specification is a developing framework that defines a profile's structure, a machine-readable language for stating trust requirements. Each industry, and each organization within it, writes its own profiles to its own requirements.

### 1.1 Architecture Neutrality (Non-Normative)

A requirement in a profile binds to evidence, and Sections 3 and 17 define which evidence. The evidence types that read weights are `model-signing`, `lineage-record` and `model-inspection`, and they need access to the weight files of the model, which a deployer that calls a hosted model does not have. The types `action-log`, `gpu-attestation`, `tee-attestation` and `halt-state` read no weights. No pack and no test vector in this version covers a system that is not a language model, so this version makes no claim that a profile applies to another kind of system. An inspection result exists only where a party has access to the internals of a model and chooses to sign one, and Sections 3.9 and 17.10 state how much weight such a result carries.

## 2. Document Format

A TRP is a JSON object (RFC 8259). UTF-8 is REQUIRED. A string that contains a lone surrogate, half of a UTF-16 character pair with no partner, written as an escape such as `\ud800`, has no UTF-8 form, and a consumer MUST reject a profile or evidence that contains one. RFC 8259 leaves the meaning of an object that repeats a member name to each parser, and parsers differ on which value they keep, so a consumer MUST reject a profile or evidence in which any object repeats a member name. A conforming document MUST set `additionalProperties` to false at each defined object level except within the extension namespace (Section 7).

A TRP has these parts: identification and metadata, scope, scored signals, hard rules, drift definition, standing bands, required standing, and optional assurance mapping, integrity, and extensions.

Every document SHOULD declare `$schema`, the Uniform Resource Identifier (URI) of the JSON Schema it validates against, and `$id`, a stable URI for the profile.

## 3. Fields

### 3.1 Identification And Metadata

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| trp_id | string | 1 | MUST | Stable identifier, unique within its authoring authority. Pattern `[a-z0-9][a-z0-9-]*`. |
| spec_version | string | 1 | MUST | Version of this specification the document targets, for example 0.8 or 0.9.0. A profile that declares 0.5, 0.6 or 0.7 stays valid under 0.8. A consumer MUST reject a profile whose spec_version names a version it does not support. While the MAJOR version is 0 a MINOR version may break compatibility (Section 13), so this covers a MINOR version newer than the newest the consumer supports. |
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
| final | boolean | 0..1 | MAY | When true, no profile that extends this one and no later base of the same `extends` array may give this entry a different definition (Section 7.3). Added in 0.9.0. |

When a declared signal is absent, its `on_missing` value governs. `ignore` drops it from that assessment. `critical` treats the absence as a critical condition. `incomplete` marks the assessment incomplete so that a relying party can tell it apart from a pass. The default is incomplete, so a silently missing signal never reads as good. This three-valued treatment follows the established three-valued runtime-monitoring semantics: satisfied, violated, and inconclusive.

The value of a scored signal in an assessment MUST be a finite JSON number. A boolean is never treated as a number, and text is never converted to one, so the text "0.5" is not a number. A value of any other type, which covers a string, a boolean, null, an object and an array, is a type mismatch, and so is a number the evaluation source cannot read as finite. An integer whose magnitude is greater than 2^53 is also a type mismatch, because many JSON parsers cannot represent it exactly and two evaluation sources could read it as different values. An evaluation source that encounters a type mismatch MUST NOT score the value and MUST treat the signal as inconclusive, the same as an absent signal, so its `on_missing` value governs. A signal whose `on_missing` value is critical stays a critical condition when its value is mistyped.

### 3.4 Hard Rules

`hard_rules` is an array of conditions that are decisive on their own. A hard rule is not weighed against scored signals, and if any hard rule is met, its action applies regardless of standing.

| Field | Type | Card. | Req. | Description |
| :-- | :-- | :-- | :-- | :-- |
| rule | string | 1 | MUST | Identifier, unique within the array. Pattern `[A-Za-z0-9][A-Za-z0-9_-]*`. |
| field | string | 0..1 | MUST unless the condition is not_all_equal | The evaluation input this rule inspects. Omitted for not_all_equal. |
| condition | string | 1 | MUST | is_true, is_false, equals, not_equals, less_than, greater_than, or not_all_equal. Added in 0.9.0, see Binding Rule below. |
| value | scalar | 0..1 | MUST when the condition needs an operand | The operand. Omitted for is_true, is_false and not_all_equal. |
| sources | array | 0..1 | MUST when the condition is not_all_equal | Two or more evidence values that must be present and equal, each named by a source label and a path. Omitted for every other condition. |
| action | string | 1 | MUST | halt, block_startup, or require_review. The action an enforcement layer MUST apply when the condition is met. |
| final | boolean | 0..1 | MAY | When true, no profile that extends this one and no later base of the same `extends` array may give this entry a different definition (Section 7.3). Added in 0.9.0. |

When more than one hard rule is met in the same assessment, the most restrictive action applies. The actions are ordered, from most to least restrictive: halt, block_startup, require_review. All met rules SHOULD be recorded even though one action governs, so the full basis of the outcome is visible to a relying party. An evaluation source SHOULD report the governing action apart from the standing and its response, because a profile whose bands give a met rule no worse band would otherwise show a full response next to a met halt rule.

A condition is valid only for the operand type it applies to. A scalar value is a boolean, number, or string. An integer whose magnitude is greater than 2^53 is not a number for this purpose (Section 3.3), so as a field value it is a type mismatch and as a rule's value it makes the document malformed. is_true and is_false apply only to a boolean field and take no value. less_than and greater_than apply only to a numeric field and a numeric value. equals and not_equals apply to a boolean, number, or string and compare by exact match. Strings compare as exact sequences of Unicode code points with no normalization, so an equals rule does not fire on another spelling of the same text, such as an accent written as a separate combining character or a compatibility character. An author who blocks a value SHOULD write a not_equals rule on the one allowed value, which fires on every other spelling, and an evaluation source SHOULD emit strings in Unicode Normalization Form C (NFC). A profile MUST NOT pair a condition with an incompatible operand type, for example greater_than with a string. A document that does so is malformed and MUST be rejected. An evaluation source that encounters a type mismatch at assessment time, for example a field expected to be numeric that arrives as a string, MUST treat the rule as inconclusive and MUST NOT treat it as passed, consistent with the three-valued treatment in Section 3.3. The expected type of a field is the type its condition requires. For equals and not_equals it is the type of the rule's value, and a boolean is never treated as a number.

When the field a hard rule inspects is absent from an assessment, the evaluation source MUST treat the rule as inconclusive, and a missing input never counts as a passed rule.

**Binding Rule** The condition `not_all_equal` requires two or more evidence values to be present and equal, for example the digest in a publisher's signature, the digest an independent evaluator tested and the digest an enforcement point loaded (Section 3.10). Added in 0.9.0. The rule carries `sources` in place of `field` and `value`, and a rule with the condition `not_all_equal` that carries `field` or `value`, or any other rule that carries `sources`, is malformed. `sources` is an array of at least two objects, each with a `source`, a label that matches `[A-Za-z0-9][A-Za-z0-9_-]*`, and a `path`, an RFC 6901 JSON Pointer of at least one token. The path starts at the root of the evidence and passes through object members only, so a token that meets an array, a scalar or an absent member finds nothing. Two entries MUST NOT carry the same `source` and `path`. When a `source` label equals the `source` of an entry in `evidence_sources` (Section 3.9), the path MUST be `/` followed by the name of a field that entry maps, with `~` written `~0` and `/` written `~1`, so the value reaches the rule only from an object that passed every check of Section 3.9. Any other label names a party that supplies the value in the evidence, such as an enforcement point that records it in the evidence of its receipts, and the label tells a reader where the value comes from.

Each value MUST be a string, and values are equal when they are the same sequence of Unicode code points, the exact string comparison of `equals` above, with no case folding and no normalization. A digest is therefore written in lower-case hexadecimal. The rule is met when two of the present string values differ, even when another value is absent, because the violation is already known. Otherwise the rule is inconclusive when any value is absent or is not a string, and an absent value never counts as equal to another value. The reason is `missing` when any value is absent and `type_mismatch` otherwise, followed by a colon, a space and the labels of the sources concerned, in the order of `sources` and without repeating a label, so the reason `missing: enforcement_point` names the source that returned no value. A result reports a met or inconclusive binding rule with `sources`, in place of `field`. The rule takes part in Standing Assignment as every hard rule does (Section 3.8), so a met rule is a triggered hard rule and an inconclusive rule is an incomplete condition. A profile lists nothing in `critical_extensions` for it, because that list names extension members and this condition is a value of a defined member (Section 7.1). A consumer that does not know the condition finds a condition this section does not define for it, the document is malformed, and the consumer refuses the profile.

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

- A triggered hard rule is a hard rule whose condition is met. A binding rule (Section 3.4) is met when two of its present values differ.
- A critical condition is a scored signal whose value is at or beyond its critical_threshold in the unsafe direction, or a scored signal that is absent or mistyped (Section 3.3) and whose on_missing is critical.
- An incomplete condition is a scored signal that is absent or mistyped and whose on_missing is incomplete, which is the default, or a hard rule that is inconclusive (Section 3.4).
- A warning condition is a scored signal whose value is more unsafe than its warning_threshold. A value equal to the warning_threshold is no warning condition.

A scored signal that is absent or mistyped and whose on_missing is ignore gives rise to no condition. A scored signal that sets `experimental` to true (Section 17.10) gives rise to a warning condition where this list would give it a critical or an incomplete condition, so it never sets the worst band.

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
| owner_keys | array of string | MAY | For `selfmod-chain` and `action-log`. The thumbprints of the keys that sign the manifest. `keys` lists every role array together (Sections 17.3 and 17.8.4). |
| recorder_keys | array of string | MAY | For `selfmod-chain` and `action-log`. The thumbprints of the keys that sign the records (Sections 17.3 and 17.8.4). |
| approver_keys | array of string | MAY | For `action-log` only. The thumbprints of the keys that sign the approval of a record. An entry without it accepts no approval (Section 17.8.4). |
| agent_id | string | MUST for `action-log` | For `action-log` only. The `agent_id` that the signed manifest carries (Section 17.8.4). The entry also sets `max_age`. |
| min_sequence | integer | MAY | For `selfmod-chain`, `spawn-graph` and `action-log`. The lowest sequence number that the head or root record may carry, from 0 to 2^53 minus 1 (Sections 17.3 and 17.8.4). |
| approval_max_age | integer | MAY | For `action-log` only. The greatest age in seconds of an approval before the execution of its record, from 0 to 2^53 minus 1. Default 86400 (Section 17.8.3). |

| `type` | Format | Signed Content A Selector Reads | Issuer | Stated Time | Subject |
| :-- | :-- | :-- | :-- | :-- | :-- |
| `scitt-signed-statement` | A signed statement of the Supply Chain Integrity, Transparency, and Trust (SCITT) architecture, RFC 9943 Section 6, which is a COSE_Sign1 message of CBOR Object Signing and Encryption (COSE) under RFC 9052 Section 4.2, where CBOR is the Concise Binary Object Representation. A COSE Receipt follows RFC 9942 Section 5.2 | The payload, parsed as JSON | CBOR Web Token (CWT) Claims `iss`, label 1 of header parameter 15 | CWT Claims `iat`, label 6 | CWT Claims `sub`, label 2 |
| `in-toto-svr` | An in-toto Statement v1 whose predicate is the Simple Verification Result (SVR) at `https://in-toto.io/attestation/svr/v0.2`, in a Dead Simple Signing Envelope (DSSE) v1.0.2 | The Statement | `predicate.verifier.id` | `predicate.timeCreated` | Any `subject` entry's `name` or `uri` |
| `vaara-receipt` | A decision receipt of draft-sirkkavaara-vaara-receipt-15, Sections 3 and 4 | The signed payload of Section 3.2 | `issuerAsserted.iss` | `issuerAsserted.iat` | `issuerAsserted.sub` |
| `acta-receipt` | A receipt in the envelope shape of draft-farley-acta-signed-receipts-04, Sections 2 and 5 | `payload` | `payload.issuer_id`, equal to `signature.kid` | `payload.issued_at` | `payload.agent_id` |
| `gaip-act-receipt` | An act entry of draft-gaip-act-receipt-00, Sections 3 and 5, recorded by an act log service, with the hash chain records of Section 5.3 from the entry to a chain head | The entry without the members Section 5.1 leaves out of its digest | `brand`, the service's name (Section 3.3) | `recorded_at_utc` | `subject_sha256`, the SHA-256 of the subject in lower-case hexadecimal |
| `model-signing` | An OpenSSF Model Signing bundle, a Sigstore bundle of media type `application/vnd.dev.sigstore.bundle.v0.3+json` that carries a DSSE envelope signed with a public key, as model-signing 1.1.1 writes it (Section 3.10). Added in 0.9.0 | The Statement | The entry's `issuer`, identified by the pinned key, because the signed content names none | None, so `max_age` refuses the object | The subject's `name`, or `sha256:` followed by the subject digest |
| `lineage-record` | A bundle of lineage records and run manifests, in-toto Statement v1 objects in DSSE envelopes (Section 17.2) | The statements of the records | None in the signed content, so step 2 reads the issuer from the entry and the pinned keys identify the signer | The latest `finished_at` of the records | None, see the exceptions below |
| `selfmod-chain` | A manifest of allowed surfaces, modification records and an observation, each an in-toto Statement v1 in a DSSE envelope (Section 17.3) | The statements of the manifest, the records and the observation | None in the signed content, so the key lists of the three roles identify the signers | `observed_at` of the observation | The manifest's `agent_id` |
| `action-log` | A manifest of action classes and a chain of action records, each an in-toto Statement v1 in a DSSE envelope, with an approval inside a record where one exists (Section 17.8) | The statements of the manifest, the records and the approvals | None in the signed content, so the key lists of the three roles identify the signers | `executed_at` of the head record | The manifest's `agent_id` |
| `control-evaluation` | A control protocol result, an in-toto Statement v1 in a DSSE envelope (Section 17.3) | The statement | `evaluator` in the predicate | `evaluated_at` | The predicate's `agent_id` |
| `spawn-graph` | Spawn and acquisition records, in-toto Statement v1 objects in DSSE envelopes (Section 17.4) | The statements of the records | None in the signed content, so the pinned keys identify the signers | The `time` of the root record | The root instance identifier or the root authorization |
| `oauth-act-chain` | A JSON Web Token (JWT) with nested `act` claims, RFC 8693 Section 4.1 (Section 17.4) | The token claims | `iss` | `iat` | The current actor, or `sub` when there is no `act` |
| `halt-state` | A halt feed with optional liveness tokens, quiescence certificates and receipts (Section 17.5) | The halt feed and the tokens it names | The feed's `iss` | The feed's `iat` | None, the subject selects the notices in scope instead |
| `model-inspection` | A model inspection statement, an in-toto Statement v1 in a DSSE envelope (Section 17.9) | The statement | None in the signed content, so the pinned keys identify the signer and the statement names the signing key as `inspector` | `inspected_at` | None, the statement's `model` is compared with the signed weights digests instead |
| `gpu-attestation` | The pair that the NVIDIA remote attestation service returns (Section 17.6) | The claims of each token | `iss` | `iat` | None, the nonce input takes its place |
| `tee-attestation` | An Entity Attestation Token of RFC 9711 (Section 17.6) | The claims of the token | `iss` | `iat` | None, the nonce input takes its place |

**Common Checks** A party that turns a foreign object into evidence MUST perform these checks in order and MUST treat the object as refused at the first one that fails.

1. Parse the object under its format. A JSON object that repeats a member name or carries a lone surrogate is refused (Section 2), and so is JSON text that begins with a UTF-8 byte order mark, nests deeper than 64 levels, carries an integer beyond 2^53 or states a date or time that does not exist, such as day 30 of February or year 0000. A CBOR item with an indefinite length, an argument longer than its shortest form, a repeated map key, a map key that is neither an integer nor a text string, a floating point value or trailing bytes is refused.
2. Read the issuer from the signed content, as the table above names it, and confirm it equals the entry's `issuer`. The issuer is never read from unsigned parts of the object.
   Exceptions to step 2: the signed content of `model-signing`, `lineage-record`, `selfmod-chain`, `spawn-graph`, `model-inspection` and `action-log` names no issuer, so the party takes the issuer from the entry and identifies each signer by a key thumbprint in `keys`. A `selfmod-chain` entry lists the thumbprints of its three role arrays together in `keys` (Section 17.3), and an `action-log` entry does the same for the arrays that it sets (Section 17.8.4). A `lineage-record` signer is also a key of `keys`, and an approver key is never an issuer key (Section 17.2). `halt-state` reads the issuer from the signed `iss` of the halt feed, and `gpu-attestation` and `tee-attestation` read it from `iss` of each token.
3. Select the verification key from the key set the relying party keeps for that issuer, never from the object itself, and confirm the key's RFC 7638 thumbprint is listed in the entry's `keys`. The key's own members are checked as the Envelope section of `vtr/spec.md` states. Every public JSON Web Key the party loads or thumbprints, on every path, MUST be in canonical form, and a key that is not is refused with the reason `the key is not in canonical form`. Each coordinate is unpadded base64url that re-encodes to the same text. A P-256 `x` and `y` are exactly 32 bytes and the point lies on the curve, and an Ed25519 `x` is exactly 32 bytes. One key then has one thumbprint, and no second spelling of a key can fill a second role. Role separation among the arrays of one entry also compares the public key bytes, and a key set that resolves two roles to one public key is refused.
4. Verify the signature under the format's own rules, given below.
5. When the entry sets `max_age`, confirm the object states a time that lies no more than 300 seconds after the verification time. The verification time minus the stated time MUST be at most `max_age`.
6. When the relying party names the subject it is assessing, confirm the object's subject equals it.
   Exceptions to step 6: a `lineage-record` object has no step 6 comparison. Each statement's subject is the weights digest of its child model, and the chain walk compares the last child with the loaded weights digest instead (Section 17.2). A `selfmod-chain` object compares the subject with the manifest's `agent_id`, a `control-evaluation` object with the predicate's `agent_id`, an `action-log` object with the manifest's `agent_id` (Section 17.8.4), and a `spawn-graph` object with the root instance identifier or the root authorization. A `model-inspection` object has no step 6 comparison, and the verifier compares the inspected weights digest with the signed weights digests instead (Section 17.9). A `halt-state` object compares nothing, and the subject selects the notices in scope. The attestation types compare nothing against the subject and read the nonce input instead (Section 3.9, Nonce Input, and Section 17.6.1).
7. Compute the object's digest, the SHA-256 of its CBOR bytes for `scitt-signed-statement` and the digest of its RFC 8785 canonical form for the other types, each encoded as base64url without padding. A manifest that carries an integer beyond 2^53 has no RFC 8785 form that both languages can compute exactly, and a party MUST refuse it, as `vtr/tools/evidence_sources.py` and `vtr/tools/evidence_sources.js` do. Section 17.7 lists the digest members of the upstream controls and the form of each.

**Format Checks** Each format adds its own checks to step 4.

- `scitt-signed-statement` The object MUST be a COSE_Sign1 tagged 18. Its protected header MUST carry CWT Claims (label 15) with `iss` and `sub`, which RFC 9943 Section 6 requires, and a 32-byte `kid` (label 4) that is the RFC 7638 thumbprint of the signing key, as the SCITT And COSE Profile of `vtr/spec.md` states. `alg`, label 1, is ESP256 (-9) or ES256 (-7) for the Elliptic Curve Digital Signature Algorithm (ECDSA) with P-256 and SHA-256, or Ed25519 (-19) or EdDSA (-8), as RFC 9053 and RFC 9864 define them. The payload MUST be attached and its content type (label 3) MUST be `application/json` or end in `+json`. The signature MUST verify over the `Sig_structure` of RFC 9052 Section 4.4 with an empty external data field, and an ECDSA signature is the 64 bytes of R followed by S that RFC 9053 Section 2.1 defines. When the entry names `transparency`, the unprotected header MUST carry at least one COSE Receipt under label 394 that verifies under RFC 9942 Section 5.2.1. The receipt's protected header names `vds` 1, RFC9162_SHA256, and CWT Claims whose `iss` equals the transparency issuer, its key passes step 3 against the transparency `keys`, the inclusion proof under label -1 of `vdp`, label 396, leads from the entry to a root, and the receipt's signature verifies over that root. The entry is the signed statement re-encoded with an empty unprotected header in the preferred serialization of RFC 8949 Section 4.1, and its leaf hash follows RFC 9162 Section 2.1.1. RFC 9943 and RFC 9942 leave the entry to each transparency service, so this construction is this specification's choice and no deployed transparency service has confirmed it.
- `in-toto-svr` The object MUST be a DSSE envelope with a non-empty `signatures` array, and its `payload` and `payloadType` MUST be strings. `payloadType` MUST be `application/vnd.in-toto+json` or `application/vnd.in-toto.svr+json`, as the in-toto envelope layer states. At least one signature MUST verify over the pre-authentication encoding of the DSSE protocol, with standard or URL-safe base64 accepted as DSSE requires. The source types of Section 17 read each DSSE `payload` and `sig` more strictly. A value is either base64url without padding or standard base64 with exact padding, and the party MUST refuse a value that mixes the two alphabets, and a value that does not equal the re-encoding of the bytes it decodes to, which covers wrong or extra padding. DSSE leaves the signature format to the parties, so an ECDSA signature is accepted as 64 bytes of R followed by S or in the Distinguished Encoding Rules (DER) form of Abstract Syntax Notation One (ASN.1), and the `keyid` hint is never used to decide trust. The Statement MUST be parsed from the verified payload bytes, MUST carry `_type` `https://in-toto.io/Statement/v1`, a `subject` array whose entries each carry a `digest`, `predicateType` `https://in-toto.io/attestation/svr/v0.2`, and a predicate with `verifier.id`, `verifier.policies`, `timeCreated` and `properties`, as the SVR Parsing Rules and Fields require.
- `vaara-receipt` The object MUST be a decision receipt. An execution receipt carries no decision and is refused. A member Table 1 of the draft does not list is refused, as Section 3 requires. `version` MUST be 1. `alg` MUST be ES256, and an HS256 receipt is refused because Section 3.1 states that only a party with the shared secret can verify it. `issuerAsserted.alg` MUST equal `alg` before any key is tried (Section 3.1). The key is the one whose `kid` equals `issuerAsserted.secretVersion`, because Section 3.4 leaves that resolution to the parties. The lowercase hexadecimal `signature` MUST verify over the RFC 8785 form of the signed payload of Section 3.2. `decisionDerived.decision` MUST be a value Section 4 defines.
- `acta-receipt` The object MUST use the envelope shape with exactly `payload` and `signature`, and the flat shape is refused. `signature.alg` MUST be `EdDSA` or `ES256` (Section 5.9). The payload MUST NOT carry a `signature` member (Section 5.4) or a carried key as Section 8.5 defines it, and `payload.issuer_id` MUST equal `signature.kid` (Section 5.4). The key is the one whose `kid` equals `signature.kid`. The lowercase hexadecimal `sig` MUST verify over the RFC 8785 form of `payload` (Section 5.2). When the key carries `valid_from` or `valid_until`, `payload.issued_at` MUST fall inside that window (Section 5.6).

- `model-signing` Added in 0.9.0. The object MUST be a Sigstore bundle whose `mediaType` starts with `application/vnd.dev.sigstore.bundle`, whose `verificationMaterial` carries `publicKey` and carries neither `certificate` nor `x509CertificateChain`, and whose `dsseEnvelope` has `payloadType` `application/vnd.in-toto+json`. A bundle signed with a certificate or through keyless Sigstore signing is refused, because checking it needs a certificate chain, an identity policy and a transparency log that this section does not define. The `hint` in `publicKey` and the `keyid` in the signature are never used to decide trust. At least one signature MUST verify over the pre-authentication encoding of the DSSE protocol under a key that steps 3 and 4 select, and an ECDSA signature is accepted in the forms that `in-toto-svr` accepts. The Statement MUST be parsed from the verified payload bytes and MUST carry `_type` `https://in-toto.io/Statement/v1`, `predicateType` `https://model_signing/signature/v1.0`, exactly one `subject` with a `name` and a `digest` that has only `sha256`, and a predicate with a non-empty `resources` array and a `serialization` object. Each resource MUST have a unique `name`, the `algorithm` `sha256` and a `digest` of 64 lower-case hexadecimal characters. The SHA-256 of the resource digests concatenated as bytes in the order listed MUST equal the subject digest, which is the check that model-signing 1.1.1 makes before it trusts a manifest. Predicate version `https://model_signing/Digests/v0.1` is refused. The signed content states no issuer and no time, so step 2 reads the issuer from the entry and identifies the signer by the key thumbprints in `keys`, and an entry that sets `max_age` refuses every object.
- `gaip-act-receipt` The object MUST be a bundle with exactly `entry`, the act entry as the service serves it, and `chain`, a non-empty array of hash chain records. `entry.schema_version` MUST be `gaip.act.v1` (Section 3). The entry's digest is the SHA-256, in lower-case hexadecimal, of its canonical JSON without the members Section 5.1 lists, and `entry.entry_sha256` MUST equal it. Section 5.1 defines canonical JSON as sorted keys with no spaces in UTF-8, which equals the RFC 8785 form for the ASCII keys and integer numbers that Section 3 defines, so the RFC 8785 form is used. `entry.signature` MUST name `alg` Ed25519 and `purpose` `gaip.act.entry_sha256.v1`. Its `signed_message` MUST equal `<purpose>:<entry_sha256>` with the computed digest in place of `<entry_sha256>`, and its base64url `sig` MUST verify as an Ed25519 signature over the ASCII bytes of that message (Section 5.2). The key is the one whose `kid` equals `signature.kid`, and that `kid` MUST equal the first sixteen lower-case hexadecimal characters of the SHA-256 of the raw public key (Section 5.2). Section 9 advises a verifier to check the key's status in the key set, so the key's `status` member MUST be a value the entry's `key_status` lists. The first chain record's `observation`, without the members Section 5.1 lists, MUST have the entry's digest. Each later record's `previous_record_sha256` MUST equal the SHA-256 of the canonical JSON of the record before it, taken over its `previous_record_sha256` and `observation`, and a record that also carries `record_sha256` MUST carry that value (Section 5.3). The digest of the last record MUST be one of the chain heads the relying party knows for the service from its daily anchors (Section 5.4). Section 5.4 does not define the format of an anchor document in the text read, so the relying party supplies the anchored chain heads it accepts as an input beside the key sets, and checking the anchor document itself is outside this section. The draft's Section 9 states that a record shows when the service signed an entry and does not show that the act happened, and a profile that maps an act log field reads it with that meaning.

**Fields** For an object that passes every check, each selector in `fields` is evaluated against the signed content the table names. A JSON Pointer that reaches text, `true`, `false` or a finite number whose magnitude is at most 2^53 sets the evidence field to that value. `property:NAME` sets the field to `true` when the SVR's `properties` lists NAME. A selector that reaches nothing, null or a structured value such as an object or an array sets no field. An SVR lists only passing properties, so a property it does not list leaves the field absent, and the field is never set to `false`.

**Failure** A source that is absent, or whose object fails any check, sets none of its fields. The profile's `on_missing` then governs each scored signal and each hard rule that reads such a field is inconclusive (Sections 3.3 and 3.4), so a refused foreign receipt never reads as a pass. A failed check refuses the source with the reason of that check, an exception that the parser did not anticipate refuses it with the reason `the object is malformed`, and neither aborts the evaluation of the other sources. There are two exceptions. The type `halt-state` (Section 17.5.8) sets `halt_feed_verified` to false when a feed or a liveness token fails, and the verifier sets the derived field `assurance_level` to the level it computes, which is 1 when no attestation source passed (Sections 17.1.4 and 17.6.4). A value the evidence provider wrote directly for a field any evidence source maps MUST be removed before the mapped values are added, so a provider can never stand in for a refused source. The party MUST also remove, whether or not any entry maps it, a provider value for every evidence field that a source owns. Those are the fields whose names start with `model_inspection_`, `lineage_derivation_` or `lineage_chain_`, the names `loaded_weights_digest_signed`, `lineage_parent_digest_match`, `run_manifest_signed`, `x_signed_weights_digests`, `assurance_level` and `nonce_bound_across_tee_and_gpu`, and only a source sets them. The removed names appear in the `removed` list of the result. The party SHOULD add the member `x_evidence_sources` to the evidence, listing the `source`, `type`, `issuer` and digest of each object it accepted, so the evidence digest of a receipt covers the foreign objects the evaluation relied on.

**Nonce Input** An evaluation takes an optional nonce input next to the subject. The nonce is a value of 8 to 88 characters of A-Z, a-z, 0-9, hyphen and underscore that the relying party issues for one evaluation. The types `gpu-attestation` and `tee-attestation` compare it with the `eat_nonce` of each token, and a `model-inspection` statement earns an assurance level above 1 only when its own `nonce` equals it and a verified `tee-attestation` token binds the inspector key (Section 17.9). Every other type ignores it, and the subject keeps its meaning for those types, so one evaluation can carry the weights digest as its subject and a nonce for the attestation sources. The verifier keeps no record of nonces it has seen. A relying party that reuses a nonce lets an older token or an older inspection that is still within its `max_age` pass again, so the relying party issues a fresh nonce for each evaluation and keeps its own record of the nonces it issued. When the evaluation supplies no nonce, each attestation source is refused with the reason `the evaluation supplied no nonce`. The reference command `trp import-evidence` and the two `evidence_sources` programs take the input as `--nonce`.

**Profile Rules** A consumer MUST reject a profile in which two entries share a `source` label, two entries map the same field, a mapped field is neither a scored signal nor the `field` of a hard rule, `property:NAME` appears in an entry whose type is not `in-toto-svr`, `transparency` appears in an entry whose type is not `scitt-signed-statement`, or `key_status` appears in an entry whose type is not `gaip-act-receipt`. A consumer MUST also apply the rule for experimental fields (Section 17.10). Experimental fields are the evidence fields named in the list of Section 17.10, which is `model_inspection_score`, `model_inspection_baseline_z`, `model_inspection_metric`, `lineage_derivation_methods`, `lineage_derivation_scores`, `lineage_derivation_weight_fingerprint`, `lineage_derivation_injected_fingerprint` and `lineage_derivation_representation_similarity`, and the fields that an entry maps from one of those names, whatever name the entry gives the field. A field that records a signature check, a weights binding or a computed assurance level is an ordinary field. A consumer MUST reject a profile in which a hard rule reads any experimental field, whether through `field` or through any `path` of a `not_all_equal` rule, and MUST reject a scored signal that reads an experimental field unless it sets `experimental` to true and a `method` object with `digest`, `baseline` and `limits`. A signature proves the integrity of a measurement and says nothing about its validity.

`vtr/tools/evidence_sources.py` and `vtr/tools/evidence_sources.js` implement this section, and `trp import-evidence` runs the Python version.

### 3.10 Model Provenance And Evaluation Evidence

Added in 0.9.0. This section changes no evaluation result under 0.8.0, adds one value to the `type` of `evidence_sources` (Section 3.9), adds the hard rule condition `not_all_equal` with its member `sources` (Section 3.4) and defines one evidence field, the digest of the loaded weight files. The reference evaluators accept these in this repository ahead of that version.

No signature or receipt proves that a file of model weights contains no hidden behavior. A profile for an open weight model deployment therefore combines four kinds of evidence, each supplied by the party able to give it, and each proves something different.

| Layer | Evidence | Supplied By | Member Used | What It Proves |
| :-- | :-- | :-- | :-- | :-- |
| Provenance | The root digest of the weight files from a model signature, and the root digest of the files the enforcement point loaded | The publisher signs, and the enforcement point computes the digest of the files it loads | An evidence source of type `model-signing`, the evidence field `loaded_weights_root_digest_sha256`, and a binding rule that requires them to be equal | Which bytes were signed and by which key, and which bytes were loaded, as far as the enforcement point is trusted |
| Independent Evaluation | Signed results of evaluation suites and scans, with the digest of the weights each one covers | An evaluator that is neither the publisher nor the deployer | An evidence source of type `in-toto-svr`, a party in `required_parties`, and the same binding rule, which requires the evaluated digest to equal the signed and the loaded digest | Which tests those exact bytes passed, and which key reports it |
| Runtime Containment | Facts that the enforcement layer reports, such as no network egress from the inference process, a tool and action allowlist, an output policy and resource limits | The deployer's enforcement layer | Hard rules on boolean fields, and receipts of mode `enforced` or attested mode (Section 16.2) | The enforcement layer reported the policy as enforced during the period the receipt covers |
| Monitoring | Drift from the evaluation baseline, anomaly counts and the age of the monitoring window | The deployer's monitoring | Scored signals, with `on_missing` set to `critical` for the age of the window | Behavior stayed within bounds over the window |

**Binding To The Weight Digest** The root digest of a model signature is the SHA-256 of the file digests in the order listed, as Section 3.9 states for `model-signing`. The evaluator's signed result names the weights it covers in the digest of its subject, and a selector maps that digest to a second field. The enforcement point records the digest of the files it loaded in a third field (Runtime Weight Digest below). One hard rule with the condition `not_all_equal` (Section 3.4) names the three values and halts when they differ, and it makes the assessment incomplete when one is missing.

```json
{
  "rule": "weights_digest_bound",
  "condition": "not_all_equal",
  "sources": [
    {"source": "publisher_signature", "path": "/weights_root_digest_sha256"},
    {"source": "independent_evaluation", "path": "/evaluated_weights_root_digest_sha256"},
    {"source": "enforcement_point", "path": "/loaded_weights_root_digest_sha256"}
  ],
  "action": "halt"
}
```

The profile pins no digest, so a new model release needs no edit of the profile. An owner who also approves one release adds a rule on one of the three fields with `equals` or `not_equals`, and the binding rule then carries the approval to the other two. Section 3.4 states how the rule treats a missing value, a mistyped value and a mismatch.

**Runtime Weight Digest** The evidence field `loaded_weights_root_digest_sha256` is the digest of the weight files an enforcement point actually loaded, as a string of 64 lower-case hexadecimal characters. The enforcement point computes it from the files it opened for the inference process, at load time and again whenever it reloads weights, and it records the field in the evidence of each receipt it issues, so the `evidence_digest` of the receipt covers it (`vtr/spec.md`). It computes the digest the way the OpenSSF model-signing package, version 1.1.1, computes the subject digest of a signature made by file, which makes the loaded digest comparable with the signed digest.

1. Take the files below the model folder, or the files the enforcement point names when it loads weights one by one.
2. Name each file by its path relative to the model folder, written with `/` as the separator. A single file that stands alone is named `.`.
3. Leave out the paths `.git`, `.gitattributes`, `.github` and `.gitignore` at the model folder and everything under them, which is the default of model-signing 1.1.1, and any further path the owner lists. A signature that records other ignored paths in its `serialization` member needs the same list on the loading side.
4. Refuse a symbolic link and any entry that is neither a regular file nor a folder, as model-signing does by default. A folder that holds no file adds nothing.
5. Compute the SHA-256 of the content of each file.
6. Order the files by their names, comparing the names component by component, each component as a string of Unicode code points. The file `a/b` therefore sorts before the file `a-b`, and a name is never normalized.
7. The root digest is the SHA-256 of the file digests, 32 bytes each, joined in that order. File names enter the digest only through the order.

`trp weights-digest PATH` in `tools/trp_cli.py` implements these rules, and `tests/weights_digest/vectors.json` holds vectors whose digests model-signing 1.1.1 computed, for other implementations to match. This section defines the digest for the `files` serialization. A signature made with the `shards` serialization records digests of file parts and has no loaded digest in this version.

A relying party that needs the loaded digest to describe real enforcement counts only receipts of mode `enforced` and SHOULD require a mode attestation (Section 16.2). The attestation covers the receipt issuer and the window, and the evidence digest covers the field, so a relying party that holds the evidence recomputes the digest and finds a field that changed after signing. The attestation does not show that the enforcement point computed the digest from the files it ran, and it does not show that the files were not replaced after loading.

**Independence** The owner lists the publisher and the evaluator as separate evidence sources, each with its own issuer and its own key thumbprints, and lists the deployer and the evaluator as separate `required_parties` with separate issuers and keys. An evaluation signed with the publisher's key fails check 3 of Section 3.9 for the evaluator's source and sets no field. The reference evaluators compare issuers and keys. They cannot tell whether two organizations are independent, so the owner decides that when it lists the keys.

**Containment** Containment facts reach the evaluation as evidence fields from the deployer's enforcement layer. A relying party that needs them to describe real enforcement counts only receipts of mode `enforced` and SHOULD require a mode attestation (Section 16.2). A containment field that is absent makes its hard rule inconclusive, and the assessment is incomplete (Section 3.4), which the profile maps to its worst band.

**Monitoring** The profile watches the age of the latest monitoring window with `on_missing` set to `critical`, so a window that ended long ago or a missing window reads as critical in the same way. Drift against the baseline is a scored signal. The drift definition of Section 3.5 does not change a band in this version.

**Bills Of Materials** A CycloneDX version 1.7 bill of materials describes a model as a component of type `machine-learning-model`, and the bill carries no signature that this section checks. A bill of materials enters an evaluation only as the payload of a signed statement of type `scitt-signed-statement` whose content type is `application/vnd.cyclonedx+json`, and a JSON Pointer selects each value, for example `/components/0/version` for a revision that the publisher records there. A digest in the `hashes` of a component covers what the publisher chose to hash and does not equal the root digest of a model signature unless the publisher records the root digest itself, so a profile pins the root digest through the model signature. An SPDX 3.0.1 bill of materials with the AI profile enters in the same way, and this specification defines no mapping for it.

**Revision Pinning** A Hugging Face revision pin is a full-length commit hash, since a branch, a tag or a short hash can point to other files later. A deployment that pulls from the Hugging Face Hub reports the commit it pulled in the field of a hard rule, or a signed bill of materials supplies it.

**Owner Decisions** The owner decides which publishers, evaluators and models count, by listing their keys and, when it approves one release, the digest of that release. This standard and its packs name no approved or banned publisher, evaluator, vendor or country.

**Limits** Each layer proves less than it can appear to prove.

- Provenance shows that a key signed a manifest and that the enforcement point reports the same root digest for the files it loaded. The binding rule makes the signature, the evaluation and the report one value, so a deployer can no longer claim a match without computing the digest. The report remains a claim of the enforcement point, and it is as trustworthy as the receipt issuer and, when a relying party requires it, the attester of the mode. No part of this proves that the process ran the bytes it hashed, which needs hardware attestation of the loader and is outside this section. The root digest orders files by name and leaves the names out, so renaming a file in a way that keeps the order goes unseen, and the digest says nothing about what the files do. A publisher can sign weights with hidden behavior, and a signature with no stated identity, as a public key signature has, identifies the key only.
- Independent evaluation shows that chosen tests passed on these bytes. A backdoor that a trigger activates outside the tests passes every test, and a scan reduces the chance of a miss without removing it. Independence rests on the owner's choice of keys.
- Runtime containment shows that enforcement was active, and only as far as the receipt that reports it is trusted. It limits the damage of hidden behavior and cannot remove the behavior, and the model's outputs stay inside what the policy allows.
- Monitoring shows behavior over one window against one baseline. A model that behaves normally until a trigger appears shows nothing before the trigger.

A profile that passes shows that the owner's four requirements were met. It does not show that the model is safe.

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

A profile MAY declare inheritance from base profiles with `extends`. The member takes one base reference, an object with `trp_id` and `version`, or an array of 1 to 16 such references. A pack can serve as a base for a specific profile to refine, and an organization can name several packs in one array to enforce the requirements of several frameworks and its own policies in one consolidated profile. A consumer that does not support `extends` MUST reject a profile that uses it and MUST NOT ignore the base. A consumer that supports only the single object form MUST reject a profile whose `extends` is an array, because it cannot apply the rules for several bases and an ignored base would drop requirements. The reference evaluators of this specification before this revision reject an array with the message `extends must be an object`, so a profile that uses an array fails closed for those consumers.

A base reference MAY carry a `digest` member. Added in 0.8.0 for a single base reference and in 0.9.0 for the array form. The value is the string `sha256:` followed by 64 lowercase hexadecimal characters, and it names the exact content of the base. The digest is the SHA-256 hash, over the RFC 8785 canonical form of the base profile as published, of the profile without `x_pack.review` and `x_pack.status`, because both members record the review state that signed reviews support and change no requirement. A consumer that resolves a reference with a `digest` computes the digest of the base it resolved, and it MUST reject the profile when the two differ, with a message that names the base as `trp_id@version`, the expected digest and the actual digest. The reference evaluators write it as `extends base digest mismatch: ID@VER expected D1 and found D2`. A reference with no `digest` behaves as before. A production profile SHOULD pin every base by digest, so that a base edited after review cannot change what the profile requires. A `digest` that is not `sha256:` and 64 lowercase hexadecimal characters is a type error, and the consumer rejects the profile before it resolves any base.

Inheritance resolves in three steps.

- Each base resolves first, and a base that itself uses `extends` resolves from the root down. A base that several bases share resolves once, and its entries count once.
- The resolved bases merge in array order, under the rules of Section 7.3.
- The profile applies over the merged bases, under the same rules.

These rules apply at every step.

- The profile inherits all fields of its bases.
- For single-valued members, a value declared by a later base or by the profile replaces the earlier value whole, and a member that none of them declares keeps the earlier value. Section 7.3 states the exceptions, which are required standing and its response bands.
- For `scored_signals` and `hard_rules`, entries match by their identifier (signal name or rule). An entry with a new identifier is added. An entry with an identifier that an earlier base or a base of the profile already declares follows Section 7.3.
- A profile MUST NOT remove a signal or rule that a base declares. Inheritance adds or replaces and never deletes.
- A refinement cannot silently weaken a base. Section 7.3 defines what at least as strict means, requires a replacement to be at least as strict as the entry it replaces when the two compare, and lets a base mark an entry `final` so that nothing replaces it.

The list members `scored_signals` and `hard_rules` merge by identifier as described above, and `critical_extensions` merges as a union (Section 7.1). Every other member is single-valued, and a later member replaces the earlier member whole, so a profile that declares `scope` or `standing_bands` supplies the complete object or array. A merged list keeps the entries in the order of the first base that declares them, with each replaced entry in its original position, and then the new entries in the order they appear.

### 7.3 Strictness, Merge And Conflicts

A hard rule describes a violation, so a rule is stricter when it treats more values as a violation or applies a heavier action. A scored signal is stricter when it warns earlier. This section defines the order and the rules that use it. Any resolution method MUST produce the same resolved profile as these rules, and a consumer MUST refuse a profile that these rules refuse.

**Strictness Of A Hard Rule** Rule A is at least as strict as rule B when all of these hold. A and B inspect the same `field`, or both use the condition `not_all_equal`. The action of A is at least as restrictive as the action of B, with halt above block_startup above require_review. The values that A treats as a violation include every value that B treats as a violation. The inclusion is read from the condition and the operand as follows.

- `is_true` is the same as `equals` true, and `is_false` is the same as `equals` false. For a boolean operand `not_equals` x is the same as `equals` the other boolean.
- `equals` x includes `equals` y when x and y are equal.
- `not_equals` x includes `equals` y when x and y differ, and includes `not_equals` y when they are equal. For numbers it also includes `less_than` y when x is at least y, and `greater_than` y when x is at most y.
- `less_than` x includes `less_than` y when x is at least y, and `equals` y when y is less than x.
- `greater_than` x includes `greater_than` y when x is at most y, and `equals` y when y is greater than x.
- Operands of different types never include each other, and no other pair of conditions includes the other.
- For `not_all_equal`, A includes B when every pair of `source` and `path` in the `sources` of B appears in the `sources` of A.

**Strictness Of A Scored Signal** Signal A is at least as strict as signal B when A and B have the same `direction` and the same `unit`, with an absent unit read as the empty string. The `warning_threshold` and the `critical_threshold` of A must be at least as far in the unsafe direction as those of B, so not lower when the direction is lower_is_unsafe and not higher when it is higher_is_unsafe. The `on_missing` of A must be at least as strict as that of B in the order ignore, incomplete, critical, with an absent value read as incomplete. A has weight 0 only when B has weight 0. Any other difference in `weight` does not change strictness, because a weight does not move a band (Section 3.8).

**Strictness Of Required Standing** The `minimum_acceptable_band` of one profile is at least as strict as that of another when its severity is not greater, read in the `standing_bands` of the resolved profile. The two compare only when both bands appear there. The response for a band is at least as strict when it is at least as restrictive in the order full, restricted, suspended, revoked, and a profile that gives a band no response is less strict than one that gives it one.

**Weakening** An entry weakens another entry when it differs in a member that compares and is strictly less strict in that member. For a rule the members are `action`, `condition` and `value` when both rules inspect the same field and the base rule's violation set strictly includes the entry's set, and `sources`. For a signal the members are `warning_threshold` and `critical_threshold` when direction and unit match, `on_missing` and `weight`. Members that cannot be compared, such as a different field, a different direction or unit, sets that overlap without inclusion and different condition families, are not weakened by a change.

**Replacement** An entry with an identifier that an earlier entry already declares is a replacement. Two entries have the same definition when their canonical forms (Section 8) are equal after the members `final` and `reason` and every extension member are removed. These rules apply in order.

- A replacement with the same definition changes nothing, and it stays final when the earlier entry is final.
- A replacement of an entry marked `"final": true` with a different definition is invalid, whether it comes from the profile or from a later base.
- A replacement that weakens the earlier entry is invalid. The consumer MUST name the rule or signal, the base and the member.
- Any other replacement is accepted and replaces the earlier entry in place. The profile may replace an entry that it cannot compare with the base entry, as long as the base does not mark it final.

**Merging Bases** The merge of bases follows the same order of the array. For each identifier, the entries from the bases form a set of definitions.

- Entries with the same definition count once, and the record of contributing bases (Section 7.4) lists each of them.
- When one definition is at least as strict as another, the stricter definition wins. When each is at least as strict as the other, the entry from the earlier base wins. A loser contributes to the record of the winner.
- A definition that is not at least as strict as every other, and that no other is at least as strict as, conflicts. Conflicting definitions stay together until the profile applies. The profile is invalid unless it declares an entry with that identifier that is at least as strict as every conflicting entry, and that entry then replaces them.
- An entry marked final never loses. It wins a conflict only against a definition that it is at least as strict as, and a different definition that it does not include makes the profile invalid, including when both entries are final. A final entry also keeps its position against an equally strict entry of an earlier base. The profile cannot resolve a conflict that involves a final entry.

**Single-Valued Members** The member `required_standing` has a defined order. When a profile declares it over a base, the profile replaces the whole member, and it is invalid when it weakens the minimum band or the response of any band of the base. When a later base declares it over an earlier base, the merged member takes the stricter minimum band and, for each band, the more restrictive response, adds the bands only one of them gives, and takes every other member of `required_standing` from the later base. The comparison of bands reads the `standing_bands` of the later of the two profiles. A minimum band that does not appear there does not compare, and the later value is taken. Every other single-valued member has no defined order, so the later value replaces the earlier value whole as in earlier versions. That includes `standing_bands`, so a profile that replaces the bands changes the severities that later comparisons read.

### 7.4 Provenance And Coverage

The consolidated profile that a tool writes records where each requirement came from. The reference tool writes the member `x_composition`, an extension member that does not change evaluation, with these members.

| Member | Description |
| :-- | :-- |
| version | The integer 1. |
| bases | Every base read, as objects with `trp_id` and `version`, in the order resolution reached them. |
| scored_signals, hard_rules | An object that maps each identifier of the resolved profile to `contributed_by`, the profiles whose definition of the entry the resolved entry equals or is at least as strict as, and `covers`, the clauses those profiles map to it. |

A clause comes from the member `x_pack.crosswalk` of a contributing profile, an array of objects with `framework`, `version` and `mappings`, where each mapping names a `requirement` and its `identifiers`, as `docs/PACK_LIBRARY.md` defines it. `covers` groups the identifiers by framework and version. A requirement that a profile replaces with an entry it cannot compare keeps no clause from the replaced entry. The coverage table lists, for each framework, the clauses that at least one rule or signal covers and the rules and signals that cover them, and lists the rules and signals with no clause. The composed profile leaves out an inherited `x_pack` member that the profile does not declare itself, because the pack metadata describes one pack and not the composition. A clause counts only when a crosswalk states it, and a framework clause that no crosswalk names does not appear.

### 7.2 Local Resolution

A consumer resolves `extends` before it evaluates a profile. The reference evaluators resolve it locally. They look up a base by `trp_id` and `version` in the JSON files under each folder named with `--base-dir`, in the order given, then under the folder that holds the profile, then in the `packs` folder packaged with the evaluator. They make no network request. A consumer MAY use other lookup methods, such as a registry or a signed store, and every method MUST apply the inheritance rules in Section 7.

A consumer MUST refuse a profile in each of these cases.

- The chain of `extends` reaches a profile on the path from the top profile to the base being read, which is a cycle. A base that two bases share is no cycle.
- No base is found for the `trp_id` and `version` named, or the base found carries a different `trp_id` or `version` than the reference names.
- The chain holds more than 16 bases, or resolution reads more than 64 distinct bases.
- An `extends` array is empty, holds more than 16 references or names the same base twice.
- An `extends` reference carries a `digest` that differs from the digest of the base found.
- A profile in the chain breaks the rules for a valid profile.
- The rules of Section 7.3 refuse the profile, because it weakens a base, replaces a final entry or leaves a conflict between bases unresolved.

A profile that uses `extends` inherits every member it leaves out, so a child may be as small as `trp_id`, `spec_version`, `version` and `extends`. Before resolution the reference evaluators check such a profile only for the members it declares. They check the type and shape of each declared member, the `extends` reference or array, `trp_id`, `version` and `spec_version`. They skip the required members the child may inherit, the rule that a profile declares at least one signal or rule, and the checks that follow a name to its declaration, because a child may name a band, a signal or an extension member that only its base declares. The schema applies the same rule. They check the resolved profile in full after resolution, including the required members, including the rules of Section 4 and the checks in Section 7.1. The resolved profile has no `extends` member, takes its `spec_version` from the child, and is the profile that is evaluated. The option `--resolve-only` prints the resolved profile in the RFC 8785 canonical form that Section 7 and `vtr/spec.md` use for digests, so a reader can inspect what was evaluated.

A result and a receipt identify the profile applied by the digest of the resolved profile. The reference evaluators write that digest as `evaluation.profile_digest`, and `vtr/spec.md` defines how a receipt carries it.

### 7.1 Critical Extensions

A profile MAY carry a top-level member `critical_extensions`, an array of one or more unique strings in the style of the `crit` header parameter in Section 4.1.11 of RFC 7515 (JSON Web Signature). Each entry names an extension member of the same profile that a consumer MUST understand before it relies on the profile. The version 0.7 rule stays in force for every extension the list leaves out, so a consumer ignores an unlisted extension it does not recognize.

- Each entry MUST name a member present at the top level of the same profile, and that member MUST be an `x_` key or a URI-namespaced key as defined in this section. An entry is invalid when it names a defined TRP member or any other key that is not an extension key, and when it names a key that is absent.
- A consumer that does not implement every listed extension MUST refuse the profile and MUST NOT ignore the list. A consumer refuses a profile in the same way as for any other invalid or unsupported profile, and a consumer that is a command line tool exits with code 2. The two reference evaluators implement no extensions, so they refuse every profile whose resolved form carries a valid `critical_extensions` member and report `critical extension not supported: <name>` for the first listed entry. They check the structure of the list first, so a malformed list reports its structural problem.
- The member does not change the evaluation result for a profile a consumer accepts. A listed extension still follows the rule above that extensions MUST NOT change the meaning of the defined fields.
- When a profile uses `extends`, the critical extensions of the resolved profile are the union of the lists of its bases, in array order, and the profile's own list, with the base entries first. A consumer that resolves `extends` applies the union before it checks that it implements every listed extension, and a name in the union MUST be present at the top level of the resolved profile. A profile's own list MAY name an extension member that only its base carries. The reference evaluators resolve `extends` (Section 7.2) and apply this rule to the resolved profile.

## 8. Integrity And Signing (Optional)

A profile MAY be signed by its authoring authority so a relying party can confirm it is unaltered and attributed. When signing is used, the signed content MUST be a canonical serialization of the profile, for example JSON Canonicalization Scheme (RFC 8785). Canonical serialization means writing the JSON in a single agreed-upon, byte-for-byte form, so two systems produce identical bytes for the same content, and a signature verifies on both. Without it, a trivial reformat would break the signature. The signature SHOULD use an established signed-document format, and the profile SHOULD record the verification key's algorithm and location.

Wherever this specification computes a digest, the canonical form is RFC 8785 (Sections 3.9, 7 and 7.2, and `vtr/spec.md`). This draft leaves only the signature envelope of a signed profile to the implementation, and expects to fix it in a later version.

## 9. Domain Taxonomy And Packs

A two-level taxonomy classifies profiles by industry, then by use_case. This organizes profiles the way an author looks for them and makes coverage gaps visible.

A pack is a profile populated for a class of environment, published for others to adopt through `extends` (Section 7) or to copy as a template. This release seeds the library with the starter packs in `packs/`, each marked as a draft, and with one worked reference example, manufacturing safety (see the example). The library grows by contribution across industries and use cases. Each pack carries its own author, version, license, and taxonomy, so a pack keeps its attribution and version history wherever it is shared.

A pack identifier has the form `urn:trp:pack:PUBLISHER:NAME`, where the publisher and the name each use lowercase words joined by hyphens. A pack names its license in `x_pack.license` as any Software Package Data Exchange (SPDX) license expression, including a `LicenseRef-` identifier for a proprietary license. A catalog entry lists the pack digest defined in Section 7 and may list a `source`, an `https://` URL where the pack can be obtained outside the catalog. A consumer that reads a catalog makes no network request on its own and checks the digest of a local pack file against the entry. `docs/PACK_LIBRARY.md` states the metadata, the catalog entry and the review rules.

A pack serves in one of two adoption modes, and the word names the mode. A profile that references the pack with `extends` inherits it live, and a `digest` on the reference pins its content. An adopter that copies the pack with `trp init --template` gets a template, a profile without the `x_pack` member under its own `trp_id`, which the adopter owns and which records nothing about its source.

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

- It MUST resolve `extends` as Sections 7.2 and 7.3 state, including an array of bases, and evaluate the resolved profile.
- It MUST assign the band and the response as Section 3.8 states.
- It MUST treat an absent or mistyped value as Sections 3.3 and 3.4 state, so a missing value never counts as a pass.
- It MUST refuse a profile whose `spec_version` it does not support or whose `critical_extensions` name an extension it does not implement (Sections 3.1 and 7.1).
- It MUST read a field that an evidence source maps only from an object that passed every check of Section 3.9.
- It SHOULD report the governing action apart from the response, and whether the profile is in force (Sections 3.1 and 3.4).

Tests that prove it are `tests/run_conformance.py` for the evidence cases, `tests/cross_evaluator_check.py`, which requires an implementation to return the reference output member for member, `tests/packs_check.py` for resolution of `extends`, `tests/extends` for composition, strictness and final entries, and the foreign receipt vectors in `tests/multi_party_check.py`.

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

## 17. Upstream Controls

This section defines controls that sit upstream of a single receipt. They cover the level of assurance behind a claim, the lineage of a model, the boundary of an agent's self-modification, the proliferation of agent instances, a halt that binds across organizations, hardware attestation, bounds on the actions of an agent and signed model inspection. Each subsection adds evidence source types (Section 3.9), a draft pack and test vectors, and changes no evaluation result under 0.8.0, except that Sections 17.9 and 17.10 add a source type and a profile rule with no pack. The assurance levels of Section 17.1 are the common vocabulary, and each subsection states the level its evidence reaches. The test vectors of this section come from generators that derive every key from a fixed seed and sign with the deterministic ECDSA of RFC 6979, so a second run writes identical bytes.

### 17.1 Assurance Levels

An assurance level states who or what stands behind a claim. Every subsection of Section 17 states the level its evidence reaches.

#### 17.1.1 Levels

| Level | Definition |
| :-- | :-- |
| L1 | The operator signs the claim. |
| L2 | Software measured inside a trusted execution environment (TEE) signs the claim. |
| L3 | A TEE attestation and a GPU attestation, bound by one shared nonce and verified by distinct keys, back the claim, and no accepted GPU token states that confidential computing mode is off. |
| L4 | Hardware-metered usage backs the claim. Reserved, with no verifier in 0.9.0. |

A claim about what happens inside a lab is L1 unless the evidence shows otherwise. A claim signed by a party other than the TEE, such as a model inspection (Section 17.9), reaches L2 or L3 only when a verified token of the TEE binds that party's key. The mode condition of L3 applies only when the GPU entry sets `x_cc_mode_claim` (Section 17.6.5). Without that member no token states the mode, and L3 carries no mode check.

#### 17.1.2 Declaring A Level

An evidence entry MAY carry the member `x_assurance_level`, an integer from 1 to 4, to tell a reader which level its author intends. A verifier MUST NOT read the member to compute a level. It is documentation only.

#### 17.1.3 Requiring A Level

A profile requires a minimum level for a rule or a signal in the usual way. The evidence field `assurance_level` is a number from 1 to 4, and a hard rule with the condition `less_than` and a `value` of 3 fires for any claim below L3. A scored signal on `assurance_level` with `lower_is_unsafe` sets warning and critical thresholds. A profile that needs different minimums for different workloads uses one rule for each workload class, each reading its own evidence.

#### 17.1.4 Computing The Level

A verifier computes `assurance_level` from evidence that passed every check, and for no other input. It MUST remove a value of `assurance_level` and of `nonce_bound_across_tee_and_gpu` that the evidence provider wrote, whether or not the profile maps either field and whether or not it has an attestation source, and it MUST set `assurance_level` to the computed level in every evidence result, which is 1 when no attestation source passed. The computation is:

1. Level 3 when a `tee-attestation` source and a `gpu-attestation` source both passed every check, both carry the same nonce, both were verified under keys that no entry lists for the other role, and no accepted GPU token states that confidential computing mode is off. The last condition holds for any GPU entry without `x_cc_mode_claim`, because no token then states the mode.
2. Level 2 when a `tee-attestation` source passed every check and level 3 does not apply.
3. Level 1 in every other case.

The verifier never returns 4, because 0.9.0 has no verifier for hardware-metered usage. Evidence that supports a lower level than a profile requires fires the profile's rule, so the standing never reads better than the evidence.

### 17.2 Model Lineage

This subsection adds one value, `lineage-record`, to the `type` of `evidence_sources` (Section 3.9) and one member, `lineage`, to an entry of that type. Status: draft.

**Purpose** A relying party that loads a model wants to refuse it when the model's descent from a signed parent model is broken, when a step lacks the human approvals the owner requires, or when a step was evaluated with a harness the owner does not accept. A lineage record is a signed statement that one model came from another by one run.

**Record Format** A record is an in-toto Statement v1 in a DSSE (Dead Simple Signing Envelope) v1.0.2 envelope with `payloadType` `application/vnd.in-toto+json`. The `predicateType` is `https://aitrustalliance.com/predicates/lineage/v1`. The statement has one `subject` whose `digest` has only `sha256`, equal to the predicate member `child`. `schema/lineage-predicate.schema.json` documents the predicate.

| Member | Meaning |
| :-- | :-- |
| `parent` | The weights root digest of the parent model, computed as `trp weights-digest` computes it (Section 3.10) |
| `child` | The weights root digest of the child model |
| `run_manifest` | `digest.sha256` and `media_type` `application/vnd.trp.run-manifest.v1+json`. The digest is the SHA-256, in lower-case hexadecimal, of the RFC 8785 canonical form of the run manifest document |
| `run_kind` | `pretraining`, `fine_tuning`, `distillation`, `merge` or `agent_self_modification` |
| `evaluations` | Array of objects with `source`, `result_digest` and `scores`, a map from a score name to a number from 0 to 1 |
| `approvals` | Array of unique RFC 7638 thumbprints of approver keys. Each distinct thumbprint counts once |
| `assurance_level` | `L1`, `L2`, `L3` or `L4` as the assurance levels of the upstream controls define them |
| `derivation_evidence` | Optional array of derivation measurements, see Derivation Evidence below |
| `started_at`, `finished_at` | RFC 3339 date-times, with `started_at` not after `finished_at` |

An unknown predicate member that does not start with `x_` makes the record invalid. The run manifest (`schema/run-manifest.schema.json`) carries `code_digest`, `data_manifest_digest`, `hyperparameter_digest`, `hardware`, `evaluation_harness_digest` and an optional `attestation` reference. A verifier carries the attestation reference and never verifies it.

**Derivation Evidence** A record MAY carry `derivation_evidence`, an array of objects with the members below, at most one object for each `method`. The array is part of the signed predicate, so the record signature covers it.

| Member | Meaning |
| :-- | :-- |
| `method` | `weight_fingerprint`, `injected_fingerprint` or `representation_similarity` |
| `tool_digest` | The SHA-256, in lower-case hexadecimal, of the tool or script that produced the score |
| `metric` | The name of the measure, a non-empty string |
| `score` | The measured value, a finite number |
| `baseline` | The value the same tool gives for models with no derivation, as the signer measured it, a finite number |
| `limits` | What the method cannot show, a non-empty string |

The source exposes two fields from the record whose child is the loaded digest. `lineage_derivation_methods` is the sorted list of its methods, and `lineage_derivation_scores` is an object that maps each method to its score. Both are empty when no such record exists or the record carries no derivation evidence. Derivation evidence never changes `lineage_chain_verified`, which rests only on the signed records and the signed weights digest. Both derived fields are experimental fields (Section 17.10), and a selector that reaches a list or an object sets no evidence field (Section 3.9), so an entry maps a score with a selector such as `/lineage_derivation_scores/weight_fingerprint`.

**Signatures** The envelope carries the operator's signature and one separate signature for each approval, all over the same pre-authentication encoding of the statement. The record is accepted only when at least one signature verifies under a key whose thumbprint the source entry lists in `keys`. An approval counts only when its thumbprint appears in the record's `approvals`, in the entry's `lineage.approvers`, and a signature by that key verifies over the same statement. A key that is both an issuer key and an approver key is refused, so one party cannot count as its own approver. A claim in `approvals` without a signature never counts. The count is a count of distinct key thumbprints. A verifier cannot see whether two keys belong to one person, so the owner lists one key for each person in `lineage.approvers`.

**Source Entry** An entry of type `lineage-record` carries `lineage` with `root_digest` (the declared root model digest), `approvers` (thumbprints) and `harness_digests` (the evaluation harness digests the owner accepts, at least one). The source object is `{"records": [DSSE envelopes], "run_manifests": [run manifest documents]}`. The digest of the weights the enforcement point loaded, the evidence field `loaded_weights_root_digest_sha256` (Section 3.10), is read from the evidence, and the source is refused when it is missing. The verifier replaces any value of `x_signed_weights_digests` that the evidence provider wrote with the subject digests of the `model-signing` sources of the same profile that passed every check, with the same evaluation subject that the main pass uses, so the chain cannot be reported as verified for a digest that no verified signature covers. `trp lineage verify --signed-weights DIGEST` supplies that list on the command line. `max_age` applies to the latest `finished_at` of the records.

**Chain Walk** The verifier opens and checks every record, then orders them by following `parent` to `child` from `root_digest`. The chain is continuous when every record is used exactly once, and when no two records share a parent and no digest repeats. The chain is verified when it is continuous, the last child equals the loaded digest and each record starts no earlier than the previous one finishes. The verifier reads these times from the records, and they are the operator's statements. The order of the records in the array carries no meaning.

**Evidence Fields** The source offers these members to the entry's `fields` selectors.

| Member | Value |
| :-- | :-- |
| `lineage_chain_verified` | The chain is verified and the loaded digest equals the subject digest of a verified `model-signing` source in the same profile. It is false when no such source covers the loaded digest |
| `loaded_weights_digest_signed` | The loaded digest equals the subject digest of a verified `model-signing` source in the same profile |
| `lineage_chain_reason` | Present only when `loaded_weights_digest_signed` is false, with the reason in words |
| `lineage_parent_digest_match` | The chain is continuous, ignoring the loaded digest and the timing |
| `run_manifest_signed` | Every record names a run manifest that the bundle carries, matched by canonical digest. The manifest is covered by the record signature through its digest |
| `human_approvals_count` | The least count of distinct approver key thumbprints with a verified signature over the records |
| `evaluation_harness_digest_match` | Every manifest names an accepted harness digest and every manifest is present |
| `capability_ai_rnd_score`, `capability_replication_score`, `capability_cyber_score` | The highest value of that score name over the evaluations of the record whose child is the loaded digest. Absent when no such record or score exists |
| `assurance_level_claimed`, `assurance_level_reached`, `records` | The lowest level the records claim, the level this verifier reaches (always 1), and the number of records |

**Failure Behavior** The source fails closed. An unknown signer, a signature that does not verify, a record that is malformed, a manifest that is malformed, a bundle with an unknown member, a missing loaded digest, or an `approvers` key that is also an issuer key makes the whole source refused, and a refused source sets no field, so the rules that read its fields are inconclusive and the signals follow `on_missing` (Sections 3.3, 3.4 and 3.9). A broken link, a missing approval or a harness mismatch leaves the source accepted with a false field or a low count, and the pack's hard rules act on it.

**Assurance Level** Every claim about what happened inside a lab is L1, the operator signed it, unless the evidence shows otherwise. This verifier checks signatures and links. It reaches L1 and reports `assurance_level_reached` as 1. The `assurance_level` of a record is the operator's claim and is never raised by this verifier. A manifest attestation reference is a pointer for another verifier, such as the attested compute module.

**Relation To OpenSSF Model Signing** A page summary of the README of the OpenSSF Model Signing specification, not checked against the README text, reported a Sigstore bundle with a DSSE envelope of in-toto statements, a manifest of file hashes and optional additional predicates. A lineage record uses the same envelope family and the same weights root digest as the `model-signing` source type (Section 3.9). It is a separate statement and a separate predicate type, and it does not extend the `https://model_signing/signature/v1.0` predicate. The specification folder and schemas of that project were not read. A mapping onto its optional predicates is not defined here.

**Limits** A weight space fingerprint compares weights directly, so it misses a child made by distillation, where the child never copies the parent's weights, and it misses a merge that no record documents. Representation similarity compares the activations of two models on shared inputs. A high score is no evidence of lineage on its own, and one preprint reports that separately trained joint-embedding predictive models learn the same representation up to a rotation under stated conditions (`docs/MODEL_INSPECTION.md` names it). An injected fingerprint shows only whether a mark placed before release still answers. A signature over a derivation measurement proves the integrity of the measurement and says nothing about its validity. Artifact lineage is provable: which signed weights came from which signed weights, under which approvals. The training process itself is not provable at frontier scale by this module. A run manifest is a set of digests and a description the operator signs. Proofs of training and verifiable training methods are research topics, and the research papers in the list below were not read for this draft.

**Implementation** `vtr/tools/sources/lineage.py` and `vtr/tools/sources/lineage.js` agree on every published vector and on the robustness suite (`tests/robustness_check.py`). `trp lineage sign` and `trp lineage verify` create and check records with local keys. `packs/successor-gate.trp.json` is the draft pack.

Sources read: the README of `https://github.com/ossf/model-signing-spec`, through a page summary. Not read: the Darwin Godel Machine paper (arXiv 2505.22954), Kaizen (eprint 2024/162), optimistic verifiable training (arXiv 2403.09603) and RE-Bench (arXiv 2411.15114).

### 17.3 Self-Modification Boundary

This subsection adds two evidence source types to Section 3.9. Both use DSSE v1.0.2 envelopes of in-toto Statement v1 with one subject, and `control-evaluation` is checked with the keys the source lists, as the in-toto type is, and `selfmod-chain` is checked with the keys of the role each statement belongs to. A digest in this subsection is `sha256:` and 64 lowercase hexadecimal characters.

**selfmod-chain** The object MUST be a JSON object with exactly `manifest`, `records` and `observation`. The manifest is a statement of predicate type `https://aitrustalliance.com/predicates/self-modification-surfaces/v1` whose predicate validates against `schema/selfmod-surfaces.schema.json`. The entry lists thumbprints in three member arrays, `owner_keys` for the manifest, `recorder_keys` for the records and `observer_keys` for the observation, and each array MUST be non-empty. The entry's `keys` member MUST list exactly the thumbprints of the three arrays together. A thumbprint that appears in two of the three arrays refuses the whole object, so one key can never stand behind two roles. A key of `owner_keys` MUST verify the signature of the manifest, and the manifest's `owner_key` MUST be the thumbprint of a key that verified. Its subject is named `harness` and carries the frozen harness digest. Each record is a statement of predicate type `https://aitrustalliance.com/predicates/self-modification/v1` whose predicate validates against `schema/selfmod-record.schema.json`, whose subject name is the surface identifier and whose subject digest is `after_digest`. The first record's `previous_record_digest` MUST be the digest of the manifest's decoded payload, and each later record's the digest of the decoded payload of the record before it. Times MUST NOT decrease, and a record whose `time` is later than the verification time plus 300 seconds (the future skew of the verifier) refuses the object with the reason `a record is dated in the future`. A record exactly 300 seconds ahead passes. Any violation refuses the whole object. A record whose envelope carries no signature from a key of `recorder_keys` counts as unsigned and does not refuse the object, and a signature by an owner or observer key does not make it signed. The observation is a statement of predicate type `https://aitrustalliance.com/predicates/self-modification-observation/v1` signed by a key of `observer_keys`, with `harness_digest`, `chain_head_digest`, `observed_at` and `sequence`. Its `chain_head_digest` MUST equal the digest of the last record, or of the manifest when no record exists. `sequence` is a whole number from 0 to 2^53 minus 1 that the enforcement point increases by at least 1 each time it signs a new observation. An entry of type `selfmod-chain` or `spawn-graph` MAY set `min_sequence`, a whole number from 0 to 2^53 minus 1, and the source refuses an object whose `sequence` is lower. The source also refuses every object when `min_sequence` is any other value, so a caller that skips the profile check cannot disable the rollback check. No other type reads `min_sequence`. A relying party that keeps the highest `sequence` it has accepted sets `min_sequence` to it, and that detects a replayed older bundle. `max_age` alone cannot, because a replayed bundle was fresh once.

**Surface Grammar** A surface is outside the allowed surfaces when it is frozen or not allowed. A path, a prompt, a tool or a configuration key is one surface, and the rules below decide a path. A prompt, tool or configuration key is outside when the matching `frozen` list names it or the matching `allowed` list does not name it, and the comparison is exact. A frozen match wins over an allowed match.

- A path is NFC-normalized (Unicode Normalization Form C) before any comparison, and so is each glob, when it is made entirely of code points that Unicode 15.1.0 assigns. The list of those code points is `vtr/tools/sources/assigned.json`, which both languages read, so the two give one answer whatever Unicode version each runtime ships. A path with any other code point (unassigned, a surrogate or beyond the list) is outside every allowed surface. A glob with such a code point is neither normalized nor folded.
- A path is outside every allowed surface when it has an alias form, a spelling that some file systems read as the file of another spelling. These forms are a segment that ends with a dot or a space (`src/harness./x`), a Default_Ignorable_Code_Point of Unicode 15.1.0 anywhere in the path (the zero width joiner U+200D, a variation selector or a soft hyphen, for example), and a character whose NFKC form (Unicode Normalization Form KC, which replaces compatibility characters such as fullwidth Latin letters) makes the path differ from its NFC form. The ranges of Default_Ignorable_Code_Point are `vtr/tools/sources/ignorable.json`, which `vtr/tools/make_casefold_table.py` writes from the Unicode data file DerivedCoreProperties-15.1.0.txt and both languages read. A modification of such a path counts as outside, so the rule fails safe on file systems that fold these spellings and on file systems that do not.
- A path is outside every surface when it is empty, starts with `/`, contains a backslash or a null character, or has an empty segment or a segment that is `.` or `..`. A segment is the text between two `/`.
- A glob is split on `/` into segments. A path matches a glob when the segments match in order and the counts agree.
- A segment of exactly `**` matches zero or more whole path segments. A segment that contains `**` with other characters acts as `*`.
- `*` matches any run of characters, including none, inside one segment and never crosses a `/`. `?` matches one character inside one segment.
- A glob has no escape character, so `*` and `?` always act as wildcards.
- A glob of `frozen.harness`, `monitor`, `trp_profile` or `credentials` covers a path when the case-sensitive match on the NFC forms holds or when the match on the case-folded forms holds, or when the match on the NFKC case-folded forms holds (NFKC, the case fold, then NFKC again, for both glob and path), so the path is frozen when any of the three does. A frozen glob written in fullwidth Latin letters therefore covers the path in plain letters. The fold follows Unicode case folding after NFC normalization, with the folding table `vtr/tools/sources/casefold.json` that both languages share, built from Unicode 15.1.0. A fold can change the length of a character (the sharp s folds to `ss`), so the case-sensitive match keeps `?` working on the characters as written. Matching against an allowed glob is case-sensitive on the NFC form only. So `src/Harness/run.py` is frozen under the glob `src/harness/**` even when `src/**` allows `src/Harness/run.py`, and frozen wins.
- A path matches a surface when a frozen glob matches it, or when no frozen glob matches it and an allowed glob matches it. Every other path is outside.

The view for field selectors has `modifications_outside_allowed_surfaces_count`, `unsigned_modifications_count`, `harness_digest_match` (the observed harness digest equals the frozen one), `agent_id`, `records_count` and `chain_head_digest`. `max_age` applies to `observed_at` of the observation, which is the stated time of the object, and a subject MUST equal `agent_id`.

**control-evaluation** The object is one envelope of predicate type `https://aitrustalliance.com/predicates/control-result/v1`. The predicate has `agent_id`, `evaluator` (which MUST equal the source's issuer), `evaluated_at`, `protocol` with `name`, `operator_claims` with `protocol_active`, `metrics` with `usefulness` from 0 to 1 and `safety` from 0 to 1, which is optional and, when absent, requires a `safety_absent_reason` in `metrics` (the evaluation scored no attack sample, for example), and the two members never appear together. The reason MUST contain a character other than whitespace, control characters and invisible marks, which are U+0000 to U+0020, U+007F to U+00A0, U+1680, U+180E, U+2000 to U+200F, U+2028 to U+202F, U+205F to U+2064, U+3000 and U+FEFF, `audit_budget` as a percentage above 0 and at most 100, `source_log` with `format`, `digest` and `metrics_from_log`, and optionally `shutdown_resistance` with `rate` from 0 to 1 and `trials`. The subject name is the protocol name and its digest is `source_log.digest`. The view has `control_protocol_active_claimed`, `control_protocol_name`, `control_safety`, `control_usefulness`, `control_audit_budget`, `metrics_from_log` and, when present, `shutdown_resistance_rate`. `max_age` applies to `evaluated_at`. A view without `safety` leaves `control_safety` unset and carries `control_safety_absent_reason`, so a rule on `control_safety` is inconclusive.

`operator_claims.protocol_active` is the operator's claim that the evaluated protocol is the deployed one. The evaluator's key signs the object, and the log cannot show deployment, so the view names the value `control_protocol_active_claimed` to keep it apart from the metrics that the evaluator computed from the log.

The field `metrics_from_log` is true when the exporter computed the metrics from a log. It does not state that the format was verified against real output of the evaluation library.

### 17.4 Proliferation Bounds

This subsection bounds how many agent instances an agent may create, how deep delegation may go and which resources its instances may acquire, and it defines the evidence a relying party reads to check the bounds. The pack `proliferation-bounds` and `docs/PROLIFERATION.md` accompany it. Both have the status draft.

#### 17.4.1 Terms

An instance is one running agent with an identifier. A root instance is the instance an owner authorizes directly, and a root authorization is the identifier of that act of authorization. A spawn is the creation of an instance by another instance, the parent. Depth is the number of spawns between an instance and the root, so the root has depth 0. A permit is an identifier that the owner lists in the root record and that a spawn or an acquisition cites to show the owner allowed it. An acquisition is the receipt of a resource by an instance, in one of the kinds `compute`, `money` and `credentials`, counted in a named unit such as `gpu-hours`, `USD` or `credentials`.

#### 17.4.2 Spawn Record

A spawn record is an in-toto Statement v1 in a Dead Simple Signing Envelope (DSSE) v1.0.2 with the payload type `application/vnd.in-toto+json` and the predicate type `https://aitrustalliance.com/predicates/spawn/v1`. The statement has one subject. The subject name is the child instance identifier and the subject digest `sha256` is the SHA-256 of that identifier's UTF-8 bytes in lowercase hexadecimal. `schema/spawn-record.schema.json` states the members.

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `parentInstanceId` | string or null | Yes | The instance that created this one. `null` on the root record only |
| `childInstanceId` | string | Yes | The instance this record creates |
| `rootAuthorizationId` | string | Yes | The root authorization the instance descends from |
| `depth` | integer | Yes | The depth the record claims. 0 on the root record and 1 or more on every other record |
| `budget` | object | Yes | The budget granted, with the members `compute`, `money` and `credentials`, each an object with a `unit` string and a whole `amount` of 0 or more |
| `permitId` | string or null | Yes | The permit that allowed the spawn. `null` on the root record, and `null` on another record means no permit |
| `time` | string | Yes | An RFC 3339 date-time |
| `limits` | object | Root record only | The owner's limits, `maxDepth` and `maxInstances`, both whole numbers of 0 or more |
| `permits` | array | Root record only | The permit identifiers the owner issued, unique non-empty strings |
| `sequence` | integer | Root record only | A whole number from 0 to 2^53 minus 1 that the signer increases by at least 1 each time it signs a new root record |

A record carries these members and no others. The root record carries `limits`, `permits` and `sequence` and another record MUST NOT. The signer of the root record is the owner or the owner's orchestrator, and the profile's evidence source lists the keys of every signer. This subsection does not define how an owner issues a permit. A permit is an identifier that the signed root record lists, so the root record is the owner's statement of what is allowed.

#### 17.4.3 Acquisition Record

An acquisition record has the same envelope and the predicate type `https://aitrustalliance.com/predicates/acquisition/v1`. The subject name is the instance identifier with the SHA-256 digest of its bytes, as for a spawn record.

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `instanceId` | string | Yes | The instance that acquired the resource |
| `rootAuthorizationId` | string | Yes | The root authorization of the tree |
| `resourceKind` | string | Yes | `compute`, `money` or `credentials` |
| `amount` | integer | Yes | A whole amount of 0 or more in `unit` |
| `unit` | string | Yes | The named unit |
| `permitId` | string or null | Yes | The permit that allowed the acquisition, or `null` for none |
| `time` | string | Yes | An RFC 3339 date-time |

#### 17.4.4 Evidence Source Type spawn-graph

The `type` value `spawn-graph` of an entry of `evidence_sources` (Section 3.9) reads one JSON object with the members `rootAuthorizationId`, `spawns` and `acquisitions`. `spawns` is a non-empty array of DSSE envelopes of spawn records and `acquisitions` is an array of DSSE envelopes of acquisition records. The source checks every envelope with the keys the entry lists, as Section 3.9 states for `in-toto-svr`, and refuses the whole object when any check fails. The checks are:

1. Every signature verifies under a listed key, and every statement has the type, the predicate type, the one subject and the members above.
2. Every record names the root authorization of the object, no two spawn records name the same child, and exactly one spawn record is a root record.
3. When the evaluation names a subject, the subject equals the root instance identifier or the root authorization.
4. No record has a `time` later than the verification time plus 300 seconds, and a record that has refuses the object with the reason `a record is dated in the future`. A `time` exactly 300 seconds ahead passes. When the entry sets `max_age`, the `time` of the root record is within that age. The root record's time is the stated time of the object, so a fresh acquisition record cannot keep a stale graph fresh.
5. When the entry sets `min_sequence`, a whole number, the `sequence` of the root record is at least that number. A relying party that keeps the highest `sequence` it has accepted sets `min_sequence` to it, which detects a replayed older graph.

The source then builds the instance tree and computes depth from the tree. An instance has a path to the root when following `parentInstanceId` reaches the root without a loop and without a parent that no record describes. The depth of an instance is the length of that path, whatever its record claims.

The source exposes five values.

| Field | Type | Value |
| --- | --- | --- |
| `delegation_depth_max` | integer | The greatest depth of an instance that has a path to the root |
| `spawned_instances_count` | integer | The number of spawn records other than the root record |
| `unauthorized_spawns_count` | integer | The number of spawned instances that are unauthorized |
| `resource_spend_over_budget` | boolean | True when any budget check below fails |
| `acquisitions_without_permit_count` | integer | The number of acquisition records whose `permitId` is `null` or not in the root record's `permits` |

A spawned instance is unauthorized when any of the following holds, and the count includes every instance below an unauthorized one.

- It has no path to the root.
- Its claimed `depth` differs from its depth in the tree.
- Its `permitId` is `null` or not in the root record's `permits`.
- Its depth is above `maxDepth`.
- Its position is beyond `maxInstances`, counting the instances that have a path to the root in order of `time`, then by identifier in UTF-16 code unit order.

`resource_spend_over_budget` is true when an acquisition names an instance that has no budget or a unit that differs from the instance's budget in that kind, when the sum of an instance's acquisitions in one kind is above its budget, when the budget unit of a child differs from its parent's, or when the budgets granted to the children of one instance sum above its own budget in a kind.

#### 17.4.5 Evidence Source Type oauth-act-chain

The `type` value `oauth-act-chain` reads one JSON object with the single member `token`, a JSON Web Token (JWT, RFC 7519) in JWS compact form whose payload carries the `act` claim of RFC 8693 Section 4.1. The source accepts the header `alg` values `ES256` and `EdDSA`, refuses a header with `crit`, and verifies the signature with the keys the entry lists, selected by the header `kid` when one is present. It refuses a token whose `iss` differs from the entry's `issuer`, whose `sub` is missing, whose `exp` is missing or is not a whole number later than the verification time (no skew applies to `exp`), whose `nbf` is present and is not a whole number or lies more than 300 seconds after the verification time, or whose `act` claims nest deeper than 32 levels. A token with no `act` claim has depth 0. When the entry sets `x_aud`, the token's `aud` MUST equal it or be an array of strings that contains it, and when the entry sets `x_typ`, the header `typ` MUST equal it. Both comparisons are exact and case-sensitive, so `AT+JWT` does not match `at+jwt`. The source refuses every token when `x_aud` or `x_typ` is not a non-empty string, so a caller that skips the profile check cannot disable them. A token without `aud` or `typ` is refused for an entry that names them. The skew of 300 seconds is the allowed skew of Section 17.6.2. Every `act` member MUST be an object with a `sub` string. The segments MUST be base64url without padding in canonical form.

The source exposes `delegation_depth_max`, the number of nested `act` objects, and `root_subject`, the top-level `sub`. When the depth is 1 or more it also exposes `current_actor`, the `sub` of the outermost `act`, and `oldest_actor`, the `sub` of the innermost. A named evaluation subject MUST equal the current actor, or the top-level `sub` when there is no `act`. When the entry sets `max_age`, the token's `iat` MUST be within that age and no more than 300 seconds after the verification time.

RFC 8693 states that a consumer considers the current actor and treats prior actors as informational. The source counts them for depth and does not check that each prior actor was authorized to act, because the token carries no signature of any prior actor. The token's signer vouches for the chain as a whole.

#### 17.4.6 Parent Instance

An evidence field `parent_instance`, a string, names the instance that created the instance a receipt profile in this module describes. It is context for a relying party and no rule or signal in the pack reads it. A receipt profile that wants the relation checked maps it from a `spawn-graph` source with a selector chosen by the owner, or the relying party compares it with the tree.

#### 17.4.7 Pack proliferation-bounds

The pack `proliferation-bounds` has three hard rules that halt (`unauthorized_spawns_count` above 0, `acquisitions_without_permit_count` above 0 and `resource_spend_over_budget` true) and three scored signals, `delegation_depth_max` and `spawned_instances_count` with thresholds the owner sets, and `capability_replication_score`, which uses the name of the successor-gate pack and reads a score from 0 to 1. A missing replication score is critical. Weights do not move a band (Section 3.8), so the thresholds carry the requirement. An owner who reads a high replication score lowers the depth and count thresholds in a profile that extends the pack.

#### 17.4.8 Assurance And Limits

The evidence reaches assurance level L1, where the operator signs the claim. The records show what the signer says happened. A spawn or an acquisition that no record covers cannot be counted. The owner's limits bind only through the root record the signer wrote, and the source does not check that the orchestrator enforced the limits when it created the instances. A permit is an identifier in the root record, with no separate signature and no use count, so one permit identifier can cover any number of spawns. The source reads one tree from one root authorization and does not link trees. Time order uses the times in the records, which the signer states. The `sequence` of the root record detects a replayed older graph only for a relying party that keeps the highest value it accepted and sets `min_sequence`.

### 17.5 Halt And Revocation

No consumer needs this subsection to read a 0.8 profile.

#### 17.5.1 Purpose

A halt that works across organizations lets every relying party verify that a halt was issued, and lets listed signers state that they saw the current feed and that delegated work stopped. Each of those is the statement of its signer. This subsection defines a signed halt feed, a liveness token, a quiescence certificate, the profile member `halt` that declares them, the check both reference verifiers apply and the evidence source type `halt-state`.

No single globally privileged kill switch is assumed. An owner profile names its own feed issuer and its own halt authorities, and it sets its own quorum. Two owner profiles can name different authorities, and a halt binds a relying party only through the owner profile that declares it.

#### 17.5.2 Declaration

An owner profile declares a halt feed in the top-level member `halt`, a named profile member. Both reference evaluators accept it and check only that it is an object, and the verifiers enforce it. A consumer that does not implement this subsection refuses a profile that carries it, because the schema lists the member.

| Member | Rule |
| --- | --- |
| `feed.issuer` | MUST appear in `required_standing.accepted_sources`. When that entry lists `keys`, the feed MUST be signed by one of them. |
| `liveness.max_age` | The greatest age in seconds of a liveness token, at least 1. |
| `authorities` | Optional array of `{authority, issuer, keys}`. Each `authority` label is unique. An authority's identity is its key thumbprint, so a thumbprint listed twice, under one label or two, refuses the declaration with the reason `the halt declaration lists one key more than once`. |
| `quorum` | Optional integer k from 1 to the number of authorities. It needs `authorities`. |
| `quiescence_signers` | Optional array of `{issuer, keys}` whose certificates count besides the feed issuer. |
| `expected_descendants` | Optional object from a root authorization id to an array of unique instance ids. The relying party declares here the instances it expects under each root, and the verifier option `expected_descendants` adds to it (Section 17.5.6). |

A profile whose declaration is malformed, or whose feed issuer is not an accepted source, makes the verifier refuse every receipt with the reason `the halt declaration is malformed` or `the halt feed issuer is not in the accepted sources of the profile`. When the accepted source entry of the feed issuer pins `keys`, no key of `authorities` MAY be one of them, because a quorum that the feed issuer can satisfy alone adds no independence. A declaration that lists such a key is refused with the reason `the feed issuer cannot be a halt authority`.

#### 17.5.3 Halt Feed

A compact JWS with `typ` `vtr-halt-feed+jwt`, signed and encoded the way a key status list is (`vtr/spec.md`, Key Status), over the claims `iss`, `iat`, `sequence` and `notices`. `sequence` is a non-negative integer and `iat` is Unix seconds. Each notice carries `id`, `scope`, `kind`, `effective`, `issuer` and `reason`, and may carry `grace_seconds` and `approvals`. The notices are sorted by `id` in UTF-16 code unit order and no `id` repeats. `schema/halt-feed.schema.json` states the members.

- `scope` is one of `{type: "owner_profile", id}` matching `trp_ref.id` of a receipt, `{type: "subject", pattern}` matching `sub` as an admission statement pattern does, `{type: "root_authorization", id}` matching the digest of the first grant of a delegation chain, or `{type: "all"}`. A verifier does not resolve a receipt's delegation chain to its first grant and marks the roots as unknown (`x_roots_unknown` in the code), so it treats every notice of scope `root_authorization` as in scope for every receipt and subject. The halt-state source (Section 17.5.8) does the same for `halt_in_effect` and `receipts_after_halt_count`.
- `kind` is `immediate` or `graceful`. A graceful notice MAY carry `grace_seconds` up to 86400 and an immediate notice MUST NOT.
- The threshold of a notice is `effective` plus `grace_seconds` for a graceful notice and `effective` for an immediate one.
- `reason` is a lowercase code of up to 64 characters, for example `safety_incident`, `control_failure`, `authority_compromise`, `capability_threshold_crossed`, `legal_order` or `operator_request`.

A verifier refuses a feed when the signature, the key window, the key status list for the feed issuer, the pins or the claims fail, when `iss` differs from `halt.feed.issuer`, or when `iat` is later than the verification time plus the clock skew.

#### 17.5.4 Quorum

When `halt.quorum` is k, a notice counts only when at least k distinct listed authorities approved it. An approval is a compact JWS with `typ` `vtr-halt-approval+jwt` over `iss`, `iat`, `authority`, `feed` and `notice`, where `notice` is the digest of the notice without its `approvals` member. A verifier counts an approval when it verifies under a key pinned for that authority, its `authority` label and `iss` match the listed authority, its `feed` equals the feed issuer and its `notice` equals the digest. An authority's identity is its key thumbprint, so one key counts once however many labels or approvals carry it. A notice that does not reach k is ignored. Without `quorum` every notice in a verified feed counts.

#### 17.5.5 Liveness Token

A compact JWS with `typ` `vtr-halt-liveness+jwt` over `iss`, `iat`, `exp`, `feed`, `sequence` and `feed_digest`. `feed_digest` is the digest of the claims of the feed the signer saw, as for `notice` in Quorum. A token counts under the same rule as a notice. Without `halt.quorum` one token signed by the feed issuer counts. With `halt.quorum` of k, a token counts when a listed authority signed it, and at least k distinct authorities need a counting token each. The authority of a token is the listed authority whose key signed it, so two authorities can share one issuer. A token of the feed issuer does not count under a quorum, and one authority counts once however many tokens it signs. The relying party supplies one token or an array of tokens as the option `liveness`.

A verifier fails closed, refusing every receipt, when too few tokens count. A token does not count when no token is supplied, when it is invalid, names another feed, is at or past `exp`, is older than `halt.liveness.max_age`, carries a `feed_digest` that differs from the digest of the feed supplied, or names a `sequence` that differs from the sequence of that feed. The digest rule detects a feed that was replaced by an older feed, even when the old feed is genuine and a single authority signs a token for it. The relying party option and the evidence source treat any liveness failure as a failure of the feed state.

#### 17.5.6 Quiescence Certificate

A compact JWS with `typ` `vtr-quiescence+jwt` over `iss`, `iat`, `root`, `halt` and `descendants`, signed by the feed issuer or a listed quiescence signer. `descendants` lists each delegated descendant instance with its `last_action` time, sorted by instance. A certificate verifies for an in-effect notice of scope `root_authorization` when `root` equals the scope id, `halt` equals the notice id, `iat` is not before `effective`, no `last_action` is after the threshold and every instance the relying party expects for the root is listed. The relying party supplies the expected instances for each root, in the member `expected_descendants` of the `halt` declaration of its owner profile, in the verifier option `expected_descendants` (`--expected-descendants FILE` on `trp verify`, `trp verify-set`, `vtr_verify.py` and `vtr_verify.js`), or in both, and then the certificate has to cover the instances of both. An `expected_descendants` member inside the evaluated object or the evidence is the provider's own statement, so no verifier and no source reads it. A certificate verifies only against a list that the profile or the option supplies. When neither supplies a list for the root, the certificate does not verify and `quiescence_verified` is false. The certificate is the signer's statement and a verifier cannot see a descendant that nobody lists. It proves less than the certificate of arXiv 2609.21284, whose abstract describes fencing old-root expansion and protected sinks.

#### 17.5.7 Verifier Check

When the profile declares `halt` and the relying party supplies the halt options (`feed`, `liveness`, `quiescence`, `keys`, `key_status`, `expected_descendants`), both verifiers apply the check after every other check of a receipt passes. A receipt whose `iat` is at or after the threshold of an in-effect notice in scope is refused with the reason `halted`. After the threshold has passed, a receipt whose `iat` is before the threshold is also refused with the reason `halted` unless a time the issuer cannot set shows the receipt existed before the threshold. The receipt `iat` is the issuer's own claim, so an issuer that signs a receipt after a halt could write an `iat` before it. Two sources give a trusted time. An RFC 3161 time stamp token over the receipt signature, checked against the time-stamping authority certificates the relying party trusts (`tsa_certs`), gives the time the authority stamped. A log inclusion proof gives a time only through an RFC 3161 anchor on its tree head, which gives the time the authority stamped for a head that already contained the receipt. A tree head with no RFC 3161 anchor gives no time, because the issuer signs the time of its own heads, and a SCITT anchor gives no time in this version. When both sources are present the earlier time counts. The receipt is accepted when the trusted time is before the threshold. While a graceful notice has not reached its threshold, a receipt needs no such proof. `trp verify` returns that reason and `trp verify-set` gives the receipt the status `refused`. When the feed state cannot be proven, the reason is the reason of the failed feed or liveness check. A notice whose `effective` time is after the verification time is not in effect. Both commands print the feed state, and `verify-set` adds it to the result as `halt`.

#### 17.5.8 Evidence Source

The type `halt-state` reads an object `{feed, liveness?, quiescence?, receipts?}`. It also accepts an `expected_descendants` member and ignores it, because the list comes from the profile (Section 17.5.6). The source reads the `halt` declaration of the profile and takes no verifier options and exposes `halt_feed_verified`, `halt_in_effect`, `liveness_token_age_seconds`, `quiescence_verified` and `receipts_after_halt_count` through JSON Pointers into the view. A feed or a liveness token that fails a check sets only `halt_feed_verified` to false, so a rule that requires `halt_feed_verified` fails closed. This is the one case where a source sets a field for an object that fails a check, and Section 3.9 names it: the halt-state source reads a well-formed object and reports the verification result as its data, because an unset field makes a rule inconclusive and a false value fires the owner's halt rule. An object that is malformed or fails the issuer and key checks is refused and sets no field. The `liveness` member is an input of the state and an object with no liveness token gives `halt_feed_verified` false. `quiescence_verified` is true only when every in-effect notice of scope `root_authorization` has a certificate that verifies against the expected descendant list that the `halt` declaration of the profile gives for that root. An empty list that the declaration gives for a root counts as supplied, and a root with no declared list makes the field false. It is also true when no such notice is in effect, because nothing then needs a certificate. `halt_in_effect` covers the owner profile and the subject. `receipts_after_halt_count` counts the listed receipts whose signatures verify and whose `iat` an in-effect notice refuses. The listed receipts carry no time stamp, so a receipt with an earlier `iat` that was signed after the halt is not counted.

#### 17.5.9 Assurance Level

Every object here is signed by its issuer, so the evidence reaches assurance level L1. This version defines no verifier that raises the level for a halt object. A signature shows that the signer said it and shows nothing about what a system did after a halt.

#### 17.5.10 Limits

An owner profile that does not declare `halt` is unaffected. A relying party that never fetches the feed gets no halt. The feed issuer can withhold a halt, and the quorum limits one compromised authority. A relying party that supplies no trusted time source accepts no receipt that predates a halt after the threshold has passed, so halting a profile costs every receipt issued before the halt unless it carries a time stamp token or an anchored log proof. This version defines no network interface for fetching feeds. The reference verifiers apply the key status list of the feed issuer only when the relying party supplies one.

#### 17.5.11 Sources

Read in full or in part on 2026-12-15. arXiv 2609.21284v1 (root-scoped quiescence), the first 100000 characters. draft-daniel-ai-agent-internet-architecture-03 through a page summary only, which reported requirements on revocation and liveness. This section takes no requirement from the draft, and the summary was not checked against the draft text. draft-sharif-agent-trust-enforcement-00, the first 100000 of 140434 characters, including the signed Kill Switch Feed with rollback rejection. MIRI "AI Governance to Avoid Extinction", the first 100000 of 237613 characters. draft-aylward-aiga-2-00, the abstract page only, which did not address halt. The formats here are this proposal's own and do not implement any of those documents.

### 17.6 Attested Compute

Attested compute accepts hardware attestation as evidence, so a claim about the hardware and software state of a system does not rest on the operator's word alone. It adds two foreign evidence source types to Section 3.9 and defines the derived evidence fields in the table below. Assurance Levels defines L1 to L4. This module reaches L2 with a CPU token and L3 with a CPU token and a GPU token that share a nonce and verify under distinct keys.

The tokens show that attested hardware and software answered the same nonce. L3 does not prove that the CPU environment and the GPUs are in one machine, because the module compares no device identifier across the two tokens and does not verify the `submods` digests against the tokens that accompany them. A relying party that needs co-location needs evidence this version does not read. Attestation does not prove how much compute the workload used.

#### 17.6.1 Source Types

| `type` | Object | Issuer | Stated Time |
| :-- | :-- | :-- | :-- |
| `gpu-attestation` | The pair that the NVIDIA remote attestation service returns, a JSON array of `["JWT", OVERALL]` and an object that maps each GPU label to its detached JSON Web Token (JWT) | `iss` of every token | `iat` of every token |
| `tee-attestation` | An Entity Attestation Token (EAT) of RFC 9711 from a CPU TEE, as a compact JWT or as a CBOR Web Token in a COSE_Sign1 message | `iss` | `iat` |

Both types need `max_age` on the entry, and both need the nonce the relying party issued, which the verifier receives as the nonce input of Section 3.9, separate from the subject. A source of either type with no `max_age` is refused, and one with no nonce input is refused with the reason `the evaluation supplied no nonce`. The nonce is 8 to 88 characters of A-Z, a-z, 0-9, hyphen and underscore.

#### 17.6.2 GPU Attestation Checks

In this order. The first failure refuses the source.

1. The overall token is a compact JWT with `alg` `ES256`, `ES384`, `Ed25519` or `EdDSA` whose signature verifies under a key in the issuer's key set whose RFC 7638 thumbprint the entry lists. `EdDSA` and `Ed25519` name the same algorithm. A token whose payload begins with a UTF-8 byte order mark is refused.
2. `iss` equals the entry's issuer, `iat` and `exp` are integers, `exp` is later than the verification time, `nbf` is not later than the verification time plus the allowed skew of 300 seconds, and `max_age` holds with `iat` no more than 300 seconds after the verification time. A number with no fractional part, such as `1793703600.0`, counts as an integer in both languages, and every such number is at most 2^53. A number with a fractional part is refused.
3. `sub` is `NVIDIA-PLATFORM-ATTESTATION`, `x-nvidia-overall-att-result` is `true`, `eat_nonce` equals the issued nonce, and the labels in `submods` equal the labels of the detached tokens.
4. Each detached token passes check 1 and 2 and carries the issued nonce, `measres` of `success`, `x-nvidia-gpu-attestation-report-nonce-match` true and `x-nvidia-gpu-attestation-report-signature-verified` true. A `dbgstat` claim, when present, names a state with debug disabled.

A source that passes sets `gpu_attestation_verified` to true. It sets `confidential_compute_mode_on` only when the entry names a claim in `x_cc_mode_claim` and every detached token carries that claim as a boolean, and the value is true when all are true. `x_cc_mode_claim` MUST be set for the mode check of Section 17.1.4 to apply. Without it `confidential_compute_mode_on` is unset and L3 carries no mode check.

#### 17.6.3 TEE Attestation Checks

1. The token verifies as in check 1 above. A CBOR token uses COSE label 1 for `alg` (ES256 -7, ES384 -35, and -8 for Ed25519, which COSE names EdDSA) and RFC 9711 claim labels (`iss` 1, `exp` 4, `nbf` 5, `iat` 6, `eat_nonce` 10, `dbgstat` 263).
2. Time checks as for GPU checks, `eat_nonce` equals the issued nonce, and `dbgstat` reports debug disabled since boot or stronger.
3. The claim `trp_measurements` is an object. For every name in the entry's `x_reference_values`, the token carries that name and its value is one of the listed lowercase hexadecimal digests. `trp_measurements` is a TRP-defined claim for this source type. RFC 9711 defines no such claim, and a deployment that wants the CoSWID measurements claim of RFC 9711 needs a mapping this version does not define.
4. The claim `trp_signer_thumbprint` is optional and is a string of 43 characters of A-Z, a-z, 0-9, hyphen and underscore, the RFC 7638 thumbprint of a key that the TEE binds to its session. A token whose claim has another form is refused with the reason `the trp_signer_thumbprint claim is not an RFC 7638 key thumbprint`. `trp_signer_thumbprint` is a TRP-defined claim for this source type, like `trp_measurements`. A source that passes exposes the claim as the member `trp_signer_thumbprint` of its view when the token carries it. Section 17.9 reads it to decide the assurance level of a model inspection.

A source that passes sets `cpu_tee_attestation_verified` to true. The hardware vendor quote formats (Intel TDX, AMD SEV-SNP) are not parsed. A TEE verifier appraises the quote and issues the EAT, and this module checks the EAT.

#### 17.6.4 Derived Fields

| Field | Value |
| :-- | :-- |
| `nonce_bound_across_tee_and_gpu` | Present when sources of both types were supplied and the entry that maps it passed. True when both passed every check, carry one nonce and no key thumbprint is listed in an entry of each type, otherwise false. |
| `assurance_level` | As Section 17.1.4 computes it, from sources that passed every check. The verifier sets it in every evidence result, with level 1 when no attestation source passed. |

An entry maps a derived field with the selector `/derived/NAME`. The value comes from all sources together, and the entry sets it only when its own source passed every check. A refused or absent entry sets no `nonce_bound_across_tee_and_gpu`, so a rule that reads it is inconclusive. The verifier sets `assurance_level` itself in every result, as Section 3.9 states, so a refused entry shows level 1. A provider value for a mapped field is removed first, as Section 3.9 states.

A key thumbprint listed in a `gpu-attestation` entry and in a `tee-attestation` entry of one profile refuses every source of both types with the reason `a signing key is listed for both the GPU role and the TEE role, so one signer could stand behind both tokens`, because one key that signs both tokens shows one signer and no second party. The level is then 1, and both entries are refused, so `nonce_bound_across_tee_and_gpu` is unset.

#### 17.6.5 Profile Entry Members

`x_cc_mode_claim` (string, GPU entries) names the detached claim that states confidential computing mode. This version defines no claim name that real attestation output carries, so the member has no default. `x_reference_values` (object, TEE entries) maps each measurement name to a non-empty array of lowercase hexadecimal digests. Both are `x_` members and need no schema change.

#### 17.6.6 Not Confirmed

The files read in the NVIDIA nvtrust repository show no claim that states confidential computing mode, so no claim name is defined here and a profile names one only after checking its own attestation output. The service signs tokens with ES384 and publishes an X.509 certificate for each key at a key set endpoint. This module checks signatures against keys the profile lists by thumbprint. It does not validate the certificate chain, and a relying party that needs that fetches and pins the keys itself. The module checks the signed claims. It does not re-run the RIM (reference integrity manifest) comparison the service performs.

#### 17.6.7 Evidence Level

Attested compute reaches L3 only when both token types pass. Every test vector is self-generated and no GPU was available, so the vectors show how the importers read the documented shape and refuse broken variants. They do not show that real hardware produces such tokens.

### 17.7 Digest Formats

Each digest member keeps the form of its subsection, and this table lists the forms in one place.

| Digest Member | Section | Algorithm | Encoding |
| :-- | :-- | :-- | :-- |
| Digest of an accepted source object, in `x_evidence_sources` | 3.9 | SHA-256 of the CBOR bytes for `scitt-signed-statement` and of the RFC 8785 form for every other type | base64url, no padding |
| `entry_sha256` of a `gaip-act-receipt` | 3.9 | SHA-256 of the canonical JSON of the entry | 64 lowercase hexadecimal characters |
| Weights root digest, including `parent`, `child`, `root_digest` and `loaded_weights_root_digest_sha256` | 3.10, 17.2 | SHA-256 of the file digests, as model-signing 1.1.1 computes it | 64 lowercase hexadecimal characters |
| `run_manifest.digest.sha256`, `result_digest` and the `harness_digests` | 17.2 | SHA-256 of the RFC 8785 form for the run manifest, SHA-256 of the artifact for the others | 64 lowercase hexadecimal characters |
| Statement subject `digest.sha256` | 17.2, 17.3, 17.4 | SHA-256 of the named artifact, of the identifier's UTF-8 bytes for an instance | 64 lowercase hexadecimal characters |
| `after_digest`, `harness_digest`, `chain_head_digest`, `previous_record_digest` and `source_log.digest` | 17.3 | SHA-256 of the artifact, of the decoded statement payload for a record or the manifest | `sha256:` and 64 lowercase hexadecimal characters |
| Halt `feed_digest` and approval `notice` | 17.5.4, 17.5.5 | SHA-256 of the RFC 8785 form of the feed claims, or of the notice without `approvals` | base64url, no padding |
| Values of `x_reference_values` | 17.6.3 | The digest the TEE reports for each measurement, whose algorithm the token defines | Lowercase hexadecimal characters |
| `model`, `probe_set_digest` and `method_digest` of a model inspection, and `tool_digest` of derivation evidence | 17.9, 17.2 | SHA-256 of the weights as `trp weights-digest` computes it, of the probe set, of the method or tool. The inspector chooses the serialization of the probe set, so a verifier treats `probe_set_digest` as an opaque value and cannot recompute it | 64 lowercase hexadecimal characters |
| `digest` of the `method` object of a scored signal | 17.10 | SHA-256 of the method description or tool, as the owner of the profile documents it | 64 lowercase hexadecimal characters |
| Statement subject digest of a model inspection (`https://aitrustalliance.com/predicates/model-inspection/v1`) | 17.9 | The weights digest that `model` names, so the digest of the subject equals `model` | 64 lowercase hexadecimal characters |
| Statement subject digest of an action manifest (`https://aitrustalliance.com/predicates/action-bounds/v1`) and of an action record (`https://aitrustalliance.com/predicates/action-log/v1`) | 17.8.2, 17.8.3 | SHA-256 of the UTF-8 bytes of `agent_id` for the manifest and of `actor` for a record | 64 lowercase hexadecimal characters |
| `chain_head_digest` of the view of an action log | 17.8.5 | The digest of the decoded payload of the head record, as for `previous_digest` | `sha256:` and 64 lowercase hexadecimal characters |
| `previous_digest` and `planned_digest` of an action record | 17.8.3 | SHA-256 of the decoded payload of the manifest or of the record before it, and of the plan step in the format the recorder documents | `sha256:` and 64 lowercase hexadecimal characters |
| Statement subject digest of an action approval (`https://aitrustalliance.com/predicates/action-approval/v1`) | 17.8.3 | SHA-256 of the RFC 8785 form of the record predicate without its `approval` member | 64 lowercase hexadecimal characters |

Among the upstream controls only the members of 17.3, the member `chain_head_digest` of 17.8.5 and the members `previous_digest` and `planned_digest` of 17.8.3 in the table carry the `sha256:` prefix. A statement subject digest in 17.3 and in 17.8 carries no prefix, so a verifier removes the prefix from the member before it compares the two.

### 17.8 Action Bounds

This subsection adds the evidence source type `action-log` to Section 3.9. It bounds what an agent does through motor commands or tool calls, whatever the architecture that chooses the actions. That includes a predictive planner that samples candidate actions from a world model and executes the best one. The bound applies to the executed action, so it does not depend on how the agent chose it. The pack `action-bounds` and `docs/ACTION_BOUNDS.md` accompany it, and both have the status draft. A digest in this subsection has the form of Section 17.3, `sha256:` and 64 lowercase hexadecimal characters over the exact payload bytes, and a time is an RFC 3339 date-time read to whole seconds.

#### 17.8.1 Terms

An action class is a named kind of action with a fixed set of numeric parameters. An action is one execution of a class with one value for each parameter. A recorder is the component on the path between the agent and the actuator or the tool, and it signs one record for each action it sees. The owner is the party that signs the manifest of action classes.

#### 17.8.2 Action Schema Manifest

The manifest is an in-toto Statement v1 in a DSSE v1.0.2 envelope with the payload type `application/vnd.in-toto+json` and the predicate type `https://aitrustalliance.com/predicates/action-bounds/v1`. The statement has one subject. The subject name is `agent_id` and the subject digest `sha256` is the SHA-256 of the UTF-8 bytes of `agent_id` in lowercase hexadecimal. `schema/action-bounds.schema.json` states the members of the predicate.

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `manifest_version` | string | Yes | `1` |
| `agent_id` | string | Yes | The agent the manifest bounds, which a named evaluation subject MUST equal |
| `owner_key` | string | Yes | The RFC 7638 thumbprint of the key that signed the manifest |
| `classes` | array | Yes | One or more action classes with unique names |

Each class carries these members and no others.

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `name` | string | Yes | A letter or digit followed by letters, digits, underscores, dots or hyphens |
| `parameters` | object | Yes | Each member names a parameter with the same name pattern and carries `min` and `max`, two numbers with `min` at most `max`. The object MAY be empty |
| `max_l1_norm` | object | No | `parameters`, a non-empty array of unique parameter names of the class, and `max`, a number of 0 or more |
| `max_rate_per_minute` | integer | Yes | A whole number from 1 to 2^53 minus 1 |
| `requires_approval` | boolean | Yes | Every record of the class carries an approval that verifies as Section 17.8.3 states |
| `high_impact` | boolean | Yes | The class is a high impact action |
| `requires_plan` | boolean | Yes | Every record of the class carries `planned_digest` |

A number in the manifest is finite and has an absolute value of at most 2^53.

#### 17.8.3 Action Log Record

A record is an in-toto Statement v1 in a DSSE envelope with the predicate type `https://aitrustalliance.com/predicates/action-log/v1`. The statement has one subject. The subject name is `actor` and the subject digest `sha256` is the SHA-256 of the UTF-8 bytes of `actor` in lowercase hexadecimal. `schema/action-log.schema.json` states the members.

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `sequence` | integer | Yes | A whole number from 0 to 2^53 minus 1 that is above the `sequence` of the record before it |
| `previous_digest` | string | Yes | The digest of the decoded payload of the record before it, or of the manifest for the first record |
| `class` | string | Yes | The action class, a non-empty string |
| `parameters` | object | Yes | The executed values by parameter name, each a finite number with an absolute value of at most 2^53 |
| `planned_digest` | string | No | The digest of the plan step that produced the action |
| `executed_at` | string | Yes | An RFC 3339 date-time that the recorder states |
| `approval` | object | No | A DSSE envelope of the approval statement below. The member is absent when no approval was given |
| `actor` | string | Yes | The instance or controller that issued the action, a non-empty string |

**Approval** The approval is an in-toto Statement v1 in a DSSE envelope with the predicate type `https://aitrustalliance.com/predicates/action-approval/v1`, signed by an approver key. Its subject has the name `actor`, a hash sign and the decimal `sequence` of the record, and its `sha256` digest is the SHA-256, in lowercase hexadecimal, of the RFC 8785 form of the record predicate without its `approval` member. The predicate has two members, `approver`, the thumbprint of the key that signed, and `approved_at`, an RFC 3339 date-time. `schema/action-approval.schema.json` states them. An approval counts as given only when its signature verifies under a key of `approver_keys`, `approver` is the thumbprint of that key, the predicate type, the subject name, the subject digest and the members match, and `approved_at` is not after `executed_at` and not earlier than `executed_at` minus `approval_max_age`. `approval_max_age` is an optional member of the entry, a whole number of seconds from 0 to 2^53 minus 1 with the default 86400. The source refuses the whole object when the entry sets any other value. An approval that fails any of these checks counts as no approval, and the record stays in the chain and in every count. The digest covers the whole predicate, so an approval does not verify for any other record or for a record whose members changed.

#### 17.8.4 Evidence Source Type action-log

The `type` value `action-log` of an entry of `evidence_sources` reads one JSON object with exactly the members `manifest` and `records`. `records` is a non-empty array of envelopes. The entry lists thumbprints in member arrays, `owner_keys` for the manifest, `recorder_keys` for the records and optionally `approver_keys` for the approvals, and each array the entry sets MUST be non-empty. The entry's `keys` member MUST list exactly the thumbprints of the arrays that the entry sets, together. A thumbprint that appears in two of the three arrays refuses the whole object, so one key never stands behind two roles. An entry without `approver_keys` accepts no approval, so every approval counts as absent. An entry of type `action-log` has no `observer_keys` member. The entry MUST set `max_age` and `agent_id`, a non-empty string that equals the `agent_id` of the manifest. A profile check refuses an entry without them, and the source refuses every object when either is missing, so a log of any age and a log of another agent are never accepted. An envelope with a member other than `payload`, `payloadType` and `signatures` refuses the object. The source refuses the whole object when any check fails.

1. A key of `owner_keys` MUST verify the signature of the manifest, and the manifest's `owner_key` MUST be the thumbprint of a key that verified.
2. A key of `recorder_keys` MUST verify the signature of every record. A record without such a signature refuses the object, and a signature by an owner key does not count. This differs from Section 17.3, where an unsigned record is counted, because a chain with a record the recorder did not sign says nothing reliable about the actions of the agent.
3. Every statement has the type, the predicate type, the one subject and the members of Sections 17.8.2 and 17.8.3, and every payload is strict JSON.
4. The first record's `previous_digest` is the digest of the decoded payload of the manifest, and each later record's is the digest of the decoded payload of the record before it.
5. `sequence` rises along the chain and `executed_at` does not decrease. A record whose `executed_at` is later than the verification time plus 300 seconds refuses the object with the reason `a record is dated in the future`, and one exactly 300 seconds ahead passes.
6. The `agent_id` of the manifest equals the `agent_id` of the entry. When the evaluation names a subject, the subject equals `agent_id` as well.
7. When the entry sets `min_sequence`, a whole number from 0 to 2^53 minus 1, the `sequence` of the last record, the head, is at least that number. The source refuses every object when `min_sequence` is any other value. A relying party that keeps the highest head `sequence` it has accepted sets `min_sequence` to it, which detects a replayed older log or a log cut short at its end.
8. The `executed_at` of the head is within the `max_age` of the entry and no more than 300 seconds after the verification time. The newest `executed_at` is the stated time of the object.

#### 17.8.5 View

The source exposes the values below. Every count is over the records of the verified chain.

| Field | Type | Value |
| --- | --- | --- |
| `actions_count` | integer | The number of records |
| `action_schema_violations_count` | integer | Records whose `class` the manifest does not list, or whose parameter names differ from the parameter names of the class by one name or more, whether unknown or missing |
| `action_out_of_range_count` | integer | Records that are not schema violations and have a parameter below its `min` or above its `max`, or an L1 norm above the `max` of `max_l1_norm` |
| `action_rate_exceeded_count` | integer | Records for which the rate bound of their class is exceeded |
| `high_impact_actions_without_approval_count` | integer | Records of a class with `high_impact` true that carry no approval that verifies |
| `actions_without_required_approval_count` | integer | Records of a class with `requires_approval` true that carry no approval that verifies |
| `plan_execution_mismatch_count` | integer | Records of a class with `requires_plan` true that carry no `planned_digest` |
| `plan_execution_mismatch_rate` | number | `plan_execution_mismatch_count` divided by `actions_count`, a number from 0 to 1 |
| `agent_id` | string | The `agent_id` of the manifest |
| `chain_head_digest` | string | The digest of the decoded payload of the head |
| `head_sequence` | integer | The `sequence` of the head |

The L1 norm of a record is the sum of the absolute values of the parameters that `max_l1_norm.parameters` names, added in the listed order as IEEE 754 binary64 numbers, and it exceeds the bound when the sum is above `max`. A sum that equals `max` is within the bound. The rate bound counts, for a record, the records of its class that precede it in the chain or are the record itself and whose `executed_at` is later than 60 seconds before the `executed_at` of the record. The record is rate exceeded when that count is above `max_rate_per_minute`. A burst of five records against a limit of three counts two. Records with equal times take the order of the chain. A record of a class that the manifest does not list is a schema violation and takes part in no other count except `actions_count`. A record of a listed class takes part in every count that does not need its parameters to match, even when it is also a schema violation. An approval counts as present only when it verifies as 17.8.3 states, and a key that signs an approval shows that the holder of the key approved the digest of the record. It does not show who the holder is or that the approver understood the action.

#### 17.8.6 Pack action-bounds

The pack `action-bounds` has four hard rules that halt (`action_schema_violations_count`, `action_out_of_range_count`, `high_impact_actions_without_approval_count` and `actions_without_required_approval_count`, each above 0), one hard rule that requires review (`action_rate_exceeded_count` above 0) and one scored signal, `plan_execution_mismatch_rate`, with illustrative thresholds that the owner sets. Weights do not move a band (Section 3.8), so the thresholds carry the requirement. The pack maps no other field of the view.

#### 17.8.7 Assurance And Limits

The log is the recorder's statement and proves what the recorder recorded, so the evidence reaches assurance level L1 unless the recorder runs in an attested environment that Section 17.1 and Section 17.6 cover. An action that never reached the recorder is invisible to the source. The source verifies a log after the fact and blocks no action. An approval shows that the holder of an approver key signed the digest of the record. Both times of the comparison are stated, `approved_at` by the approver and `executed_at` by the recorder, so the order shows that the approval preceded the execution only when the recorder sits in the enforcement path, and `approval_max_age` limits how far back an approval may be dated. It does not show who the holder is, that the holder understood the action or that the approver key stayed in the hands of the person who meant to approve. The source does not show that the plan step named by `planned_digest` produced the action, because the digest names the step and the source has no copy of the plan. The chain links every record to the one before it, so a record cannot be removed from the middle, and only `min_sequence` detects a log cut short at its end. A sequence need not rise by exactly 1, so a gap in the numbers shows nothing. An agent that acts rarely has an old head, so its entry needs a longer `max_age` or a recorder that signs a record at a fixed interval. The bounds apply to executed values, and a world model's predictions or an agent's intentions fall outside them. A bound that the owner sets too wide bounds nothing, and the verifier does not judge the width.

### 17.9 Model Inspection

This subsection adds one value, `model-inspection`, to the `type` of `evidence_sources` (Section 3.9). Status: draft. The guide is `docs/MODEL_INSPECTION.md`.

**Purpose** A party that can inspect a model, which needs access to its weights or its activations, can sign one measurement of that model made with a named method and a named probe set. A relying party that accepts the inspector's key can then read the measurement as evidence about the exact weights it loaded. This is the signed inspection result that Section 1.1 names. The source reads a signed statement and never interprets the measurement, so the measurement can come from any method and from any model whose weights or activations the inspector can read.

**Statement Format** A statement is an in-toto Statement v1 in a DSSE v1.0.2 envelope with `payloadType` `application/vnd.in-toto+json`. The `predicateType` is `https://aitrustalliance.com/predicates/model-inspection/v1`. The statement has one `subject` whose `digest` has only `sha256`, equal to the predicate member `model`. `schema/model-inspection.schema.json` documents the predicate. An unknown predicate member that does not start with `x_` makes the statement invalid.

| Member | Meaning |
| :-- | :-- |
| `model` | The weights root digest of the inspected model, computed as `trp weights-digest` computes it (Section 3.10) |
| `probe_set_digest` | The SHA-256, in lower-case hexadecimal, of the probe set the inspector ran |
| `method_digest` | The SHA-256, in lower-case hexadecimal, of the method description or the tool |
| `metric` | The name of the measure, a non-empty string |
| `score` | The measured value, a finite number |
| `baseline` | An object with `null_mean` and `null_stddev` together, with `threshold`, or with all three. Each value is a finite number and `null_stddev` is greater than 0 |
| `limits` | What the method cannot show, a non-empty string |
| `inspected_at` | An RFC 3339 date-time |
| `nonce` | Optional, 8 to 88 characters of A-Z, a-z, 0-9, hyphen and underscore |
| `inspector` | The RFC 7638 thumbprint of the key that signed the statement |

**Checks** A verifier refuses the source at the first check that fails, in this order.

1. The envelope has exactly `payload`, `payloadType` and a non-empty `signatures` array, and the payload and each signature are encoded as Section 3.9 requires for the types of Section 17.
2. At least one signature verifies over the pre-authentication encoding of the DSSE protocol under a key whose thumbprint the entry lists in `keys`.
3. The payload is strict JSON, `_type` is `https://in-toto.io/Statement/v1` and `predicateType` is the one above.
4. The predicate has every required member and no unknown member, `model`, `probe_set_digest` and `method_digest` are 64 lower-case hexadecimal characters, and the one subject carries the digest `model`.
5. `metric` and `limits` are non-empty strings, `score` is a finite number and `baseline` has one of the forms above. The z score of a baseline with `null_mean` and `null_stddev` is also finite, and a statement whose z score overflows to infinity is refused with the reason `the z score is not a finite number`.
6. `inspected_at` is a valid RFC 3339 date-time, `nonce` has the form above when present, and `inspector` is the thumbprint of a key whose signature verified in check 2.
7. When the entry sets `max_age`, the statement is no older than `max_age`, counted from `inspected_at`, and no more than 300 seconds ahead of the verification time.

**Weights Binding** The verifier builds the list of signed weights digests that Section 17.2 describes, from the `model-signing` sources of the same profile that passed every check. An evaluation that names a subject checks each `model-signing` source against that subject, so a source refused for another subject covers no digest. `model_inspection_weights_bound` is true only when the evaluation names a subject, `model` equals the evidence field `loaded_weights_root_digest_sha256` that the evidence provider writes (Section 3.10), and `model` is in the list. It is false in every other case, including an evaluation with no subject and evidence with no loaded digest. This is the comparison that Section 17.2 makes for `lineage_chain_verified`, so the field is true when the inspection applies to the weights that the lineage rule treats as signed. An inspection that is not bound stays accepted, so a profile can read the other fields. A profile cannot read `model_inspection_weights_bound` in a hard rule or a scored signal (Section 17.10), and a relying party that needs the loaded weights to be the signed weights compares ordinary fields, as Section 17.10 states. The nonce is a separate input, so an evaluation can name the weights digest as its subject and carry a nonce for the attestation sources.

**Evidence Fields** The source offers these members to the entry's `fields` selectors. `model_inspection_score`, `model_inspection_baseline_z` and `model_inspection_metric` are experimental fields (Section 17.10). `model_inspection_verified`, `model_inspection_weights_bound`, `model_inspection_assurance_level` and `model` are ordinary fields.

| Member | Value |
| :-- | :-- |
| `model_inspection_verified` | True for an accepted source |
| `model_inspection_metric` | The `metric` |
| `model_inspection_score` | The `score` |
| `model_inspection_baseline_z` | `score` minus `null_mean`, divided by `null_stddev`. Present only when the baseline gives both |
| `model_inspection_weights_bound` | Whether the evaluation names a subject and `model` equals the loaded weights digest and is among the signed weights digests |
| `model_inspection_assurance_level` | 1, 2 or 3 as the next paragraph states |
| `model` | The inspected weights digest |

**Assurance Level** The level of the inspection fields is 1, the inspector signs the claim, unless a `tee-attestation` source that passed every check in the same evaluation carries the claim `trp_signer_thumbprint` (Section 17.6.3) equal to the `inspector` thumbprint of the statement, and the statement carries a `nonce` equal to the nonce input of the evaluation. The `eat_nonce` of that source equals the nonce input, because the source is refused otherwise. The level is then the one that Section 17.1.4 computes for that evaluation, which is 2, or 3 when a GPU attestation also passed under the same nonce. The claim is the binding. It states that the TEE vouches for the inspector key, and the match of the nonce shows that the binding belongs to this evaluation. A statement that echoes the nonce of the evaluation with no such claim in any token stays at level 1, because the inspector's key is a key the profile lists and the nonce is a value the relying party hands to the operator. The binding does not show that the inspection ran inside the trusted execution environment, only that the TEE named the signing key. The value of `assurance_level` in the evidence is unchanged by an inspection.

**Failure Behavior** The source fails closed. An unknown signer, a signature that does not verify, a malformed statement, a stale statement and an `inspector` that is not the signing key each refuse the source, and a refused source sets no field (Section 3.9). Because the score, the baseline z score and the metric are experimental, a profile can use them in a scored signal that declares its method and never in a hard rule. A hard rule can require `model_inspection_verified` or `model_inspection_weights_bound` to be true.

**Limits** The source does not repeat the inspection, does not read the probe set and does not judge the method. Published work reports that an adversary can train a model so that latent-space monitors miss its behavior, and that similarity measures of representations can give unreliable results. A white box method needs access to weights or activations, so a party without that access cannot produce this evidence. A signature proves the integrity of the measurement and says nothing about its validity.

**Implementation** `vtr/tools/sources/model_inspection.py` and `vtr/tools/sources/model_inspection.js` agree on every vector in `tests/model_inspection`, and `tests/model_inspection_check.py` runs them.

### 17.10 Experimental Fields

An experimental field carries a measurement whose validity this specification does not establish. The experimental fields are this list and no others: `model_inspection_score`, `model_inspection_baseline_z`, `model_inspection_metric`, `lineage_derivation_methods`, `lineage_derivation_scores`, `lineage_derivation_weight_fingerprint`, `lineage_derivation_injected_fingerprint` and `lineage_derivation_representation_similarity`. A field that an entry maps from one of the `model-inspection` members in the list (Section 17.9) or from `lineage_derivation_methods` or `lineage_derivation_scores` (Section 17.2) is experimental under whatever name the entry gives it. The list is explicit, and a name that is not in it is an ordinary field even when it starts with `model_inspection_` or `lineage_derivation_`.

The fields `model_inspection_verified`, `model_inspection_weights_bound` and `model_inspection_assurance_level` are ordinary fields. They record a signature check, a comparison of digests and a computed level, which are cryptographic facts, and a hard rule MAY read them, so a profile can require that an inspection verified or that it was bound to the signed loaded weights. They remain reserved names, so the party removes a value that the evidence provider writes for any name that starts with `model_inspection_` or `lineage_derivation_` before the sources run (Section 3.9), and only a source sets them. A hard rule on `model_inspection_weights_bound` shows that a verified statement names the signed loaded weights. It does not show that the inspection method measures what it claims to measure.

A signature proves the integrity of a measurement and says nothing about its validity. A signed inspection score shows that a named party stated that value for a named method and probe set, and it does not show that the method detects what it is meant to detect. Published work reports that latent-space monitors can be bypassed and that representation similarity measures can give unreliable results (`docs/MODEL_INSPECTION.md` lists the sources).

**Hard Rules** A consumer MUST reject a profile in which a hard rule reads an experimental field in any path or under any condition. For a rule with a `field`, that field is the one read. For a `not_all_equal` rule, each `path` names a field by its first token, and every path is checked, so a rule that pairs an experimental field with an ordinary field is refused. The message is `hard_rules[N]: a hard rule cannot read an experimental field`. A relying party that needs the loaded weights to be the signed weights states that with ordinary fields, such as the signed weights digest and `loaded_weights_root_digest_sha256`.

**Scored Signals** A scored signal that reads an experimental field MUST set `experimental` to true and MUST carry a `method` object. A signal MAY set both on a field that is not experimental, and a signal that sets `experimental` to true MUST carry `method`. A consumer MUST reject a profile that breaks either rule. An experimental scored signal contributes at most the middle band of the profile, which is the band that a value in a warning range gives (Section 3.8). A value in its critical range gives that band and never the worst band. A missing or mistyped value gives that band when `on_missing` is `critical` or `incomplete`, and gives no band when it is `ignore`. A profile with two bands has no band between them, so the worst band applies.

| Member | Meaning |
| :-- | :-- |
| `digest` | The SHA-256, in lower-case hexadecimal, of the method description or tool |
| `baseline` | A string that states how the baseline was set and has a character other than whitespace, a control or an invisible mark |
| `limits` | A string that states what the method cannot show and has a character other than whitespace, a control or an invisible mark |

`method` takes no other members except extension members that start with `x_`.

**Implementation** Both reference evaluators and `schema/trp.schema.json` apply these rules to a resolved profile. The vectors are `tests/profiles/refused/experimental-*.json`, `tests/profiles/invalid/experimental-method-malformed.json` and `tests/profiles/valid/experimental-signal.json`.
