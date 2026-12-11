# Changelog

All notable changes to the TRP specification and tooling are documented here.
This project follows [Semantic Versioning](https://semver.org/) for the
specification and [Keep a Changelog](https://keepachangelog.com/) format.

## [Unreleased]

## [0.7.0] - 2026-12-11

Both reference evaluators now refuse invalid
profiles, which changes their output for those profiles, and Section 3.3 now
forbids a profile with no requirement. Under `docs/VERSIONING.md` a breaking
change during major version zero increments MINOR.

### Security
- Integers beyond 2^53 no longer change hard rule outcomes. The Node.js
  evaluator rounded such an integer to the nearest double, so a tenant
  identifier one past 2^53 could match an allowlist entry it differs from and
  rate good with full access while the Python evaluator halted it. Sections
  3.3 and 3.4 now make an integer whose magnitude is greater than 2^53 a type
  mismatch in evidence and malformed as a rule's value. Both evaluators and
  both receipt verifiers read these integers exactly, on Node.js 18 and
  later, and neither receipt library gives one a canonical form.
- Both evaluators and both receipt verifiers refuse JSON in which an object
  repeats a member name. Parsers keep different values for a repeated name,
  so one document could read one way to an author and another way to an
  evaluator. Section 2 of the TRP specification and the Verifiable Trust Receipt
  (VTR) specification now require the refusal.
- The receipt libraries now sign ES256 with S in the lower half of the
  group order, and the VTR specification now requires it of issuers. A
  receipt's JSON Web Signature (JWS) text can be changed without the key by replacing S, so the
  VTR specification now requires relying parties to identify a receipt by the
  digest of its claims. Both verifiers still accept either form, so receipts
  issued earlier keep verifying.
- Both receipt verifiers refuse a JSON Web Key whose `alg` does not match its
  key type, whose `use` is not `sig` or whose `key_ops` does not include
  `verify`.
- Section 3.4 now says an evaluation source SHOULD report the governing
  action apart from the standing. With one band, a triggered halt rule
  reported the response full and nothing else.
- Section 3.4 now says string conditions compare exact code points with no
  Unicode normalization, that an author who blocks a value SHOULD allow the
  one permitted value with not_equals, and that an evaluation source SHOULD
  emit Unicode Normalization Form C (NFC).
- Both evaluators check a profile before they evaluate it and exit with code
  2 when it breaks a rule of Sections 3 and 4. Before this change a typo in an
  enum value or a repeated signal name with weight 0 could evaluate to a
  better standing than the author meant. The evaluators refuse every profile
  the schema refuses, and also refuse repeated names, repeated band
  severities, bands and drift signals the profile never declares, and a
  critical threshold on the safe side of its warning threshold. The two evaluators write the same
  messages in the same order.
- The two receipt verifiers give the same answer on every receipt from the
  December 2026 security review except an ES256 signature and its high-S
  twin, which both accept. The Node.js verifier read signal results through
  the JavaScript prototype chain, so for a profile with a signal named
  `constructor` it refused an honest receipt and accepted one that claimed
  the signal satisfied. Python accepted base64url text that was not
  canonical, results sorted by code point, a negative or boolean `leaf_index`
  and lone surrogates, and Node.js accepted an `iat` beyond 2^53 and `risk`
  as an empty array. VTR now requires canonical base64url, an `iat` whose
  magnitude is below 2^53, `risk` as null or an empty object and a
  non-negative integer `leaf_index`, and refuses a lone surrogate.
- Band, signal and drift names that match JavaScript object members, such as
  `constructor` and `__proto__`, now work in the Node.js evaluator. A band
  named `constructor` with no response crashed it, a band named `__proto__`
  gave the response `{}`, and a drift or sample signal named `__proto__`
  dropped out of its output.

### Changed
- The specification and the schema are version 0.7.0. Both evaluators read
  profiles that declare `spec_version` 0.5, 0.6 or 0.7, and the schema `$id`
  moves to `https://aitrustalliance.com/schema/trp/0.7/trp.schema.json`
  because the schema now refuses a profile with no requirement. Starter
  profiles and the Open Security Controls Assessment Language (OSCAL) export
  name the 0.7 schema. Receipts stay at VTR 0.6,
  and the Python receipt library records evaluator version 0.7.0.
- Cleanup and clarity for documentation.
- `SECURITY.md` supports the 0.7 series only, since the fixes above are not
  released for 0.6.
- Section 3.3 requires at least one scored signal or one hard rule, and the
  schema matches. A profile with neither rated any evidence good.
- Both evaluators read profiles and evidence as strict UTF-8 JSON with no NaN
  or Infinity, and refuse nesting deeper than 256 levels. Evidence must be a
  JSON object. A file that breaks any of these now exits with code 2 and the
  same message in both evaluators, where Python used to stop with a
  traceback.
- Name checks and drift lookups in both evaluators use sets, so a profile
  with 30,000 signals is checked and evaluated in a fraction of a second.
- Section 2 now says a string that contains a lone surrogate, half of a UTF-16
  character pair with no partner, has no UTF-8 form.
  Both evaluators refuse a profile or evidence that contains one with exit code
  2, where Python crashed while hashing the result and Node.js evaluated it.
- The Node.js evaluator sets its exit code and returns where it called
  `process.exit`, so a long error message reaches a pipe whole.
- `tests/run_conformance.py` refuses an evidence file whose `_profile` is an
  absolute path or climbs out of its directory, so the harness never reads a
  file outside the repository.
- `tools/README.md` no longer says `evaluate.py` validates with jsonschema,
  which it never imported, and describes the profile checks.

### Changed Output
- A profile that breaks one of these rules now exits with code 2 where 0.6.0
  evaluated it. Apart from the new `governing_action` member, every profile
  in `examples/` and `adapters/` gives the same output as under 0.6.0 for
  every evidence sample in `tests/evidence/`.
- Every output gains `governing_action`, the most restrictive action among
  the triggered hard rules, or null when none triggered. It is part of the
  determination, so `result_hash` changes for every evaluation. The receipt
  claim `result_digest` leaves it out, so every receipt issued under 0.6.0
  still verifies.
- The `evaluation` member gains `in_force`, which reports whether the time of
  the run falls inside the profile's `valid_from` and `valid_to`. The
  `evaluation` member stays outside `result_hash`.
- A profile or evidence document in which an object repeats a member name,
  and a profile whose `spec_version` is not 0.5, 0.6 or 0.7, now exit with
  code 2.
- Three profiles in `tests/profiles/valid/`, `minimal.json` among them, each
  gained a scored signal to meet Section 3.3, so their outputs changed. Ten profiles in `tests/profiles/invalid/` gained the
  same signal so that each fails for the one reason its description names.
- Evidence with an integer beyond 2^53 in a scored signal or hard rule field
  makes that requirement inconclusive in both evaluators.
- When the thresholds of a signal lie so far apart that a difference
  overflows to infinity, both evaluators take the severity ratio over halves
  of each value, which gives the same result wherever no difference
  overflows. Before this change Node.js crashed on such a profile and a value
  between the thresholds could score as safe. A severity that is still not a
  number counts as 1.

### Added
- A draft binding for the Workload Authorization Grant (WAG), the Internet
  Engineering Task Force (IETF) Internet-Draft `draft-carleton-workload-authz-grant-02`, in
  `docs/drafts/WAG_BINDING.md`. It tells an authorization server that accepts
  a grant how to derive a TRP subject from the grant, find the profile that
  subject must meet, check a current receipt, and issue or refuse a token. It
  adds an optional `trp_ref` claim to a grant and no field to a TRP or a VTR.
  `tests/wag_binding_check.py` runs 37 vectors.
- `docs/VERSIONING.md`, a draft versioning and compatibility policy for 1.0,
  published for comment.
- `docs/security/evaluator-review-2026-12/`, the security review of both
  reference evaluators and both receipt verifiers, with the scripts that
  reproduce each finding. Every finding is fixed in this release, and the
  review lists the one compatibility exception that stays.
- `tests/profiles/refused/` has twelve profiles the schema accepts and the
  specification forbids. Section 7 of `tests/run_conformance.py` requires
  both evaluators to refuse every profile in `tests/profiles/invalid/` and
  `tests/profiles/refused/`, and eight kinds of unreadable evidence, with exit
  code 2 and identical messages. Section 8 checks the `_profile` path rule, and
  Section 9 checks `in_force` across four validity windows.
- `tests/profiles/valid/single-band.json` with the evidence sample
  `single-band-halt.json` covers a triggered halt rule in a profile with one
  band.
- `tests/profiles/valid/prototype-names.json` and
  `tests/profiles/valid/wide-thresholds.json`, with four evidence samples,
  cover names that match JavaScript object members and thresholds whose
  difference overflows. `tests/vtr_check.py` checks that both receipt
  verifiers answer alike on the receipts from the security review.
- `tests/profiles/valid/tenant-allowlist.json` with the evidence samples
  `integer-at-2-53.json` and `integer-beyond-2-53.json` cover the boundary
  at 2^53.
- An NVIDIA OpenShell adapter in `adapters/openshell/`. `trp_openshell.py`
  writes an OpenShell sandbox policy from a TRP profile and a deployment file,
  with a coverage report that names every requirement OpenShell carries and
  every one that stays with the TRP gate, and turns the Open Cybersecurity Schema Framework (OCSF) records of
  OpenShell's sandbox supervisor into evidence the reference evaluator judges.
  The reference profile `openshell-egress` covers unapproved destinations and
  writes without approval. `tests/openshell_check.py` runs it on NVIDIA's own
  documentation examples and on a live run kept in
  `adapters/openshell/fixtures/live-run`, where TRP agreed with OpenShell 0.1.8
  on 18 of 18 decisions. `.github/workflows/record-openshell.yml` records a new
  live run on GitHub's servers.
- `pyproject.toml` builds the evaluator, the Verifiable Trust Receipt library,
  the gate, the framework adapters, the Model Context Protocol (MCP) checkpoint and the Agent2Agent (A2A) adapter
  into one wheel named `trust-requirements-profile`. Each framework is an
  optional extra, so a plain install has no dependencies. See
  `adapters/frameworks/README.md`. The package is not published.
- Adapter modules import their neighbours as package members when installed
  and as before when run from the source tree. Every existing check passes
  unchanged from the source tree.
- Adapter modules take the installed-package imports only when imported inside
  trust_requirements_profile, so a checkout with `adapters` on the path still
  imports. `tests/import_guard_check.py` covers it.
- `TRP_INSTALLED_PACKAGE=1` makes the framework checks read the adapters from
  the installed package.
- `adapters/frameworks/temporal_trp.py` gates each Temporal activity before it
  runs and records a receipt after it. The `temporal` extra installs temporalio.
- `integrations/n8n-node` has a community node for n8n that asks a gate for a
  verdict before an item moves on, routes a refused item to a second output and
  stores the receipt on the item. The gate interface it needs is proposed in the
  node's README and no gate serves it yet. The node is not published.
- `adapters/msagt/msagt_trp.py`, an evidence adapter that turns Microsoft
  Agent Governance Toolkit flight recorder rows, audit entries, the policy
  decisions inside them and Studio trust score items into TRP evidence. It
  recomputes the flight recorder's chain and content hashes and the Agent Mesh
  hash chain, and it reads the toolkit's trust score as one scored signal. The
  example profile `adapters/msagt/profiles/msagt-governed-agent.trp.json` and
  `tests/msagt_check.py` run it through both evaluators and both VTR verifiers
  on every row the toolkit's own `FlightRecorder` wrote in one run at commit
  6b2e03f and on samples copied verbatim from the toolkit's documentation at
  the same commit. INTEGRATIONS.md lists the flight recorder format as Proven
  and the documented formats as Built. Kill switch records are not read,
  because the toolkit documentation shows no serialized form for them.
- `adapters/garak/garak_trp.py`, an evidence adapter that turns a report
  from garak, NVIDIA's open source scanner that probes a model for
  weaknesses, into TRP evidence. It reads the highest attack success rate,
  the rate for each probe family, the unscored share, the age of the scan and
  whether it finished. The example profile
  `adapters/garak/profiles/garak-red-team.trp.json` blocks startup when a
  model follows injected instructions in more than 5 percent of promptinject
  attempts and reports garak's upper confidence bound at weight 0.
  `tests/garak_check.py` runs both evaluators and both VTR verifiers on a
  report garak 0.17.1 wrote and on edited copies of it. INTEGRATIONS.md lists
  the adapter as Proven.
- `adapters/csa/csa_trp.py`, an evidence adapter that reads an agent record
  from a registry following the Cloud Security Alliance (CSA) Agent Registry
  Specification, draft dated 2026-03-27, with the CSA Trust Profile the
  registry keeps for the agent. It writes the agent's registry status, its
  certification level and expiry, the results of its capability assessments
  and its known limitations as TRP evidence, and it matches the CSA Trust
  Profile to the agent record's `trustProfileRef`.
  - A CSA Trust Profile is the registry's certification record for one agent,
    and a TRP profile states the requirements a relying party judges evidence
    against. The adapter reads the first.
  - The starter TRP profile `adapters/csa/profiles/csa-registered-agent.trp.json`
    halts an agent the registry no longer lists as active and blocks startup on
    a lapsed certification or a contradicted capability.
  - The adapter reads only fields the specification names. The specification
    names no member inside a capability assessment, so the adapter reads the
    one documented result value among an entry's members.
    `adapters/csa/README.md` lists every gap of that kind.
  - `tests/csa_check.py` runs the adapter on the specification's own Section 2
    example and on 24 more cases, among them an expired certification and a
    malformed CSA Trust Profile, along with agent records that have missing or
    malformed fields. Both evaluators
    must agree and every receipt must verify in both verifiers (281 checks).
    CI runs it in the `evidence-adapters` job. INTEGRATIONS.md lists the adapter as
    Built, since no record from a running registry was available.
- `adapters/aarm/aarm_trp.py`, an adapter for AARM, the Autonomous Action
  Runtime Management specification, read from the `aarm-dev/docs` repository
  at commit `8eff208` and from arXiv 2602.09433v1. `docs/aarm-alignment.md`
  maps the AARM components onto TRP and VTR and names where TRP covers more.
  It also lists what AARM has that TRP lacks as candidate additions.
  - `evidence` reads AARM receipts, normalized actions, decision records and
    `aarm.action` and `aarm.decision` telemetry events into TRP evidence. It
    checks Ed25519 receipt signatures by the method the AARM documentation
    shows and checks delegation chains against the action time. It copies no
    parameter value, principal, approver or delegation party.
  - `receipts` signs one VTR per AARM record. The AARM decision becomes the
    VTR `outcome`, a decided `STEP_UP` becomes `escalation`, the receipts
    chain through `prev`, and `mode` is `observed`.
  - `decision` writes a TRP evaluation as an AARM decision record. A met halt
    rule gives `DENY`, a met review rule or a restricted standing gives
    `STEP_UP`, an incomplete assessment gives `DEFER` and a full response gives
    `ALLOW`.
  - The starter profile `adapters/aarm/profiles/aarm-mediated-action.trp.json`
    halts the agent when a receipt shows an action that ran without
    authorization or a signature that fails. A broken delegation halts it too.
  - The AARM documentation is under the MIT License with a template's
    copyright notice, and the arXiv paper is under CC BY 4.0. The fixtures are
    the published JSON examples copied byte for byte with the license beside
    them, and no AARM prose is copied. `adapters/aarm/fixtures/sources.json`
    records the finding.
  - `tests/aarm_check.py` runs the six published examples and 22 edited copies
    through both evaluators and both receipt verifiers, and checks the export
    and its reading back (404 checks). CI runs it in the `evidence-adapters` job.
    INTEGRATIONS.md lists the adapter as Built, since no record from a running
    AARM system was available.
- `adapters/drata/drata_trp.py`, an evidence adapter that reads Drata API
  (Application Programming Interface) V2 responses for the controls,
  frameworks, monitoring tests and evidence items that cover an AI agent. It
  writes the framework mapping status Drata reports for those controls, with
  the state and age of their monitoring tests and evidence.
  - Drata announced AI Agent Governance on 2026-06-10 and documents no API,
    export format, schema or field name for it. The adapter reads only
    objects the API reference documents with samples, and it writes no agent
    inventory, policy decision, Trust Ladder stage, trust score or drift
    flag. `fixtures/sources.json` records every page read with its retrieval
    date.
  - The starter TRP profile `adapters/drata/profiles/drata-governed-agent.trp.json`
    requires those agent records as well. It blocks startup when a policy that
    governs the agent sits below the Active stage of Drata's Trust Ladder, and
    it reports the Drata trust score at weight 0. A receipt built from public
    Drata records alone is incomplete or does not meet the profile.
  - `tests/drata_check.py` runs the adapter on the 200 response samples of
    four Drata API operations and on 51 cases in all. They cover stale
    evidence and tests, malformed and missing fields, a trust score that never
    moves the band and an agent whose policies are in Training. Both
    evaluators must agree and every receipt must verify in both verifiers
    (654 checks). CI runs it in the `evidence-adapters` job. INTEGRATIONS.md lists the
    adapter as Built, since no response from a running Drata workspace was
    available.

## [0.6.0] - 2026-11-11

TRP 0.6.0 widens the subject of a profile from agents to any endpoint or step
in an automated system. Every profile that was valid under 0.5.3 is valid
under 0.6.0, and both reference evaluators give it the same output. Both
evaluators now score a signal only when its value is a finite JSON number,
which changes the output for mistyped evidence and for nothing else.

### Semantic Versioning
This release is 0.6.0. Semantic Versioning 2.0.0 lets anything change during
major version zero, so the choice follows Section 13 of the specification,
which increments MINOR for a non-breaking addition, and the guidance in
Semantic Versioning to increment MINOR when new backward compatible
functionality reaches the public interface. `scope.subject_type` is new
functionality. A profile that uses it fails the 0.5.3 schema, because `scope`
does not allow additional properties, so a consumer pinned to 0.5.3 has to
tell the two apart from the version. A PATCH release would hide that.
- The specification header, the README, the schema title and the schema
  description give version 0.6.0, and the VTR library names the evaluator
  version 0.6.0.
- The schema `$id` moves to `https://aitrustalliance.com/schema/trp/0.6/trp.schema.json`,
  since the path carries MAJOR.MINOR. Profiles that declare the 0.5 `$schema`
  and `spec_version: "0.5"` stay valid against the 0.6 schema, and the
  existing examples and test profiles keep those values to prove it.
- The Verifiable Trust Receipt (VTR) format moves to version 0.6, because
  RFC 9864 deprecates the JSON Web Signature (JWS) algorithm identifier
  `EdDSA` that VTR 0.5 used for Ed25519 signatures. A VTR 0.5 verifier
  refuses a VTR 0.6 receipt, since it allows neither `vtr_version` 0.6 nor
  `alg` `Ed25519`, so the change is incompatible for older verifiers. A VTR
  0.6 verifier accepts every VTR 0.5 receipt. Semantic Versioning increments
  MINOR for such a change while the major version is zero, which gives 0.6
  in place of 0.5.1. The VTR schema `$id` moves to
  `https://aitrustalliance.com/schema/vtr/0.6/vtr.schema.json`. The receipt
  claims and the determination are unchanged.

### Added
- `scope.subject_type`, an optional field that names the kind of subject a
  profile is written for. The values are `agent`, `model`, `user`, `dataset`,
  `workflow`, `route`, `service` and `other`, or an `https://` URI or `urn:`
  URN under a namespace its owner controls. A consumer treats an unknown
  namespaced value as `other` and never rejects a profile for it. The field
  describes the profile and does not change how a subject is assessed.
- Conformance tests for `subject_type` in both namespaced forms and for two
  values the schema must reject.
- `tests/cross_evaluator_check.py`, the cross-evaluator check that CI ran
  inline, now a script anyone can run. It also covers every example profile.
- An evidence sample can name an example profile in `_profile` with a path
  from the repository root, such as `examples/manufacturing-safety/trp.json`.
- The Profile Authoring Guide covers `subject_type` and starts new profiles
  at `spec_version` 0.6.
- A Zero Trust section in the README that maps identity, custody, policy,
  continuous monitoring and the policy decision point onto TRP for readers who know
  National Institute of Standards and Technology (NIST) Special Publication
  800-207, Zero Trust Architecture. It states that whoever has authority sets
  requirements locally and that the standard is agnostic about who authors a
  profile.
- The SCITT And COSE Profile in `vtr/spec.md`, an informative profile that
  carries the claims of a receipt as the payload of a COSE_Sign1 signed
  statement of CBOR Object Signing and Encryption (COSE), where CBOR is the
  Concise Binary Object Representation. The statement is registered with a
  Supply Chain Integrity, Transparency, and Trust (SCITT) transparency service
  under RFC 9943 and checked with a COSE Receipt under RFC 9942. The payload
  is the same canonical claims a JWS receipt signs, so `prev` and batch leaves
  name a receipt the same way in both envelopes. The profile has no test
  vectors, because the project found no independent, widely used
  implementation of COSE Receipts to confirm them, so the reference verifiers
  do not check it. It uses the fully specified COSE algorithms of RFC 9864,
  `ESP256` and `Ed25519`, since RFC 9864 deprecates the COSE values `ES256`
  and `EdDSA`.
- VTR 0.6 signs Ed25519 receipts with the fully specified JSON Object
  Signing and Encryption (JOSE) identifier `Ed25519` that RFC 9864 Section
  2.2 registers. The Internet Assigned Numbers Authority (IANA) JSON Web
  Signature and Encryption Algorithms registry lists it with JOSE
  Implementation Requirements `Optional`, and `EdDSA` is now `Deprecated`.
  - New receipts and batch statements carry `vtr_version` 0.6, and the
    reference library refuses to sign a VTR 0.5 receipt.
  - Both verifiers accept `EdDSA` only on a receipt or batch statement that
    declares VTR 0.5, and treat it there as `Ed25519`. A batch statement
    carries the same `vtr_version` as every receipt in its batch.
  - `ES256` is unchanged, since RFC 9864 Section 2.1 finds the JOSE
    identifiers of RFC 7518 for the Elliptic Curve Digital Signature
    Algorithm (ECDSA) fully specified already.
  - The published Ed25519 test key carries `alg` `Ed25519`, as RFC 9864
    Section 5 describes, under the same key identifier.
  - The vectors are signed again at VTR 0.6 (29 valid and 20 invalid, up
    from 27 and 18). Two valid VTR 0.5 receipts signed with `EdDSA` show
    the older form still verifies. The invalid vector `eddsa-on-vtr-0.6`
    signs a VTR 0.6 receipt with `EdDSA` and must be refused, and
    `ed25519-not-allowed` shows an `Ed25519` receipt still needs the
    operator to allow Ed25519.
  - `tests/vtr_check.py` checks both verifiers on the old and the new
    identifier in single receipts and in batches. Both must also refuse a
    JOSE header that names the COSE identifier `ESP256`, along with an
    unsupported `vtr_version` (181 checks, up from 155).
- Conformance samples `tests/evidence/scored-signal-type-*.json` for a scored
  signal sent as text, numeric text, a boolean, null, an object, an array and
  an integer too large for a double, each with `on_missing` incomplete.
  Further samples cover a mistyped signal for each other `on_missing` value
  and a pair of mistyped signals with weight 0, and
  `scored-signal-finite-number.json` confirms every JSON number form is
  scored (65 tests, up from 48).
- An evidence sample can pin the exact `missing_signals` list it expects in
  `_expected_missing_signals`.
- `tests/scored_signal_types_check.py` runs both evaluators on the values no
  evidence file can carry, which are NaN and infinity passed in memory and
  JSON numbers such as `1e400` that each parser reads as infinity. Both must
  report a type mismatch and write the same `result_hash`. The check runs in
  the cross-evaluator job of continuous integration.
- `tests/vtr_check.py` confirms that both VTR verifiers give a mistyped
  scored signal the outcome `inconclusive` and derive the same standing and
  `result_digest` for it (188 checks, up from 181).
- `adapters/a2a/trp_a2a.py`, the TRP gate on both sides of an A2A (Agent2Agent
  protocol) delegation, built on a2a-sdk 1.3.0. The caller's gate judges each
  delegation before it is sent and each returned task or message before it is
  used. The remote agent's gate judges each inbound task with the caller's
  authenticated identity as evidence. The profile
  `adapters/a2a/profiles/a2a-delegation.trp.json` adds the rules
  `unverified_remote_receipts` and `anonymous_caller`, and the policy keys
  `receipt_mode` and `anonymous_callers` set how each one acts.
  `adapters/a2a/vtr_verifier.py` checks each receipt a remote agent returns
  with the VTR reference library, against the key set and profile the
  deployment trusts for that agent. It also requires the expected issuer, the
  returned task, this caller and an accepted mode. `tests/a2a_check.py` runs
  the adapter against in-process a2a-sdk agents with VTR receipts minted on
  each run.
- `adapters/otel/trp_otel.py`, an OpenTelemetry export that writes each TRP
  evaluation and each VTR receipt as one span or one log record in the JSON
  encoding of the OpenTelemetry Protocol (OTLP). It needs no OpenTelemetry
  package at runtime, and `emit_spans()` sends the same spans through a
  `TracerProvider` of the OpenTelemetry software development kit (SDK) when one
  is installed.
  - Four registered names from the OpenTelemetry generative AI (GenAI)
    semantic conventions at commit 633cbb0 carry the agent, its version, the
    model provider and the tool of a receipt. Every other attribute sits under
    `trp.`, and `adapters/otel/README.md` lists each one.
  - The attributes rebuild each receipt's claims, and the digest of the rebuilt
    claims equals the receipt digest. A claim the attribute table cannot carry
    exactly travels as canonical JSON under `trp.vtr.json.<claim>`.
  - An evaluation export carries the evidence digest and no evidence value.
    `--include-evidence` adds the evidence in canonical JSON.
  - `tests/otel_check.py` needs no OpenTelemetry package (359 checks). It
    compares nine golden files byte for byte and rebuilds the digest of all 29
    valid receipt vectors and of 15 built claim sets. It also confirms that no
    marker value from the evidence reaches the export without the flag.
  - `tests/otel_sdk_check.py` parses every golden file with
    `opentelemetry-proto` 1.45.2 and checks the spans an `opentelemetry-sdk`
    1.45.2 `TracerProvider` receives (110 checks). CI runs both on Python 3.10
    and 3.12 in the `otel-export` job.
- `tools/trp_oscal.py`, an export of TRP profiles to the Open Security Controls
  Assessment Language (OSCAL) 1.2.3 of the National Institute of Standards and
  Technology (NIST), and an import back. `docs/oscal.md` documents it.
  - The export writes a TRP-native OSCAL catalog with one control per scored
    signal and per hard rule, along with an OSCAL profile that imports it.
    TRP data with no OSCAL field travels in props under the namespace
    `https://aitrustalliance.com/ns/trp`, and the two thresholds of each scored
    signal travel as OSCAL parameters, so an OSCAL profile can tailor them.
  - `x_oscal`, a new top-level extension registered as reserved in
    `extensions/registry.json`, declares how single requirements relate to
    controls of other catalogs. The export then imports the mapped controls
    and writes an OSCAL mapping collection under the Control Mapping model. It
    refuses a control that is missing or withdrawn in a local copy of its
    catalog.
  - The import brings a document the export wrote back as the same profile.
    It turns any other OSCAL catalog or profile into a skeleton whose
    placeholder signals carry no weight and no threshold, so the skeleton
    fails the TRP schema until a person completes it.
  - `fixtures/oscal` vendors the official OSCAL 1.2.3 JSON schemas and NIST's
    SP 800-53 Rev. 5 and AI RMF 1.0 catalogs with its SP 800-53 LOW baseline
    from `oscal-content` 1.6.0, byte for byte, with their provenance in
    `sources.json`.
  - `tests/oscal_check.py` validates every export against the official schemas
    and round trips every TRP profile in the repository through the OSCAL
    profile and through the catalog alone. It imports both NIST catalogs and
    the baseline as skeletons and tries every refusal path (255 checks). CI
    runs it on Python 3.10 and 3.12 in the `oscal` job.

### Changed
- Section 1 and the definition of Subject cover any endpoint or step in an
  automated system. A subject can be a software agent, a model including a
  small model that calls tools directly, a user or the agent acting for that
  user, a dataset, a workflow, a route or a service.
- Specification headings use Title Case.
- `vtr/spec.md` describes version 0.6 and gains a Versions section, and the
  VTR schema accepts `vtr_version` 0.5 and 0.6. `vtr_emit.py --new-key`
  takes `ed25519`, with `eddsa` kept as the older name for it.
- `vtr/spec.md` no longer lists a COSE envelope and a SCITT profile as
  planned. RFC 9943 and RFC 9942, which it already cited, are confirmed as the
  published SCITT architecture and COSE Receipts. Selective Disclosure JSON
  Web Tokens stay reserved for a later credential profile, and the `risk`
  claim stays reserved and empty.
- Section 3.3 of the specification states the value type of a scored signal.
  The value MUST be a finite JSON number, and an evaluation source MUST NOT
  score a value of any other type. It treats the signal as inconclusive, the
  same as an absent signal, so the signal's `on_missing` value governs.
- Both reference evaluators apply the rule. Text, numeric text such as
  `"0.5"`, a boolean, null, an object, an array, not a number (NaN), infinity
  and an integer too large for a double are type mismatches. A mistyped
  signal is listed in `missing_signals` with the reason `type_mismatch` and
  never appears in `signal_results`. Its `on_missing` value then decides the
  outcome as it does for an absent signal, so a signal declared `critical`
  stays a critical condition and a signal declared `ignore` is dropped from
  the assessment.
- In 0.5.3 the Python evaluator stopped with an error on text, null, an
  object and an array, and it read `true` as 1 and `"0.5"` as 0.5. The
  Node.js evaluator stopped on text and on an object, and it read null as 0,
  `[1]` as 1, `true` as 1 and `"0.5"` as 0.5. Mistyped evidence could read as
  compliant, and the two evaluators could disagree on the same input.
- The entry for an absent signal is unchanged and carries no `reason`
  member. The output and the `result_hash` match 0.5.3 for every profile and
  evidence pair in the 0.5.3 test suite and for every VTR test vector, so the
  published vectors stay valid.
- A scored signal value of NaN or infinity is a type mismatch. In 0.5.3 both
  evaluators stopped with an error on such a value. Both still stop when any
  other member of the output would carry a non-finite number.
- The Python evaluator treats an integer too large for a double as a type
  mismatch in a hard rule field too, where 0.5.3 stopped with an error. The
  Node.js evaluator looks up a scored signal among the evidence's own
  members, so a declared signal named after an inherited object member such
  as `constructor` is absent unless the evidence carries it.
- `tools/README.md` and `vtr/spec.md` document the `reason` member. A
  mistyped scored signal has the outcome `inconclusive` in a receipt's
  `results` and does not count toward coverage. The rule changes no receipt
  claim.

## [0.5.3] - 2026-11-04

TRP 0.5.3 ships with Verifiable Trust Receipt (VTR) version 0.5. Every
evaluator behavior that differs from 0.5.2 is listed under Changed and Fixed.

### Added
- Verifiable Trust Receipt (VTR) version 0.5 in `vtr/`, with the
  specification, a JSON Schema, a Python reference library and emitter,
  independent Python and Node.js verifiers, Merkle batch signing under RFC 9162
  and 45 test vectors that both verifiers must agree on.
  - `standing` is an object with a `result` beside the band and the response.
    The result tells an incomplete evaluation apart from a failing one. A
    receipt whose required evidence is missing, or whose hard rule is
    inconclusive, carries the result `incomplete` with a null band and a null
    response. A triggered hard rule is a known violation, so it gives
    `does_not_meet` even when other evidence is missing. A critical
    condition, a value in the critical range or a signal missing with
    `on_missing: critical`, sets the worst band whatever else is missing, so
    it also gives `does_not_meet` beside missing evidence whenever that band
    does not meet the profile. A signal with weight 0 never changes the
    standing, so its absence never gives `incomplete`.
  - `result_digest` is the digest of the evaluator output with its
    `evaluation` member removed. A verifier with the profile and the evidence
    re-runs either reference evaluator and compares one digest.
  - Coverage counts a requirement as checked only when its outcome is
    something other than `inconclusive`, so a hard rule whose field is
    present with the wrong type does not count as checked.
  - The valid vectors carry every standing result and cover every kind and
    every mode, including a hard rule field of the wrong type and a triggered
    hard rule or a critical signal beside a missing signal. The invalid
    vectors include an unknown key identifier, a missing subject, a coverage
    outside 0 to 1, an incomplete standing altered to `meets` and a triggered
    hard rule or a critical signal reported as `incomplete`.
- The TRP gate signs a VTR for every decision when given a receipt key.
- `profile_from_dict` in `tools/evaluate.py` and `profileFromObject` in
  `tools/evaluate.js`, so a parsed profile can be evaluated without a file.
  The Node.js evaluator can now be loaded as a module.
- `adapters/gate/trp_gate.py`, one TRP gate that judges each AI agent tool
  call before it runs and each tool result before the model sees it, with a
  decision log chained by SHA-256 and a session file shared across servers and
  frameworks.
- `adapters/mcp/trp_mcp_checkpoint.py`, a TRP checkpoint in front of any Model
  Context Protocol (MCP) server on stdio, with the reference profile
  `adapters/mcp/profiles/mcp-tool-checkpoint.trp.json` and policies for the
  official filesystem and fetch servers.
- Adapters for LangChain, LangGraph, the OpenAI Agents SDK, Google ADK, CrewAI
  and AG2 in `adapters/frameworks`, each checked by running the real framework
  with a scripted model.
- An evidence sample can name the profile it runs against in `_profile`.
  Samples without it still run against `full-featured.json`.
- Conformance tests for `on_missing: ignore`, rounding ties, a critical
  signal beside a missing signal or an inconclusive hard rule, and weight 0
  signals (48 tests, up from 42).

### Changed
- Both reference evaluators honor `on_missing: critical` when they assign the
  band. Section 3.3 treats such an absence as a critical condition, so the
  standing is the worst band, the same as a value in the critical range. In
  0.5.2 the evaluators added a penalty that no output used and left the band
  unchanged. `tests/evidence/missing-critical-signal.json`, published in
  0.5.2 with the expected standing `trusted` and the response `full`, now
  expects `untrusted` and `suspended`.
  `tests/evidence/missing-ignored-signal.json` covers `on_missing: ignore`.
- Both evaluators assign the band in a stated order of precedence. A
  triggered hard rule comes first, then a critical condition, then an
  incomplete assessment, then a warning. A value in the critical range takes
  the same precedence as a signal missing with `on_missing: critical`, so a
  critical condition sets the worst band whatever other evidence is missing.
  The band is the same as in 0.5.2 for every input that does not involve
  `on_missing: critical` or weight 0, and
  `tests/evidence/critical-signal-and-missing-signal.json` and
  `tests/evidence/critical-signal-and-inconclusive-rule.json` pin it.
- A signal with weight 0 is informational in both evaluators and never moves
  the band, including a signal whose value is in the critical range or that
  is missing with `on_missing: critical`. In 0.5.2 such a signal could set
  the worst band or the middle band. Section 3.3 states the rule once, where
  weight is defined. `tests/profiles/valid/zero-weight-signal.json` gains a
  weight 0 signal declared `on_missing: critical`, and
  `tests/evidence/zero-weight-critical-value.json` and
  `tests/evidence/zero-weight-missing.json` expect `good` against it.
- `result_hash` in both evaluators is the SHA-256 of the RFC 8785 canonical
  JSON form of the output without its `evaluation` member, so the Python and
  Node.js evaluators write the same hash byte for byte. In 0.5.2 the Python
  evaluator hashed `json.dumps` with sorted keys, and the Node.js evaluator
  passed the top-level keys to `JSON.stringify` as a filter, which dropped
  every nested member, so the two hashes differed whenever the output listed
  a signal or a rule. A `result_hash` recorded under 0.5.2 can differ from
  the 0.5.3 value for the same input. For an evaluation with no drift
  history it equals a VTR `result_digest` in hexadecimal. The
  cross-evaluator check in continuous integration (CI) now compares
  `result_hash` on every profile and evidence pair.
- A non-finite number has no JSON form, so both evaluators now stop with an
  error when the output would carry one, such as a scored signal value that
  converts to not a number (NaN). In 0.5.2 both kept going and wrote the
  value as `NaN` or `null`.
- The specification header, the README, the schema title and the schema
  description give version 0.5.3, and the VTR library names the evaluator version
  0.5.3. The schema `$id` and the `spec_version` a profile declares stay
  `0.5`.

### Fixed
- `tools/evaluate.js` rounds severity, penalty, drift moving averages and
  generated sample values half to even on the exact value of each number, the
  way Python's `round` does. It used to round a tie such as 0.03125 up, and
  near ties such as 0.95075 could round the other way, so the two evaluators
  could disagree. `tests/evidence/rounding-tie.json` lands on both cases.

### Removed
- A compiled Python file committed by mistake, with a `.gitignore` to keep
  such files out.

## [0.5.2] - 2026-10-31

### Added
- Extension registry at `extensions/registry.json` with `extensions/README.md`,
  and `x_provenance` reserved for the provenance module.
- Schema support for URI-namespaced extension keys (`https://` URIs and `urn:`
  URNs) in every object that accepts `x_` keys, including `extends`, matching
  Section 7.
- Section 3.4 requires a hard rule whose field is missing to be treated as
  inconclusive, and states that an inconclusive rule marks the assessment
  incomplete without applying the rule's action.
- `hard_rules_inconclusive` in both evaluators' output, listing each
  inconclusive rule with its reason (`missing` or `type_mismatch`).
- Conformance tests for URI keys, `http://` key rejection, missing and
  mistyped hard rule fields, `extends` rejection, and the registry
  (42 tests, up from 27).

### Changed
- Spec header and Section 12, GOVERNANCE.md, README and CONTRIBUTING describe
  Striv AI as steward during the formative stage, with stewardship
  transferring to the AI Trust Alliance once its governance is formalized,
  and Ohio State as a founding participant.
- Section 3.6 and the schema description give the severity range as 0 to 10,
  matching the schema and every published profile.
- Section 7 describes both extension key forms and how a module changes
  assessment through an evidence adapter.
- README and ROADMAP cite the concept DOI 10.5281/zenodo.22099403, which
  resolves to the latest release. Version DOIs are 10.5281/zenodo.22099404
  (v0.5.0) and 10.5281/zenodo.22216886 (v0.5.1).
- `--generate-sample` writes a safe, correctly typed value for every hard
  rule field in both evaluators.
- The Python evaluator uses a timezone-aware UTC timestamp.
- `tools/README.md` states that `drift_detected` is a placeholder, which both
  reference evaluators always report as `false`.

### Fixed
- Both evaluators now reject a profile that uses `extends`, as Section 7
  requires. They previously ignored the base profile silently.
- Hard rule type mismatches are inconclusive in both evaluators, as Section 3.4
  requires. The text "false" previously counted as true. Non-numeric text in a
  numeric rule crashed the Python evaluator while the Node evaluator passed it,
  and numeric-looking text such as "0.01" was silently converted by both.

## [0.5.1] - 2026-08-28

### Added
- Conformance test suite with 27 tests across schema validation, rejection,
  example verification, and evaluator determinism (`tests/`).
- GitHub Actions CI workflow running on Python 3.10 and 3.12 on every push
  and pull request (`.github/workflows/ci.yml`).
- `SECURITY.md` vulnerability reporting policy.
- `CHANGELOG.md` (this file).
- `requirements.txt` for reproducible dependency installation.
- Test profiles exercising minimal, full-featured, and inheritance scenarios.
- Evidence samples covering healthy, warning, critical, hard-rule, and
  missing-signal evaluation paths.
- Drift detection in the Node.js evaluator, matching the Python reference implementation.

### Changed
- Updated `ROADMAP.md` to reflect completed conformance test suite.

## [0.5.0] - 2026-08-19

### Added
- TRP specification v0.5 public working draft (`spec/trp-spec.md`).
- JSON Schema for profile validation, Draft 2020-12
  (`schema/trp.schema.json`).
- Reference evaluator with scored signals, hard rules, drift detection, and
  standing band assignment (`tools/evaluate.py`).
- Manufacturing robot cell safety reference profile.
- Healthcare data governance reference profile.
- Contribution guidelines (`CONTRIBUTING.md`).
- Governance model and stewardship documentation (`GOVERNANCE.md`).
- Project roadmap (`ROADMAP.md`).
- Apache 2.0 license.
- Zenodo DOI registration (10.5281/zenodo.22099404).
