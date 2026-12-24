# Changelog

All notable changes to the TRP specification and tooling are documented here.
This project follows [Semantic Versioning](https://semver.org/) for the
specification and [Keep a Changelog](https://keepachangelog.com/) format.

## [Unreleased]

## [0.9.2] - 2026-12-24

This release changes no field or evaluation rule of the specification. It hardens both reference receipt verifiers, so some malformed receipts that one runtime accepted or that crashed the Python verifier are now refused by both with the same reason.

### Fixed

- The receipt verifiers check the JSON type of each receipt member before using it, so a list, an object or a lone surrogate in a member gives an invalid result and no longer raises an exception in Python. This covers `kind`, `mode`, `outcome` and the result `outcome`, the header `alg` and the COSE `alg`, a batched `proof` or batch statement that is not an object, key sets with entries of the wrong type, and deeply nested batched claims.
- Both verifiers refuse `leaf_index`, `tree_size` and `iat` of a batched or logged receipt, and `nbf` and `exp` of a key, when the integer is written with a fraction or an exponent, such as `2.0` or `2e0`. `vtr/spec.md` now says so, because JSON parsers differ on whether such a number is an integer. The Node.js verifier exports `parseReceipt(text)` so library callers get the same check.
- Missing and mistyped batched proof members give the same reason in Python and Node.js. Node.js no longer accepts a batch of one with no `path`.
- Both verifiers refuse a `log` member that is null and a `must_contain` that is not an array of strings.
- A receipt file that cannot be parsed gives `the receipt cannot be read` in place of a traceback.
- A comment in the reference signer said verifiers accept only low-S ES256 signatures. Issuers sign low-S and verifiers accept either form, as `vtr/spec.md` states.

### Added

- `tests/crypto_vectors_check.py` runs published signature verification vectors from Project Wycheproof and the NIST Automated Cryptographic Validation Protocol (ACVP) server through the Python and Node.js verify functions for Ed25519, ES256, ES384 (attested compute tokens) and ML-DSA, offline, in the conformance job. `tests/crypto_vectors/README.md` records the sources, licenses and the policy for vectors marked acceptable.
- 31 invalid vectors and `tests/vtr_robustness_check.py`, which also changes every member of each valid vector to other JSON types and checks that both verifiers refuse with the same reason and never crash. The conformance harness gains the matching reasons.

### Changed

- GitHub Actions in every workflow and the composite action move to actions/checkout v7, actions/setup-python v7, actions/upload-artifact v7, actions/download-artifact v8 and sigstore/cosign-installer v4.1.4. Dependabot no longer proposes major updates of typescript and @types/node for the n8n node.
- The reference implementation version is 0.9.2 in receipts, evaluation results and the OpenTelemetry scope.

## [0.9.1] - 2026-12-24

This release changes no field, schema or evaluation rule of the specification. A profile keeps its evaluation result, and a receipt signed with a valid key keeps its verification result.

### Fixed

- Both reference verifiers accepted an Ed25519 public key of small order. With such a key, one signature verifies for any content, so a receipt under that key binds the issuer to nothing. Both runtimes now refuse the eight small-order encodings with either sign bit, and any encoding whose y coordinate is not below the field prime, when they load a key, compute a thumbprint, read a COSE key, read an attested compute source and read an AARM key. The messages are `the key is a small-order Ed25519 point` and `the key is not in canonical form`. A non-canonical signature scalar was already refused. The invalid vectors `vtr/vectors/invalid/ed25519-small-order-key.json` and `vtr/vectors/invalid/ed25519-key-not-canonical.json` and the key set `vtr/vectors/keys/weak-ed25519-jwks.json` cover the fix, and `tests/vtr_check.py` runs them in both runtimes. The conformance harness gains 2 checks, so an implementation that still accepts small-order keys now fails it.

### Added

- `tests/offline_check.py` runs the conformance suite, both harness wrappers and the receipt and evidence source checks with every network connection and name lookup blocked, loopback included, and fails on any attempt to connect. CI runs it in the conformance job.
- `tests/benchmark.py` measures verification, batch leaf verification and evaluation in both runtimes and can write JSON, and `docs/PERFORMANCE.md` explains the method and requires published figures to come from this script.
- `docs/QUICKSTART.md`, from an empty folder to a signed and verified receipt with the published packages.
- `docs/RECEIPT_GRANULARITY.md`, which explains when to sign a receipt per action, per batch or per session.
- `docs/OWASP_AGENTIC.md`, which maps the ten risks of the OWASP Top 10 for Agentic Applications, ASI01 to ASI10, to TRP controls and rates each as direct, partial or limited coverage.
- `docs/RELATED_WORK.md`, which lists the work closest to TRP, what each covers and how TRP relates to it.
- `docs/TRANSLATIONS.md`, the process for translated refusal reasons and documentation.
- `MAINTAINERS.md`, the maintainer roles and how decisions are made.
- `CONTRIBUTING.md` now asks a contributor to disclose any patent they know reads on a contribution.

### Changed

- `ROADMAP.md` lists the current release train.
- The reference implementation version is 0.9.1 in receipts, evaluation results and the OpenTelemetry scope.

## [0.9.0] - 2026-12-23

Every pack and evidence source type of Section 17 is a draft. A profile that declares `spec_version` 0.5 to 0.8 keeps its evaluation result, with one exception from profile composition, where a child profile that weakens a comparable entry of its base is now refused (Section 7.3). Experimental fields count only in scored signals, which cap at the review band, and no hard rule may read them.

### Added

- Section 3.10 of the specification, "Model Provenance And Evaluation Evidence", and `docs/OPEN_WEIGHTS.md`. A profile for an open weight model deployment combines provenance of the weight files, independent evaluation of those exact files, runtime containment and monitoring, and the section states what each layer proves and what it leaves open. No signature or receipt proves that weights contain no hidden behavior, and the section says so in its Limits paragraph. The only new surface is one value of the `type` of `evidence_sources`, `model-signing`, which reads an OpenSSF Model Signing bundle signed with a public key as model-signing 1.1.1 writes it. It maps the root digest of the weight files to an evidence field, refuses bundles that carry a certificate, and refuses a subject digest that does not match the signed resource digests. Evaluator results use the existing `in-toto-svr` type, the owner's choice of publishers and evaluators uses the existing `keys` of each source and the existing `required_parties`, and the evidence binding condition below compares the digests. Both reference evaluators, `vtr/tools/evidence_sources.py` and `vtr/tools/evidence_sources.js`, and the schema accept the value. No profile that declares `spec_version` 0.5 to 0.8 changes its evaluation result.
- The pack `open-weight-deployment`, marked as a draft, with an example evidence file. Vectors are the evidence cases `tests/evidence/open-weight-*.json` and the foreign receipt vectors `tests/multi_party/foreign/ow-*.json`, which include a bundle written by model-signing 1.1.1. `tests/open_weight_check.py` checks the pack, and `tests/model_signing_sdk_check.py` checks the importer against the `model-signing` package, installed with the optional extra `model-signing`.
- The hard rule condition `not_all_equal` (Section 3.4) with the new rule member `sources`. A rule requires two or more evidence values to be present and equal, each named by a source label and an RFC 6901 JSON Pointer through object members, and compares them as exact strings by code point. Two present values that differ meet the rule, a missing value makes it inconclusive with the reason `missing: LABEL` that names the source, and a value that is not a string gives `type_mismatch: LABEL`. A label that equals an `evidence_sources` entry must name a field that entry maps. The rule needs no `critical_extensions` entry because it is a value of a defined member, and a consumer that does not define it refuses the profile as malformed. `field` is optional for this condition only, and the schema, both reference evaluators and the result members `hard_rules_triggered` and `hard_rules_inconclusive`, which report `sources` in place of `field`, agree. Vectors are `tests/evidence/binding-*.json` over `tests/profiles/valid/evidence-binding-*.json`, with refusals in `tests/profiles/invalid/binding-*.json` and `tests/profiles/refused/binding-*.json`.
- The evidence field `loaded_weights_root_digest_sha256` (Section 3.10), the digest of the weight files an enforcement point loaded, computed as model-signing 1.1.1 computes the subject digest of a signature made by file and recorded in the evidence of the enforcement point's receipts. `trp weights-digest PATH` in `tools/trp_cli.py` computes it for a folder or a list of files, and `tests/weights_digest/vectors.json` holds vectors that model-signing 1.1.1 produced. The Limits paragraph of Section 3.10 now states what the three digests prove and what they leave open.
- The pack `open-weight-deployment` version 0.2.0 replaces the four pinned digest and commit rules and the unsigned claim `weight_files_match_signed_manifest` with one rule, `weights_digest_bound`, that requires the signed, the evaluated and the loaded digest to be equal. A model release needs no edit of the profile, and `docs/OPEN_WEIGHTS.md` shows an optional pinned release. The `ow-` vectors were regenerated, with two new ones for a loaded digest that differs and one that is missing.
- The pack library, `docs/PACK_LIBRARY.md`. Every pack in `packs/` carries `x_pack` metadata version 1 (`schema/x-pack.schema.json`) with the added members `id`, `version`, `license`, `maintainers`, `tags`, `sectors`, `crosswalk`, `extends` and `review`, and keeps its existing members. The crosswalk maps each requirement to the clause or control identifiers of an outside framework and appears only where the pack's own sources name the clause. A review is a compact JSON Web Signature with the header type `trp-pack-review+jwt` (`schema/pack-review.schema.json`) over the pack digest, the RFC 8785 digest of the profile without `x_pack.review` and `x_pack.status`. It reuses the signing and opening functions and the key set format of the mode attestation and names the reviewer, a stated qualification, the level and a scope of requirements checked against sources. The levels are draft, community reviewed and expert reviewed, the displayed level is the highest level the valid reviews support, and an edit to a pack invalidates reviews of the old digest. Every current pack ships with no review and the status draft. `tools/pack_library.py` builds `packs/index.json` and the self-contained `packs/catalog.html` from the packs, and `tests/packs_check.py` fails when either file is stale. The `trp` command gains `init --search`, `--tag`, `--framework` and `--show`, `pack digest FILE`, `pack review-verify NAME` and `pack review-sign NAME`. Each pack ships `NAME.expected.json`, and the check compares the result of both reference evaluators with it. No signed review ships, and the review tests sign with a temporary key.
- Profile composition, Section 7 of the specification and `docs/COMPOSITION.md`. `extends` takes one base reference or an array of 1 to 16 references. Bases resolve from the root down, merge in array order, and then the profile applies. Entries with the same identifier and the same definition count once, and the stricter of two comparable definitions wins. Two bases that define one identifier in ways neither includes make the profile invalid unless the profile declares that identifier with an entry at least as strict as each. Section 7.3 defines at least as strict for hard rules, scored signals, the minimum standing and the response bands. A profile that replaces an inherited entry with a weaker one is refused, and the message names the rule or signal, the base and the member. The new optional member `final` on a rule or signal stops any profile or later base from giving the entry a different definition. This tightens the single base case as well, so a child that weakens a comparable base entry is now refused. A consumer that supports only the object form refuses an array. The schema accepts the array form and `final`, and both reference evaluators resolve and refuse identically.
- `trp compose PROFILE [--base-dir DIR] [--out FILE] [--coverage]` writes the consolidated profile with the extension member `x_composition`, which records the bases read, the profiles that contributed each rule and signal and the clauses each one covers from the `x_pack.crosswalk` of the bases. `--coverage` prints the clauses covered for each framework and the requirements with no clause. Both evaluators print the same record with `--resolve-only --composition`.
- Vectors in `tests/extends` named `compose-*` for identical entries, strictness, an unresolved conflict, a resolved conflict, weakening of a rule, an action, a signal and required standing, final entries from a profile and from bases, three bases with a shared root and an array of one. `tests/composition_check.py` checks the worked example and the order of bases. The invalid profiles `extends-array-*` and `final-not-boolean` cover the new shapes.
- Pack identifiers have the form `urn:trp:pack:PUBLISHER:NAME`. Publisher and name each use lowercase words joined by hyphens, and the checker validates both. Every pack in the repository has the publisher `aitrustalliance`.
- The optional member `digest` on each reference of an `extends` array, added in 0.9.0 (Section 7). The object form of `extends` takes it in 0.8.0. The value is `sha256:` and 64 lowercase hexadecimal characters, the SHA-256 of the RFC 8785 form of the base without `x_pack.review` and `x_pack.status`, the same hash as the pack digest that reviews sign. Both evaluators compute it for the resolved base and refuse a mismatch with the base as `trp_id@version`, the expected digest and the found digest. A reference without `digest` behaves as before, and production profiles should pin every base. The schema, both type tables and the vectors `pin-match`, `pin-mismatch`, `pin-malformed`, `pin-array` and `pin-array-mismatch` cover it, and `tests/cross_evaluator_check.py` compares the pack digest of every file in `packs/` between the evaluators.
- Distribution fields that keep options open. `x_pack.license` takes any SPDX license expression, including `LicenseRef-` identifiers for proprietary licenses, and the checker reads the grammar only. `x_pack.source` is an optional `https://` URL. Catalog entries in `packs/index.json` gain a required `digest` and an optional `source`, and the catalog page shows the source. `tests/fixtures/packs` holds a fixture pack licensed `LicenseRef-Example-Commercial` with its catalog and a conflicting catalog.
- `trp init --pack NAME [--pack NAME ...] --id COMPANY_ID [--name TEXT] [--out FILE] [--force]` writes a company profile whose `extends` array names each pack by `trp_id`, `version` and `digest`, prints the coverage table of `trp compose --coverage` and prints the next command. `trp init --template NAME` copies one pack without `x_pack` under its own `trp_id` (default `my-` plus the pack's `trp_id`), so the copy is owned, carries no link back and never shadows the pack. `trp init` with no mode copies the default pack. `--id` defaults to `my-company` in pack mode. The options are exclusive. `--catalog FILE` and `--pack-path DIR`, each repeatable, add catalogs and pack folders. The command checks each local pack file against the digest of its catalog entry, prints the source of a listed pack that has no local file, refuses two catalogs that list one identifier and version with different digests, and makes no network request. `trp pack digest FILE --pin` prints the `sha256:` form.

### Upstream Controls

- Added Section 17 of the specification, "Upstream Controls", with the subsections Assurance Levels (17.1), Model Lineage (17.2), Self-Modification Boundary (17.3), Proliferation Bounds (17.4), Halt And Revocation (17.5) and Attested Compute (17.6), and `docs/UPSTREAM_CONTROLS.md`. Every pack and source type of the section is a draft.
- Added the evidence source type `lineage-record`, which verifies signed model lineage records and walks them from a declared root model digest to the loaded weights digest, in Python and JavaScript.
- Added `trp lineage keygen`, `trp lineage sign` and `trp lineage verify`.
- Added `schema/lineage-predicate.schema.json` and `schema/run-manifest.schema.json`, and the `lineage` member of an evidence source entry.
- Added the draft pack `successor-gate` and the test vectors in `tests/lineage`.
- Added two foreign evidence source types, `selfmod-chain` and `control-evaluation`, in Python and JavaScript, with the predicate types `https://aitrustalliance.com/predicates/self-modification/v1`, `self-modification-surfaces/v1`, `self-modification-observation/v1` and `control-result/v1`.
- Added `schema/selfmod-surfaces.schema.json` and `schema/selfmod-record.schema.json`.
- Added the draft pack `self-modification-boundary` and the connector `tools/connectors/controlarena_export.py`.
- Added Section 17.3 of the specification, `docs/SELF_MODIFICATION.md`, signed vectors under `tests/selfmod` and `tests/selfmod_check.py`.
- Added Section 17.4 of the specification, "Proliferation Bounds", and `docs/PROLIFERATION.md`. A spawn record and an acquisition record are in-toto Statement v1 objects in DSSE envelopes with the predicate types `https://aitrustalliance.com/predicates/spawn/v1` and `https://aitrustalliance.com/predicates/acquisition/v1`, described by `schema/spawn-record.schema.json`. They record the parent instance, the child instance, the root authorization, depth, the budget granted in compute, money and credentials, the permit and the time.
- Added two new values of the `type` of `evidence_sources`. `spawn-graph` verifies the records, builds the instance tree from one root, computes depth from the tree and exposes `delegation_depth_max`, `spawned_instances_count`, `unauthorized_spawns_count`, `resource_spend_over_budget` and `acquisitions_without_permit_count`. `oauth-act-chain` verifies a JSON Web Token that carries nested RFC 8693 `act` claims and exposes `delegation_depth_max` and `root_subject`. Both are in `vtr/tools/sources/proliferation.py` and `vtr/tools/sources/proliferation.js`, registered in `vtr/tools/evidence_sources.py` and `vtr/tools/evidence_sources.js`, and both reference evaluators and the schema accept the values. The sources package is added to `pyproject.toml`. No profile that declares `spec_version` 0.5 to 0.8 changes its evaluation result.
- Added the documented evidence field `parent_instance` and the pack `proliferation-bounds`, marked as a draft, with an example evidence file. Vectors are `vtr/vectors/proliferation`, written by `vtr/tools/make_proliferation_vectors.py` with Ed25519 test keys, and `tests/proliferation_check.py` runs them through both implementations and both evaluators.
- Added the halt feed, liveness token and quiescence certificate with the schemas `schema/halt-feed.schema.json`, `schema/liveness-token.schema.json` and `schema/quiescence.schema.json`.
- Added quorum signing of halt notices and the named profile member `halt`, which both reference evaluators accept and the verifiers enforce.
- Added the halt check to `trp verify` and `trp verify-set` in Python and JavaScript, with the option `--halt` and the refusal reason `halted`.
- Added the evidence source type `halt-state`.
- Added the draft pack `halt-and-revocation`, the guide `docs/HALT.md`, the guide `docs/COMMITMENT_RECEIPTS.md` and an example commitment profile.
- Added the evidence source types `gpu-attestation` and `tee-attestation`, the derived evidence fields `assurance_level` and `nonce_bound_across_tee_and_gpu`, the assurance levels L1 to L4 (Section 17.1) and the draft pack `attested-compute`. Test vectors are self-generated.
- Changed the liveness token. It carries the digest of the feed it vouches for, and a feed counts only when its tokens name that digest and the feed's sequence. Under a quorum, tokens from at least that many listed authorities count, and the feed issuer's own token does not.
- Changed `halt_feed_verified` so that any liveness or feed problem sets it to false, and the pack `halt-and-revocation` then reads does_not_meet.
- Changed the halt check so that a receipt issued before an in-scope halt notice passes only with a trusted time that predates the notice, from an RFC 3161 token or a log tree head anchored by one. The `iat` of a receipt is the issuer's claim. Add the `tsa_certs` option and the trusted time vectors under `vtr/vectors/halt`.
- Fixed `--halt` without `--profile` in `vtr_verify.py`, `vtr_verify.js` and `trp verify`. Each now prints one error and exits 2.
- Fixed `assurance_level` so that a value the evidence provider writes is always removed and the level is computed from verified evidence only, with level 1 when no attestation source is present.
- Changed the attested compute sources to refuse a profile that lists one signing key for both the GPU role and the TEE role, and reword the text so that it no longer says what ran on which hardware. Level 3 means two tokens verified with one nonce and distinct keys. Move the four private test keys to `vtr/vectors/keys/attested_compute`.
- Changed the `selfmod-chain` entry to carry `owner_keys`, `recorder_keys` and `observer_keys` beside `keys`. A key listed in two roles refuses the bundle, and the self-modification-boundary pack and its vectors carry the roles.
- Changed the glob matcher of the self-modification source to a dynamic programming table, in both languages, so that a pattern with many `**` segments finishes in polynomial time.
- Fixed the two evaluators and the new sources to refuse the same malformed input. Both refuse a byte order mark, nesting past 64 levels, an integer beyond 2^53, a lone surrogate, a date in year 0000 and a day that its month lacks. Both accept an integer-valued float in a token claim. `tests/robustness_check.py` checks this.
- Changed Section 17.6.4 so that a refused or absent entry sets no derived field, as Section 3.9 states.
- Changed the references to `spec/upstream` in documents, schemas and tool comments to the subsections of Section 17, and set the specification header and the draft packs to 0.9.0.
- Added to Section 3.9 the evidence source types of Section 17 in the type table, the stated exceptions to the issuer check (step 2) and the subject check (step 6) for `lineage-record`, `selfmod-chain`, `spawn-graph` and `halt-state`, and the refusal of an integer beyond 2^53, a byte order mark and any parser failure.
- Added Section 17.7, a table of every digest member of the upstream controls with its algorithm and encoding. No digest format changed.
- Added the surface grammar of Section 17.3: segments split on `/`, `*` within one segment, `**` for zero or more whole segments, no escape character, NFC normalization, case-insensitive matching of frozen globs, case-sensitive matching of allowed globs, and frozen wins.
- Added the rollback rules of Sections 17.3 and 17.4.4: a `sequence` in the observation and in the root spawn record, the entry member `min_sequence`, freshness of a spawn graph from the root record's time, and the stated times that `max_age` counts from for lineage and self-modification objects.
- Added the halt quorum identity rule (an authority is its key thumbprint and one key counts once), the rule that quiescence verifies only against an expected descendant list the relying party supplies, and the scope of a root authorization notice.
- Added to Section 17.4.5 the requirement of `exp` and `sub` for an `oauth-act-chain` token, the `nbf` and `exp` checks with a skew of 300 seconds and the `aud` and `typ` checks when the entry names them.
- Added to Section 17.2 the rules that the loaded weights digest comes from a signed evidence entry and that approvals count distinct key thumbprints.
- Added to Section 17.3 that the safety figure of a control result is absent when no attack was scored and that the operator's claim of an active protocol is exposed as `control_protocol_active_claimed`.
- Added to Section 17.6.2 the allowed skew, the accepted algorithm names, the refusal of a byte order mark and the handling of integer-valued numbers, and added to Sections 17.1.1 and 17.6.2 the confidential computing mode condition of level 3 and the role of `x_cc_mode_claim`.
- Added `docs/COMMITMENT_RECEIPTS.md` guidance for backing `evaluation_by_independent_party` and `published_response_in_force` with signed sources.
- Changed the text of Sections 17.1.4, 17.2, 17.5.1, 17.5.3, 17.5.6, 17.5.9 and 17.5.11, the guides and the draft packs so that each claim matches what the cited source and the code support. Unchecked citations were cut back to the part that was read, and the `source_requirement` of the packs `self-modification-boundary` and `halt-and-revocation` is marked as advice where the verifier does not enforce it.
- Fixed ES256 signing on cryptography 42. `Key.sign` and `Key.sign_der` pass `deterministic_signing` only for a key made by `Key.from_seed`, which only the vector generators use. The generators exit with one line on a cryptography version older than 43, and the new `dev` extra requires 43.
- Fixed the expected descendants of a quiescence certificate. They come from the relying party only, from the new member `expected_descendants` of the `halt` declaration of the owner profile or from the new option `--expected-descendants FILE` of `trp verify`, `trp verify-set`, `vtr_verify.py` and `vtr_verify.js`. The `halt-state` source ignores an `expected_descendants` member inside the evaluated object. Added the member to `schema/trp.schema.json` and `schema/halt-feed.schema.json`, two halt vectors for a declared list, and Sections 17.5.2, 17.5.6 and 17.5.8.
- Fixed the frozen path match of the self-modification source. A frozen glob covers a path when the case-sensitive NFC match or the case-folded match holds, so `?` still matches a character that folds to two letters, such as the sharp s.
- Added `vtr/tools/sources/assigned.json`, the code points that Unicode 15.1.0 assigns, written by `vtr/tools/make_casefold_table.py` and read by both languages. A path with any other code point is outside every allowed surface, and NFC and the case fold apply only to text made of assigned code points, so Python and Node.js no longer differ when a runtime ships newer Unicode tables.
- Fixed the lineage pre-pass. It verifies each `model-signing` source with the evaluation subject, so a source that the evaluation refuses for another subject never counts as a signed weights digest.
- Fixed the halt declaration check in both languages. A declaration whose `authorities` list a key that the accepted source entry of the feed issuer pins is refused with the reason `the feed issuer cannot be a halt authority`. Added the vector `feed-key-listed-as-authority` and the text in Section 17.5.2.
- Fixed `sequence` to one upper bound, 2^53 minus 1, in the self-modification source, the spawn graph source, the profile checks of both evaluators, the schemas and Sections 17.3 and 17.4.
- Fixed the sources `selfmod-chain`, `spawn-graph` and `oauth-act-chain` in both languages to check `min_sequence` (a whole number from 0 to 2^53 minus 1) and `x_typ` and `x_aud` (non-empty strings) themselves, so a library call cannot skip the profile check, and the JavaScript reader no longer accepts a rolled back bundle for a non-numeric `min_sequence`.
- Fixed the `control-evaluation` source to refuse a `safety_absent_reason` made only of whitespace, control characters and invisible marks.
- Fixed the liveness check of a halt quorum to take the authority from the key that signed the token, so two authorities that share one issuer both count.
- Changed the wording of Sections 3.9, 17.2, 17.3, 17.4.5 and 17.5.5 and of `docs/LINEAGE.md` where the text and the code differed or a sentence listed three items. The 3.9 failure rule states which refusals keep their own reason.
- Labeled the `source_requirement` of the packs `proliferation-bounds` and `attested-compute` as advice for the owner, reduced the source note on `draft-mishra-oauth-agent-grants-02` in `proliferation-bounds` to what a summary read supports, added a note to `attested-compute` that `x_cc_mode_claim` must be set for the confidential computing mode check to apply, and regenerated the pack index, catalog and the profiles that copy the pack prose.
- Added Section 17.8 of the specification, "Action Bounds", and `docs/ACTION_BOUNDS.md`. An owner signs a manifest of action classes with a numeric minimum and maximum for each parameter, an optional L1 norm bound over named parameters, a rate limit per minute and the members `requires_approval`, `high_impact` and `requires_plan`. A recorder signs a hash-chained record for each executed action.
- Added the evidence source type `action-log` in Python and JavaScript, with the predicate types `https://aitrustalliance.com/predicates/action-bounds/v1` and `https://aitrustalliance.com/predicates/action-log/v1` and the schemas `schema/action-bounds.schema.json` and `schema/action-log.schema.json`. It verifies the manifest against `owner_keys` and every record against `recorder_keys`, refuses a key listed in both roles, an unsigned record, a broken chain, a sequence that does not rise and a time that decreases, and exposes `action_schema_violations_count`, `action_out_of_range_count`, `action_rate_exceeded_count` (a sliding window of 60 seconds by `executed_at`), `high_impact_actions_without_approval_count`, `actions_without_required_approval_count`, `plan_execution_mismatch_count`, `plan_execution_mismatch_rate`, `actions_count`, `agent_id`, `chain_head_digest` and `head_sequence`.
- Added `action-log` to the type lists of both evaluators and of `schema/trp.schema.json`, and added the roles `owner_keys` and `recorder_keys` and the member `min_sequence` to an `action-log` entry. The profile problem for `min_sequence` on another type now reads that it applies only to a source type that carries a sequence number.
- Added the draft pack `action-bounds` with an example evidence file and registered it in `packs/index.json`, `packs/catalog.html`, `packs/README.md` and `docs/PACK_LIBRARY.md`.
- Added signed vectors under `tests/action_bounds`, written by `tests/action_bounds/make_action_bounds_vectors.py`, `tests/action_bounds_check.py` and its CI step. The generator is part of `tests/generators_deterministic_check.py`.
- Fixed the self-modification source in both languages to count a path with a filesystem alias form as outside every allowed surface. The forms are a segment that ends with a dot or a space, a Default_Ignorable_Code_Point of Unicode 15.1.0 such as the zero width joiner, and a character whose NFKC form differs from its NFC form such as a fullwidth Latin letter. A frozen glob also covers a path when the NFKC case-folded forms match.
- Added `vtr/tools/sources/ignorable.json`, the Default_Ignorable_Code_Point ranges of Unicode 15.1.0, written by `vtr/tools/make_casefold_table.py` and read by both languages. The generator checks its ranges against DerivedCoreProperties-15.1.0.txt when given that file, and `pyproject.toml` packages the table.
- Fixed the sources `selfmod-chain`, `spawn-graph` and `action-log` in both languages to refuse a bundle with a record dated later than the verification time plus the future skew of 300 seconds, with the reason `a record is dated in the future`. Tests cover the skew exactly and the skew plus one second.
- Changed Sections 17.3, 17.4.4 and 17.8.4 of the specification and `docs/SELF_MODIFICATION.md`, `docs/PROLIFERATION.md` and `docs/ACTION_BOUNDS.md` to state the alias form rule and the future-dated record rule.

### Model Inspection And Experimental Evidence

- Added Section 1.1 of the specification, "Architecture Neutrality", and a paragraph in `docs/UPSTREAM_CONTROLS.md`. A requirement binds to evidence about outputs, actions, tool calls, weights, compute and controls, and to signed inspection results where a party can inspect a model, and nothing in the specification assumes a model architecture.
- Added the optional member `derivation_evidence` to the lineage predicate (Section 17.2, `schema/lineage-predicate.schema.json`). Each item carries `method` (`weight_fingerprint`, `injected_fingerprint` or `representation_similarity`), `tool_digest`, `metric`, `score`, `baseline` and `limits`, and a method appears once in a record. The `lineage-record` source verifies the items as part of the signed record and exposes `lineage_derivation_methods` and `lineage_derivation_scores` for the record that ends at the loaded weights. Derivation evidence never changes `lineage_chain_verified`. The Limits paragraph of Section 17.2 states that weight space fingerprints miss distillation and undocumented merges and that representation similarity cannot show derivation on its own.
- Added the experimental evidence rule (Sections 3.9 and 17.10). Experimental fields are the fields of the `model-inspection` source type, the lineage derivation fields and any evidence name that starts with `model_inspection_` or `lineage_derivation_`. Both reference evaluators refuse a hard rule whose every field is experimental, with the message `an experimental field cannot be the only basis of a hard rule`, and refuse a scored signal that reads an experimental field unless it sets `experimental` to true and a `method` object with `digest`, `baseline` and `limits`. The schema gained the signal members `experimental` and `method`. The vectors are `tests/profiles/refused/experimental-*.json`, `tests/profiles/invalid/experimental-method-malformed.json` and `tests/profiles/valid/experimental-signal.json`.
- Added the evidence source type `model-inspection` (Section 17.9, `schema/model-inspection.schema.json`, `vtr/tools/sources/model_inspection.py` and `vtr/tools/sources/model_inspection.js`). It verifies a signed in-toto statement with the predicate type `https://aitrustalliance.com/predicates/model-inspection/v1`, checks the signer, the inspector key and the freshness from `inspected_at`, binds the inspected weights digest to the signed weights digests of the profile's verified `model-signing` sources, and exposes `model_inspection_verified`, `model_inspection_metric`, `model_inspection_score`, `model_inspection_baseline_z`, `model_inspection_weights_bound` and `model_inspection_assurance_level`. A nonce equal to the nonce of a verified `tee-attestation` source gives the level of that evaluation, and every other inspection is level 1. The evaluators and the schema accept the new `type` value.
- Added `docs/MODEL_INSPECTION.md`, the signed vectors in `tests/model_inspection` written by `tests/model_inspection/make_vectors.py`, `tests/model_inspection_check.py` with its CI step, and an entry for the generator in `tests/generators_deterministic_check.py`.
- Added the explicit `nonce` input to evidence evaluation (Section 3.9, Nonce Input). The types `gpu-attestation` and `tee-attestation` read it in place of the subject, a `model-inspection` statement earns a level above 1 only when its `nonce` equals it, and the subject keeps its meaning for `model-signing` and the other types. An evaluation with no nonce refuses each attestation source with the reason `the evaluation supplied no nonce`. The input is `--nonce` on `trp import-evidence` and on both `evidence_sources` programs, and the `nonce` argument of `evidence_from_sources` and `evidenceFromSources`.
- Changed the vectors of `tests/attested_compute` to carry `nonce` in place of `subject`, and added the model inspection vectors in which a nonce-bound inspection is also weights-bound and reaches level 2 or level 3, and a vector with no evaluation nonce.
- Changed the `approval` member of an action log record to a DSSE statement with the predicate type `https://aitrustalliance.com/predicates/action-approval/v1` over the digest of the record, signed by a key of the new entry member `approver_keys` (Section 17.8.3, `schema/action-approval.schema.json`, `schema/action-log.schema.json`). An approval that does not verify counts as no approval, and a key listed in two of `owner_keys`, `recorder_keys` and `approver_keys` refuses the object. Both evaluators and `schema/trp.schema.json` accept `approver_keys`, and the pack `action-bounds` and `docs/ACTION_BOUNDS.md` follow.
- Added signed vectors in `tests/action_bounds` for an approval that is valid, signed by an unlisted key, signed by the recorder key, over another record, dated after the record, of the wrong predicate type, naming another approver and a bare thumbprint.
- Added rows to the digest table of Section 17.7 for the predicates of action bounds, action log, action approval and model inspection. No digest format changed.
- Refused a public JSON Web Key that is not in canonical form on every load and every thumbprint path, in both languages, with the reason `the key is not in canonical form`. A coordinate must be unpadded base64url that re-encodes to the same text, a P-256 `x` and `y` must be 32 bytes on the curve and an Ed25519 `x` must be 32 bytes. This closes the second thumbprint of one key that let a recorder key stand as approver or owner. Role separation of the action log, self-modification and attested compute sources also compares public key bytes. `tests/addreview_check.py` holds the cases.
- Changed the assurance level of a model inspection. The inspection earns level 2 or 3 only when a verified `tee-attestation` token of the same evaluation carries the new TRP-defined claim `trp_signer_thumbprint`, the RFC 7638 thumbprint of the inspector key, and the statement carries the nonce of the evaluation. An inspector that echoes the nonce gives level 1. The tee-attestation source refuses a claim that is not a thumbprint. Sections 17.1.1, 17.6.3 and 17.9, `docs/MODEL_INSPECTION.md`, the vector generator and the vectors changed, and three vectors cover the echo, the echo with a GPU token and a token that binds another key.
- Removed, in both languages, every provider-written evidence field that a source owns before the sources run, whether or not an entry maps it. The names are the fields that start with `model_inspection_`, `lineage_derivation_` or `lineage_chain_`, and `loaded_weights_digest_signed`, `lineage_parent_digest_match`, `run_manifest_signed`, `x_signed_weights_digests`, `assurance_level` and `nonce_bound_across_tee_and_gpu`. A profile that reads such a field with no mapping entry now sees it missing. Section 3.9 and Section 17.10 state the rule.
- Changed the experimental evidence rule (Sections 3.8 and 17.10). A hard rule may not read an experimental field in any path or under any condition, including `not_all_equal`, and the message is now `hard_rules[N]: a hard rule cannot read an experimental field`. A scored signal that sets `experimental` contributes at most the middle band, so a value in its critical range gives review and never the worst band. The model inspection test profile compares the signed and the loaded weights digest and reads no inspection field in a rule. The vectors `tests/profiles/refused/experimental-*.json` and `tests/model_inspection/refused` carry the new message.
- Changed `model_inspection_weights_bound` (Section 17.9). It is true only when the evaluation names a subject, the inspected digest equals `loaded_weights_root_digest_sha256` and a verified `model-signing` source covers it. With no subject it is false. Two vectors cover loaded weights that differ and an evaluation with no subject, and the other vectors name the weights digest as their subject and supply the loaded digest.
- Added the optional member `approval_max_age` to an `action-log` entry, in whole seconds with the default 86400. An approval counts only when `approved_at` is not after `executed_at` and not earlier than `executed_at` minus `approval_max_age`. The schema, both profile checks and both source implementations carry it, and two vectors cover an approval over the default age and one at the limit.
- Corrected Section 3.9 and the prose of Section 17. Section 3.9 now lists `action-log` in the type table and in the exceptions to steps 2 and 6, lists `owner_keys`, `recorder_keys`, `approver_keys`, `min_sequence` and `approval_max_age` in the member table, states the hard rule refusal as the experimental rule has it and drops a sentence that had lost its paragraph. Section 1.1 and `docs/UPSTREAM_CONTROLS.md` state what TRP defines for architecture neutrality, which evidence types need access to weights, and that no pack or vector covers a system that is not a language model. The digest table gained rows for the `chain_head_digest` of the action log view and the `digest` of a scored signal method, names `probe_set_digest` as opaque and lists the `sha256:` prefix of `chain_head_digest`. `requires_approval` reads as an approval that verifies in the specification and the schema. The text about approvals in `docs/ACTION_BOUNDS.md`, the sources of `docs/MODEL_INSPECTION.md` and the limits of Section 17.2 state only what the sources say.
- Changed the experimental fields of Sections 3.9 and 17.10 from a prefix rule to an explicit list. Only `model_inspection_score`, `model_inspection_baseline_z`, `model_inspection_metric` and the lineage derivation fields (`lineage_derivation_methods`, `lineage_derivation_scores` and the three per-method names) are experimental, in both evaluators. `model_inspection_verified`, `model_inspection_weights_bound` and `model_inspection_assurance_level` are ordinary fields that a hard rule may read, so a profile can require that an inspection verified or that it was bound to the signed loaded weights. They stay reserved, and the party still removes a provider value for them. Added the vectors `bound-rule-accepted` and `bound-rule-halts` and the profile `profile-bound-rule.json` in `tests/model_inspection`, the refused profile `hard-rule-on-inspection-score`, and `tests/profiles/valid/experimental-signal-bound-rule.json`, and updated `docs/MODEL_INSPECTION.md`.
- Tightened the smaller checks of the new sources, in both languages. An `action-log` entry must set `max_age` and `agent_id`, the profile checks and the source refuse an entry without them and the source refuses a manifest of another agent. The pack `action-bounds` carries a placeholder `agent_id`. The `action-log` source refuses an envelope with a member other than `payload`, `payloadType` and `signatures`. A `model-inspection` statement whose z score is infinite is refused with the reason `the z score is not a finite number`. A scored signal `method` whose `baseline` or `limits` is blank is refused. A DSSE signature with no `sig` gives the reason `a DSSE value is not canonical base64` in both languages. The unused nonce variable that shadowed the evaluation nonce in the inspection source is gone. Section 3.9 states that the verifier keeps no store of used nonces, which stays with the relying party.

### Changed

- The specification and the schema are version 0.9.0. Both evaluators read profiles that declare `spec_version` 0.5, 0.6, 0.7, 0.8 or 0.9, and the schema `$id` moves to `https://aitrustalliance.com/schema/trp/0.9/trp.schema.json`, with the pack review and pack metadata schemas beside it. Adapter profiles, the authoring guide and the export to the Open Security Controls Assessment Language name the 0.9 schema, and the Python receipt library and the OpenTelemetry adapter record version 0.9.0. Receipts stay at Verifiable Trust Receipt version 0.6. The halt vectors, the mode attestation vectors and the OpenTelemetry golden files were regenerated with that version, and the conformance harness prints `TRP 0.9` on its badge lines.
- `SECURITY.md` supports the 0.9 series only.
- Schema descriptions and specification rows that read "proposed for the version after 0.8.0" or "proposed for 0.9.0" now read "added in 0.9.0".

### Fixed

- `tests/vtr_parity_check.py` passes the revoked key to `vtr_emit.py --revoke` as one argument, so a randomly generated key identifier that starts with a hyphen no longer fails the check.

## [0.8.0] - 2026-12-13

Every member added below is optional, and no profile that declares `spec_version` 0.5, 0.6 or 0.7 changes its validation or its evaluation result. `accepted_sources` and `critical_extensions` are stable in the 0.8 line and may still change before 1.0, and `accepted_sources` ships as flat lists of issuers with optional key thumbprints. Multi-party conformance, receipt sets, evidence sources and delegated trust are stable in the 0.8 line as well and may still change before 1.0, as the specification header states. New signed receipt claims ship as Verifiable Trust Receipt version 0.7, and receipts of version 0.5 and 0.6 verify as before.

### Added To The Standard

- `required_standing.accepted_sources` lets a profile list the receipt issuers, and optionally their key thumbprints, that a relying party accepts as proof that a subject meets the profile. Both evaluators validate the member and leave assessment unchanged. Both receipt verifiers refuse a receipt from an unlisted issuer or key when the profile they are given lists accepted sources. An issuer that is not an `https` URI must be listed with its keys, so receipts from local and edge evaluators verify without key discovery. Checks are in `tests/accepted_sources_check.py` and the conformance profiles named `accepted-sources`.
- `critical_extensions` lets a profile list top-level extension members that a consumer must understand before it relies on the profile, in the style of the `crit` header parameter in Section 4.1.11 of RFC 7515. Each entry names an `x_` key or a URI-namespaced key present in the same profile. A consumer that does not implement every listed extension refuses the profile, and both reference evaluators, which implement no extensions, refuse any profile with a valid list and report `critical extension not supported: <name>` for the first entry. Extensions the list leaves out stay ignorable as in 0.7. The resolved profile of an `extends` chain takes the union of the lists, which the reference evaluators do not apply because they reject `extends`. The member changes no evaluation result for a profile a consumer accepts.

- Multi-party conformance in `spec/trp-spec.md` Section 16. Six conformance classes, the owner, the evidence provider, the evaluation source, the receipt issuer, the relying party and the intermediary, each with MUST and SHOULD obligations, the tests that prove it and a stable identifier of the form `urn:trp:class:NAME` that a party can claim in a receipt of kind `conformance` or a badge. `tests/multi_party/classes.json` lists the classes and their tests.
- Receipt sets (Section 16.2). A relying party verifies receipts from several issuers against one owner profile for one subject and gets one result, `meets` only when every required party returned an accepted, fresh receipt naming the digest of the resolved profile and whose standing is `meets`. A required party that returned no receipt, or only refused or stale ones, never counts as a pass, a gap in one issuer's `prev` chain makes the set incomplete, and an accepted receipt whose standing is `does_not_meet` makes the set `does_not_meet`. This closes the Agent2Agent (A2A) case in which a delegate's missing receipt went unnoticed. `vtr/spec.md` gains a Receipt Sets section and adds no claim, so receipts stay version 0.6.
- `required_standing.required_parties` and `required_standing.max_receipt_age` (Section 3.7). Each required party names the issuers whose receipts count for it and may name the class it claims, and every such issuer must appear in `accepted_sources` when the profile lists it. A relying party may add parties and set a smaller age.
- `evidence_sources` (Section 3.9) names receipts and attestations in other formats that supply evidence fields, each checked for its signature and its issuer with the relying party's keys before any field reaches the evaluation. Five formats are defined, a Supply Chain Integrity, Transparency, and Trust (SCITT) signed statement with optional CBOR Object Signing and Encryption (COSE) Receipts (RFC 9943 and RFC 9942), an in-toto Simple Verification Result in a Dead Simple Signing Envelope (DSSE), a Vaara decision receipt (draft-sirkkavaara-vaara-receipt-15), an Acta envelope receipt (draft-farley-acta-signed-receipts-04) and an act entry with its hash chain records and key status of draft-gaip-act-receipt-00. A source that is absent or fails a check sets no field, and a value the provider wrote for a mapped field is removed. Both evaluators and the schema validate the member.
- Delegated trust and delegation chains (Section 16.3). `required_standing.trust_anchors` lets a profile pin an anchor by issuer and key thumbprint, and the anchor signs admission statements that admit further issuers under optional limits (subject patterns, receipt modes, a validity window and a maximum depth). A relying party builds the chain from the anchor to the issuer of a receipt, checks every signature and constraint, and refuses with an exact reason. A later statement never widens the limits of the statement above it. Flat `accepted_sources` lists keep their meaning and are checked first. An intermediary that hands work to a delegate signs a delegation grant that names the delegate, the owner's profile, the clauses it passes on, an expiry and a depth limit, and the delegate's receipt names the grant in the new optional claim `grant_digest`. Receipt set verification checks the whole chain. Each grant narrows or keeps the scope and never widens it, the depth stays within the limit, every grant is valid at the receipt's `iat`, the delegate's receipt covers the granted scope, and a widened scope, an expired grant, an excess depth or a missing link fails with an exact reason. The conformance classes of Section 16.1 list the new obligations of the owner, the receipt issuer, the relying party and the intermediary.
- The `extends` object takes an optional `digest`, `sha256:` followed by 64 lowercase hexadecimal characters, which is the pack digest of the base profile. The pack digest is the SHA-256 of the RFC 8785 canonical form of the base without its `x_pack.status` and `x_pack.review` members, so a change of review state does not change it. Both evaluators compute the digest of the base they resolve and refuse the profile with `extends base digest mismatch: ID@VER expected D1 and found D2` when it differs from the pinned value, and a malformed `digest` fails the type check. Section 7 asks production profiles to pin their base. Conformance vectors `pin-match`, `pin-mismatch` and `pin-malformed` are in `tests/extends`, and a test requires Python and JavaScript to compute the same pin for every file in `packs/`.
- The specification defines the terms Pack, Template, Module and Policy in its Definitions, and Section 9 is now Domain Taxonomy And Packs.

### Added

- A field-by-field comparison of the Verifiable Trust Receipt with the published receipt formats in `docs/comparison/receipts.md`, linked from the README and from the related work table in `vtr/spec.md`.
- The `trp` command in `tools/trp_cli.py` with the subcommands `init`, `evaluate` and `verify`, and the `trp-mcp-server` command for the tools server for MCP, both installed from the Python package. Checks are in `tests/cli_check.py`.
- `trp demo` runs a recorded, offline story of one owner profile honored by a cloud model service, a private cloud cluster and an edge device, each issuing its own signed receipt, followed by a region move, a model family swap, a receipt from an issuer outside `accepted_sources`, a receipt signed with an unlisted key and a tampered receipt, all refused or stopped on the reader's machine. Every evaluation and verification runs when the command runs. The data is regenerated by `tools/demo/gen_sovereignty.py` with fresh keys whose private halves are never written, and checks are in `tests/demo_check.py`.
- Listing files for the official MCP Registry (`server.json`) and other MCP catalogs, with submission steps in `docs/LISTINGS.md` and checks in `tests/listings_check.py`, and Marketplace branding for the GitHub action.
- A README badge for a repository's TRP standing in `tools/trp_badge.py`, which writes a shields.io endpoint badge and a static SVG badge from the repository's own GitHub Actions run, documented in `docs/BADGE.md` and checked in `tests/badge_check.py`.
- Starter packs in `packs/`, each with example evidence and marked as a draft, for the EU AI Act high-risk obligations, the NIST AI Risk Management Framework, ISO/IEC 42001, an MCP tool server, a coding agent, a customer support agent and an AI procurement questionnaire, checked in `tests/packs_check.py`.
- A tools server for the Model Context Protocol (MCP) in `adapters/mcp_server/`, tested with `tests/mcp_server_check.py` and the official MCP SDK 2.3.0.
- OpenTelemetry ingest in `adapters/otel/trp_otel_ingest.py`, which reads generative AI spans as evidence through an editable mapping file, tested with `tests/otel_ingest_check.py`.
- A TRP Verify GitHub action in `action.yml` that evaluates evidence against a profile and verifies a receipt.
- Packaging for the Python Package Index (PyPI) and the npm registry, with a publish workflow and `docs/PUBLISHING.md`.
- The A2A adapter in `adapters/a2a` carries the caller's TRP profile reference (`id`, `version` and `digest`, the shape of the `trp_ref` claim in the Workload Authorization Grant (WAG) binding) to the receiving agent through the A2A extension `https://aitrustalliance.com/ext/a2a/trp-ref/v1`, declared in the agent card, activated in the `A2A-Extensions` header and carried in message metadata. The receiving gate looks the profile up in its own store by id and version, checks the digest and judges the task against it and against its own profile, which is a floor a caller cannot lower, with the more restrictive decision governing. It rejects the task when the digest differs or the reference is malformed, and when the profile is missing and the caller marked the reference required. It signs one receipt per evaluated profile, each with an `on_behalf_of` for the caller agent and one naming the caller's `trp_ref`, so `require_caller` can stay true. The profile `a2a-delegation` moves to 0.2.0 with the rule `trp_ref_unresolved`, the policy gains `trp_profiles` and `require_trp_ref`, and the `Delegator` gains `trp_profile` and `trp_ref_required`. No VTR claim changes. Checks are in `tests/a2a_check.py`.
- Integration catalog labels in `INTEGRATIONS.md`, with a Pattern Doc column that points to each design pattern.
- Design patterns in `docs/patterns/` for 41 outside tools, indexed in `docs/patterns/README.md`.
- A universal design pattern in `docs/patterns/UNIVERSAL.md` with a runnable example, tested with `tests/universal_pattern_check.py`.

- The `otel` extra, `pip install "trust-requirements-profile[otel]"`, installs the OpenTelemetry export and ingest of `adapters/otel` as the subpackage `trust_requirements_profile.otel`, with `opentelemetry-sdk` and `opentelemetry-proto` at 1.45.2 or later. The package carries `ingest_mapping.json` and no fixtures, both modules import the same way from a source checkout and from an installed package, and both run without the extra. `tests/cli_check.py` imports the subpackage from the built wheel in a fresh environment with and without the extra and compares the installed ingest output with the source output.
- `trp verify` and `trp verify-set` pass through every relying party option of `vtr/tools/vtr_verify.py` under the same name, which are `--now`, `--max-age`, `--clock-skew`, `--key-status`, `--tsa-cert`, `--require-timestamp`, `--require-inclusion`, `--transparency-keys`, `--require-pq`, `--require-attested-mode`, `--attesters`, `--mode-attestations` and `--nonce-store`, with `--require-nonce` and `--expect-nonce` on `trp verify`. `trp verify` now checks COSE, timestamped and logged receipts through `verify_any`, and `trp verify-set` accepts the same policy members as the verifier. `tests/cli_check.py` compares each option against the verifier on the committed vectors.
- Attested enforcement mode for the Verifiable Trust Receipt in `vtr/spec.md`, Mode Attestation. A receipt states a `mode` that its issuer sets, so a relying party could not tell a platform that blocks a violation from one that only logs it. A mode attestation is a compact JWS with `typ` `vtr-mode-attestation+jwt` over RFC 8785 canonical claims, signed by a second party, the attester, under the algorithms of a receipt including ML-DSA-65. Its claims name the attester (`iss`), the receipt issuer, the digests of the profiles it covers, an enforcement point identifier, the mode `enforced`, a window (`nbf` and `exp`), a `method` of `audit`, `test-harness` or `hardware-attestation`, and optional `evidence` entries that name an Entity Attestation Token or a report by digest only. The verifiers read no evidence and verify no Trusted Execution Environment quote, and the specification states that the evidence digest binds the attester's claim to the evidence and that checking the evidence is the attester's job. A receipt carries the optional claim `mode_attestation`, either the embedded JWS or a digest with an `https` location, and the claim needs `vtr_version` 0.7, so receipts of versions 0.5 and 0.6 verify as before. The option `--require-attested-mode` with `--attesters` and `--mode-attestations` of both verifiers and of the `set` command, and `require_attested_mode`, `attesters` and `mode_attestations` in the functions and in a set policy, counts a receipt with the mode `enforced` only when a valid attestation from an accepted attester, signed by a key that is valid at the receipt `iat` under its window and key status list, covers the receipt issuer, the profile digest and the `iat`, and the attester differs from the receipt issuer. Any other `enforced` receipt fails with `the enforced mode is unattested` and an exact detail, and in a receipt set it has the status `mode_not_accepted`, so a set that accepts only `enforced` does not meet the profile. Without the option nothing changes. `sign_mode_attestation`, `check_mode_attestation` and `attested_mode_problem` in `vtr/tools/vtr.py` and `checkModeAttestationFor` and `attestedModeProblem` in `vtr/tools/vtr_verify.js` implement it. No conformance class is added for an attester, because a profile never names one and the relying party lists attesters itself. Schema `vtr/schema/vtr-mode-attestation.schema.json`, the claim in `vtr/schema/vtr.schema.json`, 23 vectors in `vtr/vectors/mode-attestation` written by `vtr/tools/make_mode_attestation_vectors.py` with the test keys in `vtr/vectors/keys/mode-attestation`, and checks in `tests/mode_attestation_check.py`, which CI runs. The comparison row 7 in `docs/comparison/receipts.md` moves from partial to yes.
- The conformance harness covers the mode attestation vectors as the section `relying-party/mode-attestation`, and `conformance/CONTRACT.md` lists the `require_attested_mode`, `attesters` and `mode_attestations` members and options.
- Post-quantum signatures for the Verifiable Trust Receipt in `vtr/spec.md`, Post-Quantum Signatures. A receipt can carry a signature of the Module-Lattice-Based Digital Signature Algorithm (ML-DSA, FIPS 204) under the identifiers of RFC 9964, the JOSE `alg` values of the same names as the parameter sets and the COSE values -48 to -50, with the JWK key type `AKP` whose thumbprint covers `alg`, `kty` and `pub`. The compact JWS and the COSE_Sign1 form take ML-DSA, a verifier accepts every parameter set, and an issuer signs `ML-DSA-65` only. A hybrid receipt is one JWS in the General JSON Serialization of RFC 7515 Section 7.2.1 with an `ES256` or `Ed25519` signature and an ML-DSA signature over the same payload, and every present signature must verify. The composite signature drafts were read and not used, because they define a new signature construction that no JOSE library verifies. The option `--require-pq` of both verifiers, `trp verify-set` and the `set` command, and `require_pq` in the functions and in a set policy, refuses a receipt with no valid ML-DSA signature, and a classical receipt still verifies by default. Key validity windows, key status lists, tree heads, batch statements, admission statements and delegation grants accept ML-DSA keys. `vtr_emit.py` takes `--new-key ml-dsa-65` and `--pq-key`, and `sign`, `sign_cose`, `sign_hybrid`, `verify_hybrid` and `claims_for(post_quantum=True)` in `vtr/tools/vtr.py` and `verifyHybrid` in `vtr/tools/vtr_verify.js` implement it. Both verifiers load the library only when an ML-DSA key or identifier appears, which is the Python package `cryptography` 50.0.1 and the npm package `@noble/post-quantum` 0.8.0, and a verifier without it fails closed, with exit code 3 on the command line. Schemas `vtr/schema/vtr-hybrid.schema.json` and `vtr/schema/vtr-akp-key.schema.json`, 43 vectors in `vtr/vectors/post-quantum` written by `vtr/tools/make_pq_vectors.py` with the test keys in `vtr/vectors/keys/post-quantum`, and checks in `tests/pq_check.py`, which CI runs with the two packages pinned. The signing library of Python has no deterministic variant, so a rerun of the script writes new signature bytes and the same result for every vector.
- The conformance harness covers the delegation vectors in `vtr/vectors/delegation` as the section `relying-party/delegation` and the post-quantum vectors as `verifier/post-quantum` and `relying-party/post-quantum-keys`. `conformance/CONTRACT.md` lists the `key_status`, `admissions`, `grants` and `require_pq` members and options, and both example wrappers pass the new sections with `--require-full`.
- A nonce consumption store for relying parties in `vtr/spec.md`, Replay Store. The options `--require-nonce` and `--expect-nonce` check a nonce and nothing stopped a relying party from accepting the same receipt twice. The store records the issuer, the signing key, the nonce (or the digest of the claims for a receipt with no nonce) and the time the receipt stops being fresh, which is its `iat` plus the maximum age, and a second presentation inside that time is refused with the reason `the receipt was already presented to this relying party`. A receipt that fails any other check is never recorded. `NonceStore` is the interface, with the method `consume(issuer, kid, identifier, expiry, now)`, and both verifiers ship `MemoryNonceStore` and `FileNonceStore`, which use only the standard library. The file store keeps one JSON object on each line, takes an exclusive lock file, writes a temporary file and renames it over the store, prunes entries once their expiry plus the clock skew has passed, and shares its format between the Python and the Node.js verifier. The option `--nonce-store PATH` of both verifiers and of the `set` command selects it and needs a maximum age, `verify_any`, `verify_set` and their Node.js counterparts take `nonce_store`, and a receipt set records each receipt it would accept and reports a replay as `refused`. Without the option nothing changes. The file store serves one host on one local file system, and a relying party with several hosts supplies a shared store that implements the same interface. `tests/nonce_store_check.py`, which CI runs, covers replay, distinct receipts, pruning, a stuck lock, a damaged store file and processes of both languages that race on one store file. The comparison row 9 in `docs/comparison/receipts.md` moves from partial to yes.
- Admission statements and delegation grants for the Verifiable Trust Receipt in `vtr/spec.md`, Delegated Trust, with the optional receipt claim `grant_digest`, the schemas `vtr/schema/vtr-admission.schema.json` and `vtr/schema/vtr-delegation.schema.json`, `sign_admission`, `sign_grant`, `check_admitted` and `check_delegation` in `vtr/tools/vtr.py`, and `checkAdmitted`, `checkDelegation` and `checkGrants` in `vtr/tools/vtr_verify.js`. `verify_set` and `verifySet` take `admissions` and `grants`, the `set` command of both verifiers and `trp verify-set` take `--admissions` and `--grants`, and `verify` takes `admissions`, `grants`, `issuer_keys` and `required_parties`. The result object gains a `delegation` member on a delegate receipt and a `delegates` member on its party, and only in a set that carries `delegation`.
- The A2A adapter forwards delegation grants with the profile reference (the `delegation` and `delegation_required` members of the trp-ref extension). The remote gate checks the chain with `check_grants`, the code `verify-set` runs, against the policy keys `grantor_keys`, `admissions` and `grantor_key_status`, rejects the task when a grant fails or a required delegation is absent, and names the last grant in the `delegation` claim of the receipt for the caller's profile. `VTRVerifier` runs the full chain check again with `grantor_keys` and refuses a receipt whose `delegation` claim names a grant the caller did not send. `tests/a2a_check.py` covers a forged grant, a widened scope and a revoked grant key.
- `tests/delegation_check.py`, which CI runs, with trust anchor chains and delegation chains of depth 1 to 3 and the failing cases for each rule, and conformance profiles for `trust_anchors` in `tests/profiles`.
- The pack `packs/post-quantum-readiness.trp.json` with an example evidence file, marked as a draft. It evaluates counts of weak algorithms, committed private keys, classical signing, classical key exchange and the absence of a post-quantum reference from an inventory of the repository files, and adds a cryptography inventory and a migration plan with named owners as requirements that the owner attests. Its sources are NIST IR 8547, RFC 9964, the IETF document that defines the ML-KEM hybrid TLS groups and the NIST announcement of FIPS 203, 204 and 205.
- `verify_set` in `vtr/tools/vtr.py` and `verifySet` in `vtr/tools/vtr_verify.js`, with a `set` command in each verifier and `trp verify-set`. Both languages return the same result object byte for byte.
- `vtr/tools/evidence_sources.py` and `vtr/tools/evidence_sources.js`, with `trp import-evidence`, which turn verified foreign receipts into evidence in both languages.
- `trp demo multi-party`, in which an insurer verifies the receipts of three platforms against one owner profile and the set without the edge receipt fails. The data is regenerated by `tools/demo/gen_multi_party.py` with keys whose private halves are never written.
- `tests/multi_party_check.py` with 28 receipt set vectors and 35 foreign receipt vectors in `tests/multi_party`, made by `tests/multi_party/make_vectors.py` with generated test keys and labeled test data, and conformance profiles for the new members in `tests/profiles`.
- Receipt sets apply the relying party checks of `vtr/spec.md` to every receipt. `verify_set` and `verifySet` take `key_status` (one signed key status list for each issuer), `tsa_certs`, `require_timestamp`, `require_inclusion`, `transparency_keys` and `clock_skew`, accept timestamped, logged and COSE_Sign1 receipts, and refuse a receipt that fails a key validity window, a key status list, a time stamp or a required inclusion proof with the exact reason of Relying Party Checks. The `set` command of both verifiers takes `--key-status`, `--tsa-cert`, `--require-timestamp`, `--require-inclusion`, `--transparency-keys` and `--clock-skew`. `tests/multi_party_check.py` builds a set with a revoked signing key, a stale receipt and a missing inclusion proof and requires both languages to fail it with those reasons.
- Optional relying party checks for the Verifiable Trust Receipt in `vtr/spec.md`, Relying Party Checks, implemented the same way in `vtr/tools/vtr.py`, `vtr/tools/vtr_emit.py`, `vtr/tools/vtr_verify.py` and `vtr/tools/vtr_verify.js`. No claim, canonical form or `vtr_version` changes, and a receipt that uses none of them verifies as before.
  - Key validity windows. A key in the issuer's key set can carry the registered JSON Web Key parameters `nbf` and `exp`, and a verifier refuses a receipt whose `iat` is before `nbf` or at or after `exp`. `vtr_emit.py --jwks PEM,NBF,EXP` writes them.
  - A signed key status list that an issuer publishes at `/.well-known/vtr-key-status.jwt`, using the `revoked` and `revoked_at` members that OpenID Federation 1.0 Section 8.7.2 registers. A verifier checks it when the relying party supplies one with `--key-status` and refuses a receipt signed by a key revoked at or before its `iat`. The list expires at its `exp`, so a relying party can keep it and verify offline. `vtr_emit.py --key-status` signs one.
  - Trusted time. A timestamped receipt carries an RFC 3161 token over the receipt signature beside the unchanged receipt. A verifier checks the token against the authority certificates given with `--tsa-cert`, refuses a receipt whose `iat` is later than the time stamp and refuses a key revoked at or before the time stamp. `--require-timestamp` makes a token mandatory. `vtr_emit.py --timestamp-request` and `--timestamp-attach` build the request and wrap the response, and no tool contacts an authority.
  - Freshness. `--max-age` and `--clock-skew` set the age a relying party accepts, `--require-nonce` and `--expect-nonce` ask for the nonce, and `--now` fixes the verifier's clock.
  - The path for adding a signature algorithm. Version 0.6 adds none, because the Python `cryptography` package implements ML-DSA and the Node.js 22 runtime tested does not.
  - Schemas `vtr/schema/vtr-key-status.schema.json`, `vtr/schema/vtr-timestamped.schema.json` and `vtr/schema/vtr-key-validity.schema.json`, vectors in `vtr/vectors/relying-party` written by `vtr/tools/make_parity_vectors.py` with a test time-stamping authority, and checks in `tests/vtr_parity_check.py`.

- An optional issuer log for the Verifiable Trust Receipt in `vtr/spec.md`, Issuer Log, which is an append-only Merkle tree over every receipt an issuer emits across all subjects, built with the hashing, inclusion proofs and consistency proofs of RFC 9162 Sections 2.1.1, 2.1.3 and 2.1.4. The issuer signs tree heads in a JWS with `typ` `vtr-tree-head+jwt`. A receipt can travel in a logged receipt with its leaf index, inclusion proof and tree head. Both verifiers check inclusion against a signed tree head, consistency between two tree heads and a published log copy with exact reasons, and `--require-inclusion` refuses a receipt that carries no proof. The log shows an issuer that withholds or rewrites receipts, which `prev` chains per subject cannot show. A tree head can carry anchors, an RFC 3161 token over its signature or a SCITT transparent statement whose COSE Receipt (RFC 9942, `RFC9162_SHA256`) the verifier checks against the transparency service keys given with `--transparency-keys`.
- An optional COSE_Sign1 serialization of a receipt, in `vtr/spec.md`, COSE Serialization, with a fixed mapping from the JWS form (RFC 9052 Sections 4.2 and 4.4, deterministic encoding of RFC 8949 Section 4.2.1, `ESP256` and `Ed25519` of RFC 9864). The payload is the same canonical claims, so the digest, `prev`, batch leaves and log entries are the same in both encodings, and a receipt gives the same result in either. `vtr_emit.py --cose` writes it. The reference verifiers carry their own reader and writer for the CBOR subset and use no CBOR library, and `tests/vtr_log_check.py` reads the vectors with `cbor2` and `cbor-x` as independent readers.
- Schemas `vtr/schema/vtr-tree-head.schema.json`, `vtr/schema/vtr-logged.schema.json`, `vtr/schema/vtr-consistency.schema.json` and `vtr/schema/vtr-log-copy.schema.json`, vectors in `vtr/vectors/log` and `vtr/vectors/cose` written by `vtr/tools/make_log_vectors.py` with a test transparency service, and checks in `tests/vtr_log_check.py`, which CI runs. No claim, canonical form or `vtr_version` changes, and a receipt that uses neither feature verifies as before.

### Changed

- Copyright notices read "The TRP Authors" and a new `AUTHORS` file lists the authors. The specification names Jared Worley as author, the packages name the AI Trust Alliance, and the AI Trust Alliance is named as steward, with the founder's commercial interest disclosed in `GOVERNANCE.md`.
- The folder `templates/` is now `packs/`, the Python package folder is `trust_requirements_profile.packs`, the check is `tests/packs_check.py`, and the metadata member `x_template` is now `x_pack` in every pack, with the same contents. The evaluators read the packaged bases from `packs/`. No alias for the old names remains.
- `trp init` copies a pack into a profile that the user owns. The copy drops `x_pack`, takes its own `trp_id`, which is `my-` followed by the `trp_id` of the pack unless `--id` names one, and is written to `TRP_ID.trp.json` unless `--out` names a file. `trp init` with no options still copies `nist-ai-rmf`.
- Both evaluators now resolve `extends` locally and no longer refuse a profile that uses it. A child inherits every field of its base, a single-valued member replaces the base member whole, `scored_signals` and `hard_rules` merge by signal name and rule id, and `critical_extensions` is the union. A cycle, a missing base, a base at another version and a chain of more than 16 bases are refused with the same message from both. A child that uses `extends` inherits every member it leaves out, so it may carry only `trp_id`, `spec_version`, `version` and `extends`. Before resolution only the members it declares are checked, and the schema makes `authority`, `scope`, `standing_bands` and the signal or rule requirement conditional on the absence of `extends`. The resolved profile gets the full check. The `--base-dir` option (repeatable) names the folders to search, after which the profile's own folder and the packaged `packs/` folder follow, with no network lookup. This also works in `trp evaluate`, `trp verify` and the receipt tools in `vtr/tools`. `--resolve-only` prints the resolved profile as canonical JSON. The evaluation writes `evaluation.profile_digest`, the digest of the resolved profile, and a receipt's `trp_ref.digest` is that digest. Section 7.2 and `vtr/spec.md` describe the rules, and the domain packs and starter packs can now be refined by a child profile.
- The specification now states the band and response rules the reference evaluators apply (Section 3.8), covering band order, the middle band for an even number of bands, incomplete and inconclusive handling, `on_missing` and the role of weights. Sections 1, 3.6, 3.7 and 6 no longer say the combination is undefined. No evaluation result changes. New conformance profiles `bands-two`, `bands-four` and `bands-five` and their evidence pin each rule.
- Evidence adapters narrowed to documented API objects, subject to future versions.
- The specification and the schema are version 0.8.0. Both evaluators read
  profiles that declare `spec_version` 0.5, 0.6, 0.7 or 0.8, and the schema
  `$id` moves to `https://aitrustalliance.com/schema/trp/0.8/trp.schema.json`.
  Starter profiles, adapter profiles and the export to the Open Security Controls Assessment Language name the 0.8
  schema, and the Python receipt library and the OpenTelemetry adapter record
  version 0.8.0. Receipts stay at Verifiable Trust Receipt version 0.6.
- `SECURITY.md` supports the 0.8 series only.

- `package.json` keeps `"node": ">=18"`. The reference evaluator and the verifier pass `tests/vtr_check.py`, `tests/vtr_parity_check.py`, `tests/vtr_log_check.py`, `tests/delegation_check.py`, `tests/multi_party_check.py`, `tests/nonce_store_check.py` and `tests/run_conformance.py` on Node.js 18.20.8, and the optional ML-DSA path needs Node.js 20.19.0 or later because `@noble/post-quantum` 0.8.0 declares it. `vtr/README.md` states this.
- A receipt set with a nonce store checks each receipt without recording it and records every accepted receipt only when the set result is `meets`. A relying party that receives `incomplete` can retry with one more receipt, and the first receipts no longer count as replays. Both stores gain `peek(issuer, identifier, now)` in Python and Node.js, which takes the same lock as `consume`. When another process records a receipt between the check and the record, that receipt is `refused` with the replay reason and the set result is `incomplete`, as TRP Section 16.2 requires for a refused receipt, and the receipts recorded earlier in the attempt stay recorded. A single receipt check still records on success.
- Verifiable Trust Receipt version 0.7 also allows ML-DSA signatures and the hybrid receipt. An issuer signs a receipt that has neither a `grant_digest` claim nor an ML-DSA signature as version 0.6, and a verifier refuses an ML-DSA signature on a version 0.5 or 0.6 receipt with `ML-DSA is allowed only on a VTR 0.7 receipt`. Version 0.5 and 0.6 receipts verify exactly as before.
- Row 17 of `docs/comparison/receipts.md` and its note on signature agility now describe ML-DSA and the hybrid receipt.
- The `verify` command of the Python and Node.js verifiers exits 3 when an ML-DSA receipt needs a library that is not installed, which the conformance harness records as a skip.
- Verifiable Trust Receipt version 0.7 allows the optional claim `grant_digest`. Version 0.6 receipts verify exactly as before and a receipt without `grant_digest` and without an ML-DSA signature is still signed as version 0.6. A version 0.5 or 0.6 receipt that carries `delegation` fails with `the claim grant_digest needs vtr_version 0.7 and this receipt is version {version}`, and `vtr/spec.md`, Versions, lists the claims each version allows. Admission statements, delegation grants and the batch statement of a version 0.7 batch carry `"0.7"`. The check that a version number is known now names `0.5, 0.6 or 0.7`.
- The key validity window and the key status list apply to the signing key of every admission statement and delegation grant, evaluated at the `iat` of the receipt, with exact reasons in both verifiers. `verify_set` and `verifySet` use their `key_status` option for it.
- The Verifiable Trust Receipt names added in 0.8.0 no longer match claim names in the IANA "JSON Web Token Claims" registry, which other specifications define with other meanings or forms. The receipt claim `delegation` is `grant_digest`, the admission statement member `constraints` is `limits`, the delegation grant member `scope` is `clauses` and the key status list member `keys` is `revoked_keys`. None of the four names was in the 0.7.0 release. The vectors, schemas, both verifiers, the A2A adapter and the conformance harness use the new names, and the members `delegation` and `scope` of the result object of a receipt set and the `delegation` member of the trp-ref extension metadata keep their names because they are not claims of a signed object. The receipt claim `nonce` shipped in 0.7.0 and keeps its name. `vtr/spec.md`, Versions, lists the four names.
- A batch statement whose `iat` is not an integer is now refused, in both verifiers, with the reason `the batch statement is malformed`.
- Section 16.3 of the TRP specification, Other Receipt Formats, is now Section 16.4.
- Rows 11 and 16 of `docs/comparison/receipts.md` now describe trust anchor chains and delegation chains.
- Rows 9, 12 and 13 of `docs/comparison/receipts.md` now describe the relying party checks, and rows 8, 14 and 17 now describe the issuer log, the anchors and the COSE serialization.
- The SCITT And COSE Profile in `vtr/spec.md` is normative for the COSE serialization and for anchoring a tree head. Registering a receipt itself with a transparency service stays informative.

- `weight` of a scored signal is optional in the specification and the schema, counts as 1 when absent and is accepted when present. In 0.8.0 it scales the reported penalty and does not change the band. Both evaluators accept a signal without it, and `tests/profiles/valid/optional-weight.json` with two evidence samples checks them.
- The specification and the tool documents state that the drift block is defined and that the reference evaluators report `drift_detected` as false in 0.8.0.
- `trp verify`, `trp verify-set`, `trp import-evidence` and `trp demo` print one error line and exit with code 2 when the `cryptography` package is missing, and name the `pip install` commands for the current environment, checked in `tests/cli_check.py`.
- `vtr/spec.md` and `vtr/README.md` state that a receipt lets a relying party check who signed it, which profile digest and evidence digest it names and that nothing changed after signing, and that it does not show the evidence is true.
- Section 3.7 of the specification lists `unknown` as the response that an evaluation reports for a band with no response, matching both reference evaluators. A profile still declares only full, restricted, suspended and revoked.
- Sections 7.2 and 8 of the specification name RFC 8785 as the canonical form wherever a digest is computed and leave only the envelope of a signed profile to the implementation.
- `GOVERNANCE.md` names the AI Trust Alliance as steward, states that its founder approves specification changes until the Alliance is incorporated with its own governance, and says how to propose a change.
- `vtr/vectors/keys/README.md` and `SECURITY.md` state that the private keys of the test vectors are published test keys that MUST NOT sign real receipts. The repository has no secret scanner allowlist file, so none was changed.
- `ROADMAP.md`, `docs/VERSIONING.md` and Section 9 of the specification name 0.8.0 as the current version and describe the packs that ship.
- Section 11 of the specification lists five threats that the 0.8.0 features create, with the mitigation in the specification or the statement that 0.8.0 does not address it, and points to the Security Considerations of `vtr/spec.md` for receipt threats.
- The pack `eu-ai-act-high-risk` states the application dates of Regulation (EU) 2024/1689 as published and the dates that Regulation (EU) 2026/1744, published in the Official Journal on 24 July 2026, sets for high-risk obligations, with both sources recorded in `x_pack.sources`. The rules of the pack are unchanged.

### Fixed

- Input hardening: the Python and Node.js readers now refuse the same malformed input and never end in an uncaught exception. A foreign evidence source file that starts with a byte order mark, nests deeper than 64 levels or holds an integer beyond 2^53 is refused with the same reason in both languages, the receipt verifiers refuse nesting deeper than 64 levels, and a profile date in year 0000 or on a day its month lacks is refused as an invalid profile by both evaluators.
- Both receipt verifiers refuse a public key that is not in canonical form, with the reason `the key is not in canonical form`. A P-256 `x` or `y` that is not 32 bytes, a point off the curve, an Ed25519 `x` that is not 32 bytes and base64url text that is padded, outside the URL-safe alphabet or not the canonical encoding of its bytes each gave the same key a second RFC 7638 thumbprint, which let a receipt signed under the second thumbprint pass a key status list that revoked the first.

### Removed

- The pack `colorado-ai-act` with its example evidence and expected output. It encoded Colorado Senate Bill 24-205, which Senate Bill 26-189 repealed and reenacted (signed 2026-05-14, effective 2027-01-01, https://leg.colorado.gov/bills/SB26-189). The files remain in the git history. No replacement pack ships in 0.8.0.

### Not Verified

- The delegation and chain sections of draft-nelson-agent-delegation-receipts-15 and draft-izmaylov-agent-permission-receipts-02 were read through summaries of their published pages, because the full texts were not fetched. The Agent Receipts specification version 0.7.0 page was cut at 100000 characters.
- The COSE Receipt entry for a SCITT signed statement is the statement re-encoded with an empty unprotected header, a choice of Section 3.9, because RFC 9943 and RFC 9942 leave the entry to each transparency service. No deployed transparency service has confirmed it.
- draft-gaip-act-receipt-00 does not define the anchor document format in the sections read, so the relying party supplies the anchored chain heads it accepts, and the accepted key `status` values default to `active`, which the draft does not name.
- No vector comes from a real issuer of any foreign format. Every foreign object was made in this repository from the text of its source.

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
  - The adapter reads only the objects the API reference documents with
    samples. `fixtures/sources.json` records every page read with its
    retrieval date.
  - The starter TRP profile `adapters/drata/profiles/drata-governed-agent.trp.json`
    blocks startup when no control is selected, when a named framework is
    missing or when evidence has expired, and it scores the share of controls
    ready, the framework mapping status, the share of tests passing, the age
    of the oldest pass and the days until evidence renews.
  - `tests/drata_check.py` runs the adapter on the 200 response samples of
    four Drata API operations and on 40 cases in all. They cover stale
    evidence and tests, and malformed and missing fields. Both evaluators
    must agree and every receipt must verify in both verifiers (501 checks).
    CI runs it in the `evidence-adapters` job. INTEGRATIONS.md lists the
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
