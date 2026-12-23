<!-- Copyright 2026 The TRP Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Conformance Contract

This contract defines the command line interface (CLI) that an independent Trust Requirements Profile (TRP) evaluator or Verifiable Trust Receipt (VTR) verifier provides so that `conformance/run.py` can test it. It applies to TRP and VTR version 0.8. An implementation can use any language, because the harness only starts a command, passes file paths and reads standard output, standard error and the exit code.

The contract comes from what `tools/evaluate.py`, `tools/evaluate.js` and `vtr/tools/vtr_verify.py` print today. Where this file and a reference tool differ, the specification in `spec/trp-spec.md` and `vtr/spec.md` decides, and the difference is a bug to report.

## Command Shape

An implementation is one command, written `IMPL` here, that takes a subcommand and its arguments. A team can ship one command for every subcommand or two commands, one for the evaluator subcommands and one for the verifier subcommands. The harness takes them as `--impl`, or as `--evaluator` and `--verifier`.

| Subcommand | Level | Purpose |
| :-- | :-- | :-- |
| `evaluate` | Core Evaluator | Evaluate evidence against a profile and print the result |
| `resolve` | Full Evaluator | Print a profile with its `extends` chain applied |
| `import-evidence` | Full Evaluator | Turn foreign receipts into evidence fields |
| `verify` | Receipt Verifier | Check one receipt and print `valid` or the reason it fails |
| `verify-set` | Relying Party | Check a receipt set and print the result object |

All file arguments are paths. The implementation reads files as strict Unicode Transformation Format 8-bit (UTF-8) JavaScript Object Notation (JSON) and refuses a byte order mark, `NaN`, `Infinity` and duplicate member names.

## Exit Codes

| Code | Meaning |
| :-- | :-- |
| 0 | The command succeeded. For `verify` the receipt is valid, and for `verify-set` the set meets the profile |
| 1 | `verify` found the receipt invalid, or `verify-set` found that the set does not meet the profile |
| 2 | The command refused its input, for example an invalid profile or malformed evidence. The message goes to standard error as one line that starts with `error: ` |
| 3 | The implementation does not support this subcommand or this case. The harness records a skip |

A skip never counts as a pass. An implementation that supports only part of a level reports exit code 3 for the rest, and the harness shows the level as incomplete.

## evaluate

```
IMPL evaluate [--base-dir DIR]... PROFILE EVIDENCE
```

PROFILE is a TRP profile and EVIDENCE is a JSON object that maps signal and rule field names to values. The command prints one JSON object on standard output and exits 0. A Core Evaluator needs no `--base-dir`. A Full Evaluator accepts it, repeated, as the places to look for the base of an `extends` profile (Section 7.2 of the specification).

The harness compares these members of the output and ignores the rest.

| Member | Type | Comparison |
| :-- | :-- | :-- |
| `standing` | string | Exact match with `_expected_standing` in the evidence file |
| `response` | string | Exact match with `_expected_response` when the evidence file names one |
| `hard_override` | boolean | Exact match with `_expected_hard_override` when the evidence file names one |
| `governing_action` | string or null | The member must be present. It equals `_expected_governing_action` when the evidence file names one. Otherwise it is `null` when `hard_rules_triggered` is empty and unchecked when it is not |
| `hard_rules_triggered` | array | Only whether it is empty |
| `hard_rules_inconclusive` | array of objects | The sorted `rule` values equal `_expected_inconclusive_rules`, or an empty list when the evidence file has none |
| `missing_signals` | array of strings | Exact match, in order, with `_expected_missing_signals` when the evidence file names it |
| `evaluation.in_force` | boolean | Exact match in the validity window section only (Section 3.1) |

The harness ignores `trp_id`, `trp_version`, `signal_results`, `drift`, and every `evaluation` member other than `in_force`, including `profile_digest`, `evaluator`, `evaluated_at` and `result_hash`. Extra members are allowed. The reference evaluators agree on `result_hash` and `profile_digest` byte for byte, and `tests/cross_evaluator_check.py` checks that, so an implementation that wants to interoperate on those two members compares its output with a reference run. The harness does not.

An evidence file in `tests/evidence` carries test metadata in members whose names start with `_`. The harness removes those members before it calls the implementation. The member `_profile` names the profile for the case, a file name in `tests/profiles/valid` or a path from the repository root.

### Refusal

When the profile or the evidence is invalid, the command exits 2 and prints `error: ` and a message on standard error. In exact match mode the harness also looks for a message fragment in these places and requires it as a substring of standard error.

| Source | Member |
| :-- | :-- |
| A profile in `tests/profiles/refused` | `x_test_expected_message` |
| A case in `tests/extends` | `error`, `error_without_base_dir` and `evaluation_error` in `expect.json` |

Profiles in `tests/profiles/invalid` and the malformed evidence cases need exit code 2 and no particular text.

## resolve

```
IMPL resolve [--base-dir DIR]... PROFILE
```

The command prints the profile with its `extends` chain resolved as one JSON object, without an `extends` member, and exits 0. When resolution fails, for example on a cycle, a missing base, a base at another version or a chain deeper than 16 levels, it exits 2 with the message on standard error. The base lookup order is each `--base-dir` in the order given, then the folder of the profile, then the packaged templates.

The harness compares the order of `scored_signals` and `hard_rules`, the entries and members that `expect.json` names for the case, and the absence of `extends`. It does not compare other members.

## import-evidence

```
IMPL import-evidence PROFILE --keys FILE [--now SECONDS] [--evidence FILE] [--anchors FILE] [--subject URI] [--source LABEL=FILE]...
```

The command checks each evidence source of the profile (Section 3.9) against the source objects named by `--source`, with the issuer keys in `--keys`, and prints one JSON object with the members `evidence`, `report` and `removed`, then exits 0. A source that is absent or fails a check sets none of its fields. A value that the evidence provider wrote for a mapped field is removed. A source file contains JSON, except the source labeled `registry`, which contains the binary COSE message.

In exact match mode the harness requires the output to equal the stored `output` of the vector as parsed JSON. In decision match mode it compares `evidence` and the `status` of every source in `report`.

## verify

```
IMPL verify RECEIPT --jwks FILE [--profile FILE] [--evidence FILE] [--allow-eddsa]
            [--now SECONDS] [--max-age SECONDS] [--clock-skew SECONDS]
            [--require-nonce] [--expect-nonce VALUE] [--key-status FILE]
            [--tsa-cert FILE]... [--require-timestamp]
            [--require-inclusion] [--transparency-keys FILE] [--require-pq]
            [--require-attested-mode] [--attesters FILE] [--mode-attestations FILE]
```

RECEIPT is a file in one of these forms.

| Form | Content |
| :-- | :-- |
| Compact JSON Web Signature (JWS) | One line of text with three parts separated by dots |
| JSON object | A batched receipt, a timestamped receipt, a logged receipt, a pair of signed tree heads with their consistency proof, or a published copy of an issuer log |
| COSE_Sign1 | The CBOR Object Signing and Encryption (COSE) message, where CBOR is the Concise Binary Object Representation, as base64url text |

The command prints one line on standard output, the word `valid` or the reason the receipt fails, and exits 0 for `valid` and 1 for every reason. The reasons are the exact text of the Reasons section of `vtr/spec.md`. A verifier reports the first check that fails, in the order of the Verification section of that file.

The harness builds the options from the `options` member of each vector.

| Vector member | Option |
| :-- | :-- |
| `jwks` | `--jwks`, written to a file when the vector contains the key set inline |
| `profile`, `evidence` | `--profile` and `--evidence`, when the vector names them |
| `allow_eddsa` | `--allow-eddsa`, when true |
| `options.now`, `options.max_age`, `options.clock_skew` | `--now`, `--max-age`, `--clock-skew`, in whole seconds |
| `options.require_nonce`, `options.expect_nonce` | `--require-nonce`, `--expect-nonce` |
| `options.key_status` | `--key-status`, with the signed key status list in a file |
| `options.tsa_certs` | one `--tsa-cert` for each certificate file |
| `options.require_timestamp` | `--require-timestamp` |
| `options.require_inclusion` | `--require-inclusion` |
| `options.transparency_keys` | `--transparency-keys`, with the key set in a file |
| `options.require_pq` | `--require-pq` |
| `options.require_attested_mode` | `--require-attested-mode` |
| `options.attesters` | `--attesters`, with the JSON object that maps each accepted attester to its key set in a file |
| `options.mode_attestations` | `--mode-attestations`, with the array of compact JWS in a file |

A receipt that carries an ML-DSA signature (Section Post-Quantum Signatures of `vtr/spec.md`) uses the compact JWS and COSE_Sign1 forms above, and a hybrid receipt is a JSON object with a `signatures` array. An implementation without an ML-DSA library exits 3 on such a receipt, so the harness records a skip and not a wrong answer.

A verifier MAY also take `--nonce-store PATH`, which records each accepted receipt in a file and refuses a second presentation with the reason `the receipt was already presented to this relying party` (Replay Store of `vtr/spec.md`). It needs `--max-age`, and the harness does not exercise it, because a replay needs two runs against one file. `tests/nonce_store_check.py` covers it for the reference verifiers.

An implementation that supports only part of these options exits 3 when it is given one it does not support. A receipt vector that needs an option it cannot read then counts as a skip, and a wrong `valid` or a wrong reason counts as a failure.

## verify-set

```
IMPL verify-set --profile FILE --keys FILE [--policy FILE] RECEIPT...
```

The command checks several receipts from several issuers against one owner profile (Section 16.2 of the specification). `--keys` is a JSON object that maps each issuer to its key set. `--policy` is a JSON object that can carry `subject`, `now`, `max_receipt_age`, `required_parties`, `modes`, `period`, `allow_eddsa`, `require_pq`, `key_status` (each issuer mapped to its signed key status list), `admissions` and `grants` (each an array of compact JWS statements, Section 16.3 of the specification), `require_attested_mode`, `attesters` and `mode_attestations` (the same values as the options of `verify`). Each RECEIPT file contains one receipt in any form `verify` reads, or a JSON array of receipts. A file with an empty array is a set with no receipts.

The command prints the result object of Section 16.2 as JSON on standard output. The reference tools print the canonical form of Request for Comments (RFC) 8785, and an implementation SHOULD do the same. The exit code is 0 when the set meets the profile, 1 when it does not and 2 when an input is malformed.

In exact match mode the harness requires the parsed output to equal the `output` member of the vector. In decision match mode it compares the exit code and the `result` member.

## Match Modes

The default is exact. The harness compares the text of reasons and messages and the full result objects, because the specification fixes those texts. The option `--match decision` compares only exit codes, the standing results and the source statuses. It exists so a team can see its progress before every reason string matches. An implementation that always reports a receipt invalid passes most invalid vectors in decision mode, so a report that claims conformance uses exact mode, and the summary file records the mode.

## Conformance Levels

A level passes when every case in its sections passes and none is skipped. The harness prints one status for each level, which is `pass`, `fail`, `incomplete` when a case was skipped and no case failed, or `not run`.

| Level | Role | Sections |
| :-- | :-- | :-- |
| Core Evaluator | `evaluate` | `core/bands`, `core/evidence`, `core/valid-profiles`, `core/refused-profiles`, `core/refused-evidence` |
| Full Evaluator | `evaluate`, `resolve`, `import-evidence` | `full/extends`, `full/refused-critical-extensions`, `full/refused-evidence-sources`, `full/validity-window`, `full/evidence-sources` |
| Receipt Verifier | `verify` | `verifier/receipts`, `verifier/cose`, `verifier/post-quantum`, `verifier/accepted-sources` |
| Relying Party | `verify`, `verify-set` | `relying-party/key-time-freshness`, `relying-party/issuer-log`, `relying-party/mode-attestation`, `relying-party/receipt-sets`, `relying-party/delegation`, `relying-party/post-quantum-keys` |

A Full Evaluator also passes Core Evaluator, and a Relying Party also passes Receipt Verifier. The harness reports each level alone, so a report lists both.

| Section | What it proves | Vectors |
| :-- | :-- | :-- |
| `core/bands` | Standing assignment across profiles with different numbers of bands, Section 3.8 | `tests/evidence/bands-*.json` |
| `core/evidence` | Standing, response, hard rules, inconclusive rules and missing signals, Sections 3.3, 3.4 and 3.8 | the other files in `tests/evidence` |
| `core/valid-profiles` | Profile parsing accepts every valid profile that uses no `extends` | `tests/profiles/valid` |
| `core/refused-profiles` | Profile parsing refuses profiles the schema or the specification forbids | `tests/profiles/invalid` and `tests/profiles/refused` |
| `core/refused-evidence` | Evidence that is not a strict JSON object is refused | built by the harness |
| `full/extends` | Inheritance, cycles, depth limit, missing bases, `--base-dir` and critical extension unions | `tests/extends` and the valid profiles that use `extends` |
| `full/refused-critical-extensions` | A critical extension that is absent or unsupported is refused | `tests/profiles/refused/critical-*.json` |
| `full/refused-evidence-sources` | Invalid evidence source and required party declarations are refused | `tests/profiles/refused` |
| `full/validity-window` | `evaluation.in_force` follows `valid_from` and `valid_to` | built by the harness |
| `full/evidence-sources` | Foreign receipts supply evidence only after they verify | `tests/multi_party/foreign` |
| `verifier/receipts` | Signature, digests, claims, versions, batches and algorithm rules | `vtr/vectors/valid` and `vtr/vectors/invalid` |
| `verifier/cose` | The COSE_Sign1 serialization and its strict encoding rules | `vtr/vectors/cose` |
| `verifier/post-quantum` | ML-DSA receipts in both serializations, hybrid receipts, wrong keys, tampering and `--require-pq` | `vtr/vectors/post-quantum` |
| `verifier/accepted-sources` | `required_standing.accepted_sources` for issuers and keys | `conformance/vectors/accepted-sources` |
| `relying-party/key-time-freshness` | Key windows, signed key status, time stamps of RFC 3161, receipt age and nonces | `vtr/vectors/relying-party` |
| `relying-party/issuer-log` | Inclusion proofs, consistency proofs, log copies and anchors | `vtr/vectors/log` |
| `relying-party/mode-attestation` | A receipt with the mode `enforced` counts as enforced only when a valid mode attestation from an accepted attester covers its issuer, profile and `iat`, with the attester key window and key status | `vtr/vectors/mode-attestation` |
| `relying-party/receipt-sets` | Required parties, subjects, periods, modes and freshness across issuers | `tests/multi_party/sets` |
| `relying-party/delegation` | Trust anchor chains of admission statements and delegation chains of grants (the receipt claim `grant_digest`, the admission member `limits` and the grant member `clauses`), with key windows and key status for the signers | `vtr/vectors/delegation` |
| `relying-party/post-quantum-keys` | ML-DSA keys in key windows, key status lists (the member `revoked_keys`), tree heads, admission statements and delegation grants | `vtr/vectors/post-quantum` |

Run `python3 conformance/run.py --list` for the current number of cases in each section.

## Reporting

The harness prints one badge line for each role, for example `TRP 0.8 evaluator: 189 of 189`. When cases are skipped the line adds the count, as in `TRP 0.8 evaluator: 136 of 189, 53 skipped`. Decision mode adds `decisions only`. The option `--json FILE` writes the same figures, the status of each level and the first failures of each section as JSON.

## Limits Of A Pass

The vectors come from the reference implementations, and the harness checks the members this contract names. A pass shows that an implementation reproduces the reference behavior on these cases. It does not show conformance to parts of the specification that no vector covers, for example drift detection and schema validation. The harness does not read an implementation's source, so the claim that it was written independently rests on the report its authors sign (see `docs/IMPLEMENTING.md`).
