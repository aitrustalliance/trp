# Reference Evaluator Security Review, December 2026

Status. Published with Trust Requirements Profile (TRP) 0.7.0 under the coordinated disclosure terms in SECURITY.md, once the fixes shipped in that release.

Fix status. Every high, medium and low finding, SR-01 to SR-16, is fixed in TRP 0.7.0. Rerun against the profiles and evidence files that `make_cases.py` writes, all 858 pairs now give the same output from both evaluators or are refused by both with the same message, and every receipt case in `vtr_cases.py` gets the same answer from both verifiers. The informational findings SR-17 to SR-21 are addressed in the same release. For SR-20 the receipt libraries now sign with low S and the Verifiable Trust Receipt (VTR) specification requires it of issuers, while both verifiers still accept the high-S twin in case 4 so that receipts issued earlier keep verifying. Relying parties identify a receipt by its claims digest, which the twin shares.

This review covers the two reference evaluators, `tools/evaluate.py` and `tools/evaluate.js`, and the VTR libraries under `vtr/tools/`. It was run read only against TRP 0.6.0 at commit afe548a on 2026-12-11. The scripts in this folder rebuild every test input and rerun every check.

## Summary

The two evaluators agree on every input in the repository's own suites.

| Suite | Result |
| :-- | :-- |
| `tests/run_conformance.py` | 65 passed, 0 failed |
| `tests/cross_evaluator_check.py` | 281 of 281 outputs agree, 280 of 280 result hashes agree |
| `tests/vtr_check.py` | 188 checks passed |

Canonical JSON matched across both languages on 23,497 fuzzed values, and half-to-even rounding matched on 50,001. At the time of the review neither evaluator built a file path from input or accepted `extends`, and no global prototype pollution is reachable in Node.js. Version 0.8.0 resolves `extends` locally, and the review of that change is in the last section of this note.

The findings involve input that the suites do not exercise.

- **SR-01 (high)** Integers beyond 2^53 change hard rule outcomes. On a schema-valid profile the Node.js evaluator skips a `halt` that Python fires, and the Node.js receipt verifier accepts a receipt for evidence that differs from what was signed.
- **SR-02 to SR-05 (medium)** The schema accepts profiles that Sections 3.3 and 4 call invalid and neither evaluator validates a profile before evaluating it, so in each case the result fails open toward a better standing.
- **SR-06 to SR-16 (low) and SR-17 to SR-21 (informational)** These are mostly places where the Python and Node.js code disagree on unusual input, which matters because the specification promises the same result for the same input.

Test environment was Python 3.13.18, Node.js 22.23.5, jsonschema 4.26.0 and cryptography 50.0.1.

## Reproduction

Run these from this folder, with the repository root as the argument. `make_cases.py` writes about 8 MB of inputs to `cases/`, which git ignores.

```sh
python3 -I make_cases.py
R=../../..
python3 -I run_pair.py $R cases/PROFILE cases/EVIDENCE
python3 -I -B vtr_cases.py $R
python3 -I -B canon_fuzz.py $R
python3 -I -B round_fuzz.py $R
./repro_profile_path.sh $R
```

`run_pair.py` runs both evaluators on one profile and one evidence file and prints the schema verdict with every difference. `vtr_cases.py` and `node_verify.js` sign test receipts with the public test vector key under `vtr/vectors` and run both verifiers. `repro_profile_path.sh` works on a temporary copy of the repository and deletes it.

## Findings

| Id | Severity | Finding |
| :-- | :-- | :-- |
| SR-01 | High | Integers beyond 2^53 change hard rule outcomes and evidence binding |
| SR-02 | Medium | The schema accepts a profile with no requirements, which rates any evidence good |
| SR-03 | Medium | A duplicate weight 0 signal disables the real signal |
| SR-04 | Medium | Section 4 is not enforced, and duplicate band names report a halt as good |
| SR-05 | Medium | Neither evaluator validates the profile, so typos fail open and the evaluators diverge |
| SR-06 | Low | Python VTR sorts results by code point, the spec and Node.js by UTF-16 code unit |
| SR-07 | Low | Node.js VTR reads signal results through the prototype chain |
| SR-08 | Low | Python VTR accepts base64url that is not canonical |
| SR-09 | Low | The VTR verifiers disagree on some claim and proof encodings |
| SR-10 | Low | Lone surrogates and invalid UTF-8 split the evaluators |
| SR-11 | Low | Number literals that are not JSON, or that overflow, disable signals or crash |
| SR-12 | Low | Evidence is not required to be an object |
| SR-13 | Low | Object.prototype names break Node.js band, drift and sample handling |
| SR-14 | Low | Deep nesting crashes Python only |
| SR-15 | Low | The drift lookup is quadratic |
| SR-16 | Low | `_profile` in the conformance harness reaches outside the repository |
| SR-17 | Informational | With one band, a fired halt still reports response full |
| SR-18 | Informational | With duplicate JSON keys the last one wins |
| SR-19 | Informational | Neither the MAJOR version nor the validity window is checked |
| SR-20 | Informational | Elliptic Curve Digital Signature Algorithm (ECDSA) signatures are malleable and JSON Web Key (JWK) members go unchecked |
| SR-21 | Informational | Exact string match without Unicode normalization |

### SR-01 Integers Beyond 2^53 Change Hard Rule Outcomes And Evidence Binding

Severity high.

Where it happens
- `tools/evaluate.js` lines 33 to 38 and 542. `JSON.parse` rounds every integer to a double.
- `tools/evaluate.js` lines 160 to 170. Rule comparisons run on the rounded value.
- `tools/evaluate.py` lines 43 to 62 and 195 to 202. Python treats an integer as a number up to about 1.8e308 and compares it exactly.
- `vtr/tools/vtr_verify.js` lines 35 to 49. The Node.js digest hashes the rounded value.
- `vtr/tools/vtr.py` lines 62 to 64. The Python `_number` raises on such integers.

Reproduce with `run_pair.py` on `p-tenant-allowlist.json` with `ev-other-tenant.json`, on `p-bigint-gt.json` with `ev-bigint-gt.json`, on `p-bigint-equals.json` with `ev-bigint.json`, and with `vtr_cases.py` cases 6 and 6b.

What happens
- **Allowlist** The schema-valid rule is `tenant_id not_equals 1234567890123456789` with action `halt`, and the evidence tenant is 1234567890123456790. Python returns `failing` and `revoked` with `hard_override` true. Node.js returns `good` and `full` with `hard_override` false.
- **Greater than** The rule is `count greater_than 2^53` and the evidence is 2^53 plus 1. Python halts and Node.js returns `good`.
- **Equals** Node.js halts on a value that does not equal the operand.
- **Receipt case 6** A receipt signed over a count ending in 992 verifies in Node.js against evidence ending in 993. Python reports that the integer cannot be canonicalized.
- **Receipt case 6b** Node.js accepts a `meets` receipt for evidence on which Python fires `halt`.

Expected. Both evaluators give identical output for the same input and `equals` and `not_equals` match exactly (Section 3.4). The `evidence_digest` binds the exact evidence.

Fix. Treat any integer whose magnitude exceeds 2^53 as a type mismatch in both evaluators, which makes the rule or signal inconclusive. In Python this goes in `value_type`, and in Node.js it needs a parse step that sees the literal text. Reject such operands in profiles and have both verifiers refuse evidence that contains them, then state the range in Section 3.4.

### SR-02 The Schema Accepts A Profile With No Requirements

Severity medium.

Where it happens. `schema/trp.schema.json` lines 7 to 14 leave `scored_signals` out of `required`, and line 165 sets no `minItems`. `tools/evaluate.py` lines 451 to 453 and `tools/evaluate.js` lines 412 to 416 then fall through to the best band.

Reproduce with `run_pair.py` on `p-no-requirements.json` with `ev-empty.json`.

What happens. The schema calls the profile valid, and both evaluators return `good` and `full` for empty evidence.

Expected. Section 3.3 says at least one scored signal MUST be present, and a consumer MUST reject an invalid document.

Fix. Add `scored_signals` to `required` with `"minItems": 1` and have both evaluators refuse a profile with no signals. Add an invalid test profile for the case.

### SR-03 A Duplicate Weight 0 Signal Disables The Real Signal

Severity medium.

Where it happens. `tools/evaluate.py` lines 423 to 425 and `tools/evaluate.js` lines 381 to 385 filter informational signals by name, and so do `vtr/tools/vtr.py` line 149 and `vtr/tools/vtr_verify.js` line 75.

Reproduce with `run_pair.py` on `p-dup-signal-weight0.json` with `ev-critical.json`.

What happens. The schema-valid profile declares `accuracy` with weight 1 and `on_missing` critical, then declares `accuracy` again with weight 0. An accuracy of 0.5, below the 0.7 critical threshold, gives `good` and `full` in both evaluators. The same profile with one entry gives `failing` and `revoked`.

Expected. Section 3.3 requires unique signal names, so the profile is invalid and MUST be rejected.

Fix. Reject duplicate signal, rule and band names at load time in both evaluators and both VTR libraries. JSON Schema cannot express uniqueness by member, so the check belongs in code and in `run_conformance.py`.

### SR-04 Section 4 Is Not Enforced

Severity medium.

Where it happens. `tools/evaluate.py` lines 418 to 457 and `tools/evaluate.js` lines 372 to 420 choose the worst band by name, and neither checks Section 4.

Reproduce with `run_pair.py` on `p-dup-band-names.json` with `ev-pii.json`, and on `p-undeclared-min-band.json` with `ev-healthy.json`.

What happens. With bands `good` at severity 0, `review` at 5 and `good` again at 10, which the schema accepts, a fired `pii` halt reports `good` and `full` with `hard_override` true in both evaluators. An undeclared `minimum_acceptable_band` passes the schema and both evaluators.

Expected. Section 4 requires declared bands, unique severities, declared drift signals and `valid_to` at or after `valid_from`, and Section 3.6 requires unique band names. A violation MUST be rejected.

Fix. Add one shared profile check that both evaluators run before evaluating, with one invalid test profile for each rule.

### SR-05 Neither Evaluator Validates The Profile

Severity medium.

Where it happens. `tools/evaluate.py` lines 240 to 301 and `tools/evaluate.js` lines 47 to 100 take unknown enum values as given and fill in missing members. `tools/README.md` line 18 says `evaluate.py` validates with jsonschema, and it never imports it.

Reproduce with `run_pair.py` on each profile below. Every profile here fails the schema except the one with `drift.window` 1e20.

| Profile | Evidence | Python | Node.js |
| :-- | :-- | :-- | :-- |
| `on_missing` typed as `critcal` | ev-no-accuracy | good, full | good, full |
| `direction` with a trailing space | ev-critical | review | review |
| `on_missing` null | ev-no-accuracy | good, full | failing, revoked |
| `weight` false | ev-critical | good, full | failing, revoked |
| response keyed by `__proto__` | ev-critical | response unknown | response full for band failing |
| empty object | ev-empty | crash | good |
| empty array | ev-empty | crash | good |
| rule with no action | ev-pii | crash | output |
| weight as a string | ev-healthy | crash | output |
| drift window as a decimal | ev-healthy | crash | output |
| drift window 1e20 | ev-healthy | crash | output |

Expected. A consumer MUST reject an invalid document.

Fix. Validate against the schema before evaluating, with jsonschema in Python and an equivalent check written by hand in Node.js, add the checks from SR-03 and SR-04, exit with code 2 on failure as a refused profile already does, and correct `tools/README.md`.

### SR-06 Python VTR Sorts Results By Code Point

Severity low. `vtr/tools/vtr.py` lines 181 and 249 sort by code point, and `vtr/spec.md` line 91 and Node.js sort by UTF-16 code unit. With signals U+FF41 and U+1D41A (`vtr_cases.py` case 1), Python reports `valid` and Node.js reports that results must be sorted by clause. Sort by `x["clause"].encode("utf-16-be")` in both places.

### SR-07 Node.js VTR Reads Signal Results Through The Prototype Chain

Severity low. `vtr/tools/vtr_verify.js` lines 90 to 93. With a signal named `constructor` that the evidence lacks (`vtr_cases.py` cases 2a and 2b), Node.js rejects an honest Python receipt and accepts a forged one that claims `constructor` satisfied with coverage 1.0. Python rejects the forgery. The same happens with any Object.prototype member name. Standing is unchanged, and it needs the relying party's profile to use such a name. Use a `Map` or `Object.hasOwn`.

### SR-08 Python VTR Accepts Base64url That Is Not Canonical

Severity low. `vtr/tools/vtr.py` lines 111 to 114. A signature segment in the standard base64 alphabet, or with junk characters inserted (`vtr_cases.py` cases 3b and 3d), verifies in Python and fails in Node.js. The claims cannot change because the header and payload are checked for canonical form, so only the JSON Web Signature (JWS) string is malleable. Require `[A-Za-z0-9_-]` and a valid length before decoding.

### SR-09 The VTR Verifiers Disagree On Some Encodings

Severity low. `vtr/tools/vtr.py` lines 98, 103, 228, 256 and 503, and `vtr/tools/vtr_verify.js` lines 123, 138 and 190. Reproduce with `vtr_cases.py` cases 5a to 5d, 7a and 7b.

| Case | Python | Node.js |
| :-- | :-- | :-- |
| `iat` 1e20 | invalid | valid |
| `iat` 1e+21 | invalid | valid |
| `risk` as an empty array | invalid | valid |
| `sub` with a lone surrogate | uncaught UnicodeEncodeError | valid |
| `leaf_index` -1 or true for leaf 1 of 2 | valid | invalid |

The `leaf_index` variants cannot prove a receipt that sits outside the tree. Require `iat` to be a safe integer, require `risk` to be null or an empty object in both, raise a VTR error on lone surrogates and require `leaf_index` to be a non-negative integer that is not a boolean in Python.

### SR-10 Lone Surrogates And Invalid UTF-8 Split The Evaluators

Severity low. `tools/evaluate.py` lines 113 and 480, and `tools/evaluate.js` lines 43 and 542. A schema-valid `"unit": "\ud800"` (`p-lone-surrogate.json`) crashes Python while it hashes the result, and Node.js returns output. A Latin-1 byte (`p-latin1.json`) is refused by Python, and Node.js evaluates the file with U+FFFD substituted. Section 2 requires UTF-8. Decode strictly in Node.js with a fatal `TextDecoder`, and reject lone surrogates in profiles and evidence in both.

### SR-11 Number Literals That Are Not JSON Or That Overflow

Severity low. `tools/evaluate.py` lines 143 to 156, 235 to 236 and 568 to 569, and `tools/evaluate.js` lines 104 to 125.

- Python accepts the NaN and Infinity tokens, and Node.js refuses them.
- A NaN critical threshold, which jsonschema also passes, never goes critical in Python, so accuracy 0.5 gives `review` in place of `failing`.
- A schema-valid threshold of -1e309 becomes minus infinity in both evaluators and turns the signal off, so accuracy 0.5 gives `good`.
- A weight of 1e309 crashes both evaluators on every evaluation.
- Thresholds of -1e308 and 1e308 with a value of 1e308 give a NaN severity, which Python reports as `failing` and which crashes Node.js.

Raise on these tokens in Python with `parse_constant` and reject numbers in a profile that are not finite. Treat a NaN severity as 1.

### SR-12 Evidence Is Not Required To Be An Object

Severity low. `tools/evaluate.py` lines 181 and 375, and `tools/evaluate.js` lines 139 and 325. With a signal named `length` and evidence `[]`, Node.js scores the array length and returns `good` and `full` while Python returns `failing`. With string or number evidence Python crashes and Node.js returns output. Reject evidence that is not an object with exit code 2 in both evaluators and both VTR libraries.

### SR-13 Object.prototype Names Break Node.js Band, Drift And Sample Handling

Severity low. `tools/evaluate.js` lines 82 to 85, 195 to 198, 420, 424 to 433 and 455 to 464. A schema-valid band named `constructor` crashes Node.js where Python reports response `unknown`. A `__proto__` band gives response `{}`, and a `__proto__` drift signal disappears from the Node.js output. The `--generate-sample` option also drops a `__proto__` signal. Object.prototype itself is never polluted. Use `Map`, or `Object.create(null)` with `Object.hasOwn`.

### SR-14 Deep Nesting Crashes Python Only

Severity low. `tools/evaluate.py` lines 235 to 236 and 568 to 569. 200,000 nested arrays inside an `x_` extension, which Section 7 says consumers ignore, or inside an unused evidence member, raise RecursionError in Python while Node.js evaluates normally. Set one documented nesting limit in both evaluators.

### SR-15 The Drift Lookup Is Quadratic

Severity low. `tools/evaluate.py` line 410 tests membership in a tuple and `tools/evaluate.js` line 363 uses `includes`. With 15,000 scored and 15,000 drift signals Python takes 2.1 seconds and Node.js 0.7. At 30,000 each, a 4.5 MB profile, Python takes 6.7 seconds and Node.js 1.5. Use a set in Python and a Set in Node.js.

### SR-16 The Conformance Harness Reads Outside The Repository

Severity low. `tests/run_conformance.py` lines 207 to 212. An absolute `_profile` path, or one that starts with `../`, loads a profile from outside the repository copy. Only the test harness is affected, and on a CI runner it can read any JSON file. Reject absolute paths and require the resolved path to be inside the project root, with bare names resolved inside `tests/profiles/valid`.

### SR-17 With One Band, A Fired Halt Still Reports Response Full

Informational. A valid profile with a single band (`p-single-band.json` with `ev-pii.json`) gives `good` and `full` with `hard_override` true, and the receipt layer reports `does_not_meet`. Add a `governing_action` output that carries the most restrictive action among the rules that fired (Section 3.4).

### SR-18 With Duplicate JSON Keys The Last One Wins

Informational. A trailing `"hard_rules": []` (`p-dup-keys.json`) replaces the real rules for both evaluators and the schema validator, so a fired `pii` gives `good`. A parser that keeps the first duplicate would disagree. Reject duplicate keys with `object_pairs_hook` in Python and a checking parser in Node.js.

### SR-19 Neither The MAJOR Version Nor The Validity Window Is Checked

Informational. A profile with `version` 99.0.0 and `spec_version` 99.0 (`p-major-99.json`) evaluates normally, and `valid_from` and `valid_to` are ignored. Section 3.1 says a consumer MUST reject a MAJOR version it does not support, and the specification should say whether that sentence covers `spec_version`. Refuse unsupported versions, and report or refuse an evaluation outside the validity window.

### SR-20 ECDSA Malleability And Unchecked JWK Members

Informational. `vtr/tools/vtr.py` lines 310 to 317 and 346 to 361, and `vtr/tools/vtr_verify.js` lines 142 to 168. The high-S twin of a valid ES256 signature verifies in both verifiers (`vtr_cases.py` case 4), and the JWK members `alg`, `use` and `key_ops` are ignored. Chaining is safe, since `prev` and batch leaves use the claims digest. Document that a receipt is identified by its claims digest, consider requiring low-S, and refuse a JWK whose `alg` disagrees with its key type.

### SR-21 Exact String Match Without Unicode Normalization

Informational. `equals` does not fire on a Unicode Normalization Form D (NFD) or compatibility spelling of its operand. This follows Section 3.4 and both evaluators agree. Advise profile authors to write string rules as `not_equals` allowlists, or require Normalization Form C (NFC) in evidence.

## Passed Checks

- **Path handling in the evaluators** At the time of the review neither evaluator joined a path from input. `extends` was refused on key presence, including `"extends": null`, with exit code 2, so there was no inheritance chain or cycle to attack. Node.js uses `hasOwnProperty`, so a JSON `__proto__` cannot hide `extends`. Version 0.8.0 resolves `extends`, see Inheritance Lookup below.
- **Node.js evidence lookups** They use `hasOwnProperty`, and every write keyed by input goes to a fresh local object, so no global prototype pollution is reachable.
- **The 0.6.0 finite number rule for evidence** NaN, Infinity, 1e309, numeric strings, booleans, null, arrays and objects are each treated as a type mismatch with `on_missing` deciding, the same in both evaluators. Negative zero gives the same standing and hash.
- **Hard rule typing** Booleans never count as numbers, and a missing or mistyped field is inconclusive and leads to the worst band.
- **Canonical JSON and rounding** Both languages agree on 23,497 values, including control characters, U+2028, U+2029, U+FEFF and characters beyond the Basic Multilingual Plane, and on 50,001 rounding cases, including ties and subnormal numbers.
- **Byte order mark** Both evaluators refuse it.
- **Regular expressions** The schema patterns have no nested quantifiers, so there is no catastrophic backtracking.
- **VTR verifiers** Both allow only ES256, Ed25519 and EdDSA and refuse `none` and HS256. Both require exactly `alg`, `kid` and `typ` with the exact `typ`, check the `kid` thumbprint, match the key type to `alg`, require a 64-byte signature, verify over the exact signing input, require canonical header and payload, reject unknown claims, and recompute every digest and the determination.
- **Merkle batches** They use Request for Comments (RFC) 9162 domain separation, and altered paths, foreign leaves and mismatched tree sizes are refused.
- **Keys and failure mode** P-256 points are validated, and unexpected exceptions end in a non-zero exit, so the command line fails closed.

Not reviewed. `tools/trp_oscal.py` and the adapters under `adapters/`, since neither evaluator loads them.

## Inheritance Lookup

Version 0.8.0 resolves `extends` in both evaluators. The base lookup reads `*.json` files under the folders named with `--base-dir`, the profile's own folder and the packaged `packs/` folder. No path comes from a profile, because `extends` carries only a `trp_id` and a `version`, and a profile cannot name a file. The lookup skips links, `.git` and `node_modules`, skips files above 4 MiB, reads every file with the same strict JSON rules as a profile, and makes no network request. A cycle is refused by name, a chain of more than 16 bases is refused, and every profile in the chain is checked before it is merged. The folder a user passes with `--base-dir` and the folder that holds the profile are trusted as local input, so a person who can write a profile into either folder can supply a base. A user who evaluates a profile from a shared folder should check the resolved profile with `--resolve-only` first. This section was written with the change and has not had the independent review the rest of this note covers.
