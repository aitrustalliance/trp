# TRP Conformance Test Suite

This directory contains the conformance test suite for the Trust Requirements
Profile (TRP) specification. The suite validates that TRP profiles conform to the
published JSON Schema and that the reference evaluator produces deterministic,
expected results for known inputs.

## Usage

```shell
pip install jsonschema
python tests/run_conformance.py --verbose
```

## Test Groups

### 1. Schema Conformance (Valid Profiles)

Files in `profiles/valid/` must pass JSON Schema validation against
`schema/trp.schema.json`. These include:

| File | What it exercises |
|------|-------------------|
| `minimal.json` | Only required fields and one scored signal. Proves the schema accepts a bare profile. |
| `full-featured.json` | Every optional field populated. Proves the full grammar works. |
| `with-extension.json` | Profile inheritance via the `extends` field. Both reference evaluators resolve it against `full-featured.json` in the same folder (group 5). |
| `uri-extension-keys.json` | Extension keys in both forms, `x_` and URI-namespaced (`https://` and `urn:`). |
| `subject-type-uri.json` | A `scope.subject_type` given as an `https://` URI under a namespace its owner controls. |
| `subject-type-urn.json` | A `scope.subject_type` given as a `urn:` Uniform Resource Name (URN). |
| `tenant-allowlist.json` | A hard rule whose value is exactly 2^53, the largest integer both evaluators represent exactly. |
| `prototype-names.json` | Band, signal and drift names `constructor` and `__proto__`, which match JavaScript object members. |
| `wide-thresholds.json` | Thresholds of -1e308 and 1e308, whose difference overflows a double. |
| `single-band.json` | One band, acceptable, that every response maps to full, with a halt rule on `pii-detected`. |

### 2. Schema Rejection (Invalid Profiles)

Files in `profiles/invalid/` must **fail** JSON Schema validation. Each file
breaks the schema in exactly one way, documented in its `x_test_description`
field:

| File | What it breaks |
|------|----------------|
| `missing-trp-id.json` | Missing required `trp_id`. |
| `bad-trp-id-pattern.json` | Uppercase letters in `trp_id` (pattern violation). |
| `missing-scope-intended-use.json` | `scope` present but missing required `intended_use`. |
| `bad-version-format.json` | Version string not in MAJOR.MINOR.PATCH format. |
| `bad-signal-direction.json` | Signal direction not in allowed enum. |
| `empty-standing-bands.json` | Empty `standing_bands` array (minItems: 1). |
| `missing-scored-signals.json` | No scored signal and no hard rule, which Section 3.3 forbids. |
| `bad-extension-key-http.json` | An `http://` extension key, which is not an accepted namespace. |
| `bad-subject-type.json` | A `scope.subject_type` that is neither a listed value nor a namespaced URI. |
| `bad-subject-type-http.json` | A `scope.subject_type` given as an `http://` URI, which is not an accepted namespace. |

### 3. Example Profile Validation

All `trp.json` files under `examples/` must pass schema validation, so
published reference profiles stay conformant as the schema evolves.

### 4. Evaluator Determinism

The reference evaluator (`tools/evaluate.py`) is run against evidence samples
in `evidence/`. Each sample embeds its expected standing, response, and
hard-override flag. The suite verifies that:

- Healthy evidence produces `trusted` standing with `full` response.
- Warning-level evidence produces `conditional` standing with `restricted` response.
- Critical-level evidence produces `untrusted` standing with `suspended` response.
- A triggered hard rule produces `untrusted` standing with hard override.
- A hard rule whose field is missing, or arrives as the wrong type, is
  inconclusive. The assessment is incomplete, so the standing is `untrusted`
  without hard override, and the rule appears in `hard_rules_inconclusive`.
- A severity that lands on a tie at four decimal places, and a drift
  moving average stored just below a tie, round half to even on the exact
  value. The cross-evaluator check confirms the Node.js evaluator rounds
  them the same way.
- A missing signal whose on_missing value is critical produces `untrusted`
  standing without hard override, the same as a value in the critical range.
  A missing signal whose on_missing value is ignore leaves the standing
  `trusted`.
- A signal in its critical range takes precedence over a missing signal or an
  inconclusive hard rule and produces `untrusted` without hard override.
- A signal with weight 0 never moves the band, even when its value is in the
  critical range or it is missing with on_missing critical. These samples run
  against `profiles/valid/zero-weight-signal.json` and expect `good`.
- A scored signal value that is not a finite JSON number is never scored
  (Section 3.3). The `scored-signal-type-*` samples send text, numeric text,
  a boolean, null, an object, an array and an integer too large for a double.
  Each lists the signal in `missing_signals` with the reason `type_mismatch`,
  and the signal's on_missing value decides the standing. A sample for each
  on_missing value pins the standing that value gives, and a mistyped weight 0
  signal never moves the band. `scored-signal-finite-number.json` sends each
  JSON number form and expects every signal scored.
- An integer whose magnitude is greater than 2^53 is a type mismatch in
  evidence (Sections 3.3 and 3.4). `integer-beyond-2-53.json` sends a tenant
  identifier one past 2^53 and expects the allowlist rule inconclusive, and
  `integer-at-2-53.json` sends 2^53 itself and expects `good`. Both run
  against `profiles/valid/tenant-allowlist.json`.
- Names that match JavaScript object members are ordinary names.
  `prototype-names-warning.json` expects the middle band `constructor` and
  `prototype-names-critical.json` the worst band `__proto__`, each with its
  declared response.
- Severity stays correct when a difference between thresholds or values
  overflows a double. `wide-thresholds-warning.json` sends 1e307, 55 percent
  of the way to the critical threshold, and expects `review`, and
  `wide-thresholds-critical.json` sends 1e308 and expects `failing`.
- The governing action of a triggered hard rule is reported apart from the
  band. `single-band-halt.json` triggers the halt rule of
  `profiles/valid/single-band.json` and expects `acceptable`, `full` and the
  governing action `halt`. Samples that carry `_expected_governing_action`
  check it, and every other sample expects null when no rule triggers.
- The same input always produces the same output (determinism check).

### 5. Inheritance Via Extends

Both reference evaluators resolve `extends` locally (Section 7.2). Every case
in `tests/extends/` has an `expect.json` and runs through both evaluators with
`--resolve-only`. The two must give the same exit code, the same resolved
profile byte for byte and the same error message. The cases are `replace`,
`add`, `no-delete`, `chain-of-three`, `cycle`, `missing-base`,
`mismatched-version`, `critical-union`, `critical-absent`, `base-dir`,
`minimal-inherit`, `minimal-threshold`, `wrong-type` and
`eu-ai-act-refine`, which refines `packs/eu-ai-act-high-risk.trp.json`.
The cases `pin-match`, `pin-mismatch`, `pin-malformed`, `pin-array` and
`pin-array-mismatch` cover the `digest` member of an `extends` reference. A
matching digest resolves, a wrong digest is refused with the base, the expected
digest and the found digest in the message, and a malformed digest fails the type
check. `tests/cross_evaluator_check.py` also compares the pack digest of every
file in `packs/` between the two evaluators.
Chains of 16 and 17 bases, built in a temporary folder, check the depth
limit. Every profile file in `tests/extends/` also validates against the
schema, and every valid profile that declares `extends` must load.

### 6. Extension Registry

Every key in `extensions/registry.json` starts with `x_`, keys are unique,
and each status is `reserved`, `active` or `retired`.

### 7. Invalid Profile Refusal

Because a consumer MUST reject an invalid document, both reference evaluators
must exit with code 2 and write the same message for every profile in
`profiles/invalid/` and every profile in `profiles/refused/`. Profiles in
`profiles/refused/` pass the schema and break a rule it cannot express.

| File | What it breaks |
|------|----------------|
| `duplicate-signal-name.json` | Two scored signals share a name (Section 3.3). |
| `duplicate-rule-name.json` | Two hard rules share a name (Section 3.4). |
| `duplicate-band-name.json` | Two standing bands share a name (Section 3.6). |
| `duplicate-severity.json` | Two standing bands share a severity (Section 4). |
| `undeclared-minimum-band.json` | `minimum_acceptable_band` names a band that is never declared (Section 4). |
| `undeclared-response-band.json` | A response band names a band that is never declared (Section 4). |
| `undeclared-drift-signal.json` | Drift names a signal that is never declared (Section 4). |
| `critical-on-safe-side.json` | A critical threshold on the safe side of its warning threshold (Section 3.3). |
| `rule-value-beyond-2-53.json` | A hard rule value that is an integer beyond 2^53 (Section 3.4). |
| `lone-surrogate.json` | A `unit` field that contains a lone surrogate, half of a UTF-16 character pair with no partner, which has no UTF-8 form (Section 2). |
| `duplicate-member.json` | An object that repeats the member name `trp_id` (Section 2). |
| `unsupported-spec-version.json` | A `spec_version` of 1.0, which the reference evaluators do not support (Section 3.1). |

The same group sends eight kinds of unreadable evidence, which are an array,
not a number (NaN), Infinity, invalid UTF-8, a byte order mark, a trailing
comma, a lone surrogate and a repeated member name, and requires exit code 2
and the same message from both evaluators.

### 8. Evidence Profile Paths

An evidence file's `_profile` is a bare file name in `profiles/valid/` or a
path from the repository root. The harness refuses an absolute path or one
that climbs out of its directory with `../`, so it never reads a file outside
the repository.

### 9. Validity Window

The harness writes four copies of `minimal.json` with no window, an open
window, a window that ended in 2001 and a window that starts in 2999. Both
evaluators must report `evaluation.in_force` as true, true, false and false,
and the four `result_hash` values must match, because the window never changes
the determination.

## Scored Signal Value Types Outside JSON

`scored_signal_types_check.py` covers the scored signal values no evidence
file can carry. NaN and infinity have no JSON form and reach an evaluator
only from a caller that passes values in memory, and a JSON number such as
`1e400` is read as infinity by each language's own parser. The check passes
these to the Python and Node.js evaluators, and both must report a type
mismatch and write the same `result_hash`. It also confirms that a
declared signal named after an inherited object member, such as
`constructor`, is absent unless the evidence carries it, and that a hard
rule field with an integer too large for a double leaves the rule
inconclusive. It needs Node.js 18 or later.

```shell
python tests/scored_signal_types_check.py
```

## New Tests

**New valid profile:** Add a `.json` file to `profiles/valid/`. It must pass
schema validation.

**New invalid profile:** Add a `.json` file to `profiles/invalid/` with a
`x_test_description` field explaining what constraint it violates. It must
fail schema validation.

**New evidence sample:** Add a `.json` file to `evidence/` with
`_expected_standing`, `_expected_response`, and `_expected_hard_override`
fields. Add `_expected_inconclusive_rules` (a list of rule identifiers) when
the sample should leave rules inconclusive, and `_expected_missing_signals`
(the exact `missing_signals` list) when the sample tests a missing or
mistyped scored signal. The test runner evaluates it
against `profiles/valid/full-featured.json`, or against the valid profile
named in `_profile` when the sample sets one. A bare file name in `_profile`
names a profile in `profiles/valid/`, and a path with a slash, such as
`examples/manufacturing-safety/trp.json`, is read from the repository root.

## Cross-Evaluator Check

```shell
python tests/cross_evaluator_check.py
```

The check runs both reference evaluators, `tools/evaluate.py` and
`tools/evaluate.js`, on every profile in `profiles/valid/` and every
`examples/*/trp.json` against every evidence sample. For each pair the two
outputs must match once the volatile `evaluated_at` and `evaluator` members
are removed, and `result_hash` must match byte for byte. It then runs every case in
`tests/extends/` through both evaluators, which must give the same resolved
profile, the same error message, the same output and the same `result_hash`.
The check needs Node.js 18 or later.

## Continuous Integration

The GitHub Actions workflow at `.github/workflows/ci.yml` runs this suite
on every push and pull request against `main`, across Python 3.10 and 3.12.
The `python-versions` job runs the conformance, command, pack, demo,
receipt and accepted source checks on Python 3.10, 3.11, 3.12 and 3.13, and
the cross-evaluator check runs in its own job on Python 3.12.

## Multi-Party Conformance

`tests/multi_party_check.py` runs the receipt set vectors in `multi_party/sets` and the foreign receipt vectors in `multi_party/foreign` through the Python and Node.js implementations and their commands, checks `multi_party/classes.json` against TRP Section 16.1 and runs `trp demo multi-party`. `multi_party/make_vectors.py` regenerates the vectors with fresh test keys that are never written.

```shell
pip install cryptography
python tests/multi_party_check.py
```

## Post-Quantum Signatures

`tests/pq_check.py` runs the vectors in `vtr/vectors/post-quantum` through `vtr/tools/vtr.py` and `vtr/tools/vtr_verify.js` and requires the same result and the same reason from both. It checks the thumbprint of an ML-DSA key against an independent computation, the version rules for ML-DSA and hybrid receipts, and `--require-pq` in the command line tools. It signs with `@noble/post-quantum` and verifies in Python to show that two independent libraries agree. It regenerates the vectors with `vtr/tools/make_pq_vectors.py --out` and compares outcomes, because the library signs with fresh randomness and every run writes different signature bytes. It also covers ML-DSA keys in tree heads, key status lists, admission statements and delegation grants, the fail-closed exit code when no ML-DSA library is installed, and the schemas `vtr/schema/vtr-hybrid.schema.json` and `vtr/schema/vtr-akp-key.schema.json`.

```shell
pip install cryptography==50.0.1 jsonschema
npm install --no-save --no-package-lock @noble/post-quantum@0.8.0
python tests/pq_check.py
```

## Delegated Trust

`tests/delegation_check.py` signs trust anchor chains of one to three admission statements and delegation chains of one to three grants with keys generated for the run, and runs each case through `verify_set` in `vtr/tools/vtr.py` and `verifySet` in `vtr/tools/vtr_verify.js`. Both must return the same result object and the exact reason of `vtr/spec.md`, Delegated Trust. The failing cases cover an anchor key that is not pinned, an issuer outside the subjects, modes or window of a statement, a statement that widens a constraint, a widened scope, an expired grant, an excess depth and a missing link. It also runs the `set` command of each verifier, `trp verify-set` and single receipt verification, and checks the schemas `vtr/schema/vtr-admission.schema.json` and `vtr/schema/vtr-delegation.schema.json`. It also checks the key validity window and the key status list on the keys of grants and statements, the claims each VTR version allows, and the committed vectors in `vtr/vectors/delegation`, which `vtr/tools/make_delegation_vectors.py` regenerates byte for byte from the test keys in `vtr/vectors/keys/delegation`.

```shell
pip install cryptography jsonschema
python tests/delegation_check.py
```

## Mode Attestation

`tests/mode_attestation_check.py` runs the vectors in `vtr/vectors/mode-attestation` through `vtr/tools/vtr.py` and `vtr/tools/vtr_verify.js` and through the command line of each, and requires the exact reason of `vtr/spec.md`, Mode Attestation. It checks that every receipt verifies as before without the option, regenerates the vectors, runs receipt sets, a hybrid receipt and a batched receipt under the option, and validates the claims against `vtr/schema/vtr-mode-attestation.schema.json`.

```shell
pip install cryptography==50.0.1 jsonschema
npm install --no-save --no-package-lock @noble/post-quantum@0.8.0
python tests/mode_attestation_check.py
```

## Nonce Store

`tests/nonce_store_check.py` checks the memory store and the file store of both verifiers, the options `--nonce-store` and `--max-age` of both command lines for one receipt and for a set, pruning at the expiry plus the clock skew, a lock file that stays in place, a store file with an unreadable line, and ten Python and Node.js processes that race on one receipt and on ten distinct receipts.

```shell
pip install cryptography
python tests/nonce_store_check.py
```
