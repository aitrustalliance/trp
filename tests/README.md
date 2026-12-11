# TRP Conformance Test Suite

This directory contains the conformance test suite for the Trust Requirements
Profile specification. The suite validates that TRP profiles conform to the
published JSON Schema and that the reference evaluator produces deterministic,
expected results for known inputs.

## Running The Tests

```shell
pip install jsonschema
python tests/run_conformance.py --verbose
```

## What The Suite Tests

### 1. Schema Conformance (Valid Profiles)

Files in `profiles/valid/` must pass JSON Schema validation against
`schema/trp.schema.json`. These include:

| File | What it exercises |
|------|-------------------|
| `minimal.json` | Only required fields and one scored signal. Proves the schema accepts a bare profile. |
| `full-featured.json` | Every optional field populated. Proves the full grammar works. |
| `with-extension.json` | Profile inheritance via the `extends` field. The schema accepts it, and the reference evaluators must reject it (group 5). |
| `uri-extension-keys.json` | Extension keys in both forms, `x_` and URI-namespaced (`https://` and `urn:`). |
| `subject-type-uri.json` | A `scope.subject_type` given as an `https://` URI under a namespace its owner controls. |
| `subject-type-urn.json` | A `scope.subject_type` given as a `urn:` URN. |
| `tenant-allowlist.json` | A hard rule whose value is exactly 2^53, the largest integer both evaluators hold exactly. |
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

### 5. Unsupported Extends

The reference evaluators do not support `extends` yet, so Section 7 requires
them to reject any profile that uses it. Every valid profile that declares
`extends` must be rejected, and every other valid profile must load.

### 6. Extension Registry

Every key in `extensions/registry.json` starts with `x_`, keys are unique,
and each status is `reserved`, `active` or `retired`.

### 7. Both Evaluators Refuse Invalid Profiles

A consumer MUST reject an invalid document. Both reference evaluators must
exit with code 2 and write the same message for every profile in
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
| `lone-surrogate.json` | A unit that holds a lone surrogate, half of a UTF-16 character pair with no partner, which has no UTF-8 form (Section 2). |
| `duplicate-member.json` | An object that repeats the member name `trp_id` (Section 2). |
| `unsupported-spec-version.json` | A `spec_version` of 1.0, which the reference evaluators do not support (Section 3.1). |

The same group sends eight kinds of unreadable evidence, an array, NaN,
Infinity, invalid UTF-8, a byte order mark, a trailing comma, a lone
surrogate and a repeated member name, and requires exit code 2 and the same message from both
evaluators.

### 8. Evidence Files Name Profiles Inside The Repository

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
file can carry. Not a number (NaN) and infinity have no JSON form and reach an evaluator
only from a caller that passes values in memory, and a JSON number such as
`1e400` is read as infinity by each language's own parser. The check passes
these to the Python and Node.js evaluators, and both must report a type
mismatch and write the same `result_hash`. It also confirms that a
declared signal named after an inherited object member, such as
`constructor`, is absent unless the evidence carries it, and that a hard
rule field holding an integer too large for a double leaves the rule
inconclusive. It needs Node.js 18 or later.

```shell
python tests/scored_signal_types_check.py
```

## Adding New Tests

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
are removed, and `result_hash` must match byte for byte. Every valid profile
that declares `extends` must be rejected by both. The check needs Node.js 18
or later.

## Continuous Integration

The GitHub Actions workflow at `.github/workflows/ci.yml` runs this suite
on every push and pull request against `main`, across Python 3.10 and 3.12,
and runs the cross-evaluator check in its own job.
