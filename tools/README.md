# Reference Evaluators

Two independent reference implementations that load a Trust Requirements Profile (TRP) and
evaluate a data sample against it. The Python and Node.js evaluators share
no code. Both produce identical standings, hard-override decisions, and
response actions for the same profile and evidence, which shows that the
specification can be implemented independently. Both also write the same
`result_hash`, the SHA-256 of the RFC 8785 canonical JSON form of the output
without its `evaluation` member.

These are reference tools for testing and development. Production evaluation
sources run on their own implementations.

## Implementations

| File | Language | Dependencies |
|------|----------|-------------|
| `evaluate.py` | Python 3.10+ | None |
| `evaluate.js` | Node.js 18+ | None |

## Profile Checks

Both evaluators check a profile before they evaluate it and exit with code 2 when it breaks a rule. They refuse every profile that `schema/trp.schema.json` refuses, with checks written into each evaluator so neither needs a schema library. The checks also cover rules the schema cannot express and refuse a repeated name, a repeated band severity, a band or drift signal the profile never declares, a critical threshold on the safe side of its warning threshold, and an integer beyond 2^53, which neither language represents exactly. The two evaluators write identical messages in the same order.

Evidence must be a JSON object. Both files are read as strict UTF-8, and NaN, Infinity, nesting deeper than 256 levels or a lone surrogate, half of a UTF-16 character pair with no partner, in either file is an error.

## Quick Start

```shell
# Python
python3 tools/evaluate.py examples/manufacturing-safety/trp.json --generate-sample > sample.json
python3 tools/evaluate.py examples/manufacturing-safety/trp.json sample.json

# Node.js
node tools/evaluate.js examples/manufacturing-safety/trp.json sample.json
```

## Profiles That Extend A Base

A profile that declares `extends` is resolved before it is evaluated. Both evaluators look for the base by `trp_id` and `version` in the folders named with `--base-dir` (repeatable, searched in the order given), then in the profile's own folder, then in the packaged `packs/` folder. The search reads `*.json` files in each folder and its subfolders, skips links, `.git` and `node_modules`, and makes no network request.

A reference may carry `digest`, the `sha256:` form of the pack digest of the base. Both evaluators refuse the profile when the base they resolve has another digest, and a reference with no `digest` resolves as before.

```shell
# Print the resolved profile as canonical JSON, to see what is evaluated
python3 tools/evaluate.py --resolve-only my-profile.json
node tools/evaluate.js --resolve-only my-profile.json

# Look for the base in another folder
python3 tools/evaluate.py --base-dir ./shared-profiles my-profile.json evidence.json
trp evaluate --base-dir ./shared-profiles my-profile.json evidence.json
```

`--resolve-only` validates the resolved profile and stops before the specification version and critical extension refusals of evaluation. `trp verify` and the receipt tools in `vtr/tools` accept `--base-dir` too, and a receipt carries the digest of the resolved profile.

## Receipt Sets And Evidence Sources

`trp verify-set` checks receipts from several issuers against one owner profile as a receipt set (TRP Section 16.2). The set meets the profile only when every required party returned an accepted, fresh receipt for the subject, and a missing or refused receipt never counts as a pass.

```bash
python tools/trp_cli.py verify-set tests/multi_party/profile.json receipt-a.jws receipt-b.jws \
  --keys issuers.json --subject urn:example:service:claims-assistant
```

`--admissions FILE` and `--grants FILE` each read a JSON array of compact JWS strings. The admission statements let a profile that pins `trust_anchors` accept an issuer through a chain, and the delegation grants let a delegate's receipt count under the chain of grants it names (TRP Section 16.3). Both can also sit in the `--policy` file under `admissions` and `grants`. The report names each delegate receipt and the root that delegated to it.

`trp import-evidence` checks the foreign receipts a profile names in `evidence_sources` (TRP Section 3.9) and prints the evidence with the fields each verified source supplies. `trp demo multi-party` runs both ideas offline on recorded data. `trp weights-digest PATH` prints the root digest of the weight files an enforcement point loaded, computed as model-signing 1.1.1 computes the subject digest of a signature (TRP Section 3.10).

## Example Output

```json
{
  "trp_id": "manufacturing-safety",
  "trp_version": "1.0.0",
  "hard_rules_triggered": [],
  "hard_rules_inconclusive": [],
  "signal_results": [
    {
      "signal": "human_distance_m",
      "value": 1.8,
      "unit": "m",
      "severity": 0.0,
      "penalty": 0.0,
      "in_warning": false,
      "in_critical": false
    }
  ],
  "missing_signals": [],
  "standing": "good",
  "hard_override": false,
  "response": "full",
  "governing_action": null
}
```

## Specification Mapping

| Spec Concept | Evaluator Behavior |
|---|---|
| Scored signals with direction and thresholds | Severity computed per signal using the spec's directional threshold model |
| Hard rules with conditions and actions | Checked before scoring. Any trigger overrides the standing |
| Inconclusive hard rules (Section 3.4) | A missing field or a type mismatch makes the rule inconclusive, lists it in `hard_rules_inconclusive` and marks the assessment incomplete |
| Inheritance via `extends` (Sections 7 and 7.2) | Resolved locally before evaluation. A child entry replaces the base entry with the same signal name or rule id, new entries are added, and a base entry is never removed. A cycle, a missing base, a base at another version, a chain of more than 16 bases and an invalid resolved profile are refused with exit code 2. `evaluation.profile_digest` carries the digest of the resolved profile |
| On-missing policy | A missing signal follows its declared policy. critical puts the standing in the worst band, the same as a value in the critical range, incomplete marks the assessment incomplete, and ignore drops the signal |
| Scored signal value type (Section 3.3) | Only a finite JSON number is scored. Text, numeric text such as "0.5", a boolean, null, an object, an array, not a number (NaN), infinity and an integer too large for a double are type mismatches. The signal is listed in `missing_signals` with the reason `type_mismatch` and never appears in `signal_results`. Its on_missing policy governs as it does for an absent signal, whose entry carries no `reason` member |
| Weight 0 (Section 3.3) | The signal is informational. It is reported in `signal_results` or `missing_signals` and never moves the band, whatever its value or on_missing |
| Standing bands with severity order | Bands sorted by severity and assigned from the worst active condition. A triggered hard rule comes first, then a critical condition, then an incomplete assessment, then a warning. A critical condition sets the worst band whatever other evidence is missing |
| Required standing and response bands | Response action mapped from the assigned band |
| Governing action (Section 3.4) | `governing_action` names the most restrictive action among the triggered hard rules, halt before block_startup before require_review, and is null when none triggered. A profile whose bands give a triggered rule no worse band still shows the rule's action here |
| Validity window (Section 3.1) | `evaluation.in_force` reports whether the time of the run falls inside `valid_from` and `valid_to`. It sits in the `evaluation` member, so it never changes `result_hash` |
| Repeated member names (Section 2) | A profile or evidence document in which any object repeats a member name is refused with exit code 2 |
| Specification version (Section 3.1) | A profile whose `spec_version` is not 0.5, 0.6, 0.7, 0.8 or 0.9 is refused with exit code 2 |
| Drift over a window | The profile declares the signals and the window, and the reference evaluators do not judge drift. The `drift_detected` field is a placeholder that both reference evaluators always report as `false`, because the specification leaves the method for judging drift to the evaluation source, and drift does not change the band (Section 3.8) |

## Limitations

This evaluator is intentionally simple and exists to show that the TRP format is machine-actionable. Production evaluation sources may bring their own scoring algorithms and drift models, and the specification permits that for measuring signal values and judging drift. It fixes the band and response assignment in Section 3.8, so a source that scores differently still assigns the band and response the same way.

## OSCAL Export And Import

`trp_oscal.py` writes a TRP profile in the Open Security Controls Assessment Language (OSCAL) 1.2.3 of the National Institute of Standards and Technology (NIST) and reads OSCAL back. The export writes a TRP-native OSCAL catalog with one control per scored signal and per hard rule, along with an OSCAL profile that imports that catalog and the controls the TRP profile maps in other catalogs. A profile that declares mappings in its `x_oscal` extension also gets an OSCAL mapping collection. The import brings a document the export wrote back as the same TRP profile, and turns any other OSCAL catalog or profile into a skeleton whose placeholder signals carry no threshold.

```shell
python3 tools/trp_oscal.py export profile.json --out-dir out/
python3 tools/trp_oscal.py validate out/*.json
python3 tools/trp_oscal.py import out/my-profile.oscal-profile.json
```

`docs/oscal.md` documents the namespace and the `x_oscal` extension, and gives the encoding of each TRP member.
