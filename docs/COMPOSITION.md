<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->
# Profile Composition

A company often answers to several frameworks at once and keeps policies of its own. A composed profile enforces all of them in one Trust Requirements Profile (TRP) and counts a requirement once when several frameworks ask for it. Section 7 of `spec/trp-spec.md` defines the rules, and this page shows them on a worked example.

## Naming Several Bases

The member `extends` takes one base reference or an array of base references. Each reference carries a `trp_id` and a `version`.

```json
"extends": [
  { "trp_id": "nist-ai-rmf", "version": "0.1.0" },
  { "trp_id": "iso-42001", "version": "0.1.0" }
]
```

An evaluator resolves each base first, merges the bases in array order, and then applies the profile that names them. An evaluator that supports only the single object form refuses a profile with an array and never ignores a base, so the profile fails closed for an older tool.

## How Entries Merge

Rules and signals match by identifier.

| Situation | Result |
| :-- | :-- |
| Two bases give an identifier the same definition | The entry counts once, and the record lists both bases. |
| One definition is at least as strict as the other | The stricter definition wins, whatever the order of the bases. |
| Neither definition is at least as strict as the other | The profile is invalid unless it declares that identifier with a definition at least as strict as each. |
| A profile replaces an inherited entry with a weaker one | The profile is invalid, and the message names the rule or signal, the base and the member. |
| A profile replaces an entry that cannot be compared | The replacement is accepted when the base does not mark the entry `"final": true`. |
| A base marks an entry final | No profile and no later base gives that identifier a different definition. |

A hard rule describes a violation. A rule is at least as strict when it inspects the same field, applies an action that is at least as restrictive, and treats every value of the other rule as a violation as well. A rule that fires when `error_rate` is greater than 0.02 is stricter than one that fires above 0.05. A signal is at least as strict when it has the same direction and unit and its thresholds sit at least as far in the unsafe direction. Section 7.3 of the specification lists every comparison.

## Worked Example

`examples/composition/company.trp.json` composes the NIST AI Risk Management Framework pack, the International Organization for Standardization and International Electrotechnical Commission (ISO/IEC) 42001 pack and a company layer.

The company layer raises the training threshold of the NIST signal `govern_2_2_ai_risk_training_completion_ratio` from 0.9 to 0.95 and from 0.7 to 0.8. Both thresholds are higher for a lower_is_unsafe signal, so the replacement is at least as strict and the resolver accepts it. The layer also adds the rule `acme_model_card_published`.

Run the composition with the coverage table.

```
trp compose examples/composition/company.trp.json --out composed.trp.json --coverage
```

`--out` writes the consolidated profile. `--coverage` prints, for each framework, the clauses that at least one rule or signal covers, and then the requirements that have no clause. Without `--out` and without `--coverage` the profile prints to standard output. `--base-dir DIR` adds a folder to the search for bases, and the packs folder is always searched last.

The output starts as follows. The full table lists every clause.

```
NIST AI Risk Management Framework 1.0
  Clause        Requirements
  GOVERN 2.2    govern_2_2_ai_risk_training_completion_ratio
  MEASURE 1.2   measure_1_2_days_since_metric_review
  ...
ISO/IEC 42001 2023
  Clause        Requirements
  Clause 8.2    clause_8_2_days_since_ai_risk_assessment
  ...
Requirements with no clause: acme_model_card_published
```

The composed profile has 37 hard rules and 11 scored signals. The two packs share no identifier, so no entry merges in this example. The cases `compose-dedupe` and `compose-strictness` in `tests/extends` show two bases that define the same identifiers, one with identical definitions and one with comparable definitions.

## Start A Company Profile

`trp init` writes the profile of the example without the company layer.

```
trp init --pack nist-ai-rmf --pack iso-42001 --id acme --name "Acme Corporation"
```

The command writes `acme.trp.json` with an `extends` array that names each pack by `trp_id`, `version` and `digest`, runs the same logic as `trp compose --coverage` and prints the coverage table and the next command. The company layer starts empty, and rules and signals added there follow the strictness rules above.

## Pin Bases By Digest

An `extends` reference may carry a `digest` member, the string `sha256:` followed by 64 lowercase hexadecimal characters. The value is the pack digest of the base, which `docs/PACK_LIBRARY.md` defines, and `trp pack digest FILE --pin` prints it. Both evaluators compute the digest of the base they resolve and refuse the profile when it differs, with a message that names the base as `trp_id@version`, the expected digest and the found digest. A reference with no `digest` resolves as before. Production profiles should pin every base, because an edit to a base after review then stops the profile instead of changing what it requires. The member is added in 0.9.0. The cases `pin-match`, `pin-mismatch`, `pin-malformed`, `pin-array` and `pin-array-mismatch` in `tests/extends` cover it.

## The Composition Record

The composed profile carries the extension member `x_composition`. It lists the bases read, and for each rule and signal it lists the profiles that contributed the entry and the clauses the entry covers. The company signal above reports the company layer and `nist-ai-rmf` as contributors and the NIST clause `GOVERN 2.2`, because the stricter company entry satisfies the NIST requirement as well. Clauses come from the `x_pack.crosswalk` member of each contributing profile, which `docs/PACK_LIBRARY.md` defines. A requirement with no crosswalk entry appears in the list of requirements with no clause. The coverage table never adds a clause that a crosswalk does not state.

The composed profile leaves out the `x_pack` member of the bases, because that member describes one pack. The packs are drafts, and so is any composition that relies on them.

## Final Entries

A pack author marks an entry final to freeze it.

```json
{ "rule": "pii-leak", "field": "pii_detected", "condition": "is_true", "action": "halt", "final": true }
```

A profile that extends the pack can add rules and tighten other entries. It cannot replace the final rule, even with a stricter one, and it can add a new rule with a stricter condition under another identifier.

## Limits

- Strictness compares rules on the same field and the same operand type. A change of field, direction or unit cannot be compared, and the resolver accepts such a replacement unless the base marks the entry final. Mark an entry final when a change of field would defeat its purpose.
- The order of required standing and response bands is defined. Every other single-valued member, such as `scope` and `standing_bands`, keeps the replacement behavior of earlier versions, so a later value replaces an earlier one whole.
- A rule that a replacement makes stricter in one member and weaker in another counts as weakening when the weaker member compares.
