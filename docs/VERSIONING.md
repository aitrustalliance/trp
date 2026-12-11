# Versioning And Compatibility Policy

Status. Draft for Trust Requirements Profile (TRP) 1.0, published for comment. It expands Section 13 of the specification and changes none of its rules for the 0.x series.

This policy tells an implementer what can change between two releases and what a consumer must do with a version it does not know. It also sets how long a release keeps receiving fixes. It applies to every artifact in this repository that carries a version.

## Versioned Artifacts

Each artifact has its own version number, and each follows Semantic Versioning 2.0.0.

| Artifact | Where The Version Lives | Example |
| :-- | :-- | :-- |
| Specification | The header of `spec/trp-spec.md` and the release tag | 0.6.0 |
| Profile schema | The schema `$id`, which carries MAJOR.MINOR, and its title | `https://aitrustalliance.com/schema/trp/0.7/trp.schema.json` |
| Each profile | The profile's own `version` field, independent of the specification | 1.0.0 |
| Spec version a profile targets | The profile's `spec_version` field, as MAJOR.MINOR | 0.6 |
| Verifiable Trust Receipt (VTR) format | `vtr_version` in each receipt and the VTR schema `$id` | 0.6 |
| Reference evaluators | The evaluator `version` that the VTR libraries write into each receipt, which follows the specification | 0.6.0 |
| Extension registry | Entries in `extensions/registry.json`, each owned by its registrant | Not versioned as a whole |

A repository release tag, such as `v0.6.0`, names one consistent set of all of them. The release notes and `CHANGELOG.md` list the version of each artifact that moved.

## Breaking Changes

A change is breaking when a consumer that conforms to the earlier version would reject or misread a document or receipt that the later version produces or accepts.

**Breaking for the specification and schema**
- Removing or renaming a field, or changing its type or meaning.
- Making an optional field required, or narrowing the values a field accepts.
- Changing how a standing is determined for a valid profile and valid evidence, including the effect of hard rules and drift.
- Adding a property to an object that sets `additionalProperties` to false, because a consumer on the earlier schema rejects a profile that uses it. Version 0.6.0 is the worked example, recorded in the 0.6.0 entry of `CHANGELOG.md`.

**Not breaking**
- Adding an optional field to an object that already allows extension fields.
- Adding a new value to an enumeration whose consumers are required to treat unknown values as `other`, as `scope.subject_type` does.
- Clarifying prose or fixing an example.
- Adding a conformance test that the earlier evaluators already pass.
- Registering a new `x_` key in the extension registry.

**Breaking for a receipt** A change that makes a verifier of the earlier VTR version refuse a receipt of the later version. VTR 0.6 is the worked example, since a VTR 0.5 verifier refuses the `Ed25519` algorithm identifier that Request for Comments (RFC) 9864 requires.

**Breaking for an evaluator** A change in `result_hash` for any valid profile and valid evidence pair in the conformance suite. A fix that corrects a wrong output is still listed under its own heading, Changed Output, in the changelog, so that anyone who stored an earlier hash knows to expect the difference.

## Rules During 0.x

Semantic Versioning lets anything change while the major version is zero, and TRP narrows that freedom so early adopters can plan.

- A breaking change increments MINOR, for example 0.6 to 0.7.
- A change that is not breaking increments PATCH, unless it adds new public functionality, in which case it increments MINOR and the changelog says that it is compatible.
- A profile that is valid under one 0.x MINOR stays valid under the next unless the changelog names the rule that changed and the reason. Version 0.6.0 kept every 0.5.3 profile valid, and that is the default expectation.
- Only the latest MINOR receives fixes, which `SECURITY.md` states.

## Rules From 1.0

- A breaking change to the specification, the schema or the VTR format increments MAJOR.
- A new feature that is not breaking increments MINOR, and a fix that is not breaking increments PATCH.
- The core in Sections 2 to 4 changes only in a MAJOR release, as Section 12 already states.
- An extension promoted into the core keeps its extension key, which every earlier consumer already ignores, until the next MAJOR release adds it as a core field. A new core field in an object that sets `additionalProperties` to false is breaking by the definition above, so it never arrives in a MINOR release.
- Two reference evaluators of the same MAJOR.MINOR give the same `result_hash` for the same valid input. A PATCH release of an evaluator changes a hash only to correct a defect, and the changelog lists every such change.

## Consumer Rules

These rules restate the normative text in Sections 3.1 and 7 and add the cases that text leaves open.

- A consumer MUST reject a profile whose `spec_version` MAJOR it does not support. A consumer that supports 1.x accepts any 1.y profile and ignores fields it does not recognize only where the schema allows extension fields.
- A consumer reads `spec_version` to choose the schema. A profile that declares an earlier MINOR of the same MAJOR is validated against the latest schema of that MAJOR, which accepts it by the rule above.
- A profile's own `version` is independent of the specification. A relying party that pins a profile pins its `trp_id` and `version` together, and a profile MAJOR change tells that party the requirements themselves changed.
- A receipt verifier refuses a `vtr_version` it does not know and accepts every earlier version of the same MAJOR that it lists as supported.
- During 0.x, a consumer treats each MINOR as its own MAJOR for the purposes of the first rule.

## Deprecation

A field or behavior to be removed is first marked deprecated in the specification and the changelog, and the schema keeps accepting it.

- During 0.x, a deprecated feature stays for at least one further MINOR release.
- From 1.0, a deprecated feature stays until the next MAJOR release and for at least 12 months after the release that deprecated it.
- The reference evaluators print a warning on standard error when a profile uses a deprecated feature, and their output does not change.
- The changelog lists every deprecated feature with the release planned to remove it.

## Support Window

| Line | Fixes | Security Fixes |
| :-- | :-- | :-- |
| Latest MINOR of the current MAJOR | Yes | Yes |
| Earlier MINOR of the current MAJOR, from 1.0 | No | For 6 months after the next MINOR |
| Previous MAJOR, from 1.0 | No | For 12 months after the next MAJOR |
| Any 0.x MINOR other than the latest | No | No |

## Release Process

1. Every change lands on `main` through a reviewed pull request with a changelog entry under Unreleased.
2. Before a tag, the steward runs the conformance suite, the cross-evaluator check, the receipt checks and `tests/release_hygiene_check.py`, and all of them pass.
3. The steward moves the Unreleased entries under the new version with its date, sets the version in every artifact that moved and tags `vX.Y.Z` on `main`.
4. The GitHub release copies the changelog entry. The Zenodo record for the release is created from the tag, and `.zenodo.json` and `CITATION.cff` set its authors and contributors.
5. A tag is never moved or reused, and a defect in a release is corrected by a new PATCH release.
