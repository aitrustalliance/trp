<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->
# TRP Verify Action

The TRP Verify action in `action.yml` evaluates an evidence file against a Trust Requirements Profile (TRP) and optionally verifies a Verifiable Trust Receipt (VTR). It runs the reference evaluator in `tools/evaluate.py` and, when a receipt is given, the verifier in `vtr/tools/vtr_verify.py`.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `profile` | none | Path to the profile JSON file. The step fails when it is empty |
| `evidence` | none | Path to the evidence JSON file. The step fails when it is empty |
| `receipt` | empty | Path to a receipt file. Verification runs when `receipt` and `jwks` are both set |
| `jwks` | empty | Path to the JSON Web Key Set (JWKS) file with the issuer keys |
| `fail-on` | `suspended,revoked` | Comma-separated responses that fail the job. An empty string reports without failing |
| `python-version` | `3.12` | Python version to install |

## Permissions

The action reads files from the checkout and needs only `contents: read`.

## Workflow Example

Copy this file to `.github/workflows/trp-verify.yml`. Replace `v0.8.0` with a published release tag of `aitrustalliance/trp`.

```yaml
name: TRP Verify

on:
  pull_request:

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: aitrustalliance/trp@v0.8.0
        with:
          profile: trp/profile.json
          evidence: trp/evidence.json
          fail-on: suspended,revoked
```

## Limits

- The action has not run on a GitHub-hosted runner from a published release tag. The first run on a runner is the proof.
