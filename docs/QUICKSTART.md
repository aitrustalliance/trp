<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Quickstart

This guide takes you from an empty folder to a signed and verified Verifiable Trust Receipt (VTR) in a few minutes. It uses the published packages, so no source checkout is needed. Every command below was run against release 0.9.0.

## Install

Install the Python package with the `receipts` extra, which adds the `cryptography` package for signatures.

```shell
python3 -m venv .venv
. .venv/bin/activate
pip install "trust-requirements-profile[receipts]"
```

The npm package `@aitrustalliance/trp` installs the JavaScript evaluator and verifier as the commands `trp-evaluate` and `trp-vtr-verify`.

```shell
npm install @aitrustalliance/trp
```

## Create A Profile

Copy a starter pack into a profile you own. `trp init --list` shows every pack.

```shell
trp init --template nist-ai-rmf --out profile.json
```

To build a company profile that extends several packs and stays linked to them, use `--pack` once for each pack together with `--id`, as [COMPOSITION.md](COMPOSITION.md) describes.

## Evaluate Evidence

Generate a sample of evidence with safe values, then evaluate it against the profile. The output gives the standing and a `result_hash` that any conforming evaluator reproduces for the same input.

```shell
trp evaluate profile.json --generate-sample > evidence.json
trp evaluate profile.json evidence.json
```

The JavaScript evaluator gives the same `result_hash`.

```shell
npx trp-evaluate profile.json evidence.json
```

## Sign A Receipt

An evaluator signs its result as a receipt. This example creates a test key, signs a receipt for the evaluation above and writes the public key set a verifier needs.

```shell
python - <<'EOF'
import json
from trust_requirements_profile.vtr import vtr

key = vtr.Key.generate("ES256")
profile = json.load(open("profile.json"))
evidence = json.load(open("evidence.json"))
claims = vtr.claims_for(profile, evidence, iss="https://evaluator.example.com", sub="agent-1")
open("receipt.jws", "w").write(vtr.sign(claims, key))
json.dump(key.jwks(), open("jwks.json", "w"))
EOF
```

In production the issuer keeps its private key in its own key store and publishes the public key set at `/.well-known/jwks.json` on the origin of `iss`.

## Verify The Receipt

A relying party checks the signature with the issuer's public keys. Passing the profile and the evidence also makes the verifier run the evaluation again and compare it with the receipt.

```shell
trp verify receipt.jws --jwks jwks.json
trp verify receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
npx trp-vtr-verify receipt.jws --jwks jwks.json
```

Each command prints `valid`. Change one character of `receipt.jws` and run it again to see the refusal.

## Next Steps

- `trp demo` runs a recorded scenario with three platforms, a region move, a model swap and several refused receipts, all offline.
- [authoring-guide.md](authoring-guide.md) walks through writing a profile from an empty file.
- [vtr/README.md](../vtr/README.md) describes every relying party option, such as key status, freshness and post-quantum signatures.
- [RECEIPT_GRANULARITY.md](RECEIPT_GRANULARITY.md) explains how to size receipts for agents that take many actions.
