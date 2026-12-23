<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->
# Open Weight Model Deployments

This page is for a security reviewer who has to decide whether an open weight model, a model whose weight files an organization downloads and runs itself, is safe enough to deploy. It describes the Trust Requirements Profile (TRP) pack `open-weight-deployment`, which Section 3.10 of the specification defines from 0.9.0. The pack has the status draft and certifies nothing.

## Scope

No signature, receipt or scan proves that a file of model weights has no hidden behavior. A model can behave well on every test and change when a trigger appears in its input. The pack therefore collects four kinds of evidence, each from the party able to give it, and the profile owner decides which parties and which models count. The standard and the pack name no approved or banned publisher, evaluator, vendor or country.

## Layers

| Layer | Evidence | Party | What It Proves | What It Leaves Open |
| --- | --- | --- | --- | --- |
| Provenance | Root digest from a model signature, and the root digest of the files the enforcement point loaded | Publisher signs, the enforcement point computes the loaded digest | Which bytes a key signed, and that the enforcement point reports the same bytes as loaded | What the bytes do, who stands behind a key that carries no identity, and whether the process ran the bytes the enforcement point hashed |
| Independent Evaluation | Signed results that name the digest of the weights they cover | An evaluator that is neither the publisher nor the deployer | Which tests those exact bytes passed, and which key reports it | Behavior outside the tests, including a trigger the tests never hit |
| Runtime Containment | No network egress, a tool and action allowlist, an output policy, resource limits | The deployer's enforcement layer | The enforcement layer reported the limits as active, and in attested enforced mode the receipt says so | Harm inside what the policy allows, and the behavior itself |
| Monitoring | Drift against the evaluation baseline, anomaly counts, age of the monitoring window | The deployer's monitoring | Behavior stayed within bounds over one window | Behavior before a trigger appears |

## Outside Formats

Each format was read on 2026-12-14 from the source named here.

| Format | Version Verified | Use In The Pack |
| --- | --- | --- |
| OpenSSF Model Signing, the `model-signing` package | 1.1.1, released 2025-10-10, the newest version on PyPI that day. Installed and read. Bundle media type `application/vnd.dev.sigstore.bundle.v0.3+json`, predicate type `https://model_signing/signature/v1.0`, a bundle that model-signing wrote with a public key | Imported by the evidence source type `model-signing` |
| CycloneDX | 1.7, with the media type `application/vnd.cyclonedx+json` and the component type `machine-learning-model`. The page for the modelCard definition was read in part | A signed statement can carry a bill of materials, and JSON Pointers select values from it |
| SPDX | 3.0.1, AI profile. Only the profile page was read | No mapping, and the pack depends on nothing in it |
| Hugging Face revision pinning | The download guide of `huggingface_hub`. A commit hash must be the full-length hash | The pack pins a 40 character commit hash |

The version 1.1.1 package imports `certifi` and `pyOpenSSL` without listing them as requirements, so install both with it.

## What The Importer Checks

The evidence source type `model-signing` reads a bundle that was signed with a public key. It checks the signature against the key thumbprints the owner lists for that source, the in-toto statement type, the predicate type, and that the subject digest equals the SHA-256 of the signed resource digests in the order listed. It refuses a bundle that carries a certificate, such as one from keyless Sigstore signing, because verifying one needs a certificate chain, an identity policy and a transparency log that the importer does not implement. It never opens the model files. The enforcement point computes the digest of the files it loads and records it as the field `loaded_weights_root_digest_sha256` in the evidence of its receipts, and the rule `weights_digest_bound` compares it with the signed digest.

A signed bundle states no time, so a `max_age` on that source refuses every bundle.

## Binding Rule

The rule `weights_digest_bound` in the pack has the condition `not_all_equal` and three sources. It halts startup when the digest in the publisher's signature, the digest the independent evaluator tested and the digest the enforcement point loaded are not the same string, and it makes the assessment incomplete when one of them is missing. The reason in the result names the source that returned nothing, for example `missing: enforcement_point`. The profile pins no digest, so a new model release needs no edit.

## Computing The Loaded Digest

The enforcement point runs the reference command on the folder it loads weights from.

```
trp weights-digest /models/my-model
trp weights-digest /models/my-model --json
```

The command prints one line of 64 lower-case hexadecimal characters. It computes the SHA-256 of each file, orders the files by relative path, comparing path components as strings of Unicode code points, and prints the SHA-256 of the file digests joined in that order. It leaves out `.git`, `.gitattributes`, `.github` and `.gitignore` at the top of the folder, as model-signing 1.1.1 does, refuses symbolic links, and accepts `--ignore PATH` for a signature file kept beside the weights. Several files need `--root DIR`. Section 3.10 of the specification lists the rules, and `tests/weights_digest/vectors.json` holds vectors that model-signing 1.1.1 produced. Another implementation matches when it reproduces them.

The enforcement point writes the output into the evidence of each receipt it issues under the name `loaded_weights_root_digest_sha256`, and recomputes it whenever it reloads weights. A signature made with `--ignore_paths` or with another serialization needs the same settings on the loading side, and the field `serialization` of the signed statement lists them.

## Adopt In An Afternoon

1. Copy the pack with `trp init --template open-weight-deployment --out open-weight.trp.json`.
2. Decide which publisher, which evaluator and which deployer you accept. In your copy, replace the placeholder issuers and key thumbprints in `evidence_sources`, `accepted_sources` and `required_parties`. Use different keys for the publisher, the evaluator and the deployer.
3. Get the model signature. Sign or obtain the bundle with `model_signing sign key MODEL_DIR --private_key KEY --signature model.sig`, or take the publisher's bundle, and save it as the file for `publisher_signature`.
4. Get the independent evaluation. The evaluator signs an in-toto Simple Verification Result whose subject digest is the weight digest and whose properties list `SAFETY_EVALUATION_PASSED`, `BEHAVIOR_EVALUATION_PASSED` and `BACKDOOR_SCAN_PASSED` for the suites it ran. Rename the properties in the profile to match your suites.
5. Have the enforcement point compute the loaded digest with `trp weights-digest` and record it in its evidence.
6. Collect the other fields from your systems. Containment facts, the loaded digest and monitoring values go in an evidence file, using `packs/open-weight-deployment.evidence.example.json` as the guide. Fields that a source maps are removed from this file when the source is absent or refused.
7. Import and evaluate.

```
trp import-evidence open-weight.trp.json --keys issuers.json \
  --source publisher_signature=model.sig \
  --source independent_evaluation=evaluation.dsse.json \
  --evidence deployer-evidence.json > evidence.json
trp evaluate open-weight.trp.json evidence.json
```

8. Have the deployer's enforcement layer sign receipts of mode `enforced`, and require a mode attestation in the relying party's check (Section 16.2 of the specification).

## Optional Pinned Release

An owner who approves one release adds a rule on the signed digest to the copy. The binding rule then carries the approval to the evaluated and the loaded digest. Each later release needs a child profile that sets `extends` to the copy and repeats the rule with the new value, since a rule of the child replaces the rule of the base with the same name.

```json
{
  "rule": "approved_release_pinned",
  "field": "weights_root_digest_sha256",
  "condition": "not_equals",
  "value": "REPLACE-WITH-THE-APPROVED-64-CHARACTER-DIGEST",
  "action": "block_startup"
}
```

An owner who also pins the Hugging Face commit adds a second rule of the same form on a field that the deployment tooling reports, with a 40 character commit hash as the value. A branch, a tag or a short hash can point to other files later, so the pin must be the full hash.

## Reading A Result

A signed model that differs from the evaluated digest or from the loaded digest halts startup. An evaluation signed with the publisher's key leaves the evaluation fields unset, the four evaluation rules become inconclusive and the assessment is incomplete. An evaluation of other weights halts startup. A receipt without the loaded digest makes the binding rule inconclusive. Missing containment evidence makes four rules inconclusive, and a monitoring window older than 72 hours is critical. Both give the band `does_not_meet`, which the pack maps to the response `suspended`. Tests for each case are in `tests/evidence/open-weight-*.json` and `tests/multi_party/foreign/ow-*.json`.

## Limits

- The three digests prove one value. A signature, an evaluation and a loaded digest that agree show that the key signed those bytes, that the evaluator tested them and that the enforcement point reports loading them. They prove nothing about absence of hidden behavior.
- The loaded digest is a claim of the enforcement point. It is as trustworthy as the key of the receipt issuer and, when the relying party requires attested mode, as the attester of that mode. Nothing here shows that the inference process ran the bytes that were hashed, or that the files stayed unchanged after loading. Hardware attestation of the loader would show that and is outside this page.
- The root digest orders files by name and leaves the names out, so a rename that keeps the order goes unseen.
- The reference evaluators compare keys and issuers. The owner decides whether two keys belong to independent organizations.
- A public key signature identifies the key. Tying a key to an organization is the owner's decision, made when it lists the thumbprint.
- Thresholds in the pack are illustrative values for review.
