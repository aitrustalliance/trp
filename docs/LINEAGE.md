<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->
# Model Lineage

This page is for a team that wants to refuse a model whose descent from a signed parent model is broken or unapproved. The draft pack `successor-gate` and the evidence source type `lineage-record` implement it. Nothing here certifies a model. The specification text is Section 17.2 of the specification.

## What It Proves

Artifact lineage as far as signatures show it. Signed weights digests link from a declared root model to the loaded weights digest, when a verified model-signing source covers that digest. Each step has a run manifest and an evaluation harness the owner accepts, and a count of distinct approver keys. Records the operator signs reach assurance level L1. The training process itself is not proven, and the verifier cannot tell whether two approver keys belong to one person.

## Record And Manifest

A record is an in-toto statement in a DSSE envelope, predicate type `https://aitrustalliance.com/predicates/lineage/v1`, documented in `schema/lineage-predicate.schema.json`. A run manifest lists the code, data manifest and hyperparameter digests, the hardware, the evaluation harness digest and an optional attestation reference (`schema/run-manifest.schema.json`). Digests are SHA-256 in lower-case hexadecimal. The manifest digest is taken over the RFC 8785 canonical form.

## Create And Check Records

```
trp lineage keygen --out operator
trp lineage keygen --out alice
trp lineage sign --key operator.pem --approver alice.pem --parent PARENT --child CHILD \
  --run-manifest run.json --run-kind fine_tuning --started-at 2026-12-01T00:00:00Z \
  --finished-at 2026-12-01T06:00:00Z --out step1.json
trp lineage verify step1.json --jwks keys.json --root ROOT --loaded LOADED --run-manifest run.json \
  --approver ALICE_THUMBPRINT --issuer-key OPERATOR_THUMBPRINT --harness HARNESS_DIGEST --min-approvals 1
```

`PARENT`, `CHILD`, `ROOT` and `LOADED` come from `trp weights-digest`. The key files are test keys. `verify` exits 0 on a pass, 1 on a failed check and 2 when an input is refused.

## Adopt The Pack

1. Copy the pack with `trp init --template successor-gate --out gate.trp.json`.
2. Replace the operator issuer and thumbprint, the approver thumbprints, the root digest and the accepted harness digests in the `lineage-record` entry. Set the approval count in the rule `human_approvals_count`.
3. Have the enforcement point supply the digest of the weights it loaded as the evidence field `loaded_weights_root_digest_sha256`, and add the model-signing evidence source described under Signed Weights Digest below.
4. Import and evaluate with `trp import-evidence gate.trp.json --keys issuers.json --source lineage=bundle.json --evidence deployer.json`, then `trp evaluate`. The bundle is `{"records": [...], "run_manifests": [...]}`.

## Signed Weights Digest

The pack `successor-gate` as shipped reports `lineage_chain_verified` false until the owner adds a model-signing evidence source for the loaded weights. The chain can reach the loaded digest and still report false, because no verified signature covers that digest. The source then also reports `loaded_weights_digest_signed` false and a `lineage_chain_reason` that says so. The verifier takes the digests that its verified `model-signing` sources cover and writes them to `x_signed_weights_digests`, replacing any value the evidence provider wrote. The owner adds two lines. The first goes in `evidence_sources` and the second goes in the `fields` of the `lineage-record` entry.

```
{"source": "weights", "type": "model-signing", "issuer": "PUBLISHER_ISSUER", "keys": ["PUBLISHER_KEY_THUMBPRINT"], "fields": {"weights_root_digest_sha256": "/subject/0/digest/sha256"}}
"loaded_weights_root_digest_sha256": "/loaded_weights_root_digest_sha256"
```

Add the publisher to `required_standing.accepted_sources`. `trp lineage verify` takes the same list from the command line with `--signed-weights DIGEST`, repeated for each digest a verified signature covers.

## Derivation Evidence

A record may carry `derivation_evidence`, measurements from a weight space fingerprint, an injected fingerprint or a representation similarity tool, each with the tool digest, the metric, the score, the baseline and the limits. The source exposes `lineage_derivation_methods` and `lineage_derivation_scores` for the record that ends at the loaded weights. These values never change `lineage_chain_verified`. They are experimental fields (Section 17.10 of the specification, which lists them by name), so a hard rule cannot read them, and a scored signal that reads one declares itself experimental with a method and contributes at most the review band. A weight space fingerprint misses distillation and undocumented merges, and a high representation similarity is no evidence of lineage on its own (`docs/MODEL_INSPECTION.md` lists the reports).

## Responses

| Result | Band And Response | Governing Action |
| :-- | :-- | :-- |
| Deploy | meets, full | none |
| Deploy with controls | review, restricted | none, a capability score is in its warning range |
| Hold for human approval | does_not_meet, suspended | require_review, fewer approvals than required |
| Halt | does_not_meet, suspended | halt (broken chain, harness mismatch) or block_startup (missing manifest), or a capability score in its critical range |

The bands are three, so the relying party reads the governing action to tell hold from halt. The thresholds 0.4 and 0.7 are illustrative values.

## Failure Behavior

An unknown signer or a bad signature refuses the whole source, and so does a malformed record, and every field is then unset, so the assessment is incomplete or critical. A broken chain or a missing approval leaves the source accepted with a false field, and a harness mismatch does the same. An approval counts only when its key also signed the statement, and each distinct key counts once. The source's `max_age` counts from the latest `finished_at` among the records.

## Limits

The verifier does not open weight files, check an attestation reference or run evaluations. The scores are the operator's claims, checked for signature only. Provenance of the process at frontier scale is a research topic, and the papers listed in the specification were not read for this draft.

## Test Vectors

`tests/lineage/make_vectors.py` writes test keys and signed vectors: a good chain, a broken chain, a missing approval, an unknown signer, a harness mismatch and a chain of three with one agent self modification step. `tests/lineage_check.py` runs them through both implementations.
