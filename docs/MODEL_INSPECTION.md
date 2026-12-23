<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->
# Model Inspection

This page is for a team that wants to accept a signed inspection result for a model as one input to a Trust Requirements Profile (TRP). The evidence source type `model-inspection` implements it, and Sections 17.9 and 17.10 of the specification state the normative text. The type has the status draft. Nothing here certifies a model or promises that an inspection finds a problem.

## Scope

A party that has the weights of a model, or can run it and read its internal activations, can measure a property of it with a probe, a classifier trained on internal activations. A relying party that trusts the party's key can read that measurement as one more piece of evidence next to the signed weights, the signed lineage, the runtime controls and the attested compute. The source type checks the signature, the binding to the weights, the age of the statement and the nonce, and it never interprets the number, so the measurement can come from any method and any model whose weights or activations the inspector can read.

## Access

Inspection needs white-box access, meaning access to the weights or the activations. A deployer that calls a model through an interface has no such access and cannot produce this evidence. The party that has the weights signs the statement, and the relying party decides whether to accept that party's key. A profile that needs no inspection result leaves the source out, and every other requirement of TRP keeps working.

## Statement

A statement is an in-toto Statement v1 in a Dead Simple Signing Envelope (DSSE) with the predicate type `https://aitrustalliance.com/predicates/model-inspection/v1`, documented in `schema/model-inspection.schema.json`. It names the weights root digest of the inspected model, as `trp weights-digest` computes it, the SHA-256 digest of the probe set, the SHA-256 digest of the method, the metric, the score, the baseline, what the method cannot show, the time of the inspection, an optional nonce and the thumbprint of the signing key. The baseline is either a null mean with a null standard deviation, a threshold, or both. A null mean and standard deviation come from running the same method on models that lack the property, and the source then exposes the score as a z score.

## Binding

The verifier compares the inspected weights digest with the digests of the `model-signing` sources of the same profile that passed every check, the same list that the lineage source reads. `model_inspection_weights_bound` is true only when three things hold. The evaluation names a subject, the inspected digest equals `loaded_weights_root_digest_sha256`, the digest the enforcement point loaded, and the digest is in that list. The loaded digest is the one the lineage rule treats as signed. Without a subject the field is false. An evaluation that names a subject checks each `model-signing` source against that subject, so a source refused for another subject covers no digest. The nonce is a separate input, so an evaluation can name the weights digest as its subject and pass a nonce for the attestation sources, and the inspection is then weights-bound and nonce-bound together.

## Assurance

An inspection signed by the inspector reaches level 1. The inspection fields carry the level of the evaluation, 2 or 3 as Section 17.1.4 computes it, only when two things hold. A `tee-attestation` source that passed in the same evaluation carries the claim `trp_signer_thumbprint` with the thumbprint of the inspector key, and the statement carries the nonce of the evaluation. A TEE is a trusted execution environment. The claim is a TRP-defined claim like `trp_measurements`, so the party that runs the TEE verifier decides which key it binds. A statement that only echoes the nonce stays at level 1, because the operator passes the nonce to any inspector. The binding shows that the TEE named the signing key. It does not show that the inspection ran inside the environment.

## Known Attacks

Published research reports that the monitors this source type reads can fail without the protected model changing its behavior.

- Bailey and others, "Obfuscated Activations Bypass LLM Latent-Space Defenses", arXiv 2412.09565, International Conference on Learning Representations (ICLR) 2026, reports that latent-space defenses such as probes and sparse autoencoders can be bypassed by activations that look benign while the harmful behavior stays intact.
- Davari and others, "Reliability of CKA as a Similarity Measure in Deep Learning", arXiv 2210.16156, ICLR 2023, reports that the similarity scores of centered kernel alignment (CKA) can be shifted by simple transformations that leave the behavior of a model largely unchanged.

A preprint, Balestriero and LeCun, "Proving and Improving the Platonic Representation Hypothesis with JEPAs", arXiv 2610.39302, states no venue on its arXiv page. Its abstract states that joint-embedding predictive architectures trained separately learn the same representation up to a rotation under stated conditions.

## Rule

A signature proves the integrity of a measurement and says nothing about its validity. For that reason the specification treats `model_inspection_score`, `model_inspection_baseline_z`, `model_inspection_metric` and the derivation fields of the lineage source as experimental fields (Section 17.10). The list is explicit. A profile that has a hard rule which reads an experimental field in any path or any condition is refused by both reference evaluators, so no measurement can halt or admit a deployment. A scored signal may read an experimental field when it sets `experimental` to true and carries a `method` with the digest of the method, how the baseline was set and what the method cannot show. An experimental signal contributes at most the review band. A value in its critical range gives review, and so does a missing value when its `on_missing` is `critical` or `incomplete`.

`model_inspection_verified`, `model_inspection_weights_bound` and `model_inspection_assurance_level` are ordinary fields, because a signature check, a digest comparison and a computed level are cryptographic facts. A hard rule may read them, so a profile can require that an inspection verified or that it was bound to the signed loaded weights. A provider cannot supply them, because the party removes any provider value for a name that starts with `model_inspection_` before the sources run. A bound inspection shows that a trusted party signed a statement about the loaded weights. It does not show that the method detects what it is meant to detect.

## Example

The scored signal weighs the z score lightly and carries its method. The first rule halts when the loaded weights differ from the signed ones. The second rule halts when no verified inspection is bound to the signed loaded weights, and it reads an ordinary field.

```
{"signal": "model_inspection_baseline_z", "weight": 10, "direction": "higher_is_unsafe",
 "warning_threshold": 3, "critical_threshold": 5, "unit": "standard deviations",
 "experimental": true,
 "method": {"digest": "SHA-256 OF THE METHOD", "baseline": "Mean and standard deviation of the score over 200 unrelated models, measured by the inspector.",
            "limits": "Needs white-box access and covers one behavior."}}

{"source": "inspection", "type": "model-inspection", "issuer": "https://inspector.example", "keys": ["INSPECTOR_KEY_THUMBPRINT"], "max_age": 86400,
 "fields": {"model_inspection_baseline_z": "/model_inspection_baseline_z", "model_inspection_weights_bound": "/model_inspection_weights_bound"}}

{"rule": "loaded_weights_are_signed_weights", "condition": "not_all_equal", "action": "halt",
 "sources": [{"source": "weights", "path": "/weights_root_digest_sha256"}, {"source": "enforcement_point", "path": "/loaded_weights_root_digest_sha256"}]}

{"rule": "inspection_not_bound_to_signed_weights", "field": "model_inspection_weights_bound", "condition": "is_false", "action": "halt"}
```

`tests/model_inspection/profile-bound-rule.json` is the complete profile with the second rule, `tests/model_inspection/profile.json` is the same profile without it, and `tests/model_inspection/profile-lineage.json` shows a scored signal on a lineage derivation score.

## Failure Behavior

An unknown signer, a signature that does not verify, a malformed statement, a statement older than `max_age` and an `inspector` that differs from the signing key each refuse the source. A refused source sets no field, and the signals follow `on_missing`.

## Sources

The arXiv abstract pages of 2412.09565, 2210.16156 and 2610.39302 were read on 2026-12-16 through a page fetch, and the full texts were not read. The venues of the first two papers come from the entries of mlanthology.org for ICLR 2026 and ICLR 2023, which give the title, the authors and the venue and show no arXiv number, so the match to the arXiv papers rests on the title and the authors. The third paper states no venue and none is given. The claims above restate the abstracts. Section 17.2 of the specification cites the third preprint for that abstract statement, and this page draws no conclusion about lineage from it.

## Test Vectors

`tests/model_inspection/make_vectors.py` writes test keys and signed vectors for an inspection bound to signed weights, unbound weights, a stale statement, an unknown signer, a nonce with a token that binds the inspector key at level 2 and level 3, an echoed nonce with no binding, a token that binds another key, derivation evidence in a lineage record, and seven refused profiles. `tests/model_inspection_check.py` runs them through both implementations and both evaluators. Every statement and token is self-generated, and no model was inspected.
