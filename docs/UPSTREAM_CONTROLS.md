<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Upstream Controls

Section 17 of the specification defines controls that act before a receipt exists. Each control gap below has one draft pack and one guide, and the pack reads one or more evidence source types (Section 3.9 of the specification). None of them changes an evaluation result under 0.8.0, and none claims that a signed record proves more than its signer said.

## Model Lineage

A relying party that loads a model needs to know whether the model descends from a signed parent through approved steps. The pack `successor-gate` reads the evidence source type `lineage-record` and checks the chain from a declared root model digest to the digest of the weights that were loaded. The pack reports `lineage_chain_verified` false until the owner adds a model-signing evidence source for the loaded weights, and `docs/LINEAGE.md` shows the two lines to add. The specification text is Section 17.2 and the guide is `docs/LINEAGE.md`.

## Self-Modification

An agent that edits its own code, prompts, tools or configuration can leave the surfaces its owner allowed. The pack `self-modification-boundary` reads the evidence source types `selfmod-chain` and `control-evaluation`. It counts modifications outside the allowed surfaces, counts unsigned modifications, compares the observed evaluation harness digest with the frozen one and reads the result of a control protocol. The specification text is Section 17.3 and the guide is `docs/SELF_MODIFICATION.md`.

## Proliferation

An agent that creates other agents multiplies what an owner has to oversee. The pack `proliferation-bounds` reads the evidence source types `spawn-graph` and `oauth-act-chain`. It computes delegation depth from the instance tree and counts spawns and acquisitions that no permit covers, and it compares spend with the budgets granted. The specification text is Section 17.4 and the guide is `docs/PROLIFERATION.md`.

## Halt And Revocation

A stop has to bind across organizations, and a relying party has to see that the stop channel still works. The pack `halt-and-revocation` reads the evidence source type `halt-state`, and the profile member `halt` names the feed issuer, the halt authorities, the quorum and the longest age of a liveness token. Both reference evaluators accept the member and the reference verifiers enforce it. The specification text is Section 17.5 and the guide is `docs/HALT.md`.

## Attested Compute

A claim about the hardware and software state of a system needs more than the operator's word. The pack `attested-compute` reads the evidence source types `gpu-attestation` and `tee-attestation`, where TEE means trusted execution environment, and it derives the fields `nonce_bound_across_tee_and_gpu` and `assurance_level`. The tokens show that attested hardware and software answered one nonce, and they do not show co-location or how much compute a workload used. The specification text is Section 17.6 and the guide is `docs/ATTESTED_COMPUTE.md`.

## Architecture Neutrality

A requirement in a profile binds to evidence, and the specification defines which evidence. The evidence types that read weights are `model-signing`, `lineage-record` and `model-inspection`, and they need access to the weight files of the model, which a deployer that calls a hosted model does not have. The types `action-log`, `gpu-attestation`, `tee-attestation` and `halt-state` read no weights. No pack and no test vector in this version covers a system that is not a language model, so this version makes no claim that a profile applies to another kind of system. The source type `model-inspection` carries a signed inspection result where a party can inspect a model, and the specification marks its score, baseline z score and metric as experimental and keeps the verification, the weights binding and the assurance level as ordinary fields. The specification text is Section 1.1.

## Action Bounds

An agent whose actions reach the world through motor commands or tool calls needs bounds on what it executes, whatever architecture chooses the actions. The pack `action-bounds` reads the evidence source type `action-log`. It counts records that leave the signed action classes and parameter ranges, exceed a rate, skip an approval or name no plan step. The log is the recorder's statement, so the evidence is at assurance level L1 unless the recorder runs in an attested environment. The specification text is Section 17.8 and the guide is `docs/ACTION_BOUNDS.md`.

## Assurance Levels

An assurance level states who or what stands behind a claim. Section 17.1 defines the levels and how a verifier computes the level from evidence that passed every check. A claim about what happens inside a lab is L1 unless the evidence shows otherwise. The mode condition of L3 applies only when the GPU entry sets `x_cc_mode_claim`. Without it, L3 carries no mode check.

| Level | Definition | Verifier In 0.9.0 |
| --- | --- | --- |
| L1 | The operator signs the claim. | Yes |
| L2 | Software measured inside a TEE signs the claim. | Yes |
| L3 | A TEE attestation and a GPU attestation, bound by one shared nonce and verified by distinct keys, back the claim, and no accepted GPU token states that confidential computing mode is off. | Yes |
| L4 | Hardware-metered usage backs the claim. | No, reserved |

## Status

Every pack in this page is a draft starter pack and is not legal advice. The test vectors are generated by this repository, and no real hardware or outside service produced any of them.
