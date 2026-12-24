<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Related Work

Many groups are building parts of the trust layer for AI agents. This page lists the work closest to the Trust Requirements Profile (TRP) and the Verifiable Trust Receipt (VTR), states what each one covers, and states how TRP relates to it. TRP covers the requirements an owner declares for a subject and the signed proof that a platform met them, and most of the work below covers a different layer that TRP uses or maps to. Status is as of December 2026, and each entry links to a freely readable source. Corrections are welcome as issues.

[docs/comparison/receipts.md](comparison/receipts.md) compares receipt formats field by field, and this page stays at the level of scope.

## Summary

| Work | Steward | Covers | TRP Relationship |
| --- | --- | --- | --- |
| AAuth | OpenID Foundation AAuth Working Group | Agent identity and authorization across trust domains | Different layer, TRP names the agent and AAuth authenticates it |
| Workload Authorization Grant (WAG) | Individual IETF draft | A token grant that names one workload | Uses, a draft binding links a grant to a profile |
| SCITT (Supply Chain Integrity, Transparency and Trust) | IETF SCITT Working Group | Signed statements, transparency services and COSE Receipts | Uses, as an evidence type and as the target for a receipt profile |
| Individual agent receipt drafts | Individual IETF drafts | Records of an agent's act or decision | Uses some as evidence, compares all |
| AI Controls Matrix (AICM) | Cloud Security Alliance (CSA) | Control catalog, questionnaire and audit program | Maps to |
| Autonomous Action Runtime Management (AARM) | CSA working group | Runtime interception and decision of agent actions | Maps to |
| Top 10 for Agentic Applications | OWASP GenAI Security Project | Threat taxonomy for agentic systems | Maps to |
| OpenSSF Model Signing (OMS) | Open Source Security Foundation (OpenSSF) | Signatures over model files | Uses, as an evidence type |
| C2PA (Coalition for Content Provenance and Authenticity) | C2PA, a Linux Foundation project | Provenance of media content | Different layer |
| ai-safety.txt | Individual IETF draft | A self-declared safety posture file at a well-known address | Different layer |

## AAuth

AAuth defines how an agent proves who it is and who it acts for, and how it obtains and uses authorization across trust domains. Each agent instance has its own identifier bound to a signing key published at a well-known address, and every request carries an HTTP Message Signature (RFC 9421). The work began as an individual IETF draft and moved to the [OpenID Foundation AAuth Working Group](https://openid.net/wg/aauth/), which held its first meeting on November 30, 2026 to consider adopting the drafts. The IETF copy of [draft-hardt-oauth-aauth-protocol](https://datatracker.ietf.org/doc/draft-hardt-oauth-aauth-protocol/) now points to that group.

AAuth treats agent governance, meaning missions, permissions and audit, as a separate layer. A TRP profile states the requirements an agent must meet, and a VTR records whether it met them, so the two fit together with AAuth identifying the agent and TRP judging it. A profile can name an agent by any identifier today, and a typed AAuth identifier is planned.

## Workload Authorization Grant

[draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/) is an exploratory individual draft. A platform-operated workload identity provider signs a JSON Web Token (JWT) grant naming one workload, and the workload presents it to an authorization server. [docs/drafts/WAG_BINDING.md](drafts/WAG_BINDING.md) is a draft binding in which a grant carries a `trp_ref` claim naming the owner's TRP profile by digest, so an authorization server can check the grant against that profile.

## SCITT

The SCITT architecture is [RFC 9943](https://www.rfc-editor.org/info/rfc9943), a Proposed Standard published in June 2026, and its receipt format is [RFC 9942](https://www.rfc-editor.org/info/rfc9942), COSE (CBOR Object Signing and Encryption) Receipts. A REST interface for transparency services, SCRAPI, is still an Internet-Draft. TRP accepts a SCITT signed statement as the evidence source type `scitt-signed-statement` in Section 3.9 of the specification. A profile of the VTR as an RFC 9943 signed statement with RFC 9942 receipts is planned.

## Individual Agent Receipt Drafts

Several individual drafts filed in 2026 define a signed record of something an agent did or decided. None has been adopted by an IETF working group as of December 2026. Examples include [draft-gaip-act-receipt](https://datatracker.ietf.org/doc/draft-gaip-act-receipt/), [draft-noa-scitt-ai-agent-receipt](https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/), [draft-farley-acta-signed-receipts](https://datatracker.ietf.org/doc/draft-farley-acta-signed-receipts/) and [draft-mcguinness-oauth-actor-receipts](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-actor-receipts/).

These drafts record an act or a decision after it happens. TRP adds the requirements declared in advance and the proof of conformance against them, and a receipt from another format can enter TRP as evidence. The specification already defines evidence source types for some formats, such as `acta-receipt`, and [docs/comparison/receipts.md](comparison/receipts.md) covers the rest.

## AI Controls Matrix

The [CSA AI Controls Matrix](https://cloudsecurityalliance.org/blog/2026/07/14/ai-controls-matrix-v1-1-strengthening-the-foundation-for-trustworthy-ai) version 1.1 has 247 controls in 18 domains. It comes with a 320-question questionnaire (AI-CAIQ) and the STAR for AI assurance program. It is a periodic control catalog with an audit path, and TRP supplies runtime evidence. A crosswalk from TRP requirements to AICM control identifiers is planned, so receipts can serve as evidence for specific controls.

## Autonomous Action Runtime Management

AARM, described in [arXiv 2602.09433](https://arxiv.org/abs/2602.09433) and now a [CSA working group](https://cloudsecurityalliance.org/research/working-groups/autonomous-action-runtime-management-aarm), specifies a runtime system that intercepts each agent action and decides it before it runs. [docs/aarm-alignment.md](aarm-alignment.md) maps each AARM component to its TRP or VTR counterpart.

## OWASP Top 10 For Agentic Applications

The [OWASP Top 10 for Agentic Applications for 2026](https://genai.owasp.org/agentic-applications-2026/) lists ten risks, ASI01 to ASI10. [docs/OWASP_AGENTIC.md](OWASP_AGENTIC.md) maps each risk to the TRP controls that address it and states where coverage is partial or absent.

## OpenSSF Model Signing

[OpenSSF Model Signing](https://github.com/ossf/model-signing-spec) signs a manifest of a model's files as a Sigstore bundle. TRP accepts such a bundle as the evidence source type `model-signing`, added in 0.9.0, and [docs/OPEN_WEIGHTS.md](OPEN_WEIGHTS.md) explains how a profile compares the signed, evaluated and loaded weight digests.

## C2PA

[C2PA](https://c2pa.org/) defines signed provenance for images, video, audio and documents, with a conformance program and a trust list. It covers the content an agent produces, and TRP covers the requirements on the agent itself. TRP does not read C2PA manifests today.

## ai-safety.txt

[draft-fane-ai-safety-txt](https://datatracker.ietf.org/doc/html/draft-fane-ai-safety-txt-00) proposes a plain-text file at `/.well-known/ai-safety.txt` where a site states its own safety posture. The file carries no signature. TRP profiles and receipts are signed and checked by the relying party, so the two answer different questions.
