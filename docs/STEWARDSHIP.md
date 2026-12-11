# Path To Independent Stewardship

Status. Draft in private staging. It sets out how stewardship of the Trust Requirements Profile (TRP) moves from Striv AI to the AI Trust Alliance, and it adds detail to GOVERNANCE.md without changing it.

Enterprise buyers and standards bodies ask who controls a specification before they build on it. GOVERNANCE.md commits to a transfer once the Alliance's governance is formalized. This document defines each stage of that transfer and what protects implementers until it is complete.

## Where Things Stand

- Striv AI wrote the specification and acts as steward. It reviews and merges every change to the core in public on GitHub.
- The repository and the schema addresses already sit under Alliance names, at github.com/aitrustalliance and aitrustalliance.com.
- The AI Trust Alliance is not yet incorporated. It has no board and no signed members, and it has not adopted a patent policy.
- Security reports go to security@striv.ai, as SECURITY.md says.

## Stages

Each stage begins only when the conditions of the stage before it are met, and the steward reports progress in this file and in the changelog.

### Stage 1 Open Stewardship By Striv AI

This is the current stage.

- Every change to the core goes through a public issue and pull request, as GOVERNANCE.md describes.
- The patent commitment in PATENTS.md and the versioning rules in VERSIONING.md apply to every release.
- Striv AI keeps its own product methods out of the specification and the reference code.
- The steward publishes a security review of the reference evaluators before 1.0.

### Stage 2 The Alliance Is Formed

Stage 2 is complete when all of these are true.

- The Alliance exists as an independent nonprofit legal entity, with bylaws that anyone can read.
- It has a board on which no single organization, including Striv AI, has a majority of seats.
- It has adopted a membership agreement and a patent policy with royalty free terms at least as broad as PATENTS.md.
- At least four organizations that are independent of each other, apart from Striv AI, have signed the membership agreement.

### Stage 3 A Technical Steering Committee Is Seated

- The Alliance charters a Technical Steering Committee for TRP and the Verifiable Trust Receipt (VTR) format.
- The committee has at least five voting members from at least four organizations, and no organization has more than one third of the votes.
- The committee decides by consensus where it can and by a two thirds vote where it cannot. A MAJOR release or a change to this document needs the two thirds vote.
- The committee publishes its meeting notes and every decision in the repository.
- Striv AI remains a member and a contributor and stops acting as sole steward on the day the committee is seated.

### Stage 4 Assets Transfer

On a date the board sets, Striv AI transfers or licenses to the Alliance everything a steward needs to run the standard without Striv AI.

| Asset | How It Moves |
| :-- | :-- |
| Copyright in the specification, schemas and reference code | Assignment to the Alliance, or a perpetual license that lets the Alliance relicense under Apache License 2.0 |
| The aitrustalliance GitHub organization | Owner rights move to Alliance officers, and Striv AI accounts keep ordinary member rights |
| The aitrustalliance.com domain and the schema addresses under it | Registration moves to the Alliance, and every published schema address keeps resolving |
| Release and Zenodo records | The Alliance becomes the publisher of new versions, and the existing records stay as they are |
| Names and any marks for the standard and the Alliance | Assignment to the Alliance once the names are cleared |
| The patent commitment | Striv AI restates it under the Alliance patent policy, which then covers every member |
| Security contact | Reports move from the Striv AI address to an Alliance address |

After the transfer Striv AI has no rights in the standard beyond those of any other member.

## What Protects Implementers In The Meantime

- The Apache License 2.0 lets anyone fork the specification and the code at any time. No later decision can take that back for a published version.
- The patent commitment in PATENTS.md binds any later owner of the patents it covers.
- A published version is never withdrawn or changed. Corrections arrive as new versions under VERSIONING.md.
- If the Alliance has not completed Stage 2 by the date the steward sets for it, the steward asks an established standards foundation to host TRP under the same terms, and records that decision here.

## Changing This Document

Until Stage 3, a change to this document follows the process for a change to the core in GOVERNANCE.md, with a public issue open for at least 14 days before it merges. After Stage 3 it needs the committee's two thirds vote.
