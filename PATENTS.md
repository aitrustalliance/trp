# Patent And License Statement

Status. Draft for legal review in private staging. Nothing in this file is in force until counsel approves it and the steward publishes it in a tagged release.

This statement tells an implementer which licenses cover the Trust Requirements Profile (TRP) and what patent commitments come with it. It covers the specification, the schemas, the Verifiable Trust Receipt (VTR) format, the reference code and the profiles published in this repository.

## Licenses

| Material | License |
| :-- | :-- |
| Specification text in `spec/` and `vtr/spec.md` | Apache License 2.0 |
| JSON Schemas in `schema/` and `vtr/schema/` | Apache License 2.0 |
| Reference evaluators, VTR libraries, adapters and tests | Apache License 2.0 |
| Profiles and domain templates | The license named in each profile's own `license` field, and Apache License 2.0 where a profile names none |
| Contributions | Apache License 2.0, under section 5 of that license, unless the contributor states otherwise in writing |

Anyone may implement the specification, in open or closed software, without asking permission and without paying a fee. An implementation does not have to use the reference code, and it may be licensed however its author chooses, as Section 12 of the specification already says.

## Patent License For The Reference Code

Section 3 of the Apache License 2.0 gives every user of the reference code a patent license from each contributor, limited to the claims that the contributor's own contribution necessarily infringes. The same section ends that license for anyone who sues over a patent claim that the code infringes. This is the only patent license that comes with the code itself.

## Patent Commitment For The Specification

Apache section 3 covers code. It does not clearly cover an independent implementation written from the specification text alone, so the steward makes a separate commitment for the specification.

**Commitment** Striv AI, as the current steward, will not assert any Essential Claim that it owns or controls against any implementation of the specification, to the extent the implementation conforms to it. Striv AI makes this commitment royalty free and without a fee, for every published version of the specification from 1.0 onward, and for each 0.x version still listed as supported in `SECURITY.md`.

**Essential Claim** A patent claim that every conforming implementation would necessarily infringe, because no technically feasible way exists to conform without infringing it. A claim on a method that the specification leaves to the implementation is not essential. Section 6 of the specification lists those, which include how signals are combined into a standing, how drift is judged, how a standing is enforced and how results are exchanged between parties.

**Defensive termination** The commitment ends for any party that brings a patent claim against an implementation of the specification, or against Striv AI or the AI Trust Alliance over the specification.

**Transfer** The commitment binds any later owner of the patents it covers. When stewardship moves to the AI Trust Alliance, Striv AI makes the same commitment under the Alliance's patent policy, and that policy then governs every contributor.

**Model** The terms follow the Open Web Foundation Final Specification Agreement 1.0 and the royalty free commitment of the World Wide Web Consortium Patent Policy. Counsel should confirm which of the two the final text adopts by reference.

## What The Commitment Does Not Cover

Striv AI's own products use methods that are not part of the specification or the reference code. This statement grants no rights in those methods and no rights in any patent claim that is not an Essential Claim. The steward keeps such methods out of the specification and out of the reference code, so that implementing TRP never depends on them.

## Contributors

A contributor who owns or knows of a patent claim that may be essential to a proposed change discloses it in the pull request or by email to the steward before the change is merged. Until the Alliance adopts its own patent policy, a contributor whose change is merged makes the commitment above for the claims that change makes essential.

## Trademarks

Neither the licenses nor the commitment grant any right in the names Trust Requirements Profile, TRP, Verifiable Trust Receipt, VTR, AI Trust Alliance or Striv AI, beyond the factual use needed to say that an implementation conforms to the specification. Section 6 of the Apache License 2.0 says the same for the code.

## Questions

Send questions about this statement to the steward as a GitHub issue.
