<!--
Copyright 2026 Striv AI, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# Comment Text For The WAG Draft Repository (Draft)

**Status: Draft. Not posted. The owner decides whether, where and under which account it goes out.** Before it goes out, someone compares each statement about the WAG draft below against the current draft text, because the author of this comment read the draft through a summary and did not verify the wording or section numbers. Replace the bracketed items first.

Suggested placement: a new issue in the WAG draft's GitHub repository, or a comment on the open issue about agent ownership (issue 13) if the owner prefers to extend that thread.

---

**Title:** Optional claim for binding a workload to a requirements profile, and what a grant says about trust

**Body:**

Hello. I maintain the Trust Requirements Profile (TRP) and Verifiable Trust Receipt (VTR) specifications at the AI Trust Alliance [link to public repository, owner to confirm]. I am commenting on [draft-carleton-workload-authz-grant-02] with one concrete proposal and four open questions. Nothing here asks the draft to adopt TRP.

**What a grant leaves open for trust decisions.** An authorization server that accepts a grant learns which workload is calling. As I read the draft, it learns nothing about whether that workload meets a requirement the server cares about, and the draft leaves the policy and permissions model, delegation, revocation, proof of possession and agent ownership to other documents or to later work. I think that boundary is right for the grant. It leaves a server with no standard way to say which requirements bind a given workload.

**Proposal.** A grant issuer MAY add one claim naming the requirements profile its workload is bound to, as a small object with an identifier, a version and a SHA-256 digest of the profile document over its RFC 8785 canonical form. A TRP is one such profile, and any format with a content digest fits the same shape. Rules I would suggest in the draft's security considerations:

1. The claim is an assertion by the issuer. A server MUST treat it as a hint that can add a requirement and MUST NOT let it remove or replace a requirement the server already holds.
2. The server resolves the digest in its own store. It MUST NOT fetch a profile from a location the grant supplies, so the claim carries no location member.
3. Absence of the claim changes nothing about grant validity.

A draft module, a JSON Schema for the claim and 37 test vectors exist in our working repository [link once public]. In the vectors, meaning of `tenant`, `workspace`, `agent_id` and `platform` stays local to the issuer, so the subject a server derives is scoped by `iss` and the claim values only select policy.

**Open questions for the authors.**

- Claim name. The draft says a grant MAY carry further claims about the agent. Does the working group prefer a registered short name, a collision-resistant URI name, or a registered `profile_ref` style claim that is not tied to one profile format?
- Issuer scoping of `sub`. We scope every derived subject by `iss`, because two issuers can reuse an identifier. Should the draft say so explicitly for relying servers that accept grants from more than one issuer?
- Revocation. With a lifetime near 45 seconds, a server can bound an access token by the freshness of whatever standing evidence it holds. Is a status mechanism for grants in scope for this draft, or will it live in a separate document?
- Delegation. Is a claim that names the person an agent acts for, with proof of that person's consent, planned? A requirements check on the agent alone cannot cover a request whose authority comes from a person.

I can contribute the schema and vectors as a text for the draft's appendix or as a separate individual draft, whichever the authors prefer. [Owner: confirm name, affiliation and whether to disclose the Strīv relationship before posting.]

---

Notes for the owner, not part of the comment:

- The comment makes no claim about adoption by any issuer or server. None has been asked.
- It names no Strīv product. If a product link is wanted, the owner adds it.
- The module lists post-quantum authorization as an open gap and the comment leaves it out. Raise it in the thread only if the owner wants that discussion, since this repository holds no post-quantum signature specification to point at.
