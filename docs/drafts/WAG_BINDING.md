<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# TRP Binding For Workload Authorization Grants (Draft)

**Status: Draft module, first published with TRP 0.7. It adds no field to a Trust Requirements Profile (TRP) or a Verifiable Trust Receipt (VTR), and its rules may change before TRP 1.0.** The draft consists of this document, `wag/trp_ref_claim.schema.json`, `wag/wag_binding_ref.py`, `wag/make_vectors.py`, `wag/profiles/`, `wag/vectors/` and `tests/wag_binding_check.py`. Comments are welcome as issues on this repository.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in BCP 14, the Best Current Practice made of Request for Comments (RFC) 2119 and RFC 8174, when they appear in capitals.

## 1. Purpose

A workload authorization grant (WAG) is a short-lived signed JSON Web Token (JWT) that an agent platform's identity provider issues, and that an authorization server (AS) accepts as proof of workload identity. A WAG identifies the calling workload without stating whether it meets any requirement. A TRP states the requirements, and a VTR records one evaluation against it. This module defines how an AS joins the three by reading a WAG, deriving a TRP subject, finding the profile that subject must meet, finding a current receipt, and issuing or refusing a token on the result.

The module adds one optional claim to a WAG and no new field to a TRP or a VTR.

## 2. Premises

| Class | Statement | Source |
|---|---|---|
| Proven | TRP 0.6 and VTR 0.6 define `trp_ref {id, version, digest}`, the digest function (RFC 8785, SHA-256, base64url without padding, 43 characters), standing results (`meets`, `does_not_meet`, `incomplete`) and responses (`full`, `restricted`, `suspended`, `revoked`) | This repository, `spec/trp-spec.md`, `vtr/spec.md` |
| Proven | The reference code in `vtr/tools/vtr.py` computes the digest and verifies receipts, and `tests/wag_binding_check.py` runs this draft's vectors against it | This repository |
| Read at the source on 2026-12-11 | WAG draft `draft-carleton-workload-authz-grant-02` requires `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, allows `scope`, `nickname` and states that a grant "MAY carry further claims about the Agent". It registers the `typ` `oauth-wag+jwt` and the token type `urn:ietf:params:oauth:token-type:wag`, and it names no required algorithm and no numeric lifetime. It puts the permissions an AS grants out of scope, puts acting on behalf of a user out of scope, leaves proof of possession, replay handling and ownership open, and does not address revocation | [draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02), sections 5.1, 6.2 and 9 and the abstract |
| Read at the source on 2026-12-11 | One platform in beta (Claude Managed Agents) issues grants with `typ` `oauth-wag+jwt`, `alg` ES256, a lifetime of at most 45 seconds, and the claims `tenant`, `workspace`, `agent_id`, `platform`, `nickname`, `scope`, `aud_tenant`, with `sub` a Workload Identity in Multi-System Environments (WIMSE) URI built from tenant and agent identifier. It tells an AS to identify an agent by the combination of `iss` and `sub` | [Accept workload authorization grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants) |
| Assumption | An AS operator will register issuers and keep a profile store. No evidence yet that any AS operator wants to. | None |
| Assumption | An issuer will add `trp_ref` to its grants. No issuer has been asked. | None |
| Unknown | The `sub` format of issuers beyond the one platform read. The vectors use `wimse://td.example/tenants/{tenant}/agents/{agent_id}`, a stand-in. | None |

## 3. Trust In The `trp_ref` Claim

The `trp_ref` claim is an assertion by the WAG issuer. A valid signature proves the issuer said it, without proving that the workload meets the named profile or that a profile with that digest exists anywhere the AS can read. The AS therefore treats the claim as a hint that can add a requirement and can never remove or replace one the AS already has (Section 4, step 5). Standing comes from a receipt or from the AS's own evaluation, and the receipt has to come from an issuer the AS trusts for receipts. The module still works with the claim stripped out.

## 4. Processing Order

The AS runs these steps after it has completed every WAG check its own policy requires: `typ`, `alg`, signature against the registered issuer key, `aud`, `iat`, `nbf`, `exp`, issuer lifetime limit and `jti` replay. This module does not restate or alter them. A failure at any step below yields an `invalid_grant` error at the token endpoint, with the reason code of Section 8 in the error description, and no token.

1. **Issuer registration** The AS looks up `iss` in its registry. No entry, deny `unknown_issuer`.
2. **Required claims** The registration lists the mapped claims the issuer MUST supply (`tenant`, `workspace`, `agent_id`, `platform`). A required claim that is absent or empty is `missing_claim`.
3. **Sub consistency** When the registration has a `sub_template`, the AS expands it from the mapped claims and compares it with `sub`. A difference is `sub_mismatch`. A grant whose `sub` contradicts its own `tenant` or `agent_id` is either a bug at the issuer or a forgery that survived signature checks, and neither gets a token.
4. **Subject derivation** See Section 5.
5. **Binding** The AS finds the profile the subject must meet from two inputs. The local binding table is the AS's own policy, a list of rows `{match, trp}` where `match` names values of mapped claims. The most specific matching row wins, and two rows of equal specificity that name different profiles are `ambiguous_binding`. The `trp_ref` claim is the second input, read only when the registration sets `trusts_trp_ref`. With both present, the digests MUST be equal, else `trp_binding_mismatch`. With only the claim present, it sets the requirement. With neither, the result is `unbound`, which is a denial in this draft because a fail-open default would turn the module into decoration.
6. **Profile lookup** The AS reads the profile from its own store by digest, recomputes the digest of the stored document and compares (`store_corrupt` on a difference), and confirms `trp_id` and `version` match the reference (`trp_ref_inconsistent`). An unknown digest is `unknown_trp_digest`. The AS MUST NOT fetch a profile from a location a grant names, because the grant's issuer then controls which bytes the AS evaluates. The profile's `valid_from` and `valid_to` bound the time it is in force (`profile_not_in_force`).
7. **Standing** The AS selects receipts with `kind` `evaluation`, `mode` `enforced`, `sub` equal to the derived subject and `trp_ref` equal to the required reference, and keeps those whose `iat` is no later than now and no older than `max_receipt_age_seconds` (default 300). Before it uses a receipt, it verifies the signature and the issuer's key as `vtr/spec.md` describes. A receipt in `shadow`, `test` or `observed` mode records no enforced decision and never counts. No receipt is `no_standing`, and only stale receipts are `stale_receipt`. The AS MAY substitute a run of its own evaluator over evidence it collected, in which case the receipt it uses is one it issued itself.
8. **Decision** `meets` with response `full` or no response is `allow`. `meets` with `restricted` is `allow_restricted`, and the AS narrows the token by local policy. A response of `suspended` or `revoked` is a denial even when the result reads `meets`. `does_not_meet` is `standing_not_met`, and `incomplete` is `incomplete_standing`, a denial by default, since VTR forbids reading it as `meets`. A registration MAY set a different policy for `incomplete`, and the vectors cover only the default.
9. **Token lifetime** The AS MUST cap the access token lifetime at `max_receipt_age_seconds` minus the receipt's age, so the token expires no later than the receipt would. This is the only revocation mechanism the module offers (Section 9).
10. **Receipt for the decision** The AS MAY issue its own VTR for the decision with `kind` `evaluation`, `mode` `enforced`, `outcome` `allow` or `stop`, and `input_digest` equal to the digest of `{iss, jti, sub}` from the grant, so a log entry joins to the grant without storing the token.

## 5. Subject Mapping

Claim meaning is local to each issuer. `agent_id` `agent-7` under one issuer and `agent-7` under another name two unrelated workloads, and the same is true of `tenant`. A mapping that drops the issuer would let a receipt for one agent satisfy a grant for another.

| WAG claim | Role in this module | Used for identity |
|---|---|---|
| `iss` | Namespace for every other claim | Yes, always |
| `sub` | Subject key within the issuer | Yes |
| `tenant`, `workspace`, `agent_id`, `platform` | Attributes that select binding rows and feed the `sub_template` check | No, they select policy and never form the subject |
| `nickname`, `scope`, `aud_tenant` | Customer set or display text | No, the module never reads them |
| `aud`, `iat`, `nbf`, `exp`, `jti` | Grant validity and replay | No, `jti` appears only in `input_digest` |

The registration's `subject_mode` selects one of two derivations.

- `issuer-scoped` (default). The subject is `urn:trp:wag:` followed by the digest of `{"iss": <iss>, "sub": <sub>}`. Two issuers that reuse a `sub` string yield two subjects.
- `sub-uri`. The subject is `sub` itself. An AS operator sets this only when the issuer controls the namespace of `sub`, for example a URI under a trust domain the issuer owns.

The subject is the `sub` claim of any VTR about the workload, and `subject_type` in the applicable profile SHOULD be `agent`. A person on whose behalf the agent acts is a separate subject of type `user`, and Section 9 explains why this module does not link them.

## 6. The `trp_ref` Claim

The claim is named `trp_ref` and is an OPTIONAL object `{id, version, digest}` that the WAG issuer sets, with the schema in `wag/trp_ref_claim.schema.json`. Members and digest are those of `trp_ref` in a VTR, so one function computes both. No other member is allowed, and a location member is excluded on purpose for the reason in step 6.

`trp_ref` is not registered in the Internet Assigned Numbers Authority (IANA) JSON Web Token Claims registry. An unregistered name can collide with a claim an issuer already uses, so a deployment that wants certainty can carry the same object under a collision-resistant name such as a URI. That choice belongs to the WAG authors and is open.

Because a WAG lives 45 seconds or less on the platform read for this draft, the claim's digest cannot go stale inside one grant, though it can go stale across grants. An issuer that changes the bound profile changes the digest on the next grant, and the AS sees the change as `trp_binding_mismatch` until the local row updates, which forces the AS operator to review a profile change.

## 7. Registration Record

| Field | Meaning |
|---|---|
| `subject_mode` | `issuer-scoped` or `sub-uri` |
| `sub_template` | Optional. `sub` must equal the expansion of `{tenant}`, `{workspace}`, `{agent_id}`, `{platform}`. |
| `required_claims` | Mapped claims that MUST be present |
| `trusts_trp_ref` | Whether the `trp_ref` claim is read. Default false. |
| `max_receipt_age_seconds` | Default 300 |
| `bindings` | Rows `{match, trp}` |

## 8. Reason Codes

`unknown_issuer`, `missing_claim`, `sub_mismatch`, `malformed_trp_ref`, `ambiguous_binding`, `trp_binding_mismatch`, `unbound`, `unknown_trp_digest`, `store_corrupt`, `trp_ref_inconsistent`, `profile_not_in_force`, `no_standing`, `stale_receipt`, `incomplete_standing`, `standing_not_met`. Allow reasons: `standing_met`, with the notes `claim_ignored` when the registration did not trust the claim.

## 9. WAG Gaps

| Gap | State in the WAG material read | What this module does | What remains open |
|---|---|---|---|
| Delegation on behalf of a person | Out of scope (abstract) | Nothing. A VTR can carry `principal` and `on_behalf_of`, and a TRP can have `subject_type` `user`, but a WAG has no claim that names the person or proves consent. | A delegation claim or an RFC 8693 `act` style chain. Without it an AS cannot check that the person's TRP and the agent's TRP are both met for one request. |
| Revocation | Not addressed. The short lifetime is the only bound. | Caps the access token at the receipt's remaining freshness. | The AS cannot learn within 45 seconds that a receipt's subject degraded. A shorter `max_receipt_age_seconds` raises evaluator load linearly. No status mechanism exists for receipts either. |
| Ownership | Open (section 9, issue 13). No owner claim. | Nothing. TRP `authority` names who wrote a profile, and nothing in WAG or TRP names who answers for the agent. | An owner claim or an owner registry. Without one, `standing_not_met` has no addressee. |
| Permissions model | Out of scope (section 6.2). `scope` is customer set on the platform read. | Nothing. A TRP states trust requirements and defines no permission. The AS maps standing to token narrowing by local policy. | A shared vocabulary linking a TRP clause to a permission. |
| Post-quantum authorization | The draft names no algorithm, and the one platform read signs with ES256 only. | Nothing. | VTR 0.6 signs with ES256 or Ed25519, and neither resists a quantum adversary. A hybrid or Module-Lattice-Based Digital Signature Algorithm (ML-DSA) signature for either object needs its own specification, and nothing here claims one exists. |
| Proof of possession and replay | Open (section 9). The grant is a bearer assertion. | Nothing. The AS applies its own `jti` cache. | Binding the WAG to a key the workload controls. |

## 10. Test Vectors

`wag/vectors/grant/*.json` has 27 grant cases: 10 allow cases and 17 denials. `wag/vectors/claim/` has 10 claim cases, 2 valid and 8 invalid. Each grant vector carries the verified grant payload, the AS registry, the profile files, receipts built with `vtr.claims_for`, and the expected decision. Each receipt passes `vtr.check_claims`, and the profiles pass the TRP 0.6 schema. To run them

```bash
pip install jsonschema cryptography && python tests/wag_binding_check.py
python docs/drafts/wag/make_vectors.py   # regenerates the vectors deterministically
```

The vectors test the reference check, which is this draft's own code, and show the rules are consistent without showing that any issuer or AS will behave this way. No vector covers JSON Web Signature (JWS) verification, and a receipt's signature is verified by `vtr/tools`, not by this check.

## 11. Open Work

| Item | State | Depends on |
|---|---|---|
| Token exchange variant (a WAG in, a credential carrying the TRP reference and receipt out, through RFC 8693) | Not started | Interest from an AS operator |
| Interop test with one real WAG issuer | Not started | An issuer's sandbox grant |
| A registered or collision-resistant name for the `trp_ref` claim | Open | The WAG authors and the IANA JSON Web Token Claims registry |
| Delegation, ownership and revocation | Open in WAG itself | Section 9 of the WAG draft |
