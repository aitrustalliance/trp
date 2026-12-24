<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Verifiable Trust Receipt (VTR) Versions 0.6 And 0.7

## Status

Draft for public review. The AI Trust Alliance stewards and maintains the Trust Requirements Profile (TRP) and this receipt specification (see `GOVERNANCE.md`). Field names may change before version 1.0, and any change is recorded in `CHANGELOG.md`.

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY and OPTIONAL in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

## Purpose

A Verifiable Trust Receipt is a signed statement that one evaluation of an entity against a TRP happened, and what it found. A relying party can check who signed a receipt, which profile digest and which evidence digest the receipt names, and that nothing changed after signing. It confirms the signature against the issuer's published key and confirms which profile was applied from the profile's digest. A receipt does not show that the evidence itself is true, and TRP Section 3.9 (Evidence Sources) describes how evidence gets bound to its producer. When it also has the evidence, it runs the evaluation again and must get the same answer.

A receipt records a determination with no score, and no member of a receipt may contain a numeric rating of the entity.

## Roles

VTR follows the remote attestation architecture of RFC 9334.

| RFC 9334 Role | VTR Role |
|---|---|
| Attester | The evaluator that measures the entity and runs the evaluation |
| Evidence | The evidence object the evaluator measured, bound by `evidence_digest` |
| Appraisal Policy | The TRP profile, bound by `trp_ref` |
| Attestation Result | The receipt |
| Relying Party | Anyone who checks the receipt |

The issuer is the party whose key signs the receipt. It MAY be the evaluator or a receipt service that signs on the evaluator's behalf. In either case the issuer's key set MUST be published as described in Key Discovery.

## Terms

| Term | Meaning |
|---|---|
| Determination | The standing, the coverage, the per-requirement results and the result digest of one evaluation |
| Requirement | One scored signal or one hard rule declared in the profile |
| Clause | The name of a requirement in a receipt, `signal:<signal>` for a scored signal and `rule:<rule>` for a hard rule |
| Standing | Whether the entity meets the profile, with the band the evaluator assigned and the response the profile declares for that band |
| Coverage | The share of the profile's requirements the evaluator could check, from 0 to 1 |
| Evaluator Output | The object a TRP evaluator returns for one evaluation, without its `evaluation` member |
| Mode | Whether the decision was enforced or only tested, shadowed or observed |
| Kind | What the receipt records, an evaluation in this version, or a conformance run, a drill or a variance run |
| Digest | RFC 8785 canonical JSON of a value, hashed with SHA-256, encoded as base64url without padding |
| Issuer Log | An append-only Merkle tree of the digests of every receipt one issuer emits, across all subjects |
| Tree Head | The issuer's signed statement of the log's size, root and time |
| Mode Attestation | A statement that a second party, the attester, signs to say that the receipt issuer's enforcement point runs in mode `enforced` |
| Nonce Store | A relying party's record of the receipts it accepted, which refuses a second presentation of the same receipt |

## Claims

The receipt payload is a JSON object. It MUST carry every required member and MAY carry optional members. It MUST NOT carry any other top-level member. An optional member MAY be present with the value `null`, and a verifier treats that member as present. `vtr/schema/vtr.schema.json` states these rules as JSON Schema.

| Claim | Type | Required | Meaning |
|---|---|---|---|
| `vtr_version` | string | Yes | `"0.6"`, `"0.7"` on a receipt that carries `grant_digest` or `mode_attestation`, or `"0.5"` on a receipt a version 0.5 issuer signed, as Versions describes |
| `iss` | string | Yes | The issuer, resolvable to a key set |
| `iat` | integer | Yes | Issue time in Unix seconds, with a magnitude below 2^53 |
| `sub` | string | Yes | The entity evaluated, as a URI |
| `kind` | string | Yes | `evaluation`, `conformance`, `drill` or `variance` |
| `mode` | string | Yes | `enforced`, `test`, `shadow` or `observed` |
| `trp_ref` | object | Yes | The profile applied, `{id, version, digest}`, where `digest` is the digest of the profile document |
| `standing` | object | Yes | `{result, band, response}`, defined in Determination |
| `coverage` | number | Yes | The share of requirements checked, from 0 to 1 |
| `results` | array | Yes | One `{clause, outcome}` per requirement, sorted by `clause` |
| `evidence_digest` | string | Yes | The digest of the evidence object |
| `result_digest` | string | Yes | The digest of the evaluator output, defined in Determination |
| `evaluator` | object | Yes | `{implementation, version, spec_version}` of the evaluator that ran |
| `window` | object | When time-based | `{start, end}` in RFC 3339, REQUIRED when any requirement was evaluated over a time window |
| `nonce` | string | No | A value a challenger supplied, echoed for freshness |
| `prev` | string | No | The digest of the issuer's previous claims for the same `sub` |
| `risk` | object | No | Reserved. It MUST be null or an empty object in every version |
| `evaluators` | array | No | `{name, version, decision}` for each detector or evaluator that contributed |
| `build` | string | No | The digest of the evaluator's build image |
| `fallback` | object | No | `{from, to, trp_clause}` when the system fell back to a safer state |
| `principal` | object | No | `{scheme, value, issuer}` of the person or system that started the action, or `null` when none was verified |
| `on_behalf_of` | object | No | `{scheme, value, issuer}` of the party the action served, or `null` |
| `agent` | object | No | `{id, version}` of the AI agent that acted |
| `model` | object | No | `{provider, version}` of the model behind the agent |
| `tool` | object | No | `{name, target}` of the tool the agent called |
| `cost` | object | No | `{tokens {input, output}, money {amount, currency}}`, with `amount` as a decimal string and `currency` as an ISO 4217 code |
| `outcome` | string | No | The verdict on the action, `allow`, `stop` or `escalate` |
| `trp_clauses` | array | No | The clauses that decided the verdict |
| `policy_digest` | string | No | The digest of a compiled policy the enforcement point ran, when it ran one |
| `input_digest` | string | No | The digest of the input that policy or gate judged, such as the tool name and arguments |
| `escalation` | object | No | `{decided_by, decision, decided_at}` when a person decided an escalated action, with `decision` one of `approved`, `denied` or `timed_out` |
| `details` | object | For some kinds | REQUIRED for the kinds `conformance`, `drill` and `variance` |
| `grant_digest` | string | No | The digest of the delegation grant that names this receipt's issuer as delegate, as Delegated Trust describes. Allowed only in a version 0.7 receipt. Added in 0.8.0, see `CHANGELOG.md` |
| `mode_attestation` | object | No | The mode attestation that covers this receipt's mode, either `{jws}` with the attestation as a compact JWS or `{digest, location}` with its digest and an `https` location, as Mode Attestation describes. Allowed only in a version 0.7 receipt. Added in 0.8.0, see `CHANGELOG.md` |

## Determination

An issuer computes the determination from the profile and the evidence with a conforming TRP evaluator, run with no drift history. The reference evaluators in `tools/` are conforming.

**Results** Each scored signal produces one result with clause `signal:<signal>`. The outcome is `inconclusive` when the evidence lacks the signal, `violated` when the value is in the critical range, `warning` when it is in the warning range and `satisfied` otherwise. Each hard rule produces one result with clause `rule:<rule>`. The outcome is `inconclusive` when the evaluator reports the rule inconclusive, `violated` when the rule triggered and `satisfied` otherwise. Results MUST be sorted by clause in ascending order of their UTF-16 code units.

**Coverage** A requirement is checked when the evaluator had the evidence it needs and produced an outcome other than `inconclusive`. A hard rule whose field is present with the wrong type is inconclusive, so it is not checked. The checked count is the number of requirements checked, and the total is the number of scored signals plus the number of hard rules. Coverage is checked divided by total, rounded half to even at four decimal places, and 1 when the total is 0. Coverage is reported beside the standing and MUST NOT change it, so a relying party can require a minimum coverage apart from a minimum band.

**Standing** The standing is an object with exactly these members.

| Member | Type | Meaning |
|---|---|---|
| `result` | string | `meets`, `does_not_meet` or `incomplete` |
| `band` | string or null | The band the evaluator assigned, which is a band the profile declares, or `null` when the result is `incomplete` |
| `response` | string or null | The response the profile's `required_standing.response_bands` gives that band, one of `full`, `restricted`, `suspended` or `revoked`, or `null` when the profile gives none or the result is `incomplete` |

The band follows the rules in TRP Section 3.8. For an incomplete result the evaluator output still assigns the worst band, and the standing carries a `null` band and a `null` response. A response the profile does not give appears as `unknown` in the evaluator output and as `null` in the standing.

A band meets the profile when it is no more severe than the profile's `required_standing.minimum_acceptable_band`. A profile that declares no minimum acceptable band is met only in its least severe band.

A triggered hard rule is a known violation, and a known violation is never reported as incomplete. When any hard rule triggered, the result is `does_not_meet` with the band and the response, even when a required signal is also missing or another hard rule is inconclusive.

A scored signal whose value is in its critical range is a critical condition, and so is a missing signal whose `on_missing` is `critical`, because TRP Section 3.3 treats that absence as one. The evaluator assigns its worst band for a critical condition whatever other evidence is missing. When no hard rule triggered and a critical condition is present, the result is `does_not_meet` with the band and the response whenever that band does not meet the profile, even when a required signal is also missing or a hard rule is inconclusive. A missing signal whose `on_missing` is `critical` still has the outcome `inconclusive` in `results` since the evidence lacks it, so it does not count toward coverage.

TRP Section 3.3 accepts only a finite JSON number as the value of a scored signal. A scored signal whose value has any other type is never scored and counts as a missing signal everywhere in this section. Its `on_missing` governs the standing, and its outcome in `results` is `inconclusive`, so it does not count toward coverage.

Otherwise the result is `incomplete` if a scored signal is missing from the evidence and its `on_missing` is `incomplete`, which is the default. The result is also `incomplete` if any hard rule is inconclusive, because TRP Section 3.4 gives an inconclusive rule the same outcome. An incomplete result prevents `meets`, and an incomplete standing carries a `null` band and a `null` response.

In every other case the result is `meets` when the band meets the profile and `does_not_meet` when it does not.

A scored signal with weight 0 is informational under TRP Section 3.3. Its outcome appears in `results` and counts toward coverage, and it never changes the standing, so it is never a critical condition and its absence never makes the result `incomplete`.

A verifier MUST NOT read `incomplete` as `meets` or as `does_not_meet`, and a relying party applies its own policy to an incomplete result. Standing does not depend on coverage.

**Evaluator Output** The evaluator output is the object the TRP reference evaluator returns, with its `evaluation` and `governing_action` members removed. The `evaluation` member describes the run itself, and its values change from one run to the next and from one implementation to another. The reference evaluators added `governing_action` after version 0.6 was published, and leaving it out keeps the digest of every receipt issued before then unchanged. A conforming evaluator MUST produce every other member exactly as the reference evaluators do for the same profile and evidence.

| Member | Meaning |
|---|---|
| `trp_id`, `trp_version` | The identifier and version of the profile |
| `hard_rules_triggered` | Each triggered hard rule as `{rule, action, field, condition}` |
| `hard_rules_inconclusive` | Each inconclusive hard rule as `{rule, field, condition, reason}` |
| `signal_results` | Each scored signal present in the evidence as `{signal, value, unit, severity, penalty, in_warning, in_critical}` |
| `missing_signals` | Each scored signal missing from the evidence as `{signal, on_missing}`, and each scored signal whose value is not a finite number as `{signal, on_missing, reason}` with the reason `type_mismatch` |
| `standing` | The band the evaluator assigned |
| `hard_override` | Whether a triggered hard rule set the band |
| `response` | The response for that band, or `unknown` when the profile gives none |

The evaluator runs with no drift history, so the output carries no `drift` member. `tools/README.md` shows an example.

**Result Digest** `result_digest` is the digest of the evaluator output. A verifier that has the profile and the evidence runs either reference evaluator again and compares one digest, so a receipt cannot be detached from the evaluation it describes. A verifier without the evidence cannot recompute `result_digest`, and the issuer's signature binds it to the other claims. The evaluator's own `result_hash` is the SHA-256 of the canonical form of its output without the `evaluation` member, written in hexadecimal. That form keeps `governing_action`, so `result_hash` and `result_digest` are different hashes. `result_hash` is not part of the receipt.

## Canonical Form And Digests

Every digest in this specification is computed over the RFC 8785 JSON Canonicalization Scheme form of a JSON value, encoded as UTF-8, hashed with SHA-256 and encoded as base64url without padding (RFC 4648 section 5). A digest is therefore 43 characters long. A string that contains a lone surrogate has no UTF-8 form, so a verifier MUST refuse a receipt whose claims contain one. Every base64url value in a receipt MUST be the one text form its bytes encode to, and a verifier MUST refuse text with characters outside the base64url alphabet or with unused bits set.

The profile digest in `trp_ref` is computed over the profile document exactly as published. When the profile uses `extends`, the document is the resolved profile that TRP Section 7.2 defines, with every inherited field in place and no `extends` member, because that is the profile the evaluator read. The digest of a profile as written, before resolution, is never the one a receipt carries. A relying party that has the profile recomputes the digest and compares it with `trp_ref.digest`, and a relying party that holds a profile that uses `extends` resolves it first. The command line verifiers resolve it from the folders named with `--base-dir`, the profile's own folder and the packaged templates. The evaluators write the same digest as `evaluation.profile_digest`.

## Envelope

A single receipt is a JSON Web Signature (JWS) under RFC 7515 in compact serialization.

- The protected header MUST be the canonical form of `{"alg", "kid", "typ"}` and MUST carry no other member.
- `typ` MUST be `vtr+jwt`.
- `alg` MUST be `ES256` by default, the Elliptic Curve Digital Signature Algorithm (ECDSA) with P-256 and SHA-256 under RFC 7518 section 3.4. `Ed25519` MAY be used, the Edwards-curve Digital Signature Algorithm (EdDSA) with the Ed25519 parameter set under RFC 9864 Section 2.2. A verifier MUST refuse an `Ed25519` receipt unless its operator has allowed Ed25519.
- `alg` MAY be `ML-DSA-65`, the Module-Lattice-Based Digital Signature Algorithm (ML-DSA) of Federal Information Processing Standard (FIPS) 204 under RFC 9964, on a version 0.7 receipt only. A verifier also accepts `ML-DSA-44` and `ML-DSA-87`, and Post-Quantum Signatures defines the key type, the identifiers and the hybrid form.
- `EdDSA` is the polymorphic identifier of RFC 8037, which RFC 9864 deprecates. An issuer MUST NOT sign a version 0.6 receipt with `EdDSA`. A verifier MUST refuse `EdDSA` on any receipt whose `vtr_version` is not `"0.5"`, and on a version 0.5 receipt it treats `EdDSA` as it treats `Ed25519`.
- `kid` MUST be the RFC 7638 thumbprint of the signing key's public JSON Web Key.
- The payload MUST be the canonical form of the claims.
- An ES256 signature is the 64 bytes of R followed by S, each 32 bytes, as RFC 7518 section 3.4 requires. For any valid signature, the pair R and n minus S, where n is the order of the P-256 group, is a second valid signature over the same payload. An issuer MUST sign with S no greater than n divided by 2. A verifier accepts either form in version 0.6, because receipts issued before this requirement may carry the other one.
- A relying party MUST identify a receipt by the digest of its claims, which `prev` and the batch leaves already use, and MUST NOT identify it by its JWS text, which a third party can change without the key by replacing S.
- An Ed25519 key is the same JSON Web Key under `Ed25519` and under `EdDSA`. When the key carries `alg`, its value is `Ed25519`, as RFC 9864 Section 5 describes.
- A verifier MUST refuse a key that carries an `alg` other than `ES256` on a P-256 key, other than `Ed25519` or `EdDSA` on an Ed25519 key, or other than the `alg` of its own parameter set on an ML-DSA key, a key whose `use` is present with a value other than `sig`, or whose `key_ops` is present and is not an array that includes `verify`. An ML-DSA key carries `alg` always, as RFC 9964 requires.
- A verifier MUST refuse a header or payload in which any object repeats a member name.

A JWS receipt in any other serialization, or with a header or payload that is not in canonical form, is invalid. The one exception is the hybrid receipt of Post-Quantum Signatures, which is a JWS in the General JSON Serialization. COSE Serialization defines an optional second encoding of the same claims, and the SCITT And COSE Profile registers them with a supply chain transparency service. Selective Disclosure JSON Web Tokens are reserved for a later credential profile.

## COSE Serialization

An issuer MAY encode a receipt as a COSE_Sign1 message, which is the single-signer message of CBOR Object Signing and Encryption (COSE) in RFC 9052 Section 4.2, where CBOR is the Concise Binary Object Representation of RFC 8949. The message carries the same claims as the JWS form and verifies to the same result. The Supply Chain Integrity, Transparency, and Trust (SCITT) architecture of RFC 9943 and several receipt drafts use COSE, so this encoding lets a receipt travel in those systems unchanged. It is optional, and a verifier that reads it accepts both encodings.

**Mapping** One set of claims, one key and one signature give one COSE message, because each part below is fixed.

| JWS Form | COSE Form |
|---|---|
| Payload, the canonical claims | Payload, the same bytes as a byte string, never detached |
| `alg` `ES256` | `alg`, label 1, `ESP256` (-9) |
| `alg` `Ed25519`, and `EdDSA` on a version 0.5 receipt | `alg`, label 1, `Ed25519` (-19), because the key and the signature are the same |
| `typ` `vtr+jwt` | `content type`, label 3, `application/json`, with no `typ` |
| `kid`, the thumbprint as base64url text | `kid`, label 4, the 32 bytes of the thumbprint |
| `iss` and `sub` claims | `CWT Claims`, label 15, a CBOR Web Token (CWT) claims map under RFC 9597 with `iss` at key 1 and `sub` at key 2, copies of the payload members |
| No unprotected header | An empty unprotected header map |
| Signature over the header and payload text | Signature over the Sig_structure of RFC 9052 Section 4.4, which is `["Signature1", protected, h'', payload]` |

The COSE identifiers are the fully specified ones of RFC 9864. A verifier MUST refuse the deprecated values `ES256` (-7) and `EdDSA` (-8), and it MUST refuse an `Ed25519` message unless its operator has allowed Ed25519, as Envelope requires. An ES256 signature is the 64 bytes of R followed by S, and the low-S rule of Envelope applies.

**Encoding** The message MUST carry CBOR tag 18. The protected header MUST be a byte string that holds a map with exactly the labels 1, 3, 4 and 15. The message and the protected header MUST use the deterministic encoding of RFC 8949 Section 4.2.1, which means shortest forms for every integer and length, definite lengths only, map keys sorted by the bytes of their encodings, and no repeated key. A verifier MUST refuse a message that departs from it, and it refuses floating point numbers and every tag except 18 because no VTR message uses them. The payload MUST be the canonical form of the claims, and a verifier MUST refuse a message whose CWT Claims `iss` or `sub` differs from the payload's.

**Carriage** A COSE receipt is a byte string, and wherever this specification carries a receipt as JSON, such as the `receipt` member of a timestamped or logged receipt, it is the base64url text of those bytes. A compact JWS always contains two dots and base64url text never does, so a verifier tells the encodings apart by that. A batched receipt has no COSE form because its batch statement is a JWS.

**Verification** A verifier replaces steps 1 to 3 of Verification with these checks and applies steps 4 to 14 to the payload unchanged. It decodes the message under Encoding and selects the key by `kid` after confirming that `kid` is the RFC 7638 thumbprint of that key and that the key type matches `alg`, with the key rules of Envelope. It then verifies the signature and confirms that the payload is in canonical form and the CWT Claims match. The digest of the claims does not depend on the encoding, so `prev`, the leaves of a batch and the entries of the Issuer Log refer to a receipt the same way in both. An RFC 3161 token covers the raw octets of the COSE signature, as Trusted Time describes for a JWS signature.

**Reference Code** The reference verifiers read and write the CBOR subset above with their own code and use no CBOR library. `tests/vtr_log_check.py` reads every message in the vectors with the Python package `cbor2` and the Node.js package `cbor-x` as independent readers, when they are installed.

## Versions

Version 0.6 changes the identifier of an Ed25519 signature and nothing else. RFC 9864 registers `Ed25519` as the fully specified JSON Object Signing and Encryption (JOSE) identifier for EdDSA with the Ed25519 parameter set and deprecates the polymorphic `EdDSA`. The JOSE identifier `ES256` already names one curve and one hash, so it does not change.

| `vtr_version` | `alg` For An Ed25519 Signature | Signed By A New Issuer |
|---|---|---|
| `"0.7"` | `Ed25519` | Yes, for a receipt that carries `grant_digest` or `mode_attestation` |
| `"0.6"` | `Ed25519` | Yes, for every other receipt |
| `"0.5"` | `EdDSA` | No |

Version 0.7 adds two optional claims, `grant_digest` and `mode_attestation`, the signature algorithm ML-DSA and the hybrid receipt, and changes nothing else. The claims and the determination mean the same in every version. The table states which claims each version allows.

| Version | Claims Allowed |
|---|---|
| `"0.5"` | Every required claim and every optional claim except `grant_digest` |
| `"0.6"` | The same claims as 0.5 |
| `"0.7"` | The same claims as 0.6, and `grant_digest` and `mode_attestation` |

A verifier MUST refuse a version 0.5 or 0.6 receipt that carries a `grant_digest` or `mode_attestation` claim, with the reason `the claim grant_digest needs vtr_version 0.7 and this receipt is version {version}` or `the claim mode_attestation needs vtr_version 0.7 and this receipt is version {version}`. A version 0.7 receipt MAY omit both claims and a verifier accepts it, but an issuer MUST sign a receipt that has neither claim nor an ML-DSA signature as version 0.6, so a receipt that uses nothing new stays readable by every verifier that predates version 0.7. A verifier MUST refuse an ML-DSA signature on a receipt or batch statement of version 0.5 or 0.6, with the reason `ML-DSA is allowed only on a VTR 0.7 receipt`, and an issuer MUST sign every receipt with an ML-DSA signature, and every hybrid receipt, as version 0.7. A key status list and a tree head accept an ML-DSA signature under any version, because neither is a receipt. An admission statement, a delegation grant and a mode attestation are version 0.7 objects, and a batch statement carries the version of the receipts in its batch, which MUST all share one version. A verifier MUST accept a version 0.5 receipt and a version 0.6 receipt and check each under this specification exactly as before, with `EdDSA` allowed as the `alg` of a version 0.5 receipt only.

The IANA "JSON Web Token Claims" registry lists claim names that other specifications define with other meanings or forms, and a general JSON Web Token (JWT) library can misread a signed object that reuses one. The names below are the ones this specification chose to avoid registered claim names, so a signed object of this specification carries no registered name with a meaning that differs from the registered one.

| Signed Object | Name Used | Registered Name Avoided |
|---|---|---|
| Receipt | `grant_digest` | `delegation` |
| Admission statement | `limits` | `constraints` |
| Delegation grant | `clauses` | `scope` |
| Key status list | `revoked_keys` | `keys` |

None of these four names appeared in the 0.7.0 release, so the change breaks no signed object in use. The receipt claim `nonce` shipped in 0.7.0 and keeps its name, and it carries a value a challenger supplied, as the claim table states. The members `iss`, `sub`, `iat`, `exp` and `nbf` keep the meaning the registry gives them. The members `keys` inside an entry of `admits` and `name` and `location` inside nested objects are not claims of a signed object and keep their names.

## Post-Quantum Signatures

Version 0.7 adds ML-DSA of FIPS 204 as a third signing algorithm beside `ES256` and `Ed25519`, in the compact JWS of Envelope and in the COSE_Sign1 serialization of COSE Serialization. It also adds a hybrid receipt that carries one classical signature and one ML-DSA signature over the same payload. A relying party that must resist forgery by a quantum computer requires the ML-DSA signature with the option of Post-Quantum Requirement. Added in 0.8.0, see `CHANGELOG.md`.

### Identifiers

The identifiers come from RFC 9964, ML-DSA for JOSE and COSE, a Proposed Standard published in May 2026. The Internet-Draft that became RFC 9964 is draft-ietf-cose-dilithium, and draft-ietf-cose-dilithium-11 was the revision current when this section was written, so this specification cites the RFC. The RFC registers every value below with the Internet Assigned Numbers Authority (IANA), so none of them is provisional.

| Parameter Set | JOSE `alg` | COSE `alg` | Public Key | Signature |
|---|---|---|---|---|
| ML-DSA-44 | `ML-DSA-44` | -48 | 1312 bytes | 2420 bytes |
| ML-DSA-65 | `ML-DSA-65` | -49 | 1952 bytes | 3309 bytes |
| ML-DSA-87 | `ML-DSA-87` | -50 | 2592 bytes | 4627 bytes |

- The JSON Web Key (JWK) key type is `AKP`, the Algorithm Key Pair of RFC 9964 Section 3. A public key carries `alg`, which names the parameter set, and `pub`, the base64url text of the raw public key. Both are required. A key set MUST NOT carry `priv`, and a verifier refuses a key that does. The COSE key type `AKP` is 7, with `pub` at label -1 and `priv` at label -2.
- `kid` is the RFC 7638 thumbprint. RFC 9964 Section 6 names `alg`, `kty` and `pub` as the required members, so the thumbprint of an AKP key covers `alg` and changes with the parameter set. A verifier computes it over exactly those three members in lexicographic order.
- A signature is pure ML-DSA, FIPS 204 Algorithm 2, with the empty context string, as RFC 9964 Section 5 requires. HashML-DSA is not used. A JWS signs the ASCII text of the header, a dot and the payload as for the other algorithms, and COSE signs the Sig_structure.
- RFC 9964 Section 4 defines a private key as the 32-byte seed. The test keys in `vtr/vectors/keys/post-quantum` are PEM files that the Python library writes from the seed.
- An issuer signs with `ML-DSA-65` only. A verifier accepts all three parameter sets, because the Python and Node.js libraries below implement them at no extra cost, and refuses a key whose `alg` and `pub` size disagree with the receipt's `alg`.

### Libraries

Both reference verifiers load their ML-DSA code only when an ML-DSA key or identifier appears, so a deployment that never meets one needs nothing new.

| Verifier | Library | Version Tested | Note |
|---|---|---|---|
| Python | `cryptography`, module `cryptography.hazmat.primitives.asymmetric.mldsa` | 50.0.1 | Signing is hedged by default and the module has no parameter for the deterministic variant of FIPS 204 |
| Node.js | npm package `@noble/post-quantum`, module `@noble/post-quantum/ml-dsa.js` | 0.8.0 | MIT license, written in JavaScript, loaded with `require` on Node.js 20.19 or later, and its README states that it has had no independent audit |

The Node.js runtime module `node:crypto` of version 22.23.4 returned an error when asked to generate an ML-DSA key, which is why the Node.js verifier uses a package. Step 3 of Signature Algorithms asks for a library that ships on a supported runtime of each reference verifier, and version 0.7 departs from it for this one reason. A verifier without the library fails closed with `ML-DSA needs a cryptography release with ML-DSA support (tested with 50.0.1)` in Python and `ML-DSA needs the npm package @noble/post-quantum (tested with 0.8.0)` in Node.js, and the `verify` command exits 3, which the conformance harness records as a skip.

### Hybrid Receipts

A hybrid receipt is one JWS in the General JSON Serialization of RFC 7515 Section 7.2.1 with two signatures over the same payload.

- The object carries exactly `payload` and `signatures`. `payload` is the base64url text of the canonical claims, and the claims are version 0.7. `signatures` has exactly two members, each with exactly `protected` and `signature`. No unprotected `header` member is allowed.
- Each `protected` value is the base64url text of the canonical header of Envelope, with exactly `alg`, `kid` and `typ` set to `vtr+jwt`, and each `signature` covers its own `protected` text, a dot and the shared `payload` text. The text `protected.payload.signature` of each member is therefore an ordinary compact JWS, and a JOSE library that verifies one signature at a time verifies each of them.
- One signature uses `ES256` or `Ed25519` and the other uses an ML-DSA identifier. An issuer lists the classical signature first and signs ML-DSA-65 as the second.
- Every signature that is present MUST verify. A verifier applies checks 1 to 5 of Verification to each signature in the listed order and reports the first failure, so a receipt with one bad signature is invalid even when the other one is good. It applies the checks that name a signing key, which are checks 6 and 10 to 13, to the key of each signature, and it applies checks 7 to 9 once to the shared claims. A profile that lists `accepted_sources` with keys therefore lists both `kid` values, and a key status list that revokes either key refuses the receipt. A grant that pins one `delegate_key` refuses a hybrid receipt, because the pin names one key.
- A verifier then checks that exactly one signature is classical and exactly one is ML-DSA. A hybrid receipt meets the post-quantum requirement below.
- A hybrid receipt has no COSE form, no batched form, no timestamped form and no logged form, and a verifier refuses one inside a timestamped or logged receipt with the reason in Reasons. The claims digest of a hybrid receipt is the digest of its payload, which any other form of the same claims shares.

The choice of encoding. The JWS JSON General Serialization needs no new cryptographic construction, and every JOSE library verifies each of its signatures unchanged. The composite signature drafts define one signature value that joins both algorithms. These are draft-ietf-jose-pq-composite-sigs-07 for JOSE and COSE, whose identifiers such as `ML-DSA-65-ES256` have COSE numbers that are still to be assigned, and RFC 10073 for X.509, which developed as draft-ietf-lamps-pq-composite-sigs and whose version 17 was the last one read. A composite signs a new message representative with a domain separator and a label, and no JOSE library verifies that construction today, and the JOSE draft lists no pairing of ML-DSA-65 with Ed25519. The composite is the rejected option.

### Post-Quantum Requirement

A relying party MAY require an ML-DSA signature. The option `--require-pq` of both verifiers, `require_pq` in the options of `verify_set` and `verifySet` and in a set policy, refuses a receipt with no valid ML-DSA signature and returns the reason in Reasons. A compact JWS or a COSE receipt meets it when its signature uses ML-DSA, a batched receipt meets it when its batch statement does, and a hybrid receipt meets it when it verifies. The option checks the signature of the receipt only. A key status list, a tree head, an admission statement and a delegation grant MAY use any algorithm.

Without the option a verifier accepts a classical receipt, an ML-DSA receipt and a hybrid receipt, and a receipt that uses no ML-DSA verifies exactly as before. A relying party that accepts a hybrid receipt and also accepts classical receipts from the same issuer gains no protection against forgery by a quantum computer, because an attacker presents a forged classical receipt. The option closes that gap.

### Keys, Windows And Status

Every check of Relying Party Checks and of Issuer Log reads the key of a signed object through `kid` and works unchanged for an ML-DSA key, and so do the chains of Delegated Trust. A key set MAY give an ML-DSA key `nbf` and `exp`, and a key status list MAY list its `kid`. A key status list, a tree head, a batch statement, an admission statement and a delegation grant MAY be signed with an ML-DSA key. The schema `vtr/schema/vtr-akp-key.schema.json` states the members of the key and `vtr/schema/vtr-hybrid.schema.json` states the hybrid receipt.

### Vectors

`vtr/vectors/post-quantum` holds 11 valid and 32 invalid vectors that `vtr/tools/make_pq_vectors.py` writes with the test keys in `vtr/vectors/keys/post-quantum`. They cover a receipt with each parameter set, a COSE receipt, a batched receipt, hybrid receipts with both classical algorithms, a tampered payload, a swapped signature, a wrong key, a missing ML-DSA signature under `--require-pq`, a hybrid receipt with one bad signature, a refused version, and the key validity window and key status list for ML-DSA keys. The signing library of Python hedges ML-DSA signatures with fresh randomness and has no deterministic variant, so the vectors carry the signatures the script wrote once. A rerun writes new signature bytes and the same result for every vector, which `tests/pq_check.py` confirms by regenerating them in a temporary folder.

## Key Discovery

The issuer MUST publish its public keys as a JSON Web Key Set (RFC 7517) at `/.well-known/jwks.json` under the origin of `iss` when `iss` is an `https` URI. Each key MUST carry its RFC 7638 thumbprint as `kid`. An issuer that is not an `https` URI MUST make its key set available to relying parties by other means, and receipts from it are verifiable only by parties that have that key set. A verifier MUST select the key by `kid` and MUST confirm that `kid` equals the thumbprint of the key it selected. A key MAY carry a validity window and an issuer MAY publish a key status list, which Relying Party Checks describes.

## Batches

An issuer MAY sign many receipts with one signature by signing the root of a Merkle tree over their digests.

- The leaves are the digests of each receipt's claims, in the order the issuer chooses.
- A leaf hash is SHA-256 of the byte 0x00 followed by the 32 bytes of the receipt digest. A node hash is SHA-256 of the byte 0x01 followed by its left child hash and its right child hash. A tree of n leaves splits at the largest power of two smaller than n. This is the Merkle tree hash of RFC 9162 section 2.1.1.
- The batch statement is a compact JWS with `typ` `vtr-batch+jwt` over the canonical form of `{vtr_version, iss, iat, tree_size, root}`, with `root` encoded as base64url without padding. It follows the same header and algorithm rules as a single receipt, and its `vtr_version` MUST equal the `vtr_version` of every receipt in the batch.
- Each batched receipt is the JSON object `{claims, proof}`, where `proof` is `{leaf_index, tree_size, path, batch}`, `leaf_index` is a non-negative integer below `tree_size`, `path` is the inclusion proof of RFC 9162 section 2.1.3 as an array of base64url hashes, and `batch` is the batch statement.
- A verifier MUST refuse an integer member written with a fraction or an exponent, such as `2.0` or `2e0`, where the member is `leaf_index`, `tree_size` or `iat` of a batched or logged receipt or `nbf` or `exp` of a key in a key set, because JSON parsers differ on whether such a number is an integer.

The batch statement's `iat` MUST be an integer in Unix seconds, and a verifier refuses a batch statement whose `iat` is not. A verifier recomputes the root from the claims and the proof with the algorithm of RFC 9162 section 2.1.3.2 and compares it with the signed root. The prefixes 0x00 and 0x01 keep an interior node from verifying as a leaf. The batch statement's `iss` MUST equal the receipt's `iss`, and the proof's `tree_size` MUST equal the signed `tree_size`.

## Issuer Log

An issuer MAY keep an append-only log of every receipt it emits, across all subjects. A `prev` chain links the receipts of one subject, so an issuer that withholds a receipt or rewrites an old one leaves every chain a relying party holds intact. A log that relying parties check against signed tree heads exposes both. The log is optional and changes no claim, so a receipt verifies as before without it.

**Tree** The entries are the digests of the receipts' claims in the order the issuer appends them. The tree is the Merkle tree of RFC 9162 Section 2.1 with the leaf and node hashes that Batches gives. A receipt has the same entry in the JWS and COSE encodings. An issuer signs a tree head only for a log that has at least one entry.

**Tree Head** A tree head is a compact JWS with `typ` `vtr-tree-head+jwt` that follows the header rules of Envelope and is signed with a key from the issuer's key set, which MAY be the key that signs receipts. Its payload is the canonical form of `{vtr_version, iss, iat, tree_size, root}`. `tree_size` is an integer from 1 to below 2^53, `root` is the Merkle Tree Hash of the first `tree_size` entries as base64url without padding, and `iat` is the signing time in Unix seconds. A verifier refuses a tree head that carries another member or another `typ`, so a batch statement cannot stand in for it, and it applies the validity window of the signing key at the head's `iat`. `vtr/schema/vtr-tree-head.schema.json` states the claims as JSON Schema.

**Logged Receipt** A logged receipt is a JSON object with `receipt`, `log` and optionally `timestamp`. `receipt` is a compact JWS, a COSE receipt as base64url text or a batched receipt, and `timestamp` is the member of a timestamped receipt. `log` is `{leaf_index, tree_size, path, tree_head}` with an optional `anchors` array. `path` is the inclusion proof of RFC 9162 Section 2.1.3 as an array of base64url hashes, and `tree_head` is the signed tree head. The container is outside the signed receipt, so it never changes the digest of the claims. `vtr/schema/vtr-logged.schema.json` states it as JSON Schema.

**Checking Inclusion** This is step 14 of Verification and runs after the receipt passes steps 1 to 13. A verifier refuses the logged receipt when any of these holds.

1. The log member lacks one of its four required members or carries a member other than those and `anchors`.
2. The tree head fails the rules of Envelope or of Tree Head, which include the validity window of its signing key.
3. The tree head's `iss` differs from the receipt's `iss`.
4. The log member's `tree_size` differs from the tree head's.
5. A hash in `path` is not 32 bytes of canonical base64url, or the root recomputed from the receipt's digest, `leaf_index` and `path` with RFC 9162 Section 2.1.3.2 differs from the tree head's `root`. An index at or above `tree_size` fails here.
6. An anchor fails, as Anchoring A Tree Head describes.

A relying party MAY require inclusion. A verifier given that option refuses a receipt that has no log member. A receipt an issuer emitted and never logged then fails, and a receipt the issuer logs only after the relying party asked is visible in the log from that point on.

**Consistency** A consistency statement is a JSON object `{first, second, proof}` with two tree heads of one issuer and the proof of RFC 9162 Section 2.1.4 as an array of base64url hashes. The verifier opens both heads as Checking Inclusion describes and refuses heads of different issuers or a first head larger than the second. It then checks the proof with the algorithm of RFC 9162 Section 2.1.4.2. Two heads of the same size are consistent when their roots are equal and the proof is empty. A relying party or monitor that keeps the heads it has seen asks the issuer for a proof from each kept head to the newest. A failure shows that the issuer changed or dropped an entry that the earlier head covered. `vtr/schema/vtr-consistency.schema.json` states the object.

**Log Copy** A log copy is a JSON object `{tree_head, entries}` with an optional `must_contain`. `entries` lists the digest of every receipt in order. The verifier opens the tree head, refuses a copy whose number of entries differs from `tree_size` or whose recomputed root differs from the head's, and then refuses it when any digest in `must_contain` is missing from `entries`. A relying party lists in `must_contain` the digests of the receipts it holds, so an issuer that publishes a log without one of them is caught. `vtr/schema/vtr-log-copy.schema.json` states the object.

**Limits** The issuer operates the log, so a relying party sees rewriting and withholding only when it keeps tree heads or receipts and compares them with later heads. An issuer that shows two relying parties different logs is caught only when they compare heads, or when the heads are anchored below, and this version defines no protocol for comparing heads. It defines the formats and the checks and no network interface for fetching heads, proofs or copies. The reference verifiers apply the key validity window to a tree head's signing key and apply no key status list and no maximum age to it. The inclusion path of a tree of one entry is empty and RFC 9942 requires a non-empty path, so a transparency service issues a receipt only once its own log has two entries.

### Anchoring A Tree Head

A tree head MAY be anchored with a system the issuer does not control, which limits the issuer's ability to sign different heads for different relying parties. The `anchors` member of the log member is a non-empty array, and each element is `{method, token}` with `method` `rfc3161` or `{method, statement}` with `method` `scitt`. A verifier checks the anchors in order and refuses at the first one that fails. It verifies anchors that are present whether or not the relying party asked for them.

**RFC 3161** `token` is a time stamp token as Trusted Time defines it, whose message imprint is the hash of the raw signature octets of the tree head. The verifier applies the eight checks of Trusted Time against the time-stamping authority certificates the relying party supplied, and it refuses the anchor when the head's `iat` is later than the token's `genTime` by more than the clock skew. The Not Checked list of Trusted Time applies.

**SCITT** `statement` is the base64url text of a transparent statement under RFC 9943 Section 7, which is a COSE_Sign1 signed statement with COSE Receipts in the `receipts` parameter, label 394, of its unprotected header. The signed statement follows the Signed Statement table of the SCITT And COSE Profile with these differences. The payload is the canonical form of the tree head's claims, which are the bytes of the tree head's JWS payload. The `content type` is `application/vtr-tree-head+json`, a name that is not registered with the Internet Assigned Numbers Authority (IANA). The CWT Claims `sub` is the issuer's `iss` followed by `#vtr-log`. A verifier refuses the anchor unless all of these hold.

1. The signed statement passes the header, key and signature checks of COSE Serialization, with the issuer's key set and a content type of `application/vtr-tree-head+json`.
2. The payload equals the bytes of the tree head's JWS payload, and the CWT Claims `iss` and `sub` are the values above.
3. The `receipts` array holds at least one COSE Receipt, and the relying party supplied a key set for the transparency services it trusts. A verifier accepts the anchor when one receipt passes and reports the first receipt's reason when none does.
4. A receipt for the verifiable data structure `RFC9162_SHA256`, value 1, has a protected header with exactly `alg`, `vds` and `kid`, a detached payload and an unprotected header with only `vdp`, label 396, holding the inclusion proof array at label -1 of RFC 9942 Section 5.2. The first proof is a CBOR array of `tree_size`, `leaf_index` and a non-empty `inclusion_path` of 32-byte hashes. The verifier recomputes the root from the proof and the leaf, which is the signed statement as the service registered it, a COSE_Sign1 with an empty unprotected header. It then verifies the receipt signature with the service key selected by `kid`, over the Sig_structure with the recomputed root as the payload, as RFC 9942 Section 5.2.1 describes.

RFC 9943 leaves the content of a registered entry to the transparency service, so a service that registers another entry, such as a hash of the statement, issues receipts that step 4 refuses. The reference verifiers have been run only against receipts from the test service in `vtr/tools/make_log_vectors.py`, and they read no registration time from a receipt. A relying party that depends on a particular service checks its receipts against that service's own verifier as well.

## Verification

A verifier MUST perform these checks and report the receipt invalid at the first one that fails. A COSE receipt replaces steps 1 to 3 with the checks of COSE Serialization. A hybrid receipt applies steps 1 to 5 to each of its signatures and then the rest as Hybrid Receipts states.

1. Parse the compact JWS, or for a batched receipt the batch statement, and confirm the header carries exactly `alg`, `kid` and `typ` with the required values. Refuse `EdDSA` unless the payload's `vtr_version` is `"0.5"`, and refuse an ML-DSA identifier on a receipt or batch statement whose `vtr_version` is not `"0.7"`.
2. Select the key by `kid`, confirm `kid` is its RFC 7638 thumbprint, confirm the key type matches `alg`, and verify the signature.
3. Confirm the header and payload are in canonical form.
4. For a batched receipt, recompute the Merkle root from the claims and the inclusion proof and compare it with the signed root.
5. Check the claims against the Claims section, including the absence of unknown members and the order of `results`, and check `standing` against the rules in Determination.
6. When the verifier has the profile and the profile lists `required_standing.accepted_sources` or `required_standing.trust_anchors`, confirm that the receipt's `iss` matches an entry of `accepted_sources` and, when every entry for that issuer lists `keys`, that the signing `kid` is among them. When no entry accepts the receipt and the profile lists `trust_anchors`, confirm that a chain of admission statements from a trust anchor admits the issuer and the signing `kid`, as Delegated Trust states. A receipt with a `grant_digest` claim takes the delegation chain check of Delegated Trust in place of the check of the issuer against the lists, because the chain starts at an issuer that the lists accept. For a batched receipt the signing `kid` is the batch statement's. This step, the trust anchors and the delegation chain were added in TRP 0.8.0.
7. When the verifier has the profile, recompute `trp_ref` from it.
8. When the verifier has the evidence, recompute `evidence_digest` from it.
9. When the verifier has both, run the evaluation again and confirm that `result_digest`, `standing`, `results` and `coverage` each equal the values the new run produces.
10. When the relying party requires an ML-DSA signature, apply Post-Quantum Requirement. Then apply the validity window of the signing key, as Key Validity Window describes. The window check runs for every receipt and does nothing when the key carries no `nbf` or `exp`.
11. When the relying party supplies a key status list, apply it as Key Status describes.
12. When the receipt carries a time stamp token, or the relying party requires one, verify it as Trusted Time describes.
13. When the relying party sets a maximum age or asks for a nonce, apply Freshness. Then, when the relying party requires attested mode and the receipt's `mode` is `enforced`, apply Mode Attestation.
14. When the receipt travels with a log member, or the relying party requires one, apply Issuer Log. This step never changes the outcome of steps 1 to 13.
15. When the relying party gives the verifier a nonce store, apply Replay Store. This step runs last, after every check above passes, so a receipt that fails a check is never recorded.

Drift results are not part of the determination in every version and are not re-derived. A verifier SHOULD treat a receipt with `mode` other than `enforced` as a record of a decision that did not control the action.

A relying party that acts on receipts from more than one issuer for one subject, or on a profile that names `required_standing.required_parties`, also verifies the receipts together as the next section states.

## Receipt Sets

A receipt shows what one issuer found. A receipt set shows whether every party the owner of a profile requires found that a subject meets it, against the same profile, within the age the owner or the relying party accepts. TRP Section 16.2 defines the procedure and the result object, and this section states what it asks of issuers and verifiers of receipts. It adds no claim, so the version stays 0.6. Added in 0.8.0, see `CHANGELOG.md`.

- A verifier runs Verification checks 1 through 6 on each receipt of the set, with the key set it keeps for the receipt's `iss`, and compares `trp_ref` with the reference of the resolved profile. A receipt that names another profile digest makes the set inconsistent. A receipt of the set is a compact JWS, a COSE_Sign1 message, a batched receipt, a timestamped receipt or a logged receipt.
- A verifier then applies Relying Party Checks to every receipt of the set, which are checks 10 through 12 for the key validity window, the key status list of the receipt's `iss` and the time stamp token, with the trusted authority certificates and the time stamp requirement the relying party supplies. A receipt that fails one is refused with the exact reason of Reasons and never counts as a pass, so a receipt signed by a revoked key leaves its required party `refused` when it is that party's only receipt and makes the set `incomplete`. The nonce options of Freshness apply to one receipt and not to a set.
- A relying party that requires attested mode applies Mode Attestation to every receipt of the set whose `mode` is `enforced`, at the position of the mode check in TRP Section 16.2. A receipt without a valid attestation has the status `mode_not_accepted` with the reason `the enforced mode is unattested ({detail})`, so a set that accepts only the mode `enforced` never meets the profile with it. A relying party that gives a nonce store has each receipt that would be `accepted` checked against the store without recording it, and a receipt the store already recorded is `refused` with the reason of Replay Store. The set records its receipts only when its result is `meets`.
- A set applies check 13 as the age rule of this bullet and reports `stale` or `future` as the status of a receipt that fails it. The age of a receipt is the verification time minus `iat`. The effective maximum age is the smaller of `required_standing.max_receipt_age` in the profile and the relying party's own limit. A receipt older than that, or dated more than 300 seconds after the verification time, is stale and never counts as a pass. A relying party that gives a clock skew replaces the 300 seconds with it.
- When the relying party requires an issuer log inclusion proof, check 14 applies to every receipt of the set that is not already stale, in the future, about another subject or in a mode the set does not accept. A receipt with no log member, or whose log member fails Issuer Log, is refused with the reason of Reasons. A log member that a receipt carries is checked whether or not the relying party requires one.
- An issuer that returns more than one receipt for one subject in a set MUST chain them with `prev`, so the receipts of one issuer form one chain. A verifier treats a set whose receipts from one issuer do not form one chain as having a gap, which shows a withheld receipt.
- A receipt with a `grant_digest` claim takes the delegation chain check of Delegated Trust in place of the check against the profile's lists, and a receipt from an issuer that only a chain of admission statements admits takes that check. Both need the key set of every issuer in the chain in the issuer keys, and the `admissions` and `grants` inputs. A delegate receipt that passes is `accepted`, does not fill the place of a required party and gives the set `does_not_meet` when it reports a `violated` outcome inside its scope, and a failure leaves the receipt `refused` with the exact reason.
- A set meets the profile only when every required party returned an accepted receipt whose standing is `meets` and every receipt in the set is accepted or repeats an accepted one. A required party with no accepted receipt, or with a chain gap, makes the result `incomplete`, and an accepted receipt whose standing is `does_not_meet` makes it `does_not_meet`.
- A party claims a conformance class of TRP Section 16.1 by its identifier. Receipts come from `urn:trp:class:receipt-issuer` and `urn:trp:class:intermediary`, and `urn:trp:class:relying-party` verifies them. A receipt of kind `conformance` MAY carry a claim in `details` as `conformance_class`, `spec_version`, `tests_passed` and `tests_failed`.

`verify_set` in `vtr/tools/vtr.py` and `verifySet` in `vtr/tools/vtr_verify.js` implement the procedure, and `tests/multi_party_check.py` requires both to return the same result object for every vector in `tests/multi_party/sets`.

## Delegated Trust

A receipt from an issuer that a profile does not list can still count when a signed chain leads from a party the profile trusts to that issuer. Two signed objects make the chain, and TRP Section 16.3 defines the procedure, the members and the result object. This section states the wire form, the digest each object is named by, the receipt claim and the exact reasons. It adds one optional claim, which only a version 0.7 receipt may carry (Versions), and no change to any other claim or to the canonical form. A receipt that does not use the claim stays version 0.6 and verifies as before. A verifier that predates version 0.7 refuses a version 0.7 receipt by its `vtr_version`. Added in 0.8.0, see `CHANGELOG.md`.

- An admission statement is a compact JWS whose protected header has the members of a receipt's (Envelope) with `typ` set to `vtr-admission+jwt`, and whose payload is the canonical JSON of the members in TRP Section 16.3.1. The signature algorithms, the `kid` rule and the canonical form are those of Envelope.
- A delegation grant is a compact JWS with `typ` `vtr-delegation+jwt` and the members of TRP Section 16.3.2, in the same form.
- A statement or grant is named by the digest of its payload, computed as Canonical Form And Digests states. A `parent` member and the `grant_digest` claim carry that digest, so a name does not depend on the signature or on the key that made it.
- The `grant_digest` claim of a receipt is the digest of the grant that names the issuer as `delegate`. A receipt MAY carry it only as version 0.7, and only when a grantor signed that grant for the issuer, and a verifier that has the profile checks the chain as TRP Section 16.3.2 states. A claim of `null` means no delegation.
- The signing key of every statement and grant passes the key validity window of Relying Party Checks, and the key status list for its issuer when the relying party supplies one, each evaluated at the `iat` of the receipt and not at the time of the statement or the grant. A key before its `nbf`, at or after its `exp`, or revoked at or before that `iat` breaks the chain, and a key set without a window and an issuer without a list pass. A verifier applies the checks to the anchor, to every admitted issuer and to every grantor, and reports the exact reason from the Reasons table.
- A verifier checks a chain only with the key sets the relying party keeps for the anchor, the grantors, the admitted issuers and the delegate, and never with a key that arrives inside a statement or a grant.
- `vtr/schema/vtr-admission.schema.json` and `vtr/schema/vtr-delegation.schema.json` state the members as JSON Schema. The rules the schemas cannot state are the digests, the order of `clauses`, the narrowing across a chain and the signatures.

`sign_admission`, `sign_grant`, `check_admitted`, `check_delegation` and `check_grants` in `vtr/tools/vtr.py` and `checkAdmitted`, `checkDelegation` and `checkGrants` in `vtr/tools/vtr_verify.js` implement these checks, with `check_grants` and `checkGrants` running the chain check for a delegate before its receipt exists and leaving out the coverage of the scope, and `verify_set` and `verifySet` apply them, as do the `--admissions` and `--grants` options of the `set` command of each verifier and of `trp verify-set`. A single receipt takes the same checks through the `admissions`, `grants`, `issuer_keys` and `required_parties` options of `verify`. `tests/delegation_check.py` requires both verifiers to return the same result object and the same reason for every case.

## Mode Attestation

A receipt states a `mode`, and the issuer chooses that value. A receipt with the mode `enforced` from a platform that only logs a violation reads the same as one from a platform that blocks it, so a relying party that acts on `enforced` has only the issuer's word. A mode attestation is a signed statement by a second party, the attester, that the enforcement point of the receipt issuer runs in the mode `enforced` for named profiles during a stated period. A relying party that requires attested mode counts a receipt with the mode `enforced` only when a valid attestation from an attester it accepts covers that receipt. The section adds one optional receipt claim, which only a version 0.7 receipt may carry (Versions), and one signed statement. A receipt that uses neither and a relying party that sets no option verify as before. Added in 0.8.0, see `CHANGELOG.md`.

**Statement** A mode attestation is a compact JWS whose protected header has the members of a receipt's (Envelope) with `typ` set to `vtr-mode-attestation+jwt`, and whose payload is the canonical JSON of the claims below. The signature algorithms, including ML-DSA-65, the `kid` rule and the canonical form are those of Envelope. A statement MUST carry every required claim and MUST NOT carry any other member.

| Claim | Type | Required | Meaning |
|---|---|---|---|
| `vtr_version` | string | Yes | `"0.7"` |
| `iss` | string | Yes | The attester, whose key set the relying party keeps. It MUST differ from `receipt_issuer` |
| `receipt_issuer` | string | Yes | The `iss` of the receipts the attestation covers |
| `profiles` | array | Yes | The digests of the resolved profiles the attestation covers, sorted, with no digest twice and at least one |
| `enforcement_point` | string | Yes | The identifier the attester gives the enforcement point it examined. A verifier reports it and reads no structure in it |
| `mode` | string | Yes | `"enforced"` |
| `method` | string | Yes | How the attester checked, one of the values in Methods |
| `nbf` | integer | Yes | The attestation covers a receipt whose `iat` is at or after this Unix time |
| `exp` | integer | Yes | The attestation covers a receipt whose `iat` is before this Unix time, and `exp` is later than `nbf` |
| `evidence` | array | No | One `{type, digest}` for each piece of outside evidence the attester relied on, with no entry twice |

`vtr/schema/vtr-mode-attestation.schema.json` states these rules as JSON Schema. The rules the schema cannot state are the signature, the sorted order of `profiles`, that `nbf` is before `exp`, that the attester differs from the receipt issuer and the checks against a receipt.

**Methods** The `method` claim names how the attester checked that the enforcement point blocks a violation. The reference verifiers check its form and do not rank the values, so a relying party that needs one method lists only attesters that use it.

| Method | Meaning |
|---|---|
| `audit` | The attester reviewed the configuration and the records of the enforcement point |
| `test-harness` | The attester sent violating inputs to the enforcement point and observed that it refused them |
| `hardware-attestation` | The attester appraised attestation evidence from the hardware or the Trusted Execution Environment that runs the enforcement point |

**Evidence** An `evidence` entry has a `type` and a `digest`. The type `eat` names an Entity Attestation Token (EAT) as defined in RFC 9711, the attestation token of the Remote ATtestation procedureS (RATS) working group of the Internet Engineering Task Force (IETF), whose architecture is RFC 9334. The type `report` names an audit or test report. The `digest` is the SHA-256 of the evidence octets exactly as the attester examined them, encoded as base64url without padding, so it has 43 characters. The evidence digest binds the attester's claim to the evidence it examined, and checking the evidence itself is the attester's job. A verifier reads no token and verifies no quote from a Trusted Execution Environment. It fetches nothing. A relying party that wants to examine the evidence asks the attester for it and compares its digest with the one in the statement.

**Receipt Claim** The claim `mode_attestation` has one of two forms, or the value `null`, which means no attestation.

| Form | Members | Meaning |
|---|---|---|
| Embedded | `jws` | The attestation as a compact JWS |
| Named | `digest`, `location` | The digest of the attestation payload, computed as Canonical Form And Digests states, and an `https` URI where the attestation can be fetched |

A verifier never fetches `location`. A relying party that sees the named form fetches the attestation itself and gives it to the verifier in the `mode_attestations` input, an array of compact JWS that the verifier matches by digest. The claim is signed with the receipt, so an issuer commits to the attestation it names, and an attestation the issuer cannot obtain never appears in a receipt.

**Attesters** The relying party keeps the attesters it accepts as a JSON object that maps each attester to its key set, `{"keys": [...]}`, with an optional `key_status` member that carries the compact JWS of the attester's signed key status list (Key Status). The key set is the only source of attester keys, and a verifier never takes a key from a statement. Key validity windows apply to an attester key as they apply to every signer. No attester is accepted by default.

**Check** A relying party asks for the check with the option `--require-attested-mode` of both verifiers and of the `set` command, or with `require_attested_mode` in the options of `verify_set` and `verifySet` and in a set policy. The inputs are `--attesters` and `--mode-attestations`, or `attesters` and `mode_attestations`. The check applies to a receipt whose `mode` is `enforced`. A receipt with another mode makes no enforcement claim and passes unchanged. A verifier applies these checks in order and reports the first that fails as `the enforced mode is unattested ({detail})`, with the detail below.

1. The receipt names a statement. The details are `the receipt carries no mode attestation` for an absent or null claim and `the receipt names a mode attestation that was not supplied` for a digest that no supplied statement has.
2. The statement is a compact JWS with a readable payload, with `the mode attestation is malformed` as the detail when it is not, and its `iss` differs from the receipt's, with `the attester is the receipt issuer` as the detail. A receipt issuer cannot attest its own enforcement.
3. The attester is one of the attesters the relying party accepts, with `the attester is not an accepted attester` as the detail.
4. The statement passes the signature, header and canonical form rules of Envelope with the attester's key set and `typ` `vtr-mode-attestation+jwt`, with `the mode attestation is invalid ({reason})` as the detail, where the reason is the one of Envelope.
5. The claims match the table above, with `the mode attestation is malformed` as the detail.
6. The signing key of the statement passes its validity window and the attester's key status list, evaluated at the `iat` of the receipt. The details are `the signing key of the mode attestation was not yet valid at the receipt iat (nbf {nbf}, receipt iat {iat})`, `the signing key of the mode attestation had expired at the receipt iat (exp {exp}, receipt iat {iat})`, `the signing key of the mode attestation was revoked at {revoked_at} and the receipt iat {iat} is not before that time` and the reasons of Relying Party Checks for a key status list that is invalid, expired or for another issuer.
7. `receipt_issuer` equals the receipt's `iss`, with `the mode attestation covers another receipt issuer` as the detail.
8. `profiles` lists the receipt's `trp_ref.digest`, with `the mode attestation does not cover the profile of the receipt` as the detail.
9. The receipt's `iat` is at or after `nbf` and before `exp`. The details are `the mode attestation was not yet valid at the receipt iat (nbf {nbf}, receipt iat {iat})` and `the mode attestation had expired at the receipt iat (exp {exp}, receipt iat {iat})`.

A verifier of a single receipt reports the failure as the reason of the receipt. A receipt set gives the receipt the status `mode_not_accepted` with the same reason, which prevents `meets` under the default accepted mode (TRP Section 16.2).

**Limits** An attestation names the receipt issuer and an enforcement point and does not name a single receipt, because a receipt carries no enforcement point claim. It shows that an enforcement point of that issuer ran in the mode `enforced` for the profile during the window, and it does not show that a particular receipt came from that enforcement point. The weakest link is the attester, because a relying party that accepts an attester accepts its method. An attester that signs without checking makes the attestation worth what the issuer's own claim was worth, and the `method` and `evidence` members let a relying party see what the attester says it did and ask the attester for it. The window bounds the attestation by the issuer's `iat`, so Security Considerations applies to a compromised issuer key as it does to every key window. This version adds no conformance class for an attester, because a profile never names one and the relying party lists attesters itself, and so it reuses neither `urn:trp:class:evidence-provider` nor `urn:trp:class:receipt-issuer`, which describe parties that supply evidence for a subject or return receipts.

`sign_mode_attestation`, `check_mode_attestation` and `attested_mode_problem` in `vtr/tools/vtr.py` and `checkModeAttestationFor` and `attestedModeProblem` in `vtr/tools/vtr_verify.js` implement these checks, and `verify`, `verify_any`, `verify_set` and their Node.js counterparts take `require_attested_mode`, `attesters` and `mode_attestations`. `vtr/vectors/mode-attestation` contains the test vectors, and `tests/mode_attestation_check.py` requires both verifiers to return the same reason for every vector.

## Relying Party Checks

This section defines optional checks that a relying party applies in steps 10 to 13 of Verification. A receipt that uses none of the members below and a relying party that sets none of the options below verify exactly as steps 1 to 9 describe. No check changes a claim, the canonical form or `vtr_version`. A verifier reports the receipt invalid at the first failing check and returns the reason in the table at the end of this section, with each `{value}` written in decimal digits.

The signing time of a receipt is the `iat` of the object its issuer's key signed, which is the receipt's own `iat` for a compact JWS and the batch statement's `iat` for a batched receipt.

### Key Validity Window

A key in the issuer's key set MAY carry `nbf` and `exp`, each an integer in Unix seconds. Both are registered JSON Web Key parameters in the Internet Assigned Numbers Authority (IANA) JSON Web Key Parameters registry, with OpenID Federation 1.0 Section 8.7.2 as the reference, and they mean what the claims of the same names mean in RFC 7519 Sections 4.1.4 and 4.1.5. RFC 7517 defines neither. The key is valid from `nbf`, included, until `exp`, excluded, so a signing time equal to `exp` is outside the window.

A verifier MUST refuse a receipt whose signing time is before `nbf` or at or after `exp`. It MUST also refuse a key whose `nbf` or `exp` is present and is not an integer, and a key whose `nbf` is not before its `exp`. An absent member leaves that side of the window open. RFC 7638 computes the thumbprint from the required members of a key only, so adding a window never changes `kid`.

The window bounds the key by the issuer's own `iat`. A holder of a compromised key controls `iat`, so the window limits honest use after rotation and does not detect compromise. Key Status and Trusted Time address compromise.

### Key Status

An issuer MAY publish a signed key status list at `/.well-known/vtr-key-status.jwt` under the origin of `iss`. That path is provisional and is not registered under RFC 8615. The list is a compact JWS that follows the header rules of Envelope with `typ` set to `vtr-key-status+jwt`, over the canonical form of these claims.

| Claim | Type | Meaning |
|---|---|---|
| `iss` | string | The issuer whose keys the list covers, equal to the `iss` of the receipts |
| `iat` | integer | Issue time in Unix seconds |
| `exp` | integer | Unix seconds at which the list stops being usable |
| `revoked_keys` | array | One `{kid, revoked}` entry for each revoked key, with no `kid` twice, where `revoked` is `{revoked_at, reason}`, `revoked_at` is an integer in Unix seconds and `reason` is an optional string |

The `revoked` object and its members follow the JSON Web Key parameter `revoked` that OpenID Federation 1.0 Section 8.7.2 registers, and the reason values of its Section 8.7.3, such as `compromised` and `superseded`, are suggested. A list entry carries `revoked` beside `kid` and no key material. The list MUST be signed by a key in the issuer's key set that is inside its own validity window at the list's `iat` and that the list does not itself revoke at or before that `iat`.

A relying party asks for the check by giving the verifier a list. A verifier given a list MUST refuse the list when it fails the signature and canonical form rules of Envelope, when its claims do not match the table, when `iss` differs from the receipt's `iss`, when the verifier's time is at or after `exp`, or when the signing rules above fail. It MUST then refuse the receipt when the list names the signing key with a `revoked_at` that is not after the signing time. A receipt signed before `revoked_at` passes this check, because the key was valid when it signed. A verifier that is given no list makes no status check. The reference verifiers read the list from a file and make no network request.

**Getting Status Offline** A relying party that is online fetches the key set and the list, keeps both with the list's `exp`, and later gives both to the verifier on a machine with no network. The list is a signed object, so a file or a message carries it equally well. A kept list stays usable until its `exp`, and that time is the bound on how stale the relying party's knowledge of revocations can be. An issuer SHOULD set `exp` to match how often it signs a new list.

**Limits** A list says only what its signer says. A holder of a compromised signing key can sign a list that leaves the revocation out, so an issuer SHOULD sign lists with a key that signs no receipts. That key sits in the same key set, and this version defines no anchor outside the key set. A list also cannot show a revocation the issuer has not yet published, so a relying party that needs a tighter bound than `exp` asks the issuer for a fresh list.

### Trusted Time

The `iat` of a receipt is the issuer's own statement. An RFC 3161 time stamp token, issued by a time-stamping authority (TSA), shows that a signature existed no later than the time the authority names. A receipt MAY carry one.

**Carriage** A timestamped receipt is a JSON object with exactly two members, `receipt` and `timestamp`. `receipt` is the compact JWS or the batched receipt `{claims, proof}`, unchanged. `timestamp` is `{method, token}` with `method` equal to `rfc3161`, and `token` is the base64url text, without padding, of the DER encoding of the TimeStampToken of RFC 3161 Section 2.4.2. The container is outside the signed receipt, so it never changes the digest of the claims. `vtr/schema/vtr-timestamped.schema.json` states the container as JSON Schema.

**Message Imprint** The token's message imprint is the hash of the raw signature octets of the compact JWS, which are the base64url decoded third segment, or of the batch statement's signature for a batched receipt. The hash is SHA-256 in the request this specification defines, and a verifier also reads a token that uses one of the longer SHA-2 hashes. A time stamp over the signature covers the header and payload through the signature itself.

**Trusted Authorities** The relying party gives the verifier the certificates of the authorities it trusts. A token's signer is trusted when its certificate equals one of them or when one of them issued it, which covers one level of issuance. A relying party that trusts an authority whose signer certificates change pins the issuing certificate, and a relying party that trusts one fixed signer pins that certificate. A verifier with a token and no trusted certificate refuses the receipt.

A verifier applies these checks to a token in this order.

1. Read the token as Distinguished Encoding Rules (DER) of a Cryptographic Message Syntax (CMS) SignedData (RFC 5652) whose content is the TSTInfo structure of RFC 3161 Section 2.4.2, which states the message imprint and the time `genTime`, and which carries exactly one signer. The reference verifiers do not read Basic Encoding Rules (BER) with indefinite lengths.
2. Confirm that the algorithms are supported, which are the SHA-2 hashes of RFC 6234 for hashing and Rivest-Shamir-Adleman (RSA) with Public-Key Cryptography Standards (PKCS) #1 version 1.5 padding or ECDSA for signing.
3. Compare the message imprint with the hash of the signature octets.
4. Find the signer's certificate among the certificates in the token by the signer identifier.
5. Confirm that the signer is trusted as described under Trusted Authorities.
6. Confirm that the signer certificate carries the extended key usage extension marked critical with the single value `id-kp-timeStamping`, as RFC 3161 Section 2.3 requires.
7. Confirm that the signed attributes carry a message digest equal to the hash of the TSTInfo content and that the signer's signature over the attributes verifies.
8. Confirm that the signer certificate, and the trusted certificate that issued it, were valid at the `genTime` of the TSTInfo.

After a token passes, the verifier refuses the receipt when its signing time is later than `genTime` by more than the clock skew, whose default is 60 seconds. When the verifier also has a key status list that revokes the signing key, it refuses the receipt when `revoked_at` is not after `genTime`, because a token bounds the time of signing from above only, so a signature stamped at or after the revocation is not shown to predate it, whatever `iat` says.

A relying party MAY require a token. A verifier given that option refuses a receipt that carries none.

**Not Checked** The reference verifiers do not check revocation of the authority's certificate, the signing certificate attribute of RFC 5035 (Enhanced Security Services, ESS), the accuracy and ordering members, the policy identifier, the request nonce, or a chain of more than one level. A relying party that needs them runs an RFC 3161 client with a full path validator before it relies on the time, and the reference verifiers have been run only against tokens from a test authority this repository creates.

### Freshness

A relying party MAY set a maximum age in seconds. A verifier given one refuses a receipt whose `iat` is more than the maximum age before the verifier's time, and an age equal to the maximum is fresh. It also refuses a receipt whose `iat` is later than its own time by more than the clock skew. The default skew is 60 seconds and a relying party MAY set another.

A relying party MAY require a nonce. It issues a challenge to the entity or the issuer, receives a receipt whose `nonce` echoes that challenge, and gives the verifier the challenge as the expected nonce. A verifier given an expected nonce refuses a receipt with no nonce or with another value. A verifier asked only to require a nonce refuses a receipt that carries none, including one whose `nonce` is `null` or empty. Recording nonces already seen, which is what makes a nonce single use, is state the relying party keeps, and Replay Store defines an optional store for it.

### Replay Store

Freshness bounds the age of a receipt and does not stop a relying party from accepting the same receipt twice within that age. A relying party MAY give the verifier a nonce store, which records each receipt the relying party accepts and refuses a second presentation of it. The store is state of the relying party and changes no claim, the canonical form or `vtr_version`.

**Entry** The store records the issuer, the `kid` of the signing key, the identifier of the receipt and the expiry. The identifier is `nonce:` followed by the `nonce` claim when the receipt carries a non-empty one, and `digest:` followed by the digest of the claims otherwise. The expiry is the receipt's `iat` plus the maximum age, which is the time at which Freshness starts to refuse the receipt as stale. A receipt with no maximum age has no expiry, so a verifier given a store and no maximum age refuses the request with the reason `the nonce store needs a maximum receipt age`. For a receipt set the maximum age is the effective maximum age of TRP Section 16.2.

**Operation** A verifier applies step 15 after every other check passes. It asks the store to record the issuer, the key, the identifier and the expiry, and the store answers that the receipt is new or that it has an unexpired entry with the same issuer and identifier. In the second case the verifier refuses the receipt with the reason `the receipt was already presented to this relying party`. The store MUST check and record as one atomic step, so two verifiers that race on one receipt see exactly one answer of new. An entry is unexpired until its expiry plus the clock skew has passed, and the store removes older entries. A receipt older than its expiry fails Freshness before it reaches the store, so removing an entry never makes a stale receipt acceptable.

**Reference Stores** Both reference verifiers define the interface `consume(issuer, kid, identifier, expiry, now)`, which returns true for a new receipt, and the interface `peek(issuer, identifier, now)`, which returns true when the store has an unexpired entry and records nothing, and ship two stores. `peek` takes the same lock as `consume`. The memory store lives in one process. The file store keeps one JSON object on each line of a file, with the members `exp`, `id`, `iss` and `kid`, so the Python and the Node.js verifier share a store file. A process takes the lock by creating `PATH.lock` exclusively, reads the file, removes the expired entries, appends the new entry, writes a temporary file beside the store, renames it over the store and removes the lock. A process that finds the lock waits for up to 10 seconds and then reports `the nonce store lock could not be taken`. A process that stops while it owns the lock leaves the lock file behind and an operator removes it. A store file that has a line the verifier cannot read is refused with `the nonce store file is malformed`, because a store that guesses could accept a replay.

**Limits** The file store serves one host and one local file system. The exclusive creation of the lock file and the atomic rename are not reliable on every network file system, and two hosts with separate files each accept the receipt once. A relying party that runs several hosts supplies a shared store that implements the same interface, such as a table in a shared database with a unique key over the issuer and the identifier and an insert that fails when the key exists. A receipt set checks each receipt with `peek` and records every accepted receipt with `consume` only when the result is `meets`, so a relying party that receives `incomplete` can retry with one more receipt and the first receipts stay accepted. When `consume` refuses a receipt because another process recorded it between the check and the record, that receipt becomes `refused` with the reason of Replay Store and the set result is `incomplete`, as TRP Section 16.2 step 7 requires for a refused receipt, and the receipts it recorded before that stay recorded. A receipt that repeats inside one set is a `duplicate` and not a replay.

The option `--nonce-store PATH` of both verifiers and of the `set` command selects the file store, and the option `--max-age` of a single receipt sets the maximum age. A single receipt that the store refuses prints the reason above and exits 1, and a set reports the receipt as `refused` with the same reason.

### Signature Algorithms

A verifier accepts `ES256` and `Ed25519`, `EdDSA` on a version 0.5 receipt, and the three ML-DSA identifiers of Post-Quantum Signatures on a version 0.7 receipt. A receipt that names any other `alg` fails with `alg {alg} is not allowed`, so a verifier that lacks an algorithm fails closed and adding one changes no existing receipt. The steps below add an algorithm.

1. The identifier MUST be a fully specified JOSE algorithm identifier, the kind RFC 9864 defines, registered in the IANA JSON Web Signature and Encryption Algorithms registry, and its key type MUST be registered in the IANA JSON Web Key Types registry.
2. The Alliance adds the identifier to the Envelope section, states which key type and parameters it uses in the key rules of Envelope, and states whether an operator must allow it as it does for `Ed25519`.
3. Both reference verifiers implement it with a library that ships on a supported runtime of each, and the repository carries valid and invalid vectors for it. An algorithm that only one runtime supports is not added.
4. The change is recorded in `CHANGELOG.md`, and `vtr_version` changes only when an existing receipt would verify differently.

Version 0.6 adds no algorithm. Version 0.7 adds ML-DSA under Post-Quantum Signatures. Ed448 has a JOSE identifier in RFC 9864 and the reference verifiers do not implement it.

### Reasons

Each reason below is the exact text both reference verifiers return.

| Check | Reason |
|---|---|
| Claim types | `kind must be a string`, `mode must be a string` |
| Header types | `alg must be a string`, `alg must be an integer` for a COSE header |
| Batched receipt members | `proof must be an object`, `leaf_index must be an integer`, `tree_size must be an integer`, `path must be an array of strings`, `the claims are nested too deeply` |
| Log copy list | `must_contain must be an array of strings` |
| Command line input | `the receipt cannot be read` |
| Key window, member form | `the key's nbf must be an integer Unix time`, `the key's exp must be an integer Unix time`, `the key's nbf must be before its exp` |
| Key window, before | `the signing key was not yet valid at iat (nbf {nbf}, iat {iat})` |
| Key window, after | `the signing key had expired at iat (exp {exp}, iat {iat})` |
| List unusable | `the key status list is invalid ({reason})`, with the reason of Envelope for a signature, canonical form or key failure and `the claims are malformed` for a claims failure |
| List for another issuer | `the key status list is for another issuer` |
| List expired | `the key status list expired at {exp} (now {now})` |
| List signer outside its window | `the key status list signing key was not yet valid at iat (nbf {nbf}, iat {iat})` or `the key status list signing key had expired at iat (exp {exp}, iat {iat})` |
| List signer revoked | `the key status list is signed by a key it lists as revoked` |
| Key revoked | `the signing key was revoked at {revoked_at} and iat {iat} is not before that time` |
| Key revoked before the time stamp | `the signing key was revoked at {revoked_at} and the time stamp time {genTime} is not before that time` |
| Token required | `the receipt carries no time stamp token and the relying party requires one` |
| No trusted authority | `the verifier has no trusted time-stamping authority certificate to check the time stamp token against` |
| Token unreadable | `the time stamp token is malformed` |
| Algorithm | `the time stamp token uses an unsupported algorithm` |
| Imprint | `the time stamp message imprint does not match the receipt signature` |
| Signer certificate missing | `the time stamp token carries no certificate for its signer` |
| Signer not trusted | `the time stamp signer is not a trusted time-stamping authority` |
| Key usage | `the time stamp signer certificate lacks the critical time-stamping extended key usage` |
| Token signature | `the time stamp token signature is invalid` |
| Certificate dates | `the time stamp signer certificate was not valid at the time stamp time` |
| Time stamp before iat | `iat {iat} is later than the time stamp time {genTime}` |
| Container | `a timestamped receipt carries exactly receipt and timestamp`, `the timestamp member must carry exactly method and token`, `the timestamp method must be rfc3161` |
| COSE message | `not a COSE_Sign1 message`, `not a compact JWS or a COSE_Sign1 message ({reason})` for text with no dot that is not canonical base64url, `the protected header is not a map`, `the CBOR is malformed`, `the CBOR is not in deterministic form` |
| COSE header | `the protected header must carry exactly alg, content type, kid and CWT claims`, `the content type must be {content type}`, `the CWT claims must carry exactly iss and sub as text`, `kid must be a byte string`, `the payload must not be detached`, `the unprotected header must be empty`, `alg {alg} is not allowed` with the COSE integer, `{alg} receipts are refused unless the verifier allows Ed25519` |
| COSE payload | `the CWT claims do not equal the receipt's iss and sub`, `header or payload is not in RFC 8785 canonical form` |
| Accepted sources | `the issuer is not an accepted source for this profile`, `the signing key is not an accepted key for this issuer` |
| Admission statement, form | `the admission statement is malformed`, `the admission statement is invalid ({reason})` with the reason of Envelope for a signature or key failure, `no key set is known for the issuer of an admission statement` |
| Admission chain | `the admission statement names a parent that was not supplied`, `the admission chain repeats a statement`, `the admission statement is not signed by a pinned trust anchor key`, `the issuer of an admission statement is not admitted by the statement above it`, `the signing key of an admission statement is not admitted by the statement above it`, `the admission chain is deeper than the maximum depth of the statement above it`, `an admission statement widens a constraint of the statement above it`, `the signing key is not admitted for this issuer` |
| Admission constraints | `the receipt subject is outside the admission constraints`, `the receipt mode is outside the admission constraints`, `the receipt iat {iat} is before the admission window opens at {not_before}`, `the receipt iat {iat} is after the admission window closes at {not_after}` |
| Delegation grant, form | `the delegation grant is malformed`, `the delegation grant is invalid ({reason})` with the reason of Envelope, `no key set is known for the grantor of a delegation grant` |
| Delegation chain | `the receipt names a delegation grant that was not supplied`, `the delegation grant names a parent that was not supplied`, `the delegation chain repeats a grant`, `a delegation grant names another profile`, `a delegation grant is for another subject`, `the first grantor of the delegation is not an issuer this profile accepts`, `the first delegation grant names a clause the profile does not have` |
| Delegation narrowing | `a grantor is not the delegate of the grant above it`, `a grantor key is not the key the grant above it names`, `the delegation chain is deeper than the depth limit of the grant above it`, `a delegation grant widens the depth limit of the grant above it`, `a delegation grant widens the scope of the grant above it`, `the validity of a delegation grant extends beyond the grant above it` |
| Delegation validity and coverage | `a delegation grant was not yet valid at iat (grant iat {grant_iat}, iat {iat})`, `a delegation grant had expired at iat (exp {exp}, iat {iat})`, `the delegation grant names another delegate`, `the delegation grant names another key for the delegate`, `the receipt does not cover the delegated scope, {clause} has no outcome` |
| Statement and grant keys | `the signing key of the admission statement was not yet valid at the receipt iat (nbf {nbf}, receipt iat {iat})`, `the signing key of the admission statement had expired at the receipt iat (exp {exp}, receipt iat {iat})`, `the signing key of the admission statement was revoked at {revoked_at} and the receipt iat {iat} is not before that time`, `the signing key of the delegation grant was not yet valid at the receipt iat (nbf {nbf}, receipt iat {iat})`, `the signing key of the delegation grant had expired at the receipt iat (exp {exp}, receipt iat {iat})`, `the signing key of the delegation grant was revoked at {revoked_at} and the receipt iat {iat} is not before that time`, and the reasons of Relying Party Checks for a key status list that is invalid, expired or for another issuer |
| Delegation inputs | `admissions must be an array of compact JWS`, `grants must be an array of compact JWS` |
| Delegation claim | `grant_digest must be the digest of a delegation grant`, `the claim grant_digest needs vtr_version 0.7 and this receipt is version {version}` |
| Mode attestation claim | `mode_attestation must be an object with jws, or with digest and an https location`, `the claim mode_attestation needs vtr_version 0.7 and this receipt is version {version}` |
| Mode attestation | `the enforced mode is unattested ({detail})` with the details of Mode Attestation, which are `the receipt carries no mode attestation`, `the receipt names a mode attestation that was not supplied`, `the mode attestation is malformed`, `the attester is the receipt issuer`, `the attester is not an accepted attester`, `the mode attestation is invalid ({reason})`, `the mode attestation covers another receipt issuer`, `the mode attestation does not cover the profile of the receipt`, `the mode attestation was not yet valid at the receipt iat (nbf {nbf}, receipt iat {iat})`, `the mode attestation had expired at the receipt iat (exp {exp}, receipt iat {iat})`, `the signing key of the mode attestation was not yet valid at the receipt iat (nbf {nbf}, receipt iat {iat})`, `the signing key of the mode attestation had expired at the receipt iat (exp {exp}, receipt iat {iat})` and `the signing key of the mode attestation was revoked at {revoked_at} and the receipt iat {iat} is not before that time` |
| Mode attestation input | `attesters must map each attester to a key set`, `mode attestations must be an array of compact JWS` |
| Replay | `the receipt was already presented to this relying party`, `the nonce store needs a maximum receipt age`, `the nonce store lock could not be taken`, `the nonce store file is malformed` |
| Post-quantum version | `ML-DSA is allowed only on a VTR 0.7 receipt` |
| Post-quantum key | `an AKP key must carry an alg of ML-DSA-44, ML-DSA-65 or ML-DSA-87`, `a public key set must not carry a private key`, `the ML-DSA public key has the wrong size`, `an AKP key must carry alg and pub as text` |
| Post-quantum library | `ML-DSA needs a cryptography release with ML-DSA support (tested with 50.0.1)` in Python, `ML-DSA needs the npm package @noble/post-quantum (tested with 0.8.0)` in Node.js |
| Post-quantum requirement | `the receipt carries no ML-DSA signature and the relying party requires one` |
| Hybrid form | `a hybrid receipt carries exactly payload and signatures`, `a hybrid receipt carries exactly two signatures, each with protected and signature`, `a hybrid receipt carries one classical signature and one ML-DSA signature`, `a hybrid receipt has no timestamped, logged or batched form` |
| Future iat | `the receipt iat {iat} is in the future (now {now})` |
| Stale | `the receipt is stale, its age of {age} seconds exceeds the maximum of {max} seconds` |
| Nonce missing | `the receipt carries no nonce and the relying party requires one` |
| Nonce differs | `the receipt nonce does not match the nonce the relying party issued` |
| Inclusion required | `the receipt carries no log inclusion proof and the relying party requires one` |
| Log container | `a logged receipt carries only receipt, log and timestamp`, `the log member must carry leaf_index, tree_size, path and tree_head and may carry anchors` |
| Tree head | `{the tree head} is invalid ({reason})` with the reason of Envelope, `{the tree head} is malformed`, and a signing key window reason that begins `{the tree head} signing key`, where `{the tree head}` is `the tree head`, `the first tree head` or `the second tree head` |
| Inclusion | `the tree head was signed by another issuer`, `tree_size does not match the signed tree head`, `the inclusion proof is malformed`, `the inclusion proof does not lead to the signed root` |
| Consistency | `a consistency statement carries exactly first, second and proof`, `the tree heads are from different issuers`, `the first tree head is larger than the second`, `the consistency proof is malformed`, `the tree heads have the same size and different roots`, `the consistency proof does not lead to both signed roots` |
| Log copy | `a log copy carries tree_head and entries and may carry must_contain`, `the log entries are malformed`, `the log has {n} entries and the tree head names {size}`, `the log entries do not lead to the signed root`, `the log does not contain the receipt {digest}` |
| Anchor form | `anchors must be a non-empty array`, `the anchor method must be rfc3161 or scitt`, `an anchor with method rfc3161 must carry exactly method and token`, `an anchor with method scitt must carry exactly method and statement` |
| Anchor RFC 3161 | the reasons of Trusted Time for the token, and `the tree head iat {iat} is later than the anchor time {genTime}` |
| Anchor SCITT | `the SCITT statement does not carry this tree head`, `the SCITT statement CWT claims do not match the tree head`, `the SCITT statement carries no receipt`, `the verifier has no trusted transparency service key to check the SCITT anchor against`, `the receipt is malformed`, `the receipt protected header must carry exactly alg, vds and kid`, `the receipt does not use the RFC9162_SHA256 verifiable data structure`, `the receipt payload must be detached`, `the receipt carries no inclusion proof`, `the receipt inclusion proof is malformed`, `the receipt inclusion proof does not lead to a root`, `the receipt signature is invalid`, and the COSE reasons above for the statement |

## Agent Actions

A receipt for an AI agent's tool call carries `tool`, `outcome` and `input_digest`, and SHOULD carry `agent`, `model` and `trp_clauses`. The TRP gate in `adapters/gate` issues such a receipt for every tool call and every tool result it judges, chains each one to the previous receipt for the same subject with `prev`, and keeps the evidence it measured in its decision log, so a relying party can run each decision again.

| Gate Action | `outcome` |
|---|---|
| A call allowed, or a result passed to the model | `allow` |
| A call refused by a halt, by a suspended standing or by a restricted standing | `stop` |
| A call paused for a person, or a result withheld for review | `escalate` |

## SCITT And COSE Profile

An issuer can register a receipt with a transparency service of the Supply Chain Integrity, Transparency, and Trust (SCITT) architecture in RFC 9943. The receipt travels as the payload of a SCITT signed statement, which is a COSE_Sign1 message of CBOR Object Signing and Encryption (COSE) under RFC 9052, where CBOR is the Concise Binary Object Representation. The transparency service returns a COSE Receipt under RFC 9942 as its proof of registration. A COSE Receipt is the transparency service's proof and a separate object from the Verifiable Trust Receipt it registers.

The Signed Statement table below is normative for COSE Serialization, which the reference verifiers read and write. Anchoring a tree head with a transparency service is normative under Issuer Log, and the reference verifiers check COSE Receipts for `RFC9162_SHA256` against a test service. Registering a receipt itself with a transparency service stays informative in version 0.6, because the reference verifiers do not check a transparent statement for a receipt.

**Signed Statement** The signed statement is a COSE_Sign1 message tagged with CBOR tag 18.

| Part | Value |
|---|---|
| Payload | The receipt's claims in canonical form, the same bytes a compact JWS receipt carries as its payload |
| `alg`, label 1 | `ESP256` (-9) by default, or `Ed25519` (-19) where the relying party allows it. RFC 9864 defines both and deprecates the COSE values `ES256` (-7) and `EdDSA` (-8) |
| `content type`, label 3 | `application/json` |
| `kid`, label 4 | The RFC 7638 thumbprint of the signing key as a byte string, which is the 32 bytes the JWS `kid` encodes in base64url |
| `CWT Claims`, label 15 | A CBOR Web Token (CWT) claims map under RFC 9597 whose `iss`, key 1, equals the receipt's `iss` and whose `sub`, key 2, equals the receipt's `sub`. RFC 9943 requires both in every signed statement |
| Unprotected header | An empty map, as RFC 9943 requires before registration |

The issuer signs with a key from the key set it publishes under Key Discovery, and it MAY use the key that signs its JWS receipts. The SHA-256 of the payload, encoded as base64url without padding, is the digest of the receipt's claims, so `prev` and the leaves of a batch refer to a receipt the same way in either envelope.

**Registration** The issuer submits the signed statement to a transparency service as `application/scitt-statement+cose`. The service applies its registration policy and returns a COSE Receipt as `application/scitt-receipt+cose`. The signed statement with one or more COSE Receipts in the `receipts` header parameter, label 394, of its unprotected header is a transparent statement under RFC 9943 Section 7.

**Checking** A relying party that receives a transparent statement performs these checks and rejects it at the first one that fails.

1. Select the issuer's key by `kid` from the key set under Key Discovery and verify the COSE_Sign1 signature with it, after confirming that `kid` is its RFC 7638 thumbprint and that the key type matches `alg`.
2. Verify at least one COSE Receipt in `receipts` with the key of a transparency service the relying party trusts, as RFC 9942 describes for the verifiable data structure the COSE Receipt names in `vds`, label 395. For `RFC9162_SHA256`, value 1, the inclusion proof is under label -1 of `vdp`, label 396.
3. Confirm the payload is in canonical form and the CWT Claims `iss` and `sub` equal the payload's `iss` and `sub`.
4. Perform checks 5 through 8 of Verification on the payload.

## Security Considerations

A receipt proves that the holder of the issuer's key signed a determination and does not prove the evidence was measured honestly. A relying party that needs that assurance SHOULD require receipts from an evaluator independent of the entity, and MAY require `build` and `evaluators` to identify the code that ran.

The receipt binds the profile by digest, so an issuer cannot later claim a different version of a profile with the same identifier and version. A relying party SHOULD fetch the profile from a source it trusts and compare digests.

`prev` lets a relying party detect a removed or reordered receipt in one issuer's sequence for one subject. Detecting a whole sequence withheld needs a log across subjects, which the Issuer Log provides. It shows a receipt an issuer withheld from the log and an entry it rewrote, to a relying party that keeps tree heads or receipts. It does not show an issuer that serves different logs to different relying parties, unless they compare tree heads or the heads are anchored, and an anchor is evidence only to the extent that the relying party trusts the time-stamping authority or the transparency service behind it. A receipt set (Receipt Sets) detects a required party that returned nothing and a gap inside the receipts one issuer returned, and it cannot detect an issuer that withholds its newest receipt and returns an older one that is still within the maximum age. A smaller maximum age narrows that window, and a relying party that requires inclusion against tree heads it keeps closes it.

A holder of a compromised key chooses `iat`, so a key validity window and a key status list that read `iat` cannot place a forged receipt in time. A time stamp token from an authority the relying party trusts bounds when a signature existed, and a relying party that must detect use of a key after revocation SHOULD require one. A token is evidence only to the extent that the relying party trusts the authority that signed it, and a key status list is evidence only to the extent that its own signing key is trusted.

A chain of admission statements or delegation grants is as strong as the keys that sign it and the anchor that starts it. A relying party that pins a trust anchor accepts every issuer the anchor and its admitted issuers admit within the constraints, so an anchor SHOULD use `subjects`, `modes`, a window and a small `max_depth` for every statement it signs. A grant limits what a delegate's receipt can stand for and does not make the delegate honest, so a relying party that needs an independent assessment of a scope requires a receipt for it from an issuer that no one in the chain controls. The verifiers apply the key validity window and the key status list of Relying Party Checks to the signing key of every statement and grant at the receipt `iat`, so a relying party that wants revocation to break a chain supplies the key status list of each anchor, admitted issuer and grantor.

An ML-DSA signature resists forgery by a quantum computer under the assumptions of FIPS 204, and a signature of ES256 or Ed25519 does not. A hybrid receipt is forgeable only when both of its signatures are. A relying party that also accepts classical receipts from the same issuer gains nothing from that, because an attacker who can forge the classical signature presents a classical receipt, so a relying party that needs the protection requires an ML-DSA signature and holds the ML-DSA key of the issuer. An ML-DSA receipt is about 4.3 kilobytes of base64url text larger than an ES256 receipt. The optional libraries have had less review than the classical implementations, and the README of the Node.js package states that it has no independent audit and makes no claim of constant-time execution. The Node.js verifier uses the package to verify and never to sign, and a verification handles public values only.

A mode attestation moves trust from the issuer to the attester and does not remove it. A relying party that accepts an attester accepts what the attester checked, so it SHOULD accept an attester that no one in the issuer's chain controls, SHOULD prefer a method whose evidence it can obtain, and SHOULD require the key status list of each attester. The statement covers the receipt issuer and a window and does not tie a receipt to an enforcement point. An issuer whose key is compromised can set `iat` inside a window the attester signed, as Key Validity Window describes. A nonce store stops the second presentation of a receipt to one relying party and does not stop a copy that reaches a different relying party, which needs its own store or a shared one.

Keys used only to sign the test vectors, which are the keys in `vtr/vectors/keys` and in the folders under it, are public and MUST NOT sign real receipts or real time stamps.

## Privacy Considerations

A receipt carries digests of the evidence and of the inputs and does not carry their content. Evidence with low entropy, such as a small set of possible values, can be guessed from its digest. An issuer SHOULD keep such evidence private and SHOULD consider adding a random member to it before hashing. `sub`, `principal` and `on_behalf_of` identify parties. An issuer SHOULD use pairwise identifiers where a relying party does not need a stable one.

## Relationship To Other Work

| Work | Relationship |
|---|---|
| The SCITT architecture in RFC 9943 and COSE Receipts in RFC 9942 | The SCITT And COSE Profile registers a VTR with a SCITT transparency service as the payload of a COSE_Sign1 signed statement, and Anchoring A Tree Head checks a COSE Receipt for a registered tree head |
| Certificate Transparency version 2, RFC 9162 | Batches and the Issuer Log use its Merkle tree hash, inclusion proofs and consistency proofs from Sections 2.1.1, 2.1.3 and 2.1.4 and use none of its other parts |
| COSE in RFC 9052, with CBOR in RFC 8949 and the algorithm identifiers in RFC 9864 | COSE Serialization writes a receipt as a COSE_Sign1 message of RFC 9052 Section 4.2 in the deterministic encoding of RFC 8949 Section 4.2.1 |
| RFC 9334 and RFC 9711 Entity Attestation Token results | VTR takes its roles from RFC 9334 and is an attestation result whose appraisal policy is a TRP profile. A mode attestation names an Entity Attestation Token by digest and never reads it |
| Individual drafts for AI agent action receipts, 2026, and other published receipt formats | `docs/comparison/receipts.md` compares each format with the VTR field by field, with a section reference for every cell, and lists where the formats overlap and where each is ahead |
| RFC 3161 time stamp tokens and OpenID Federation 1.0 Section 8.7 | Trusted Time carries an RFC 3161 token over a receipt's signature, and Key Validity Window and Key Status use the registered JSON Web Key parameters `nbf`, `exp` and `revoked` that OpenID Federation defines |
| in-toto and Supply-chain Levels for Software Artifacts (SLSA) provenance | Those record how an artifact was built. A VTR records how a running system was judged |
| Delegation chains and permission passes in draft-nelson-agent-delegation-receipts-15, draft-izmaylov-agent-permission-receipts-02 and the Agent Receipts specification 0.7.0 | Delegated Trust defines its own admission statement and delegation grant. It narrows a scope of profile clauses, limits the depth of a chain and checks the key of each link, and it names the grant in a receipt claim. TRP Section 16.3 cites the sections of each text that the design draws on |
| Receipts and attestations in other formats as evidence | TRP Section 3.9 lets a profile name a SCITT signed statement, an in-toto Simple Verification Result, a Vaara receipt, an Acta receipt or an act log receipt of draft-gaip-act-receipt-00 as the source of evidence fields. Each is checked for its signature and its issuer before any field reaches the evaluation, and the evidence a VTR binds by `evidence_digest` lists the digest of each foreign object the evaluation used |

## Conformance

An issuer conforms when every receipt it produces passes the checks in Verification for a verifier that has the profile and evidence, and it claims `urn:trp:class:receipt-issuer` under TRP Section 16.1.4. A verifier conforms when it returns the expected result for every vector in `vtr/vectors`. The valid vectors include a receipt for each standing result, and they cover every kind and every mode. They also include version 0.5 receipts signed with `EdDSA`, and an invalid vector signs a version 0.6 receipt with `EdDSA`. Each invalid vector names the reason a verifier must report. `tests/vtr_check.py` runs the Python and Node.js reference verifiers over all vectors and confirms they agree. A verifier that implements Relying Party Checks also returns the expected reason for every vector in `vtr/vectors/relying-party`, whose `options` member names the relying party options a vector sets, and `tests/vtr_parity_check.py` runs both reference verifiers over those vectors. The time stamp tokens in them come from a test authority whose keys are in `vtr/vectors/keys/relying-party/tsa`. A verifier that implements COSE Serialization and the Issuer Log also returns the expected reason for every vector in `vtr/vectors/log` and `vtr/vectors/cose`, and `tests/vtr_log_check.py` runs both reference verifiers over them, compares each COSE receipt with its JWS form and checks that the command line tools agree. The SCITT receipts in the log vectors come from a test transparency service whose keys are in `vtr/vectors/keys/log`. A verifier that implements Delegated Trust also returns the recorded result object for every vector in `vtr/vectors/delegation`, which carry the profile, the key sets, the statements, the grants, the receipts and the recorded `output` of a receipt set. `vtr/tools/make_delegation_vectors.py` writes them with Ed25519, which signs deterministically, under the test keys in `vtr/vectors/keys/delegation`, and a rerun writes the same bytes. Those keys sign nothing but these vectors, and `tests/delegation_check.py` runs both reference verifiers over every vector. A verifier that implements Post-Quantum Signatures also returns the expected reason for every vector in `vtr/vectors/post-quantum`, which `tests/pq_check.py` runs through both reference verifiers. A verifier that implements Mode Attestation also returns the expected reason for every vector in `vtr/vectors/mode-attestation`, which `vtr/tools/make_mode_attestation_vectors.py` writes with Ed25519 under the test keys in `vtr/vectors/keys/mode-attestation`, apart from the ML-DSA vector, whose signing library is randomized, and `tests/mode_attestation_check.py` runs both reference verifiers over every vector. A verifier that implements Replay Store refuses the second presentation of a receipt, and `tests/nonce_store_check.py` checks both file stores, including two processes that race on one store file. A verifier that also returns the expected result object for every receipt set vector in `tests/multi_party/sets` meets the receipt part of `urn:trp:class:relying-party` (TRP Section 16.1.5), and `tests/multi_party_check.py` also requires a set to fail with the exact reason when one receipt carries a revoked signing key, a stale `iat` or no required inclusion proof.
