<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Halt And Revocation

This guide shows how an owner profile declares a halt feed and how a relying party enforces it. The normative text is Section 17.5 of the specification. The pack is `packs/halt-and-revocation.trp.json` and has the status draft.

## Declare

Add `halt` to the owner profile and list the feed issuer in `required_standing.accepted_sources`.

```json
"halt": {
  "feed": {"issuer": "https://halt.example"},
  "liveness": {"max_age": 900},
  "authorities": [{"authority": "authority-a", "issuer": "https://a.example", "keys": ["THUMBPRINT"]}],
  "quorum": 2
}
```

Authorities and quorum belong to each owner profile. No single globally privileged kill switch is assumed. An authority's identity is its key thumbprint, so a thumbprint listed twice refuses the declaration and one key counts once toward the quorum.

## Sign

`vtr/tools/halt.py` provides `sign_feed`, `sign_approval`, `sign_liveness` and `sign_quiescence`. `vtr/tools/make_halt_vectors.py` shows each with test keys.

## Enforce

Write the halt options to a file and pass it to either verifier.

```
trp verify receipt.jws --jwks jwks.json --profile owner.trp.json --halt halt.json --now 1793703600
trp verify-set owner.trp.json receipt.jws --keys issuers.json --subject SUBJECT --halt halt.json
```

`halt.json` has `feed` (compact JWS), `liveness` (a compact JWS, or an array of them under a quorum), `quiescence` (array), `keys` (each halt issuer mapped to its key set), `key_status` and `expected_descendants`. `--halt` needs `--profile`, and each command stops with an error and exit code 2 when it is missing. `vtr_verify.js` takes the same `--halt` option. A quiescence certificate verifies only against the expected descendants the relying party supplies for its root. The relying party declares them in the member `expected_descendants` of the `halt` declaration of the profile, which maps each root authorization id to a list of instance ids, or adds them with `--expected-descendants FILE`, which every verifier command takes beside `--profile`. When it uses both, the certificate has to cover the instances of both. Without a list for the root the certificate does not verify. The `halt-state` evidence source reads only the declaration of the profile, and it ignores an `expected_descendants` member inside the object, which the provider writes. The verifiers treat every notice of scope `root_authorization` as in scope for every receipt, because they do not resolve a receipt's delegation chain to its first grant.

A liveness token carries `feed_digest`, the digest of the claims of the feed it vouches for, and the same `sequence`. Without a quorum the feed issuer signs one token. With a quorum of k, k distinct listed authorities each sign a token and the feed issuer token does not count. A token for another feed, an older sequence, or too few authorities refuses every receipt.

A receipt issued at or after an effective notice in scope is refused with `halted`. After the threshold of a notice has passed, a receipt whose `iat` is earlier is also refused with `halted`, because the `iat` is the issuer's own claim. It passes when a trusted time shows the receipt existed before the threshold. Pass `--tsa-cert` with the certificate of a time-stamping authority and carry an RFC 3161 token beside the receipt, or carry a log inclusion proof whose tree head has an RFC 3161 anchor. A tree head without an anchor gives no time.

## Evidence Source

An `evidence_sources` entry of type `halt-state` maps the five fields of the pack. `trp import-evidence` runs it.

## Commitment Receipts

`docs/COMMITMENT_RECEIPTS.md` shows how a developer's published thresholds become bands.

## Limits

A feed shows that a notice was issued and a liveness token shows that a signer saw the feed. Neither shows that a system stopped. A quiescence certificate is the signer's statement. Evidence is L1, and this version has no verifier that raises the level for a halt object. Test vectors are in `vtr/vectors/halt` and use test keys that sign nothing real.
