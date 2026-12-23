<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Pack Reviews

This folder contains signed reviews of the packs in the parent folder. A review is a compact JSON Web Signature (JWS) in a file named `NAME/REVIEWER-DATE.jws`, where `NAME` is the pack name. Each file contains one review and nothing else.

No review exists yet, so every pack is a draft. The file `reviewers.json` is a JSON object that maps each reviewer identifier to that reviewer's public key set, and it stays `{}` until a reviewer adds a key through a pull request.

`docs/PACK_LIBRARY.md` describes what a review states, how a reviewer signs one with `trp pack review-sign` and how anyone checks it with `trp pack review-verify NAME`. A review applies to the exact content it names by digest, so editing a pack invalidates every earlier review of it.
