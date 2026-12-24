<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Receipt Granularity

An agent can take thousands of actions a day, and a Verifiable Trust Receipt (VTR) with its own signature for each one costs a signature operation per action at the issuer and a verification per action at the relying party. This guide explains how to size receipts so the signing and checking cost stays small while every action stays accountable.

## Records

- **The decision log** The TRP gate in `adapters/gate` writes one line of canonical JSON per decision to its decision log. Each line carries the SHA-256 of the line before it, so an edit, a deletion or a reordering breaks the chain, and `verify_log` checks a log. The log records every action, with no signature per line.
- **Receipts per action** The gate also issues a receipt for each tool call and each tool result it judges, chained to the previous receipt for the same subject with `prev`, as the Agent Actions section of `vtr/spec.md` describes.
- **Batched receipts** An issuer can sign many receipts with one signature over the root of a Merkle tree of their digests, a tree of hashes in which one root proves every entry. Each batched receipt carries an inclusion proof, as the Batches section of `vtr/spec.md` describes.
- **The issuer log** An issuer can append receipts to an append-only log and publish signed tree heads, so an auditor can check that no receipt was removed or rewritten later, as the Issuer Log section of `vtr/spec.md` describes.

## Choosing A Size

| Volume | Recommended Record | Why |
| --- | --- | --- |
| A few actions a day, or each action has legal weight | One signed receipt per action | Each action can be shown to a third party on its own |
| Steady agent traffic | Batched receipts, one signature per batch, one leaf per action | One signature covers the batch, and each action still has its own provable receipt |
| One task or conversation | One receipt for the session, with the decision log as the record of each action | The relying party checks one receipt, and the hash-chained log backs every step |
| A period an auditor samples | Receipts appended to the issuer log | Signed tree heads show the auditor the full set for the period |

A relying party that needs to prove one action out of a batch asks for that leaf and its inclusion proof, and checks them against the signed batch root. It never needs the other leaves.

## Cost

Signature checks are fast in native code, and most of the cost in the reference tools comes from parsing JSON and computing canonical forms. The conformance suite will publish a benchmark so the cost per receipt is a measured figure for each implementation. Batching reduces the number of signature checks, and each leaf check is a short chain of hashes.

## What Not To Do

- Do not drop the decision log because receipts are batched. The log is the record a relying party uses to run a decision again.
- Do not batch across subjects whose owners need separate proof. A batch reveals the tree size and the inclusion path of each leaf to whoever receives a leaf.
