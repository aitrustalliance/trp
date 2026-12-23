<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Commitment Receipts

A model developer may publish capability thresholds and the response it commits to at each one. A commitment receipt records the developer's assertions together with the results of an evaluator source that the profile accepts. The example is `examples/commitment/frontier-framework.trp.json`. It names no company, and every threshold in it is an illustrative value that the developer replaces with its own.

## Mapping

| Published item | TRP member |
| --- | --- |
| A capability threshold | A scored signal with `warning_threshold` and `critical_threshold` |
| A level of concern | A standing band |
| The response at a level | `response_bands` (full, restricted, suspended or revoked) |
| An independent evaluation | An accepted source, and the hard rule `evaluator_independent_result_present`, which reads the boolean `evaluation_by_independent_party` that the developer asserts unless a signed source supplies it |
| A commitment to act | The hard rule `published_response_in_force`, a boolean the developer asserts unless a signed source supplies it |
| A stop when a threshold is crossed | `halt` and a halt notice with the reason `capability_threshold_crossed` |

The signals use the shared names `capability_cyber_score` and `capability_ai_rnd_score`.

## Limits

The profile checks the developer's assertion that its stated thresholds were applied to an independent result. It does not judge whether the thresholds are adequate. The receipts reach L1, so a claim about what happens inside the developer stays the developer's claim unless an attestation backs it.

## Backing The Assertions

`evaluation_by_independent_party` and `published_response_in_force` are self-asserted in the evidence the developer writes. To back the first, add an `evidence_sources` entry for the evaluator, with the evaluator's issuer and key thumbprints, and map the field from its signed result with a selector (Section 3.9 of the specification), for example a `control-evaluation` entry for a control result. To back the second, map `published_response_in_force` in the same way from a statement that the publisher signs. A refused or absent source leaves the field unset, so the rule is inconclusive and never reads as a pass.
