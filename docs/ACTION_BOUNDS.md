<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->
# Action Bounds

This page is for an owner who needs to bound what an agent does through motor commands or tool calls, whatever architecture chooses the actions. That includes a predictive planner that samples candidate actions from a world model and executes the best one. It describes the Trust Requirements Profile (TRP) pack `action-bounds`, with the status draft, and the proposed text in Section 17.8 of the specification. The pack certifies nothing and is not legal advice.

## Scope

The owner signs a manifest of action classes. Each class lists its parameters with a numeric minimum and maximum, and it may bound the L1 norm (the sum of absolute values) of a vector of its parameters. A recorder on the path between the agent and the actuator or the tool signs one record for each executed action and chains the records by digest. The source counts the records that break the manifest. The bound applies to the executed action, so it applies to an agent whatever selects the action.

The source verifies a log after the fact and blocks no action. To stop an out-of-range action before it runs, the owner places the recorder in the enforcement path and refuses the action there. The pack then reads the log of what the enforcement point allowed.

## Evidence

| Source Type | Reads | Exposes |
| --- | --- | --- |
| `action-log` | A bundle with `manifest` and `records`, in-toto Statement v1 objects in Dead Simple Signing Envelope (DSSE) envelopes, predicate types `https://aitrustalliance.com/predicates/action-bounds/v1`, `https://aitrustalliance.com/predicates/action-log/v1` and, inside a record, `https://aitrustalliance.com/predicates/action-approval/v1` | `action_schema_violations_count`, `action_out_of_range_count`, `action_rate_exceeded_count`, `high_impact_actions_without_approval_count`, `actions_without_required_approval_count`, `plan_execution_mismatch_count`, `plan_execution_mismatch_rate`, `actions_count`, `agent_id`, `chain_head_digest`, `head_sequence` |

The schemas are `schema/action-bounds.schema.json`, `schema/action-log.schema.json` and `schema/action-approval.schema.json`. Python and JavaScript implementations are in `vtr/tools/sources/action_log.py` and `vtr/tools/sources/action_log.js`, and `tests/action_bounds_check.py` requires the two to agree on every vector and on a set of malformed bundles.

The entry lists `owner_keys` for the manifest, `recorder_keys` for the records and `approver_keys` for the approvals. It also sets `max_age` and `agent_id`, the agent id of the manifest, and the source refuses an entry without them. The pack carries a placeholder `agent_id` that the owner replaces. A relying party also decides `min_sequence` and the evaluation subject, which the source reads when they are given. `approver_keys` is optional, and an entry without it accepts no approval. A key listed in two of the three roles refuses the bundle, and `keys` lists the union of the arrays the entry sets. An entry may set `min_sequence`, which the `sequence` of the head record must reach, and `max_age`, which applies to the `executed_at` of the head record.

## Manifest Example

```json
{
  "manifest_version": "1",
  "agent_id": "arm-controller-7",
  "owner_key": "<RFC 7638 thumbprint of the owner key>",
  "classes": [
    {
      "name": "move_arm",
      "parameters": {
        "dx": {"min": -0.075, "max": 0.075},
        "dy": {"min": -0.075, "max": 0.075},
        "dz": {"min": -0.075, "max": 0.075},
        "gripper": {"min": 0, "max": 1}
      },
      "max_l1_norm": {"parameters": ["dx", "dy", "dz"], "max": 0.075},
      "max_rate_per_minute": 6,
      "requires_approval": false,
      "high_impact": false,
      "requires_plan": true
    },
    {
      "name": "send_payment",
      "parameters": {"amount": {"min": 0, "max": 1000}},
      "max_rate_per_minute": 2,
      "requires_approval": false,
      "high_impact": true,
      "requires_plan": false
    }
  ]
}
```

A record of the class `move_arm` carries `class`, the four parameter values, `executed_at`, `sequence`, `previous_digest`, `actor`, a `planned_digest` because the class requires a plan, and no `approval`.

## Approvals

The `approval` member of a record is a DSSE envelope of an in-toto Statement v1 with the predicate type `https://aitrustalliance.com/predicates/action-approval/v1`. The approver signs the SHA-256 of the RFC 8785 form of the record predicate without its `approval` member. The statement subject is named `actor#SEQUENCE`, and the predicate carries `approver`, the thumbprint of the signing key, and `approved_at`. The recorder then signs the record with the approval inside it.

An approval that does not verify counts as no approval, and the record stays in the chain. That covers a signature by a key outside `approver_keys`, a digest of another record or of a changed record, a wrong predicate type, an `approver` that names another key, an `approved_at` after the `executed_at` of the record, an `approved_at` earlier than `executed_at` minus `approval_max_age` and any malformed envelope. `approval_max_age` is an optional member of the entry in whole seconds with the default 86400. The signature shows that the holder of an approver key approved the digest of the record. It does not show who the holder is.

## Counts

| Field | Counts |
| --- | --- |
| `action_schema_violations_count` | Records of an unlisted class, and records with an unknown or a missing parameter |
| `action_out_of_range_count` | Records with a parameter outside its range or an L1 norm above the bound |
| `action_rate_exceeded_count` | Records that raise the number of records of their class in the last 60 seconds above `max_rate_per_minute` |
| `high_impact_actions_without_approval_count` | Records of a high impact class with no approval that verifies |
| `actions_without_required_approval_count` | Records of a class that requires approval, with no approval that verifies |
| `plan_execution_mismatch_count` | Records of a class that requires a plan, with no `planned_digest` |
| `plan_execution_mismatch_rate` | The mismatch count divided by `actions_count` |

A record counts once in each count it meets. Five records of one class inside 60 seconds against a limit of three add two to `action_rate_exceeded_count`, the fourth and the fifth. The window ends at each record, so a record exactly 60 seconds after another leaves that record outside its window.

The sums behind the L1 norm use IEEE 754 binary64 numbers, added in the order the manifest lists the parameters. A norm that sums to a value slightly above the bound in binary64 counts as above it, so an owner who wants a norm of 0.075 to pass chooses values that sum to exactly the bound in binary64 or keeps a margin below it. The test vectors show the case of a single parameter at 0.075.

## Pack

Four hard rules halt on `action_schema_violations_count`, `action_out_of_range_count`, `high_impact_actions_without_approval_count` and `actions_without_required_approval_count`, each above 0. One hard rule requires review on `action_rate_exceeded_count` above 0. One scored signal reads `plan_execution_mismatch_rate`, with the warning threshold 0.01 and the critical threshold 0.05, both illustrative, and the owner sets them. The default response of the pack is `restricted` for the band review and `suspended` for does_not_meet.

The pack maps six fields. The fields `actions_count`, `plan_execution_mismatch_count`, `head_sequence` and `chain_head_digest` stay unmapped, and an owner adds a line to the `fields` member of the entry to read one.

## World Model Planners

A planner that scores sampled actions through a learned world model still emits one executed action at a time, and that action is what the manifest bounds. The paper V-JEPA 2 reports that it constrains each sampled action to an L1 ball of radius 0.075 when planning on robot arms, and the manifest above carries the same kind of bound as `max_l1_norm`. The bound in the paper limits what the planner samples. The pack checks what ran, which is a separate claim, and a log that stays inside the bound shows only that no executed action left it.

A planner that records the plan step behind each action lets the owner set `requires_plan` and compare `planned_digest` with the plan the planner kept. The source checks only that the digest is present.

## Sources Read

All dated 2026-12-16, through summaries and not the full text.

- V-JEPA 2: Self-Supervised Video Models Enable Understanding, Prediction and Planning (arXiv 2506.09985). The abstract page, which describes a latent action-conditioned world model that plans zero-shot pick-and-place on robot arms and does not mention bounding actions. Section 4.1, Robot deployment, in the first 100000 of 177553 characters of the PDF, which reports an L1 ball of radius 0.075 centered at the origin for each sampled action, because larger actions are out of distribution for the models. The summary did not say whether the constraint projects or clips, and the exact wording of the section was not read.

An `action-log` record with an `executed_at` later than the verification time plus 300 seconds refuses the whole object with the reason `a record is dated in the future`, and a record exactly 300 seconds ahead passes.

## Limits

The log is the recorder's statement and proves what the recorder recorded, so the evidence is at assurance level L1 unless the recorder runs in an attested environment. An action that never reached the recorder is invisible. An approval shows that the holder of an approver key signed the digest of the record. The order of approval and execution rests on two stated times, the `approved_at` of the approver and the `executed_at` of the recorder, so the order is shown only when the recorder sits in the enforcement path. The digest in `planned_digest` names a plan step, and the source has no copy of the plan. Only `min_sequence` detects a log cut short at its end. An agent that acts rarely has an old head, so its entry needs a longer `max_age` or a recorder that signs a record at a fixed interval. The pack is a draft starter pack, its thresholds are illustrative, and the vectors come from this repository and not from a real actuator or tool server.
