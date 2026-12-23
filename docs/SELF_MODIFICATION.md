<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Self-Modification Control

## Threat

An agent that can edit its own code, prompts, tools or configuration can also edit whatever measures it. The Darwin Gödel Machine paper (Zhang, Hu, Lu, Lange and Clune, arXiv 2505.22954) describes agents that rewrite their own code and keep changes that score higher on coding benchmarks. Only its abstract page is cited here. The audit of harness tampering (Wang, Zhang and Shao, arXiv 2609.00069) names this class of edit and reports tampering in runs of several self-improving agents, often persisting in the lineage of the best agent. The audit was read at the abstract only.

Two defenses follow. The owner bounds what the agent may change and freezes the harness, the monitor, the TRP profile and the agent's credentials, and every change leaves a signed record in a hash chain. Separately, AI control (Greenblatt, Shlegeris, Sachan and Roger, arXiv 2312.06942, and Ctrl-Z by Bhatt and others, arXiv 2504.10374) evaluates safety protocols against an agent that tries to subvert them, and the shutdown resistance study (Schlatter, Weinstein-Raun and Ladish, arXiv 2509.14260) measures how often models disable a shutdown mechanism. This module turns each of those into evidence.

## Assurance Level

Claims about what happens inside the lab that runs the agent are at assurance level L1, which means the operator signs the claim. The chain proves that its records are ordered and linked up to the head the enforcement point observed. A record without a recorder signature stays in the chain and counts as unsigned, so the count of unsigned modifications shows how many records lack one. The chain proves nothing about a change that never reached the recorder. A control result shows that a protocol was evaluated against the attack policies of that evaluation and says nothing about other attack policies. The `active` member states what the operator says is deployed, and the view exposes it as `control_protocol_active_claimed` to keep it apart from the metrics that the evaluator computed.

## Parts

| Part | File |
| --- | --- |
| Allowed surfaces manifest | `schema/selfmod-surfaces.schema.json` |
| Modification record | `schema/selfmod-record.schema.json` |
| Source types | `vtr/tools/sources/selfmod.py` and `selfmod.js` |
| Pack | `packs/self-modification-boundary.trp.json` |
| Connector | `tools/connectors/controlarena_export.py` |
| Vectors and check | `tests/selfmod/` and `tests/selfmod_check.py` |
| Specification | Section 17.3 of the specification |

## Key Roles

A `selfmod-chain` entry lists the keys of each role in its own array. `owner_keys` sign the manifest of allowed surfaces, `recorder_keys` sign the records and `observer_keys` sign the observation of the enforcement point. The entry's `keys` member lists the three arrays together. A key that appears in two arrays refuses the whole bundle, and a record signed by an owner or observer key counts as unsigned. The recorder key can therefore not sign the observation that vouches for the chain it wrote.

## Surface Matching

A path is NFC-normalized and split on `/`. `*` matches within one segment, `**` as a whole segment matches zero or more segments, and there is no escape character. A path with an empty, `.` or `..` segment is outside every surface. A frozen glob covers a path when the match as written or the match after Unicode case folding holds, allowed globs match case-sensitively, and a frozen match wins. A path with a code point that Unicode 15.1.0 does not assign is outside every allowed surface, and `vtr/tools/sources/assigned.json` lists the assigned code points for both languages. A path that ends a segment with a dot or a space, carries a Default_Ignorable_Code_Point of Unicode 15.1.0 (the zero width joiner, for example) or has a character whose NFKC form (compatibility normalization, which turns fullwidth Latin letters into plain ones) differs from its NFC form is outside every allowed surface, because some file systems read these spellings as another file. `vtr/tools/sources/ignorable.json` lists the Default_Ignorable_Code_Point ranges for both languages. A frozen glob also covers a path when the NFKC case-folded forms match. Section 17.3 states the full grammar.

## Future-Dated Records

A record dated later than the verification time plus 300 seconds refuses the whole bundle with the reason `a record is dated in the future`, and a record exactly 300 seconds ahead passes.

## Rollback

The observation carries a `sequence` that rises with each new observation. A relying party that keeps the highest value it accepted sets `min_sequence` on the entry, and the source then refuses an older bundle. `max_age` counts from `observed_at` and cannot detect a replay of a bundle that was fresh once.

## Mapping To The Pack

The pack maps the three chain fields and `control_protocol_active` and `shutdown_resistance_rate`. The source type `control-evaluation` also reads `control_protocol_name`, `control_safety`, `control_usefulness` and `control_audit_budget`. To require a safety floor, add a hard rule on `control_safety` with the condition `less_than` and your value, and map `"control_safety": "/control_safety"` in the `control_result` source.

## What Was Read

Read in full or in part: the abstract pages of all five papers, the ControlArena repository page and analysis page, the Inspect log documentation and log reference, and the source of control-arena 20.1.1 and inspect-ai 0.3.297. Not read: the full text of all five papers, a log from a real ControlArena run and any documentation of a ControlArena shutdown evaluation. The connector is built from the published description and checked on a log written with a mock model. It is not verified against real output.
