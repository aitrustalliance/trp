<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# Universal Design Pattern

## Purpose

This pattern connects a Trust Requirements Profile (TRP) to a platform you own or to a third-party platform that has no TRP integration yet. The adopter gets a portable receipt for each governed decision, a signed Verifiable Trust Receipt (VTR) that a buyer, an auditor, an insurer or any other relying party verifies with the issuer's public key and the reference verifiers, with no access to the adopter's platform. The adopter needs no partner and no change by the platform vendor beyond what the platform already exposes.

## Integration Points

TRP attaches at four places. A platform can use one or several, and each place maps to code in this repository.

| Place | Use It When | Repository Component |
|---|---|---|
| Inline gate | You can run code before an action and stop it | `adapters/gate/trp_gate.py`, `adapters/frameworks/` |
| Check after | The platform returns a response or result you can inspect before the next step | `Gate.check_result` in `adapters/gate/trp_gate.py` |
| Evidence emitter | The platform only writes logs or metrics and you cannot stop its actions | `adapters/otel/trp_otel.py`, `vtr/tools/vtr_emit.py` |
| Policy input | A policy engine or gateway already decides and can call out for a standing | `tools/evaluate.py`, `vtr/tools/vtr.py` |

### Inline Gate

The gate evaluates evidence before the action and applies the result. A hard rule with the action `halt` stops the action, and a standing that fails the profile refuses it.

```text
caller --> [ TRP gate ] --allow--> platform action
                |  halt or refuse
                v
          receipt (outcome stop)
```

`Gate.check_call` in `adapters/gate/trp_gate.py` is the reference implementation. The framework adapters in `adapters/frameworks/` call it from LangChain, OpenAI Agents SDK, Google ADK, CrewAI, AG2 and Temporal hooks through `make_gate` in `adapters/frameworks/_common.py`. The Model Context Protocol checkpoint in `adapters/mcp/` and the Agent2Agent adapter in `adapters/a2a/` call it from those protocols.

### Check After

The check runs on the response or result and decides whether the next step may see it.

```text
platform action --> result --> [ TRP check ] --pass--> next step
                                    |  withhold
                                    v
                              receipt (outcome escalate)
```

`Gate.check_result` takes the decision returned by `check_call` and the result texts, and its `withheld` property tells the caller to replace the result with the reason.

### Evidence Emitter

The platform cannot be stopped, so a small reader turns its logs or metrics into evidence and TRP judges them afterwards. Receipts then carry the mode `observed` or `shadow`.

```text
platform --> logs, metrics --> [ reader ] --> evidence.json
                                                 |
                       tools/evaluate.py <-- profile.json
                                                 v
                                   vtr/tools/vtr_emit.py --> receipt
```

`adapters/otel/trp_otel.py` exports evaluations and receipts as OpenTelemetry Protocol (OTLP) JSON with the commands `receipts`, `evaluation` and `check`, so a platform that already ingests OpenTelemetry shows the standing next to its own traces. The evidence adapters listed in `INTEGRATIONS.md` are working readers for other systems.

### Policy Input

An existing policy engine or gateway keeps its decision and asks TRP for one input. The caller evaluates evidence, then sends the standing and response to the engine.

```text
request --> policy engine --asks--> TRP evaluation --> standing, response
                |                                           |
          allow or deny <-----------------------------------+
                                  receipt stored beside the decision
```

`evaluate` and `profile_from_dict` in `tools/evaluate.py` produce the `standing`, `response`, `signal_results` and `hard_rules_triggered` members. `claims_for` and `sign` in `vtr/tools/vtr.py` produce the receipt. Several files in this directory, among them `open-policy-agent.md` and `cedar.md`, apply this place to one engine.

## Evidence Contract

Evidence is a flat JSON object. Each key is a signal name or a hard rule `field` from the profile, and each value has the type the profile expects, a finite JSON number for a scored signal and a scalar for a hard rule field.

| Topic | Rule |
|---|---|
| Names | Use lowercase words joined by underscores and repeat the profile's signal name exactly, because the evaluator matches names as written |
| Units | Put the unit in the profile's `unit` member and convert before the value enters the evidence, so a signal named `human_distance_m` always carries meters |
| Types | A scored signal value must be a finite JSON number. A string such as `"0.5"` or a boolean is a type mismatch, and the evaluator treats the signal as missing |
| Missing Values | Omit a value you could not measure. The signal's `on_missing` then decides, with `ignore` dropping the signal, `critical` treating the absence as critical and `incomplete` (the default) marking the assessment incomplete |
| Hard Rule Fields | An absent field makes the rule inconclusive and the assessment incomplete. A missing input never counts as a passed rule |
| Secrets And Personal Data | Evidence carries measurements and flags only. Never copy tokens, keys, prompts, customer text or identifiers into it. Compute the flag in the reader, for example `contains_pii_detected` as a boolean, and drop the source text |
| Low Entropy Values | A receipt carries the digest of the evidence. A value with few possible states can be guessed from its digest, so keep it out of evidence or add a random member before hashing, as `vtr/spec.md` advises |
| Source | Name where each value came from in the integration's own documentation and in the receipt's `sub` and `tool.target`. Evidence has no source member, so keep the mapping from platform field to evidence field in a table, as every file in this directory does |

## Receipts

Issue a receipt for every decision that someone may need to prove later, which includes each halt, each refusal and each allowed action. A receipt for a refusal is as useful to an auditor as one for an allowed action.

`vtr/spec.md` defines four values of `mode`.

| Mode | Use It For |
|---|---|
| `enforced` | The decision controlled the action, as with an inline gate |
| `test` | A run against test data or a staging system |
| `shadow` | The check ran beside the real decision and changed nothing |
| `observed` | The evidence came from logs after the action happened |

A verifier reads any mode other than `enforced` as a record of a decision that did not control the action, so label the mode truthfully. A shadow deployment that later turns on enforcement starts issuing `enforced` receipts at that point.

For agent actions, set `tool`, `outcome` (`allow`, `stop` or `escalate`), `input_digest`, `trp_clauses` and `prev` as `ReceiptIssuer.issue` in `adapters/gate/trp_gate.py` does. `prev` is the digest of the previous claims for the same `sub`, from `vtr.digest(claims)`. The receipts then form a chain, and a relying party detects a removed or reordered receipt.

A third party verifies a receipt with the issuer's public key set and, when it has them, the profile and the evidence.

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:platform:unit-1 --mode observed > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
node vtr/tools/vtr_verify.js receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

Both verifiers print `valid` or the first reason a receipt fails. With the profile and the evidence they run the evaluation again and compare `result_digest`, `standing`, `results` and `coverage`. The key in this example is for testing. A production issuer publishes its key set at `/.well-known/jwks.json` as `vtr/spec.md` describes.

## Minimal Integration

`docs/patterns/universal/minimal_integration.py` wraps any callable with the inline gate. The class `Governed` evaluates the evidence with `vtr.trp.evaluate` and raises `Halted` when a rule with the action `halt` triggered. It runs the action only when `vtr.determination` reports `meets`, and it signs a receipt with `vtr.claims_for` and `vtr.sign` after every decision. The receipts chain through `prev`.

```python
import minimal_integration as mi

gov = mi.Governed(profile, vtr.Key.generate("ES256"), iss="urn:example:issuer", sub="urn:example:cell:01")
receipt, output = gov.run(move_arm, evidence, 0.2)   # raises mi.Halted on a halt rule
```

Run it on a profile and an evidence file.

```bash
python3 tools/evaluate.py examples/manufacturing-safety/trp.json --generate-sample > safe.json
python3 docs/patterns/universal/minimal_integration.py examples/manufacturing-safety/trp.json safe.json
python3 tests/universal_pattern_check.py
```

The check runs the example on a safe sample and on a sample with `estop_active` set to true. It confirms that the first allows and runs the action, that the second halts without running it, that each receipt verifies with the Python verifier and with the Node.js verifier when Node.js is installed, and that changed evidence fails verification.

## Conformance Checklist

`INTEGRATIONS.md` labels an integration Built when it converts the documented formats and passes its checks on samples copied from the documentation, and Proven when it passes on records captured from a running system. An integration passes these steps for each label.

| Step | Built | Proven |
|---|---|---|
| The profile validates against `schema/trp.schema.json` | Required | Required |
| Fixtures are samples copied byte for byte from the platform's documentation, with the page and date recorded | Required | Replaced by captures from a running system, with the version recorded |
| A check under `tests/` converts each fixture to evidence and compares the evaluation with a golden file | Required | Required |
| The check runs in `.github/workflows/ci.yml` on every push | Required | Required |
| A safe fixture is allowed and a fixture that breaks a hard rule halts | Required | Required |
| Each receipt verifies with `vtr/tools/vtr_verify.py` and `vtr/tools/vtr_verify.js` with the profile and the evidence | Required | Required |
| Secrets and personal data stay out of evidence and fixtures | Required | Required |
| `python3 tests/release_hygiene_check.py` reports 0 problems | Required | Required |
| The README of the adapter lists what the platform's documentation leaves undefined | Required | Required |

## Contributing

A new pattern is one Markdown file in `docs/patterns/`, named for the target in lowercase with hyphens, with the six sections that `docs/patterns/README.md` lists, which are Purpose, Placement, Evidence Mapping, Worked Example, Target Side and Status. The file starts with the license comment used here. The Status section carries the line `Status: Pattern`, followed by what moving it to Built takes.

A pattern states only what the target's documentation confirms. Where you could not read the documentation, write the item at the boundary and say it is not verified. The Worked Example uses a profile and an evidence sample that validate and evaluate with the commands in this file.

An integration that has code goes under `adapters/<name>/` with a README, a profile in `profiles/`, fixtures in `fixtures/` and a check in `tests/<name>_check.py`. Add a row to the matching table in `INTEGRATIONS.md` with the label Built or Proven, and update the pattern file's Status line to match. Follow `CONTRIBUTING.md` for the pull request process.

Status: Pattern

Moving this pattern to Built takes a second adapter, written from this pattern by someone other than its author, that passes the Conformance Checklist.
