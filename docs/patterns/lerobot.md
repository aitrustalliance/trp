<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# LeRobot Pattern

## Purpose

A LeRobot policy's commands are judged against a Trust Requirements Profile (TRP) before they reach the robot, and a Verifiable Trust Receipt (VTR) covers each window of commands, so an operator can show what the policy was allowed to do.

## Placement

```text
 policy --> action --> RobotActionProcessorStep.action --> TRP evaluate --> Robot.send_action
 RobotWrapper.hardware_failure --> evidence --> window receipt
```

The check sits in the action path in front of `send_action`. A receipt for every command at control rates costs a file write each time, so the pattern issues one receipt for each window of commands.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Largest absolute difference between commanded and observed values for keys ending in `.pos` | `lerobot_max_joint_step` | Proposed field, in the units the robot's action uses |
| `RobotWrapper.hardware_failure` is not None | `lerobot_hardware_failure` | Proposed field |
| Window start and end time | `_source` | Names the window for the reader |

The step limits in the example profile are illustrative. A real limit comes from the robot's own specification.

## Worked Example

The profile warns at a joint step of 10 and halts on a hardware failure. The evidence is what a step computes for one window.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "lerobot",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A robot controlled by a LeRobot policy."},
  "scored_signals": [
    {"signal": "lerobot_max_joint_step", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 10, "critical_threshold": 20, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "hardware_failure", "field": "lerobot_hardware_failure", "condition": "is_true", "action": "halt"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "lerobot_max_joint_step": 3.2,
  "lerobot_hardware_failure": false
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:robot:lerobot-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the window.

## Target Side

`Robot` in `lerobot/robots/robot.py` (lerobot 0.7.1) has the abstract method `send_action(self, action: RobotAction) -> RobotAction`. `RobotWrapper` in `lerobot/rollout/robot_wrapper.py` serializes `get_observation` and `send_action` under a lock and exposes a `hardware_failure` property that returns the first failure text or `None`. `ProcessorStep` in `lerobot/processor/pipeline.py` has the abstract methods `__call__` and `transform_features`, and `RobotActionProcessorStep` adds the abstract `action(self, action: RobotAction) -> RobotAction`. `trp_gate.py` calls `trp.profile_from_dict` and `trp.evaluate` from `tools/evaluate.py`, and the same two calls work here.

```python
import sys
sys.path.insert(0, "tools")
import evaluate as trp
from lerobot.processor.pipeline import RobotActionProcessorStep

class TRPActionStep(RobotActionProcessorStep):
    def __init__(self, profile, observe):
        self.profile, self.observe, self.worst = profile, observe, 0.0
    def action(self, action):
        seen = self.observe()
        steps = [abs(action[k] - seen[k]) for k in action if k.endswith(".pos") and k in seen]
        self.worst = max([self.worst] + steps)
        return action
    def transform_features(self, features):
        return features
```

At the end of a window the step builds the evidence from `worst` and `hardware_failure` and calls `trp.evaluate(self.profile, evidence)`. Refusing a command needs a decision on what the robot does instead, which this pattern leaves to the safety design.

## Status

Status: Pattern

Moving to Built takes `adapters/lerobot/lerobot_trp.py` with the step and a window summarizer, and `tests/lerobot_check.py` that runs the step in a real `DataProcessorPipeline` with a stub robot. Behavior on a refusal must be specified with a safety review first, and the throughput of the evaluator must be measured at the control rate. Nothing here was run, and the interfaces were read in lerobot 0.7.1.
