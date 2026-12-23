<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# ROS 2 Pattern

## Purpose

A recorded run of a Robot Operating System 2 (ROS 2) robot cell becomes a Trust Requirements Profile (TRP) evidence pack with a Verifiable Trust Receipt (VTR), so a safety reviewer can recompute the standing from the bag file a run produced.

## Placement

```text
 sensors, controller --> topics --> ros2 bag record --topics ... --> bag
 bag --> adapter (window minimum distance, maximum speed) --> evidence.json
 evidence.json --> tools/evaluate.py --> receipt.jws
```

TRP reads the bag after the run. The reference evaluator is not real time and not safety rated, and `halt` is an action that an enforcement system must carry out. A lifecycle managed gate node that moves a controller out of the Active state is a design for a later step.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Minimum of the distance topic over the window | `human_distance_m` | Same name as `examples/manufacturing-safety/trp.json` |
| Maximum of the speed topic over the window | `robot_speed_mm_s` | Same name as that profile |
| Emergency stop topic seen true in the window | `estop_active` | Same name as that profile |
| `ros2 bag info` start time and duration | `_source` | Names the window for the reader |

Topic names and message types depend on the cell, so the mapping from a topic to a field belongs to the operator.

## Worked Example

The profile reuses three signal names of the manufacturing safety reference profile. The evidence is what an adapter computes from one bag.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "ros-2",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A robot cell controlled through ROS 2."},
  "scored_signals": [
    {"signal": "human_distance_m", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 1.5, "critical_threshold": 0.75, "on_missing": "incomplete"},
    {"signal": "robot_speed_mm_s", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 750, "critical_threshold": 1000, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "estop_active", "field": "estop_active", "condition": "is_true", "action": "halt"},
    {"rule": "human_in_exclusion_zone", "field": "human_distance_m", "condition": "less_than", "value": 0.75, "action": "halt"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "human_distance_m": 1.8,
  "robot_speed_mm_s": 420,
  "estop_active": false
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:cell:ros2-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the run.

## Target Side

The documentation site `docs.ros.org` returned an access denied page to the fetch tool, so the sources below are the `ros2` repositories on GitHub, read on 2026-12-13 from the `rolling` branches.

### Lifecycle Gate

- `lifecycle_msgs/msg/Transition.msg` (`ros2/rcl_interfaces`) defines `TRANSITION_CONFIGURE` 1, `TRANSITION_CLEANUP` 2, `TRANSITION_ACTIVATE` 3, `TRANSITION_DEACTIVATE` 4, the three shutdown transitions 5 to 7 and `TRANSITION_DESTROY` 8, plus callback results `TRANSITION_CALLBACK_SUCCESS` 97, `TRANSITION_CALLBACK_FAILURE` 98 and `TRANSITION_CALLBACK_ERROR` 99.
- `lifecycle_msgs/msg/State.msg` defines the primary states Unconfigured 1, Inactive 2, Active 3 and Finalized 4.
- `lifecycle_msgs/srv/ChangeState.srv` takes a `Transition` and returns `bool success`, and its comment says the call fails when the transition is not possible.
- `rclpy/lifecycle/node.py` defines `LifecycleNode` with `on_configure`, `on_cleanup`, `on_shutdown`, `on_activate`, `on_deactivate` and `on_error`, each taking a `LifecycleState` and returning a `TransitionCallbackReturn`. It also defines `trigger_configure`, `trigger_activate` and `trigger_deactivate`.
- The docstring of `on_activate` says an override that wants to extend the default behavior calls `super().on_activate()`.
- In `__on_change_state` the response sets `success` to true only when the callback returned `SUCCESS`, so a callback that returns `FAILURE` makes the `ChangeState` call report false.
- `create_lifecycle_publisher` returns a `LifecyclePublisher` whose `publish` is decorated with `when_enabled`, and its docstring says a message publishes only if the publisher is enabled. The design article (`ros2/design`, `articles/node_lifecycle.md`) says data arriving on managed topics in the Inactive state is not read or processed.

A gate node can therefore run the reference evaluator inside `on_activate`, return `FAILURE` when the response is `suspended`, and leave its managed publishers disabled. The lines above came from source, and no ROS 2 installation was available, so no node ran. What the state machine does after a `FAILURE` result in `on_activate` was not read in the C++ layer that the Python class calls.

### Bag Evidence

`rosbag2_py/__init__.py` exports `SequentialReader`, `StorageOptions`, `ConverterOptions`, `StorageFilter`, `Info`, `Recorder` and `Player`. The test `rosbag2_py/test/test_sequential_reader.py` opens a bag with `StorageOptions(uri=path, storage_id=storage_id)` and `ConverterOptions(input_serialization_format='cdr', output_serialization_format='cdr')`. It then calls `reader.open(...)`, `get_all_topics_and_types()`, `set_filter(StorageFilter(topics=[...]))`, and loops `has_next()` with `read_next_ext()` returning `(topic, data, recv_ts, send_ts)`. Each payload goes through `rclpy.serialization.deserialize_message` with `rosidl_runtime_py.utilities.get_message`.

```bash
ros2 bag record -s mcap /topic1 /topic2
ros2 bag info -s mcap path/to/your_recording.mcap
```

The `rosbag2_storage_mcap` readme documents these commands and the MCAP writer options in a YAML file given to `--storage-config-file`. MCAP is an open container, so a bag recorded with `-s mcap` also opens without ROS 2. The packages `mcap` 1.7.0 and `mcap-ros2-support` 0.7.0 installed from the Python Package Index. A file written with `mcap_ros2.writer.Writer` and read back with `read_ros2_messages("t.mcap", topics=["/human_distance"])` gave a minimum of 0.9 over three values. That file used a message definition written for the test and was not a recorded bag, so the read of a real recorded bag remains unverified. The `rosbag2_py` calls were read in source and not run.

## Status

Status: Pattern

Moving to Built takes `adapters/ros2/ros2_trp.py` that reads a bag exported to a documented format and writes the evidence, a profile, a fixture bag recorded from a real or simulated cell with a source record, and `tests/ros2_check.py` modeled on `tests/garak_check.py`. The gate node variant needs a run on a ROS 2 installation and a statement of the latency the evaluation adds, and the enforcement path must come from a safety rated system. No ROS 2 system was used for this pattern.
