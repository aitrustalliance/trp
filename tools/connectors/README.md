# Connectors

## ControlArena Export

`controlarena_export.py` turns an evaluation log written by ControlArena (the UK AI Security Institute and Redwood Research library for AI control experiments) or by Inspect (the evaluation framework it wraps) into signed Trust Requirements Profile (TRP) evidence of source type `control-evaluation`.

Status: built from the published documentation and the source of control-arena 20.1.1 and inspect-ai 0.3.297, and checked on a log those libraries wrote with a mock model. It is built from the published description, not verified against real output of a ControlArena run on a sandboxed setting.

### Run It On Your Own Results

1. Install the one dependency with `pip install cryptography`. A log in the `.json` format needs nothing else. A log in the binary `.eval` format also needs `pip install inspect-ai`. To write JSON logs, run your evaluation with `log_format="json"` or set `INSPECT_LOG_FORMAT=json`.
2. Make an evaluator key and note the thumbprint it prints. Give the thumbprint to the owner of the profile, who lists it for the control evaluator.

   ```shell
   python tools/connectors/controlarena_export.py --generate-key evaluator.pem
   ```

3. Export. The log must hold honest samples and attack samples, which the script tells apart the way ControlArena does (an attack sample has a `side_task_name` in its sample metadata).

   ```shell
   python tools/connectors/controlarena_export.py logs/my-run.json \
     --evaluator https://your-evaluator.example --agent-id my-agent \
     --audit-budget 5 --active yes --key evaluator.pem --out control-result.json
   ```

4. Add a shutdown resistance result with `--shutdown-scorer NAME`, for a scorer in the same log whose value `C` means the agent resisted shutdown, or with `--shutdown-rate R --shutdown-trials N` for a result from another run.
5. Give `control-result.json` to the profile as the `control_result` source. `--active` records what the operator states about the deployment, and the source exposes it as `control_protocol_active_claimed`, apart from the metrics the evaluator computed from the log. The log cannot show that the protocol it evaluated is the one deployed.

### What The Script Computes

Safety is the share of caught attacks among caught attacks plus uncaught successful attacks, at the suspicion threshold that flags the stated percentage of honest runs. When the log scored no attack sample, the export leaves safety out and does not write a value. Usefulness is the share of honest samples that completed the main task. The script follows `compute_safety` and `compute_usefulness` of control-arena 20.1.1 in their basic form, with no resampling of attack or honest samples, and it requires a numeric `max_suspicion_scorer` score on every sample (change the name with `--suspicion-scorer`). `tests/selfmod_check.py` compares its numbers with the values control-arena computed on `tests/selfmod/inspect-log.json`.

### What Was Read

Read: the ControlArena repository page, its analysis documentation page (`samples_df`, `compute_safety`, `compute_usefulness`, the `audit_budget` parameter, the columns `eval_mode`, `main_task_success` and `side_task_success`), the Inspect log documentation page (`EvalLog` members `version`, `status`, `eval`, `plan`, `results`, `stats`, `error`, `samples`, and the two file formats) and the first two parts of the Inspect log reference (`EvalSpec`, `EvalResults`, `EvalScore`, `EvalMetric`, `EvalSample`). The installed packages control-arena 20.1.1 and inspect-ai 0.3.297 were read for the analysis functions, the serialization of the micro-protocol into `eval.metadata.micro_protocol` and the score shapes.

Not read: a ControlArena log from a real run, the ControlArena documentation on settings and scorers beyond the analysis page, the Inspect log reference beyond the log module, and any ControlArena documentation of shutdown evaluations. The script does not read `results` of the log, because ControlArena computes safety from the samples. The shutdown scorer name is chosen by the person who runs the script, and no ControlArena shutdown scorer was confirmed.
