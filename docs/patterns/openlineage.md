<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->

# OpenLineage Pattern

## Purpose

OpenLineage run events become Trust Requirements Profile (TRP) evidence, and the Verifiable Trust Receipt (VTR) from the evaluation travels back on the same run as a facet, so a lineage tool shows the standing next to the run.

## Placement

```text
 job run --> RunEvent(inputs[].inputFacets.dataQualityAssertions) --> adapter --> evidence.json
                                                                          |
 RunEvent(OTHER, run.facets.trpReceipt) <-- client.emit <-- tools/evaluate.py, vtr_emit.py
```

Evidence flows in from the events a job emits, and the standing flows out as an additional event of type `OTHER` on the same run.

## Evidence Mapping

| Target Data | TRP Evidence Field | Note |
| :-- | :-- | :-- |
| Count of `assertions` with `success` false in `DataQualityAssertionsDatasetFacet` | `ol_assertions_failed` | Proposed field |
| Count of all `assertions` | `ol_assertions_total` | Proposed field |
| `RunEvent.eventType` equal to `FAIL` | `ol_run_failed` | Proposed field |
| `Run.runId` | receipt `sub` | Ties the receipt to the run |

The `success` field of an assertion is documented as false when issues were found, and also when the test could not be evaluated or did not execute.

## Worked Example

The profile warns at one failed assertion and blocks startup when the run failed. The evidence is what an adapter computes from the events of one run.

```json
{
  "$schema": "https://aitrustalliance.com/schema/trp/0.7/trp.schema.json",
  "trp_id": "openlineage",
  "spec_version": "0.7",
  "version": "0.1.0",
  "authority": "example.org",
  "scope": {"intended_use": "A pipeline run that reports lineage through OpenLineage."},
  "scored_signals": [
    {"signal": "ol_assertions_failed", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 3, "on_missing": "incomplete"},
    {"signal": "ol_assertions_total", "weight": 1, "direction": "lower_is_unsafe", "warning_threshold": 5, "critical_threshold": 1, "on_missing": "incomplete"}
  ],
  "hard_rules": [
    {"rule": "run_failed", "field": "ol_run_failed", "condition": "is_true", "action": "block_startup"}
  ],
  "standing_bands": [{"band": "trusted", "severity": 0}, {"band": "review", "severity": 1}, {"band": "untrusted", "severity": 2}],
  "required_standing": {"minimum_acceptable_band": "review", "response_bands": [{"band": "trusted", "response": "full"}, {"band": "review", "response": "restricted"}, {"band": "untrusted", "response": "suspended"}]}
}
```

```json
{
  "ol_assertions_failed": 0,
  "ol_assertions_total": 12,
  "ol_run_failed": false
}
```

```bash
python3 vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python3 vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python3 tools/evaluate.py profile.json evidence.json
python3 vtr/tools/vtr_emit.py --profile profile.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:pipeline:openlineage-01 > receipt.jws
python3 vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile profile.json --evidence evidence.json
```

The commands evaluate the evidence and issue one receipt for the run.

## Target Side

`openlineage-python` 1.56.0 (`openlineage/client`) defines `RunEvent` with `run`, `job`, `eventType`, `inputs` and `outputs` (`generated/base.py`). The docstring says each run needs one `START` event and one closing event, and that extra events with `OTHER` can add metadata to the same run. `event_v2.py` exports `RunEvent`, `Run`, `Job` and `RunState`. `RunFacet` and `BaseFacet` are the base classes for facets, and `OpenLineageClient.emit(event)` sends a `RunEvent`.

```python
import attr
from openlineage.client import OpenLineageClient
from openlineage.client.event_v2 import Job, Run, RunEvent, RunState
from openlineage.client.generated.base import RunFacet

@attr.define
class TRPReceiptRunFacet(RunFacet):
    standing: str
    receipt_digest: str

event = RunEvent(eventType=RunState.OTHER, eventTime=now, run=Run(runId=run_id, facets={"trpReceipt": TRPReceiptRunFacet(standing="trusted", receipt_digest=digest)}), job=Job(namespace="example", name="train"))
OpenLineageClient(url=url).emit(event)
```

The facet name `trpReceipt` is not registered with the OpenLineage project. The custom facet code was not run, and the client constructor options were not read in full.

## Status

Status: Pattern

Moving to Built takes `adapters/openlineage/openlineage_trp.py` with the reader and the emitter, a facet schema file that the OpenLineage custom facet documentation asks for, a fixture of events from a real run, and `tests/openlineage_check.py` that emits to the client's console transport. The existing OpenTelemetry export in `adapters/otel` is the model for emitting evaluations. Nothing here was run, and the interfaces were read in openlineage-python 1.56.0.
