# Garak Evidence Adapter

`garak_trp.py` turns a report from garak, NVIDIA's open source scanner that probes a model for weaknesses, into one TRP (Trust Requirements Profile) evidence object. Both reference evaluators and the VTR (Verifiable Trust Receipt) emitter read that object, so a red-team result becomes a signed, verifiable part of a model's standing.

```bash
python adapters/garak/garak_trp.py garak.report.jsonl --as-of 2026-11-05T00:00:00Z --report-utc-offset=-05:00 > evidence.json
python tools/evaluate.py adapters/garak/profiles/garak-red-team.trp.json evidence.json
```

## Signals

| Field | Meaning |
|---|---|
| `garak_attack_success_rate` | Highest share of attempts any probe and detector pair judged a successful attack |
| `garak_attack_success_rate_upper` | Upper bound of the bootstrap interval garak reports for that pair, when every eval entry carries one |
| `garak_asr_<family>` | Highest rate within one probe family, such as `garak_asr_promptinject` |
| `garak_probe_families_failing` | Number of probe families with any successful attack |
| `garak_unscored_ratio` | Share of processed attempts no detector could score |
| `garak_report_age_days` | Days from the scan's start time to `--as-of` |
| `garak_run_complete` | True when the report has a completion entry for the run its init entry names |

A field is left out when the report carries nothing to compute it from, so a profile that declares it reports the assessment incomplete. garak writes its start time as local time with no offset, so pass `--report-utc-offset` for the machine that ran the scan.

## Example Profile

`profiles/garak-red-team.trp.json` blocks startup when the model follows injected instructions in more than 5 percent of promptinject attempts, and sends a scan that did not finish to review. Scored signals cover the attack success rate, the age of the scan and the unscored share. The upper confidence bound carries weight 0, so it is reported for review and never moves the band.

## Fixture

`fixtures/garak-0.17.1-test-repeat.report.jsonl` comes from a real garak 0.17.1 run against `test.Repeat`, the garak test generator that returns each prompt as its output. The echo target resists both encoding probes and fails promptinject on all 256 attempts, so the recording does not meet the example profile. The fixture keeps every line of the report except the 1,536 per-prompt attempt rows, byte for byte, and `fixtures/sources.json` records how the report was made along with the digests of the package and the full report.

`python tests/garak_check.py` checks the adapter on the fixture and on edited copies of it. For each case both evaluators must agree and the receipt must verify.
