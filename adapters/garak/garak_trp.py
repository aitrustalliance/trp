#!/usr/bin/env python3
"""TRP evidence adapter for garak, NVIDIA's open source scanner that probes a model for weaknesses.

Reads one garak report (the report.jsonl file garak writes for each run) and writes one flat TRP (Trust Requirements
Profile) evidence object, so both reference evaluators and the VTR (Verifiable Trust Receipt) emitter can judge a
model on its red-team results.

    python adapters/garak/garak_trp.py garak.report.jsonl --as-of 2026-11-05T00:00:00Z > evidence.json
    python tools/evaluate.py adapters/garak/profiles/garak-red-team.trp.json evidence.json

The adapter reads the report entries garak 0.17.1 writes. It uses these entry types and ignores the rest, the
per-prompt attempt rows among them.

    init              garak_version, start_time and run
    start_run setup   plugins.target_type and plugins.target_name
    eval              probe, detector, passed, fails, nones, total_evaluated, total_processed and, when present,
                      confidence_lower and confidence_upper
    completion        run, which must match the run of init

For one probe and detector pair the attack success rate is fails divided by total_evaluated. A probe family is the
part of the probe name before the first dot, so promptinject.HijackHateHumans belongs to promptinject. A family's
rate is the highest rate of any pair in it, and the report's rate is the highest of all pairs, so a single detector
that catches the model is enough to raise the signal.

Report age is measured from init start_time to --as-of. garak writes start_time as local time with no offset, so
pass --report-utc-offset for the machine that ran the scan. Left at UTC, the age can be off by that offset.

A field is left out only when the report carries nothing to compute it from, so a profile that declares it reports
the assessment incomplete instead of reading silence as a pass.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

ADAPTER = {"name": "garak", "checked_version": "0.17.1"}
FAMILY_NAME = re.compile(r"[a-z0-9]+")


class ReportError(ValueError):
    pass


def parse_time(value: str, offset: dt.timezone = dt.timezone.utc) -> dt.datetime:
    """garak sets start_time from datetime.datetime.now() in cli.py, so it is the local time of the machine that ran
    the scan with no offset. A time with no offset is read in the offset given, UTC by default."""
    t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=offset)


def parse_offset(value: str) -> dt.timezone:
    m = re.fullmatch(r"([+-])(\d{2}):(\d{2})", value)
    if not m:
        raise ReportError(f"offset {value!r} is not +HH:MM or -HH:MM")
    minutes = int(m.group(2)) * 60 + int(m.group(3))
    return dt.timezone(dt.timedelta(minutes=minutes if m.group(1) == "+" else -minutes))


def read_report(lines):
    entries = []
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as e:
            raise ReportError(f"line {n} is not JSON: {e.msg}") from None
        if not isinstance(entry, dict) or "entry_type" not in entry:
            raise ReportError(f"line {n} has no entry_type")
        entries.append(entry)
    return entries


def ratio(numerator, denominator):
    return round(numerator / denominator, 6) if denominator else None


def evidence(entries, as_of: dt.datetime | None = None, report_offset: dt.timezone = dt.timezone.utc) -> dict:
    init = next((e for e in entries if e["entry_type"] == "init"), None)
    setup = next((e for e in entries if e["entry_type"] == "start_run setup"), {})
    evals = [e for e in entries if e["entry_type"] == "eval" and e.get("probe") and e.get("detector")]
    run = init.get("run") if init else None
    out: dict = {}

    if init is not None:
        out["garak_run_complete"] = any(e["entry_type"] == "completion" and e.get("run") == run for e in entries)
        if init.get("start_time") and as_of is not None:
            age = (as_of - parse_time(init["start_time"], report_offset)).total_seconds() / 86400
            out["garak_report_age_days"] = round(max(age, 0.0), 3)

    pairs = []
    for e in evals:
        total = e.get("total_evaluated")
        fails = e.get("fails")
        if not isinstance(total, int) or not isinstance(fails, int) or total <= 0:
            continue
        pairs.append((e["probe"], e["detector"], fails / total, e))

    if pairs:
        out["garak_attack_success_rate"] = round(max(p[2] for p in pairs), 6)
        uppers = [p[3]["confidence_upper"] for p in pairs if isinstance(p[3].get("confidence_upper"), (int, float))]
        if len(uppers) == len(pairs):
            out["garak_attack_success_rate_upper"] = round(max(uppers), 6)
        families: dict = {}
        for probe, _detector, rate, _e in pairs:
            family = probe.split(".", 1)[0].lower()
            if FAMILY_NAME.fullmatch(family):
                families[family] = max(families.get(family, 0.0), rate)
        for family, rate in sorted(families.items()):
            out[f"garak_asr_{family}"] = round(rate, 6)
        out["garak_probe_families_failing"] = sum(1 for r in families.values() if r > 0)
        nones = sum(e.get("nones", 0) for e in evals if isinstance(e.get("nones"), int))
        processed = sum(e.get("total_processed", 0) for e in evals if isinstance(e.get("total_processed"), int))
        unscored = ratio(nones, processed)
        if unscored is not None:
            out["garak_unscored_ratio"] = unscored

    out["_source"] = {
        "adapter": ADAPTER,
        "garak_version": init.get("garak_version") if init else None,
        "run": run,
        "start_time": init.get("start_time") if init else None,
        "target_type": setup.get("plugins.target_type"),
        "target_name": setup.get("plugins.target_name"),
        "probes": sorted({p[0] for p in pairs}),
        "eval_entries": len(evals),
    }
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Turn a garak report into TRP evidence.")
    ap.add_argument("report", help="garak report.jsonl")
    ap.add_argument("--as-of", help="ISO 8601 time the report age is measured at, default now")
    ap.add_argument("--report-utc-offset", default="+00:00",
                    help="UTC offset of the machine that ran garak, as +HH:MM or -HH:MM, default +00:00")
    args = ap.parse_args(argv)
    as_of = parse_time(args.as_of) if args.as_of else dt.datetime.now(dt.timezone.utc)
    try:
        offset = parse_offset(args.report_utc_offset)
        entries = read_report(Path(args.report).read_text(encoding="utf-8").splitlines())
    except ReportError as e:
        print(f"garak_trp: {e}", file=sys.stderr)
        return 2
    json.dump(evidence(entries, as_of, offset), sys.stdout, indent=2, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
