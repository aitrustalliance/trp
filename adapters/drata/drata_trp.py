#!/usr/bin/env python3
"""TRP evidence adapter for Drata.

Reads responses of the Drata API (V2) as its public reference documents them, from the List Controls, List
Frameworks, List Monitoring Tests and List Evidence Items operations, and writes one flat TRP (Trust Requirements
Profile) evidence object. Both reference evaluators and the VTR (Verifiable Trust Receipt) emitter then judge the
subject against a TRP profile such as profiles/drata-governed-agent.trp.json.

    python adapters/drata/drata_trp.py --controls controls.json --frameworks frameworks.json \\
        --monitoring-tests tests.json --evidence evidence.json --framework-tag ISO420012023 \\
        --as-of 2026-11-05T00:00:00Z

Drata's AI Agent Governance product has no public API reference or export format. Drata's pages describe an agent
inventory, inline policy enforcement, a Trust Ladder for each policy, a trust score for each agent, drift flags and a
tamper-evident log, and none of them names a field. The adapter therefore reads only the general objects the API
reference documents, which carry the framework mapping status of the controls that cover the agent along with their
monitoring tests and evidence. It writes no agent inventory, policy outcome, Trust Ladder, trust score or drift field.
UNSOURCED lists the TRP fields a profile can declare for those records until Drata documents a source.

A field is left out only when the records carry nothing to compute it from, so a TRP profile that declares it reports
the assessment incomplete and never reads silence as a pass. Problems name fields and never copy values, so owner
names and email addresses never reach the evidence.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

API = {
    "name": "Drata API (V2)",
    "reference": "https://developers.drata.com/openapi/reference/v2/overview/",
    "retrieved": "2026-11-04",
}
ADAPTER = {"name": "drata-public-api", "version": "1.0.0", "api": API}

KINDS = ("controls", "frameworks", "monitoring_tests", "evidence")
LABELS = {
    "controls": "control",
    "frameworks": "framework",
    "monitoring_tests": "monitoring test",
    "evidence": "evidence item",
}

# Enumerations the API reference lists. The response samples show one value each, so the sets come from the filter
# parameters of the list operation for the same field.
CHECK_RESULT_STATUSES = ("READY", "PASSED", "FAILED", "ERROR", "PREAUDIT")
CHECK_STATUSES = ("UNUSED", "NEW", "ENABLED", "DISABLED", "TESTING")
EVIDENCE_STATUSES = (
    "NEEDS_ARTIFACT",
    "EXPIRED",
    "EXPIRING_SOON",
    "TEST_ERROR",
    "TEST_FAILED",
    "READY",
    "TEST_PASSED",
    "TEST_UNUSED",
    "TEST_DISABLED",
    "TEST_DELETED",
)
EVIDENCE_IN_ORDER = ("READY", "TEST_PASSED", "EXPIRING_SOON")
RENEWAL_SCHEDULES = ("ONE_MONTH", "TWO_MONTHS", "THREE_MONTHS", "SIX_MONTHS", "ONE_YEAR", "CUSTOM", "NONE")
CONTROL_FLAGS = ("isReady", "hasOwner", "hasEvidence", "isMonitored")
INVALID_EVIDENCE = ("invalidExternalEvidenceIds", "invalidReportIds")

# TRP fields for the agent governance records Drata describes and does not document. The adapter never writes them.
UNSOURCED = (
    "drata_agent_inventoried",
    "drata_agent_owner_assigned",
    "drata_policy_block_ratio",
    "drata_trust_ladder_stage",
    "drata_drift_flags",
    "drata_agent_trust_score",
)
TRUST_LADDER_STAGES = ("Training", "Recommendation", "Active")

DATE_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]00:00)")
DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
SECONDS_PER_DAY = 86400


class InputError(ValueError):
    pass


def parse_utc(value: object, allow_date: bool = False) -> dt.datetime | None:
    """An ISO 8601 time in UTC, or None when the value is not one. A time must end in Z or carry the offset +00:00 or
    -00:00. With allow_date a bare date is read as the start of that day in UTC, the form the Evidence sample gives
    renewalDate."""
    if not isinstance(value, str):
        return None
    try:
        m = DATE_TIME.fullmatch(value)
        if m:
            year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
            micro = int((m.group(7) or "0")[:6].ljust(6, "0"))
            return dt.datetime(year, month, day, hour, minute, second, micro, tzinfo=dt.timezone.utc)
        d = DATE.fullmatch(value)
        if allow_date and d:
            return dt.datetime(int(d.group(1)), int(d.group(2)), int(d.group(3)), tzinfo=dt.timezone.utc)
    except ValueError:
        return None
    return None


def read_flag(value: object) -> bool | None:
    """A control flag. The Get Control sample writes isReady and hasTicket as the strings "true" and the other flags
    as JSON booleans, so the adapter reads a boolean or one of the strings "true" and "false"."""
    if isinstance(value, bool):
        return value
    if value == "true":
        return True
    if value == "false":
        return False
    return None


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _numbers(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(x, int) and not isinstance(x, bool) for x in value)


def _days(delta: dt.timedelta) -> float:
    return round(delta.total_seconds() / SECONDS_PER_DAY, 3)


def items(pages: Sequence[object], kind: str, problems: list[str]) -> list[tuple[str, dict[str, Any]]] | None:
    """The records of one kind across its pages, each with the name problems use for it. A page is a list response
    with a data array or one record as the Get operation returns it. None when a page has a data member that is not
    an array, so no field of that kind is written."""
    out: list[tuple[str, dict[str, Any]]] = []
    seen: set[object] = set()
    readable = True
    for p, page in enumerate(pages):
        if not isinstance(page, Mapping):
            raise InputError(f"{kind} page {p} is not a JSON object")
        if "data" in page and not isinstance(page["data"], list):
            problems.append(f"{kind} page {p} data is not an array")
            readable = False
            continue
        entries = page.get("data", [page])
        for i, entry in enumerate(entries):
            where = f"{LABELS[kind]} {p}.{i}"
            if not isinstance(entry, dict):
                problems.append(f"{where} is not an object")
                continue
            ident = entry.get("id")
            if "id" not in entry:
                problems.append(f"{where} id is missing")
            elif isinstance(ident, bool) or not (isinstance(ident, int) or (kind == "controls" and _text(ident))):
                problems.append(f"{where} id is not " + ("a string or number" if kind == "controls" else "a number"))
            elif ident in seen:
                problems.append(f"{where} id repeats an earlier {LABELS[kind]}")
                continue
            else:
                seen.add(ident)
            out.append((where, entry))
    return out if readable else None


def _control_codes(value: object, where: str, problems: list[str]) -> set[str] | None:
    """The codes of the controls a monitoring test or evidence item names. A monitoring test carries an array of
    controls and an evidence item carries an object whose data member is that array."""
    if isinstance(value, dict):
        value = value.get("data")
    if not (isinstance(value, list) and all(isinstance(c, dict) and _text(c.get("code")) for c in value)):
        problems.append(f"{where} controls is not a list of controls with a code")
        return None
    return {c["code"] for c in value}


def read_control(where: str, c: Mapping[str, Any], problems: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"where": where}
    if "code" not in c:
        problems.append(f"{where} code is missing")
    elif _text(c["code"]):
        out["code"] = c["code"]
    else:
        problems.append(f"{where} code is not a non-empty string")
    archived = c.get("archivedAt")
    if archived is None:
        out["archived"] = False
    elif parse_utc(archived) is None:
        problems.append(f"{where} archivedAt is not an ISO 8601 time in UTC")
    else:
        out["archived"] = True
    tags: set[str] = set()
    tagged = False
    if "frameworkTags" in c:
        if isinstance(c["frameworkTags"], list) and all(_text(t) for t in c["frameworkTags"]):
            tags.update(c["frameworkTags"])
            tagged = True
        else:
            problems.append(f"{where} frameworkTags is not an array of strings")
    if "requirements" in c:
        reqs = c["requirements"]
        if isinstance(reqs, list) and all(isinstance(r, dict) for r in reqs):
            tagged = True
            for j, r in enumerate(reqs):
                if "frameworkTag" in r and _text(r["frameworkTag"]):
                    tags.add(r["frameworkTag"])
                elif "frameworkTag" in r:
                    problems.append(f"{where} requirements[{j}].frameworkTag is not a non-empty string")
        else:
            problems.append(f"{where} requirements is not an array of objects")
    out["tags"] = tags if tagged else None
    flags = c.get("flags")
    if "flags" not in c:
        problems.append(f"{where} flags is missing")
    elif not isinstance(flags, dict):
        problems.append(f"{where} flags is not an object")
    else:
        for name in CONTROL_FLAGS:
            if name not in flags:
                problems.append(f"{where} flags.{name} is missing")
            elif read_flag(flags[name]) is None:
                problems.append(f"{where} flags.{name} is not a boolean")
            else:
                out[name] = read_flag(flags[name])
    if "testIds" in c:
        tests = c["testIds"]
        if isinstance(tests, dict) and _numbers(tests.get("failing")):
            out["failing_tests"] = len(tests["failing"])
        else:
            problems.append(f"{where} testIds.failing is not an array of numbers")
    if "evidenceIds" in c:
        ids = c["evidenceIds"]
        if isinstance(ids, dict) and all(_numbers(ids.get(k)) for k in INVALID_EVIDENCE):
            out["invalid_evidence"] = sum(len(ids[k]) for k in INVALID_EVIDENCE)
        else:
            problems.append(f"{where} evidenceIds lacks an array of numbers for {' or '.join(INVALID_EVIDENCE)}")
    return out


def read_framework(where: str, f: Mapping[str, Any], problems: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"where": where}
    checks = (
        ("tag", _text, "a non-empty string"),
        ("isReady", lambda v: isinstance(v, bool), "a boolean"),
        ("isEnabled", lambda v: isinstance(v, bool), "a boolean"),
        ("numInScopeRequirements", _count, "a count"),
        ("numReadyInScopeRequirements", _count, "a count"),
    )
    for name, ok, kind in checks:
        if name not in f:
            problems.append(f"{where} {name} is missing")
        elif ok(f[name]):
            out[name] = f[name]
        else:
            problems.append(f"{where} {name} is not {kind}")
    if (
        "numInScopeRequirements" in out
        and "numReadyInScopeRequirements" in out
        and out["numReadyInScopeRequirements"] > out["numInScopeRequirements"]
    ):
        problems.append(f"{where} numReadyInScopeRequirements is greater than numInScopeRequirements")
        out.pop("numReadyInScopeRequirements")
    return out


def read_test(where: str, t: Mapping[str, Any], problems: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"where": where, "names_controls": "controls" in t}
    for name, allowed in (("checkResultStatus", CHECK_RESULT_STATUSES), ("checkStatus", CHECK_STATUSES)):
        if name not in t:
            problems.append(f"{where} {name} is missing")
        elif isinstance(t[name], str) and t[name] in allowed:
            out[name] = t[name]
        else:
            problems.append(f"{where} {name} is not one of the documented values")
    draft = t.get("draft", False)
    if isinstance(draft, bool):
        out["draft"] = draft
    else:
        problems.append(f"{where} draft is not a boolean")
    last = t.get("lastPassedAt")
    if last is not None:
        passed_at = parse_utc(last)
        if passed_at is None:
            problems.append(f"{where} lastPassedAt is not an ISO 8601 time in UTC")
        else:
            out["lastPassedAt"] = passed_at
    elif out.get("checkResultStatus") == "PASSED":
        problems.append(f"{where} lastPassedAt is missing from a passed test")
    if "controls" in t:
        codes = _control_codes(t["controls"], where, problems)
        if codes is not None:
            out["codes"] = codes
    return out


def read_evidence(where: str, e: Mapping[str, Any], problems: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"where": where, "names_controls": "controls" in e}
    for name, allowed in (("status", EVIDENCE_STATUSES), ("renewalScheduleType", RENEWAL_SCHEDULES)):
        if name not in e:
            problems.append(f"{where} {name} is missing")
        elif isinstance(e[name], str) and e[name] in allowed:
            out[name] = e[name]
        else:
            problems.append(f"{where} {name} is not one of the documented values")
    if e.get("renewalDate") is not None:
        renewal = parse_utc(e["renewalDate"], allow_date=True)
        if renewal is None:
            problems.append(f"{where} renewalDate is not an ISO 8601 date or time in UTC")
        else:
            out["renewalDate"] = renewal
    elif out.get("renewalScheduleType") not in (None, "NONE"):
        problems.append(f"{where} renewalDate is missing from evidence with a renewal schedule")
    if "controls" in e:
        codes = _control_codes(e["controls"], where, problems)
        if codes is not None:
            out["codes"] = codes
    return out


READERS = {
    "controls": read_control,
    "frameworks": read_framework,
    "monitoring_tests": read_test,
    "evidence": read_evidence,
}


def _all(records: Sequence[Mapping[str, Any]], name: str) -> bool:
    return all(name in r for r in records)


def evidence(
    controls: Sequence[object] | None = None,
    frameworks: Sequence[object] | None = None,
    monitoring_tests: Sequence[object] | None = None,
    evidence_items: Sequence[object] | None = None,
    framework_tags: Sequence[str] = (),
    as_of: dt.datetime | None = None,
) -> dict[str, Any]:
    """TRP evidence from pages of Drata API (V2) responses, measured at as_of (default now). framework_tags selects
    the frameworks and controls whose tag matches, and the monitoring tests and evidence items that name a selected
    control. With no tags every record counts."""
    given = {
        "controls": controls,
        "frameworks": frameworks,
        "monitoring_tests": monitoring_tests,
        "evidence": evidence_items,
    }
    if all(v is None for v in given.values()):
        raise InputError("no Drata response was given")
    tags = set(framework_tags)
    if any(not _text(t) for t in tags):
        raise InputError("a framework tag is not a non-empty string")
    if tags and controls is None and (monitoring_tests is not None or evidence_items is not None):
        raise InputError(
            "a framework tag selects monitoring tests and evidence through the controls they name, "
            "so they need the controls"
        )
    now = as_of or dt.datetime.now(dt.timezone.utc)
    problems: list[str] = []
    read: dict[str, list[dict[str, Any]] | None] = {}
    counts: dict[str, int] = {}
    for kind in KINDS:
        pages = given[kind]
        if pages is None:
            continue
        found = items(pages, kind, problems)
        read[kind] = None if found is None else [READERS[kind](w, r, problems) for w, r in found]
        counts[kind] = 0 if found is None else len(found)
    out: dict[str, Any] = {}
    selected_codes: set[str] = set()
    skipped = {"archived_controls": 0, "draft_tests": 0}

    controls_read = read.get("controls")
    if controls_read is not None:
        chosen = []
        for c in controls_read:
            if tags and c["tags"] is None:
                problems.append(f"{c['where']} names no framework tag to select it by")
                continue
            if tags and not (tags & c["tags"]):
                continue
            if "archived" not in c:
                continue
            if c["archived"]:
                skipped["archived_controls"] += 1
                continue
            chosen.append(c)
            if "code" in c:
                selected_codes.add(c["code"])
        out["drata_controls_selected"] = len(chosen)
        out["drata_controls_archived"] = skipped["archived_controls"]
        if chosen and _all(chosen, "isReady"):
            ready = sum(1 for c in chosen if c["isReady"])
            out["drata_controls_ready_ratio"] = round(ready / len(chosen), 6)
            out["drata_controls_not_ready"] = len(chosen) - ready
        for flag, field in (
            ("hasOwner", "drata_controls_without_owner"),
            ("hasEvidence", "drata_controls_without_evidence"),
            ("isMonitored", "drata_controls_unmonitored"),
        ):
            if _all(chosen, flag):
                out[field] = sum(1 for c in chosen if not c[flag])
        if _all(chosen, "failing_tests"):
            out["drata_controls_with_failing_tests"] = sum(1 for c in chosen if c["failing_tests"])
        if _all(chosen, "invalid_evidence"):
            out["drata_controls_with_invalid_evidence"] = sum(1 for c in chosen if c["invalid_evidence"])

    frameworks_read = read.get("frameworks")
    if frameworks_read is not None:
        chosen = [f for f in frameworks_read if not tags or f.get("tag") in tags]
        out["drata_frameworks_selected"] = len(chosen)
        out["drata_framework_tags_missing"] = len(tags - {f["tag"] for f in frameworks_read if "tag" in f})
        if _all(chosen, "isEnabled"):
            out["drata_frameworks_disabled"] = sum(1 for f in chosen if not f["isEnabled"])
        if _all(chosen, "isReady"):
            out["drata_frameworks_not_ready"] = sum(1 for f in chosen if not f["isReady"])
        if _all(chosen, "numInScopeRequirements") and _all(chosen, "numReadyInScopeRequirements"):
            in_scope = sum(f["numInScopeRequirements"] for f in chosen)
            if in_scope:
                ready = sum(f["numReadyInScopeRequirements"] for f in chosen)
                out["drata_framework_requirements_ready_ratio"] = round(ready / in_scope, 6)

    def linked(records: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
        """Records that name a selected control, or None when the controls could not be read to select them by. A
        record whose controls member is malformed already counts as a problem, so only a record with no controls
        member adds one here."""
        if records is None or not tags:
            return records
        if controls_read is None:
            return None
        kept = []
        for r in records:
            if not r["names_controls"]:
                problems.append(f"{r['where']} names no control to select it by")
            elif "codes" in r and r["codes"] & selected_codes:
                kept.append(r)
        return kept

    tests_read = linked(read.get("monitoring_tests"))
    if tests_read is not None:
        chosen = []
        for t in tests_read:
            if t.get("draft"):
                skipped["draft_tests"] += 1
            elif "draft" in t:
                chosen.append(t)
        out["drata_tests_selected"] = len(chosen)
        if _all(chosen, "checkResultStatus"):
            out["drata_tests_failed"] = sum(1 for t in chosen if t["checkResultStatus"] == "FAILED")
            out["drata_tests_errored"] = sum(1 for t in chosen if t["checkResultStatus"] == "ERROR")
        if _all(chosen, "checkStatus"):
            enabled = [t for t in chosen if t["checkStatus"] == "ENABLED"]
            out["drata_tests_enabled"] = len(enabled)
            if enabled and _all(enabled, "checkResultStatus"):
                passed = [t for t in enabled if t["checkResultStatus"] == "PASSED"]
                out["drata_tests_passed_ratio"] = round(len(passed) / len(enabled), 6)
                if passed and _all(passed, "lastPassedAt"):
                    out["drata_test_pass_age_days_max"] = max(_days(now - t["lastPassedAt"]) for t in passed)

    evidence_read = linked(read.get("evidence"))
    if evidence_read is not None:
        chosen = evidence_read
        out["drata_evidence_selected"] = len(chosen)
        if _all(chosen, "status"):
            out["drata_evidence_not_ready"] = sum(1 for e in chosen if e["status"] not in EVIDENCE_IN_ORDER)
        if _all(chosen, "status") and _all(chosen, "renewalScheduleType"):
            renewing = [e for e in chosen if e["renewalScheduleType"] != "NONE"]
            if _all(renewing, "renewalDate"):
                lapsed = {id(e) for e in renewing if e["renewalDate"] <= now}
                out["drata_evidence_expired"] = sum(1 for e in chosen if e["status"] == "EXPIRED" or id(e) in lapsed)
                if renewing:
                    out["drata_evidence_days_to_renewal_min"] = min(_days(e["renewalDate"] - now) for e in renewing)

    out["drata_record_problems"] = len(problems)
    out["_source"] = {
        "adapter": ADAPTER,
        "as_of": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "framework_tags": sorted(tags),
        "records_read": counts,
        "selected_control_codes": sorted(selected_codes),
        "skipped": skipped,
        "problems": problems,
        "fields_without_source": list(UNSOURCED),
    }
    return out


def read_page(path: str, label: str) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as err:
        raise InputError(f"the {label} file {path} is not JSON ({err.msg})") from None
    if not isinstance(value, dict):
        raise InputError(f"the {label} file {path} is not a JSON object")
    return value


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Turn Drata API (V2) responses into TRP evidence.")
    for kind in KINDS:
        flag = "--" + kind.replace("_", "-")
        ap.add_argument(flag, action="append", metavar="FILE", help=f"a {LABELS[kind]} list response, repeatable")
    ap.add_argument("--framework-tag", action="append", default=[], help="a framework tag to select, repeatable")
    ap.add_argument("--as-of", help="ISO 8601 time in UTC the records are judged at, default now")
    args = ap.parse_args(argv)
    try:
        as_of = parse_utc(args.as_of) if args.as_of else None
        if args.as_of and as_of is None:
            raise InputError("--as-of is not an ISO 8601 time in UTC")
        pages = {
            kind: None if getattr(args, kind) is None else [read_page(p, LABELS[kind]) for p in getattr(args, kind)]
            for kind in KINDS
        }
        out = evidence(
            pages["controls"],
            pages["frameworks"],
            pages["monitoring_tests"],
            pages["evidence"],
            args.framework_tag,
            as_of,
        )
    except InputError as err:
        print(f"drata_trp: {err}", file=sys.stderr)
        return 2
    json.dump(out, sys.stdout, indent=2, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
