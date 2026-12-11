#!/usr/bin/env python3
"""Checks the TRP evidence adapter for Drata.

The fixtures are the 200 response samples of four Drata API (V2) operations, rebuilt as
adapters/drata/fixtures/sources.json records. Variants are made in memory by removing or editing fields. Drata
documents no record of its AI Agent Governance product, so the cases that set agent fields set them by hand, mark
them in the evidence and check what the starter TRP profile does once a documented record carries them. For each case
the Python and Node.js evaluators must agree, and a receipt from the VTR emitter must verify in the Python and
Node.js verifiers with the TRP profile and the evidence.

    pip install jsonschema cryptography && python tests/drata_check.py
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "adapters" / "drata"))
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import drata_trp as drata  # noqa: E402
import evaluate as trp  # noqa: E402  the Python reference evaluator, tools/evaluate.py

import vtr  # noqa: E402

FIXTURES = ROOT / "adapters" / "drata" / "fixtures"
CONTROLS = FIXTURES / "controls-list.json"
FRAMEWORKS = FIXTURES / "frameworks-list.json"
TESTS = FIXTURES / "monitoring-tests-list.json"
EVIDENCE = FIXTURES / "evidence-list.json"
PROFILE = ROOT / "adapters" / "drata" / "profiles" / "drata-governed-agent.trp.json"
AS_OF = "2026-11-05T00:00:00Z"
PERSONAL = ("Sally", "Smith")  # the owner names in the documentation samples
VOLATILE = {"evaluated_at", "evaluator"}

# Agent fields for the cases that check the TRP profile on records Drata does not document yet. Set by hand.
ACTIVE = {
    "drata_agent_inventoried": True,
    "drata_agent_owner_assigned": True,
    "drata_policy_block_ratio": 0.0,
    "drata_trust_ladder_stage": "Active",
    "drata_drift_flags": 0,
}

passed = 0
failed: list[str] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def load(path: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return value


def at(text: str) -> dt.datetime:
    t = drata.parse_utc(text)
    assert t is not None, text
    return t


def strip(d: Any) -> Any:
    if isinstance(d, dict):
        return {k: strip(v) for k, v in d.items() if k not in VOLATILE}
    if isinstance(d, list):
        return [strip(x) for x in d]
    return d


def leaves(value: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, f"{path}.{k}" if path else k)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from leaves(v, f"{path}[{i}]")
    else:
        yield path, value


def raises(fn: Callable[..., Any], *args: Any) -> bool:
    try:
        fn(*args)
    except drata.InputError:
        return True
    return False


def declared(profile: dict[str, Any]) -> set[str]:
    return {s["signal"] for s in profile["scored_signals"]} | {r["field"] for r in profile["hard_rules"]}


# ---------------------------------------------------------------- fixtures and the TRP profile


def fixture_checks() -> None:
    import jsonschema  # type: ignore[import-untyped]

    schema = json.loads((ROOT / "schema/trp.schema.json").read_text())
    profile = load(PROFILE)
    errors = [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(profile)]
    check("the starter TRP profile validates against the TRP schema", not errors, errors[:3])
    sources = load(FIXTURES / "sources.json")
    for name, entry in sources["fixtures"].items():
        raw = (FIXTURES / name).read_bytes()
        check(f"{name} has the digest sources.json records", hashlib.sha256(raw).hexdigest() == entry["sha256"])
        paths = {p for p, _ in leaves(json.loads(raw))}
        check(
            f"{name} has the leaves sources.json counts, with the omitted leaves making up the documented sample",
            len(paths) == entry["leaves"] and entry["leaves"] + len(entry["omitted"]) == entry["documented_leaves"],
        )
        check(f"{name} leaves out every leaf sources.json lists as omitted", not paths & set(entry["omitted"]))
        check(f"{name} is a list response with one record, as the sample is", len(json.loads(raw)["data"]) == 1)
        check(f"{name} is marked as a documentation sample", entry["recorded_from_running_system"] is False)
    api = sources["api"]
    check(
        "sources.json records the reference URL and the retrieval date the adapter names",
        api["reference"] == drata.API["reference"] and api["retrieved"] == drata.API["retrieved"],
    )
    check(
        "every page sources.json lists was read on the recorded date at an https URL",
        all(p["retrieved"] == api["retrieved"] and p["url"].startswith("https://") for p in sources["pages"]),
    )
    check("sources.json lists the pages it could not read with a reason", all(n["reason"] for n in sources["not_read"]))
    fields = declared(profile)
    check("the TRP profile declares every agent field with no documented source", set(drata.UNSOURCED) <= fields)
    stage = [r for r in profile["hard_rules"] if r["field"] == "drata_trust_ladder_stage"]
    check(
        "the enforcing rule compares the stage with Active, a stage name Drata's pages give",
        len(stage) == 1 and stage[0]["value"] == "Active" and "Active" in drata.TRUST_LADDER_STAGES,
    )
    trust = [s for s in profile["scored_signals"] if s["signal"] == "drata_agent_trust_score"]
    check(
        "the Drata trust score is informational, with weight 0 and ignored when missing",
        len(trust) == 1 and trust[0]["weight"] == 0 and trust[0]["on_missing"] == "ignore",
    )
    current = evidence_for(workspace(), ["SOC_2"])
    written = set(current) - {"_source"}
    check(
        "every field the TRP profile declares is one the adapter writes or one with no documented source",
        fields <= written | set(drata.UNSOURCED),
        fields - written - set(drata.UNSOURCED),
    )


# ---------------------------------------------------------------- adapter functions


def unit_checks() -> None:
    check(
        "Z is UTC",
        drata.parse_utc("2025-07-01T16:45:55.246Z") == dt.datetime(2025, 7, 1, 16, 45, 55, 246000, dt.timezone.utc),
    )
    check("+00:00 is UTC", drata.parse_utc("2025-07-01T16:45:55+00:00") == at("2025-07-01T16:45:55Z"))
    check("an offset other than UTC is refused", drata.parse_utc("2025-07-01T16:45:55+02:00") is None)
    check("a time with no offset is refused", drata.parse_utc("2025-07-01T16:45:55") is None)
    check("a date that does not exist is refused", drata.parse_utc("2026-02-30T00:00:00Z") is None)
    check("a bare date is refused where a time is needed", drata.parse_utc("2020-07-06") is None)
    check(
        "a bare date is the start of that day in UTC where a date is allowed",
        drata.parse_utc("2020-07-06", allow_date=True) == at("2020-07-06T00:00:00Z"),
    )
    check("a number is no time", drata.parse_utc(20200706, allow_date=True) is None)
    check("a JSON boolean is a flag", drata.read_flag(True) is True and drata.read_flag(False) is False)
    check(
        "the strings true and false are flags, as the Get Control sample writes isReady",
        drata.read_flag("true") is True and drata.read_flag("false") is False,
    )
    check("other values are no flag", all(drata.read_flag(v) is None for v in ("yes", "True", 1, 0, None)))
    problems: list[str] = []
    one = load(CONTROLS)["data"][0]
    check(
        "a record as the Get operation returns it is read as one record",
        [r for _, r in drata.items([one], "controls", problems) or []] == [one] and not problems,
    )
    check("a page that is not a JSON object is refused", raises(drata.items, [["x"]], "controls", []))
    problems = []
    check(
        "a page whose data is not an array leaves the kind unreadable",
        drata.items([{"data": {}}], "controls", problems) is None and len(problems) == 1,
    )
    problems = []
    drata.items([{"data": [{"id": "x"}]}], "frameworks", problems)
    check("a framework id that is a string is a problem", len(problems) == 1, problems)
    problems = []
    drata.items([{"data": [{"id": True}]}], "controls", problems)
    check("a control id that is a boolean is a problem", len(problems) == 1, problems)
    check(
        "the documented control sample reads isReady from the string true",
        drata.read_control("c", one, [])["isReady"] is True,
    )
    check("no response at all is refused", raises(drata.evidence))
    check("an empty framework tag is refused", raises(drata.evidence, [load(CONTROLS)], None, None, None, [""]))
    check(
        "a framework tag with tests and no controls is refused",
        raises(drata.evidence, None, None, [load(TESTS)], None, ["SOC_2"]),
    )
    only = drata.evidence(None, [load(FRAMEWORKS)], None, None, ["SOC_2"], at(AS_OF))
    check(
        "a framework tag with frameworks alone selects frameworks",
        only["drata_frameworks_selected"] == 1 and "drata_controls_selected" not in only,
    )


# ---------------------------------------------------------------- variants


Pages = dict[str, list[dict[str, Any]]]


class Case(NamedTuple):
    name: str
    pages: Pages
    tags: list[str]
    agent: dict[str, Any] | None  # agent fields set by hand, None for public records alone
    as_of: str
    result: str  # the VTR standing result
    band: str  # the band both evaluators assign
    override: bool  # whether a hard rule was met
    expect: dict[str, Any]  # evidence fields and the values they must have, None meaning absent
    rules: frozenset[str] = frozenset()  # hard rules that must be met


def documented() -> Pages:
    return {
        "controls": [load(CONTROLS)],
        "frameworks": [load(FRAMEWORKS)],
        "monitoring_tests": [load(TESTS)],
        "evidence": [load(EVIDENCE)],
    }


def workspace() -> Pages:
    """The documentation samples edited into a workspace where everything is current. The control is live with an
    owner and monitoring, and it has no failing test or invalid evidence. Every in-scope requirement is ready. The test
    and the evidence name the control. The test passed 12 hours before AS_OF and the evidence renews in 2027."""
    pages = documented()
    control = pages["controls"][0]["data"][0]
    del control["archivedAt"]
    control["flags"].update(hasOwner=True, isMonitored=True)
    control["testIds"]["failing"] = []
    control["evidenceIds"].update(invalidExternalEvidenceIds=[], invalidReportIds=[])
    pages["frameworks"][0]["data"][0]["numReadyInScopeRequirements"] = 42
    test = pages["monitoring_tests"][0]["data"][0]
    test["lastPassedAt"] = "2026-11-04T12:00:00Z"
    test["controls"][0]["code"] = control["code"]
    item = pages["evidence"][0]["data"][0]
    item["renewalDate"] = "2027-07-06"
    item["controls"]["data"][0]["code"] = control["code"]
    return pages


def edit(pages: Pages, kind: str, change: Callable[[dict[str, Any]], Any]) -> Pages:
    """A copy of pages with change applied to the first record of kind."""
    out = copy.deepcopy(pages)
    change(out[kind][0]["data"][0])
    return out


def drop(key: str) -> Callable[[dict[str, Any]], Any]:
    return lambda r: r.pop(key)


def put(**values: Any) -> Callable[[dict[str, Any]], Any]:
    return lambda r: r.update(values)


def flags(**values: Any) -> Callable[[dict[str, Any]], Any]:
    return lambda r: r["flags"].update(values)


def evidence_for(pages: Pages, tags: list[str], as_of: str = AS_OF) -> dict[str, Any]:
    return drata.evidence(
        pages.get("controls"),
        pages.get("frameworks"),
        pages.get("monitoring_tests"),
        pages.get("evidence"),
        tags,
        at(as_of),
    )


def cases() -> list[Case]:
    docs, ws = documented(), workspace()
    soc2 = ["SOC_2"]
    good = {**ACTIVE}

    def agent(**values: Any) -> dict[str, Any]:
        return {**ACTIVE, **values}

    control = ws["controls"][0]["data"][0]
    return [
        # The documentation samples, read with no agent field, which is all a relying party can read today.
        Case(
            "the documentation samples together",
            docs,
            [],
            None,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {
                "drata_record_problems": 0,
                "drata_controls_selected": 0,
                "drata_controls_archived": 1,
                "drata_controls_ready_ratio": None,
                "drata_frameworks_selected": 1,
                "drata_framework_requirements_ready_ratio": 0.833333,
                "drata_tests_selected": 1,
                "drata_tests_passed_ratio": 1.0,
                "drata_test_pass_age_days_max": 491.301,
                "drata_evidence_selected": 1,
                "drata_evidence_expired": 1,
                "drata_evidence_days_to_renewal_min": -2313.0,
            },
            frozenset({"no_control_selected", "evidence_expired"}),
        ),
        Case(
            "the documentation samples under the SOC 2 tag",
            docs,
            soc2,
            None,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {
                "drata_controls_selected": 0,
                "drata_frameworks_selected": 1,
                "drata_framework_tags_missing": 0,
                "drata_tests_selected": 0,
                "drata_tests_passed_ratio": None,
                "drata_evidence_selected": 0,
                "drata_evidence_expired": 0,
                "drata_evidence_days_to_renewal_min": None,
            },
            frozenset({"no_control_selected"}),
        ),
        Case(
            "the documentation samples under the ISO 42001 tag",
            docs,
            ["ISO420012023"],
            None,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_controls_selected": 0, "drata_frameworks_selected": 0, "drata_framework_tags_missing": 1},
            frozenset({"no_control_selected", "framework_not_in_workspace"}),
        ),
        Case(
            "the framework sample alone",
            {"frameworks": docs["frameworks"]},
            [],
            None,
            AS_OF,
            "incomplete",
            "failing",
            False,
            {"drata_framework_requirements_ready_ratio": 0.833333, "drata_controls_selected": None},
        ),
        Case(
            "a current workspace from public records alone",
            ws,
            soc2,
            None,
            AS_OF,
            "incomplete",
            "failing",
            False,
            {
                "drata_record_problems": 0,
                "drata_controls_selected": 1,
                "drata_controls_ready_ratio": 1.0,
                "drata_controls_not_ready": 0,
                "drata_controls_without_owner": 0,
                "drata_controls_with_failing_tests": 0,
                "drata_controls_with_invalid_evidence": 0,
                "drata_framework_requirements_ready_ratio": 1.0,
                "drata_tests_selected": 1,
                "drata_tests_passed_ratio": 1.0,
                "drata_test_pass_age_days_max": 0.5,
                "drata_evidence_selected": 1,
                "drata_evidence_expired": 0,
                "drata_evidence_days_to_renewal_min": 243.0,
            },
        ),
        # The TRP profile on agent fields set by hand.
        Case("policies at Active on a current workspace", ws, soc2, good, AS_OF, "meets", "good", False, {}),
        Case(
            "an agent whose policies are in Training, judged against this enforcing profile",
            ws,
            soc2,
            agent(drata_trust_ladder_stage="Training"),
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {},
            frozenset({"policy_not_enforcing"}),
        ),
        Case(
            "an agent whose policies are in Recommendation",
            ws,
            soc2,
            agent(drata_trust_ladder_stage="Recommendation"),
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {},
            frozenset({"policy_not_enforcing"}),
        ),
        Case(
            "a stage written in another case than Drata's",
            ws,
            soc2,
            agent(drata_trust_ladder_stage="active"),
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {},
            frozenset({"policy_not_enforcing"}),
        ),
        Case(
            "a stage that is not text",
            ws,
            soc2,
            agent(drata_trust_ladder_stage=3),
            AS_OF,
            "incomplete",
            "failing",
            False,
            {},
        ),
        Case(
            "a trust score of 0",
            ws,
            soc2,
            agent(drata_agent_trust_score=0),
            AS_OF,
            "meets",
            "good",
            False,
            {},
        ),
        Case(
            "a trust score of 1000",
            ws,
            soc2,
            agent(drata_agent_trust_score=1000),
            AS_OF,
            "meets",
            "good",
            False,
            {},
        ),
        Case(
            "drift flagged on the agent",
            ws,
            soc2,
            agent(drata_drift_flags=2),
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {},
            frozenset({"agent_drift_flagged"}),
        ),
        Case(
            "an agent missing from the inventory",
            ws,
            soc2,
            agent(drata_agent_inventoried=False),
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {},
            frozenset({"agent_not_inventoried"}),
        ),
        Case(
            "an agent with no owner",
            ws,
            soc2,
            agent(drata_agent_owner_assigned=False),
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {},
            frozenset({"agent_without_owner"}),
        ),
        Case(
            "a block ratio in its warning range",
            ws,
            soc2,
            agent(drata_policy_block_ratio=0.1),
            AS_OF,
            "meets",
            "review",
            False,
            {},
        ),
        # Stale data.
        Case(
            "evidence past its renewal date",
            edit(ws, "evidence", put(renewalDate="2026-10-01")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_evidence_expired": 1, "drata_evidence_days_to_renewal_min": -35.0},
            frozenset({"evidence_expired"}),
        ),
        Case(
            "evidence on its renewal date",
            edit(ws, "evidence", put(renewalDate="2026-11-05")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_evidence_expired": 1, "drata_evidence_days_to_renewal_min": 0.0},
            frozenset({"evidence_expired"}),
        ),
        Case(
            "evidence inside 30 days of renewal",
            edit(ws, "evidence", put(renewalDate="2026-11-20T00:00:00Z")),
            soc2,
            good,
            AS_OF,
            "meets",
            "review",
            False,
            {"drata_evidence_expired": 0, "drata_evidence_days_to_renewal_min": 15.0},
        ),
        Case(
            "evidence Drata marks expired before its renewal date",
            edit(ws, "evidence", put(status="EXPIRED")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_evidence_expired": 1, "drata_evidence_not_ready": 1},
            frozenset({"evidence_expired"}),
        ),
        Case(
            "evidence with no renewal schedule",
            edit(ws, "evidence", put(renewalScheduleType="NONE", renewalDate=None)),
            soc2,
            good,
            AS_OF,
            "incomplete",
            "failing",
            False,
            {"drata_evidence_expired": 0, "drata_evidence_days_to_renewal_min": None, "drata_record_problems": 0},
        ),
        Case(
            "a test that last passed 10 days ago",
            edit(ws, "monitoring_tests", put(lastPassedAt="2026-10-26T00:00:00Z")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            False,
            {"drata_test_pass_age_days_max": 10.0},
        ),
        Case(
            "a test that last passed 3 days ago",
            edit(ws, "monitoring_tests", put(lastPassedAt="2026-11-02T00:00:00.000Z")),
            soc2,
            good,
            AS_OF,
            "meets",
            "review",
            False,
            {"drata_test_pass_age_days_max": 3.0},
        ),
        Case(
            "the documented evidence sample in a current workspace",
            edit(ws, "evidence", put(renewalDate="2020-07-06")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_evidence_expired": 1},
            frozenset({"evidence_expired"}),
        ),
        # Malformed and missing fields.
        Case(
            "a control without flags",
            edit(ws, "controls", drop("flags")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_controls_ready_ratio": None, "drata_controls_without_owner": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a control flag that is not a boolean",
            edit(ws, "controls", flags(isReady="yes")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_controls_ready_ratio": None, "drata_controls_without_owner": 0},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a control Drata marks not ready with the string false",
            edit(ws, "controls", flags(isReady="false")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            False,
            {"drata_record_problems": 0, "drata_controls_ready_ratio": 0.0, "drata_controls_not_ready": 1},
        ),
        Case(
            "a control with a malformed archivedAt",
            edit(ws, "controls", put(archivedAt="yesterday")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_controls_selected": 0, "drata_tests_selected": 0},
            frozenset({"no_control_selected", "drata_record_problems"}),
        ),
        Case(
            "a control with no framework tag under a tag selection",
            edit(ws, "controls", lambda r: (r.pop("frameworkTags"), r.pop("requirements"))),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_controls_selected": 0},
            frozenset({"no_control_selected", "drata_record_problems"}),
        ),
        Case(
            "a control matched by its requirements alone",
            edit(ws, "controls", drop("frameworkTags")),
            soc2,
            good,
            AS_OF,
            "meets",
            "good",
            False,
            {"drata_record_problems": 0, "drata_controls_selected": 1},
        ),
        Case(
            "a control with malformed test and evidence identifiers",
            edit(ws, "controls", put(testIds={"failing": "4"}, evidenceIds=[])),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {
                "drata_record_problems": 2,
                "drata_controls_with_failing_tests": None,
                "drata_controls_with_invalid_evidence": None,
            },
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a repeated control",
            {**ws, "controls": [{"data": [control, copy.deepcopy(control)]}]},
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_controls_selected": 1},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a control page with a record that is not an object",
            {**ws, "controls": [{"data": [control, "DCF-1003"]}]},
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_controls_selected": 1},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a control page whose data is not an array",
            {**ws, "controls": [{"data": {"items": [control]}}]},
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {
                "drata_record_problems": 1,
                "drata_controls_selected": None,
                "drata_tests_selected": None,
                "drata_evidence_selected": None,
            },
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "two pages of controls",
            {
                **ws,
                "controls": [
                    {"data": [control]},
                    {
                        "data": [
                            {
                                **copy.deepcopy(control),
                                "id": "124",
                                "code": "DCF-1003",
                                "flags": {
                                    "hasEvidence": True,
                                    "hasPolicy": True,
                                    "isReady": False,
                                    "hasTicket": "true",
                                    "hasOwner": True,
                                    "isMonitored": True,
                                },
                            }
                        ]
                    },
                ],
            },
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            False,
            {"drata_controls_selected": 2, "drata_controls_ready_ratio": 0.5, "drata_record_problems": 0},
        ),
        Case(
            "a framework with more ready requirements than in scope",
            edit(ws, "frameworks", put(numReadyInScopeRequirements=50)),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_framework_requirements_ready_ratio": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a framework flag written as a string",
            edit(ws, "frameworks", put(isEnabled="true")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_frameworks_disabled": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a disabled framework",
            edit(ws, "frameworks", put(isEnabled=False)),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_frameworks_disabled": 1},
            frozenset({"framework_disabled"}),
        ),
        Case(
            "a framework missing its requirement counts",
            edit(ws, "frameworks", lambda r: (r.pop("numInScopeRequirements"), r.pop("numReadyInScopeRequirements"))),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 2, "drata_framework_requirements_ready_ratio": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a test result outside the documented values",
            edit(ws, "monitoring_tests", put(checkResultStatus="SKIPPED")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_tests_failed": None, "drata_tests_passed_ratio": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a passed test with no lastPassedAt",
            edit(ws, "monitoring_tests", put(lastPassedAt=None)),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_tests_passed_ratio": 1.0, "drata_test_pass_age_days_max": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a test with a malformed lastPassedAt",
            edit(ws, "monitoring_tests", put(lastPassedAt="2026-11-04 12:00")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_test_pass_age_days_max": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a test that names no control under a tag selection",
            edit(ws, "monitoring_tests", drop("controls")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_tests_selected": 0, "drata_tests_passed_ratio": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a test with malformed controls",
            edit(ws, "monitoring_tests", put(controls=[{"id": 1}])),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_tests_selected": 0},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a failed test",
            edit(ws, "monitoring_tests", put(checkResultStatus="FAILED")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            False,
            {"drata_tests_failed": 1, "drata_tests_passed_ratio": 0.0, "drata_test_pass_age_days_max": None},
        ),
        Case(
            "a disabled test",
            edit(ws, "monitoring_tests", put(checkStatus="DISABLED")),
            soc2,
            good,
            AS_OF,
            "incomplete",
            "failing",
            False,
            {"drata_tests_selected": 1, "drata_tests_enabled": 0, "drata_tests_passed_ratio": None},
        ),
        Case(
            "a draft test",
            edit(ws, "monitoring_tests", put(draft=True)),
            soc2,
            good,
            AS_OF,
            "incomplete",
            "failing",
            False,
            {"drata_tests_selected": 0, "drata_tests_passed_ratio": None},
        ),
        Case(
            "evidence with a schedule and no renewal date",
            edit(ws, "evidence", drop("renewalDate")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_evidence_expired": None, "drata_evidence_days_to_renewal_min": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "evidence with a renewal schedule outside the documented values",
            edit(ws, "evidence", put(renewalScheduleType="WEEKLY")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_evidence_expired": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "evidence missing its status",
            edit(ws, "evidence", drop("status")),
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"drata_record_problems": 1, "drata_evidence_not_ready": None, "drata_evidence_expired": None},
            frozenset({"drata_record_problems"}),
        ),
        Case(
            "a workspace with no records",
            {k: [{"data": [], "pagination": {"cursor": "string"}}] for k in drata.KINDS},
            soc2,
            good,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {
                "drata_controls_selected": 0,
                "drata_framework_tags_missing": 1,
                "drata_tests_selected": 0,
                "drata_evidence_selected": 0,
            },
            frozenset({"no_control_selected", "framework_not_in_workspace"}),
        ),
    ]


def node_output(evidence_path: Path) -> Any:
    proc = subprocess.run(
        ["node", str(ROOT / "tools/evaluate.js"), str(PROFILE), str(evidence_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def emit(tmp: Path, ev_path: Path) -> str:
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "vtr/tools/vtr_emit.py"),
            "--profile",
            str(PROFILE),
            "--evidence",
            str(ev_path),
            "--key",
            str(tmp / "key.pem"),
            "--iss",
            "https://evaluator.example.com",
            "--sub",
            "spiffe://example.com/agents/drata-governed",
            "--mode",
            "test",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def verify(
    tmp: Path, jws: str, ev_path: Path
) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str]]:
    """The receipt checked by the Python and Node.js verifiers against the TRP profile and the evidence."""
    (tmp / "r.jws").write_text(jws)
    args = [str(tmp / "r.jws"), "--jwks", str(tmp / "jwks.json"), "--profile", str(PROFILE), "--evidence", str(ev_path)]
    pv = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_verify.py"), *args], capture_output=True, text=True)
    nv = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js"), *args], capture_output=True, text=True)
    return pv, nv


def tamper_checks(tmp: Path) -> None:
    """A receipt for policies at Active stops verifying once the evidence says Training."""
    ev = evidence_for(workspace(), ["SOC_2"])
    ev.update(ACTIVE)
    ev_path = tmp / "evidence.json"
    ev_path.write_text(json.dumps(ev))
    jws = emit(tmp, ev_path)
    pv, nv = verify(tmp, jws, ev_path)
    check(
        "a receipt for policies at Active verifies in both verifiers before any edit",
        pv.returncode == nv.returncode == 0 and pv.stdout.strip() == nv.stdout.strip() == "valid",
        (pv.stdout, nv.stdout),
    )
    ev_path.write_text(json.dumps({**ev, "drata_trust_ladder_stage": "Training"}))
    pv, nv = verify(tmp, jws, ev_path)
    check(
        "a receipt does not verify in either verifier against evidence edited after it was issued",
        pv.returncode != 0 and nv.returncode != 0 and pv.stdout.strip() != "valid",
        (pv.stdout, nv.stdout),
    )


def evaluation_checks(tmp: Path) -> None:
    key = vtr.Key.generate()  # type: ignore[no-untyped-call]
    (tmp / "key.pem").write_text(key.pem())
    (tmp / "jwks.json").write_text(json.dumps(key.jwks()))
    profile = trp.load_profile(PROFILE)
    names = set()
    standings: dict[str, Any] = {}
    for c in cases():
        names.add(c.name)
        ev = evidence_for(c.pages, c.tags, c.as_of)
        check(f"{c.name}: the adapter writes no agent field", not set(drata.UNSOURCED) & set(ev))
        for field, value in c.expect.items():
            check(f"{c.name}: {field} is {value}", ev.get(field) == value, ev.get(field))
        check(f"{c.name}: the owner names never reach the evidence", not any(n in json.dumps(ev) for n in PERSONAL))
        check(
            f"{c.name}: the problem list names every problem counted",
            len(ev["_source"]["problems"]) == ev["drata_record_problems"],
            ev["_source"]["problems"],
        )
        if c.agent is not None:
            ev.update(c.agent)
            ev["_source"]["set_by_hand"] = sorted(c.agent)
        ev_path = tmp / "evidence.json"
        ev_path.write_text(json.dumps(ev))
        py = trp.evaluate(profile, ev)
        js = node_output(ev_path)
        standings[c.name] = (py["standing"], py["hard_override"])
        check(f"{c.name}: both evaluators write the same output", strip(py) == strip(js), (strip(py), strip(js)))
        check(
            f"{c.name}: both evaluators write the same result_hash",
            py["evaluation"]["result_hash"] == js["evaluation"]["result_hash"],
        )
        check(
            f"{c.name}: the evaluators assign {c.band}" + (" with hard override" if c.override else ""),
            py["standing"] == c.band and py["hard_override"] is c.override,
            (py["standing"], py["hard_override"], py["hard_rules_triggered"]),
        )
        met = {r["rule"] for r in py["hard_rules_triggered"]}
        check(f"{c.name}: the hard rules met are {sorted(c.rules)}", met == c.rules, sorted(met))
        if c.agent is None:
            stage = [r for r in py["hard_rules_inconclusive"] if r["rule"] == "policy_not_enforcing"]
            check(
                f"{c.name}: with public records alone the enforcing rule is inconclusive for want of a stage",
                len(stage) == 1 and stage[0]["reason"] == "missing",
            )
        jws = emit(tmp, ev_path)
        pv, nv = verify(tmp, jws, ev_path)
        check(
            f"{c.name}: the receipt verifies in the Python and Node.js verifiers",
            pv.stdout.strip() == nv.stdout.strip() == "valid" and pv.returncode == nv.returncode == 0,
            (pv.stdout, nv.stdout),
        )
        claims = json.loads(vtr.unb64u(jws.split(".")[1]))  # type: ignore[no-untyped-call]
        check(
            f"{c.name}: the receipt's standing result is {c.result}",
            claims["standing"]["result"] == c.result,
            claims["standing"],
        )
        if c.agent is None:
            check(f"{c.name}: public records alone never meet the TRP profile", claims["standing"]["result"] != "meets")
    check("every case has its own name", len(names) == len(cases()))
    check(
        "the trust score moves no band, whatever its value",
        standings["a trust score of 0"]
        == standings["a trust score of 1000"]
        == standings["policies at Active on a current workspace"],
    )


# ---------------------------------------------------------------- command line


def cli_checks(tmp: Path) -> None:
    adapter = [sys.executable, str(ROOT / "adapters/drata/drata_trp.py")]
    files = ["--controls", str(CONTROLS), "--frameworks", str(FRAMEWORKS)]
    files += ["--monitoring-tests", str(TESTS), "--evidence", str(EVIDENCE)]
    proc = subprocess.run([*adapter, *files, "--as-of", AS_OF], capture_output=True, text=True)
    check(
        "the command line writes the same evidence as the module",
        proc.returncode == 0 and json.loads(proc.stdout) == evidence_for(documented(), []),
        proc.stderr,
    )
    again = subprocess.run([*adapter, *files, "--as-of", AS_OF], capture_output=True, text=True)
    check("the command line is deterministic for a given --as-of", again.stdout == proc.stdout)
    pages = subprocess.run(
        [*adapter, "--controls", str(CONTROLS), "--controls", str(CONTROLS), "--as-of", AS_OF],
        capture_output=True,
        text=True,
    )
    check(
        "a repeated --controls reads each file as one more page",
        pages.returncode == 0 and json.loads(pages.stdout)["drata_record_problems"] == 1,
        pages.stdout,
    )
    tagged = subprocess.run(
        [*adapter, *files, "--framework-tag", "SOC_2", "--framework-tag", "ISO420012023", "--as-of", AS_OF],
        capture_output=True,
        text=True,
    )
    check(
        "a repeated --framework-tag selects each tag",
        tagged.returncode == 0 and json.loads(tagged.stdout)["drata_framework_tags_missing"] == 1,
        tagged.stdout,
    )
    (tmp / "broken.json").write_text('{"data": ')
    (tmp / "array.json").write_text("[]")
    for name, args in (
        ("a response that is not JSON", ["--controls", str(tmp / "broken.json")]),
        ("a response that is a JSON array", ["--evidence", str(tmp / "array.json")]),
        ("no response at all", []),
        ("a framework tag with tests and no controls", ["--monitoring-tests", str(TESTS), "--framework-tag", "SOC_2"]),
        ("an --as-of time that is not UTC", ["--controls", str(CONTROLS), "--as-of", "2026-11-05T00:00:00+01:00"]),
    ):
        p = subprocess.run([*adapter, *args], capture_output=True, text=True)
        check(f"the command line exits 2 on {name}", p.returncode == 2 and p.stderr.startswith("drata_trp:"), p.stderr)


def main() -> int:
    fixture_checks()
    unit_checks()
    with tempfile.TemporaryDirectory() as d:
        evaluation_checks(Path(d))
        tamper_checks(Path(d))
        cli_checks(Path(d))
    print(f"Drata adapter: {passed} checks passed" + (f", {len(failed)} failed" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
