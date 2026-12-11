#!/usr/bin/env python3
"""Checks the TRP evidence adapter for the Cloud Security Alliance (CSA) Agent Registry.

The agent record fixture is the Section 2 example of the CSA Agent Registry Specification, rebuilt as
adapters/csa/fixtures/sources.json records. The specification shows no CSA Trust Profile, so that fixture is built
from the Section 3 field names. Variants are made in memory by removing or editing fields. For each one the Python
and Node.js evaluators must agree, and a receipt from the VTR emitter must verify in the Python and Node.js
verifiers with the TRP profile and the evidence.

    pip install jsonschema cryptography && python tests/csa_check.py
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
sys.path.insert(0, str(ROOT / "adapters" / "csa"))
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import csa_trp as csa  # noqa: E402
import evaluate as trp  # noqa: E402  the Python reference evaluator, tools/evaluate.py

import vtr  # noqa: E402

FIXTURES = ROOT / "adapters" / "csa" / "fixtures"
EXAMPLE = FIXTURES / "agent-profile-contract-review.json"
REFERENCED = FIXTURES / "agent-profile-contract-review-referenced.json"
TRUST = FIXTURES / "trust-profile-contract-review.json"
PROFILE = ROOT / "adapters" / "csa" / "profiles" / "csa-registered-agent.trp.json"
URL = "https://registry.example.com/trust-profiles/contract-review-prod"
OWNER = "legal-ai-team@acme-corp.com"
AS_OF = "2026-11-05T00:00:00Z"
VOLATILE = {"evaluated_at", "evaluator"}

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
    t = csa.parse_utc(text)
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
    except csa.RecordError:
        return True
    return False


# ---------------------------------------------------------------- fixtures and the TRP profile


def fixture_checks() -> None:
    import jsonschema  # type: ignore[import-untyped]

    schema = json.loads((ROOT / "schema/trp.schema.json").read_text())
    errors = [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(load(PROFILE))]
    check("the starter TRP profile validates against the TRP schema", not errors, errors[:3])
    sources = load(FIXTURES / "sources.json")
    for name, entry in sources["fixtures"].items():
        digest = hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest()
        check(f"{name} has the digest sources.json records", digest == entry["sha256"], digest)
    spec = sources["specification"]
    check(
        "sources.json records the specification's URL and both its dates",
        spec["url"] == csa.SPEC["url"]
        and spec["page_header"].startswith("White Paper | " + csa.SPEC["dated"])
        and spec["retrieved"] == csa.SPEC["retrieved"],
    )
    example = load(EXAMPLE)
    check(
        "the example fixture has the 41 values the specification's example has",
        len(list(leaves(example))) == sources["fixtures"][EXAMPLE.name]["leaves"] == 41,
    )
    check(
        "the example uses only Section 2 fields and its $schema",
        set(example) - {"$schema"} <= set(csa.MANDATORY + csa.OPTIONAL),
        set(example) - set(csa.MANDATORY),
    )
    check("the example carries every mandatory field", set(csa.MANDATORY) <= set(example))
    referenced = load(REFERENCED)
    check(
        "the referenced record is the example plus trustProfileRef",
        {k: v for k, v in referenced.items() if k != "trustProfileRef"} == example
        and referenced["trustProfileRef"] == URL,
    )
    check(
        "the built CSA Trust Profile uses only Section 3 field names", set(load(TRUST)) <= set(csa.TRUST_PROFILE_FIELDS)
    )
    text = PROFILE.read_text()
    check(
        "the TRP profile never calls itself a Trust Profile",
        "Trust Profile" not in text.replace("CSA Trust Profile", "").replace("Trust Requirements Profile", ""),
    )


# ---------------------------------------------------------------- adapter functions


def unit_checks() -> None:
    check("Z is UTC", csa.parse_utc("2026-03-15T14:30:00Z") == dt.datetime(2026, 3, 15, 14, 30, tzinfo=dt.timezone.utc))
    check(
        "+00:00 and -00:00 are UTC",
        csa.parse_utc("2026-03-15T14:30:00+00:00")
        == csa.parse_utc("2026-03-15T14:30:00-00:00")
        == at("2026-03-15T14:30:00Z"),
    )
    check(
        "a fraction of a second is read",
        csa.parse_utc("2026-03-15T14:30:00.25Z") == at("2026-03-15T14:30:00Z") + dt.timedelta(milliseconds=250),
    )
    check("an offset other than UTC is refused", csa.parse_utc("2026-03-15T14:30:00+05:00") is None)
    check("a time with no offset is refused", csa.parse_utc("2026-03-15T14:30:00") is None)
    check("a date that does not exist is refused", csa.parse_utc("2026-02-30T00:00:00Z") is None)
    check("a bare date is refused where a time is needed", csa.parse_utc("2027-03-16") is None)
    check(
        "a bare date is the start of that day in UTC where a date is allowed",
        csa.parse_utc("2027-03-16", date_only=True) == at("2027-03-16T00:00:00Z"),
    )
    check("a value that is not text is no time", csa.parse_utc(20260315) is None)
    check("a SPIFFE ID passes", csa.is_spiffe_id("spiffe://acme-corp.internal/agents/contract-review/prod"))
    check("an https URL is no SPIFFE ID", not csa.is_spiffe_id("https://acme-corp.internal/agents/contract-review"))
    check("a SPIFFE ID needs a trust domain", not csa.is_spiffe_id("spiffe:///agents/x"))
    check("a URI with spaces is refused", not csa.is_uri("https://example.com/a b"))
    check("a relative reference is no URI", not csa.is_uri("trust-profiles/contract-review-prod"))
    check(
        "one documented result is read",
        csa.assessment_result({"capabilityType": "x", "result": "contradicted"}) == "contradicted",
    )
    check(
        "two documented results make an entry unreadable",
        csa.assessment_result({"a": "verified", "b": "unverified"}) is None,
    )
    check(
        "the same result in two members is still one result",
        csa.assessment_result({"a": "verified", "b": "verified"}) == "verified",
    )
    check("an entry with no documented result is unreadable", csa.assessment_result({"result": "passed"}) is None)
    check("a nested result is not read", csa.assessment_result({"outcome": {"result": "verified"}}) is None)
    check("an entry that is not an object is unreadable", csa.assessment_result("verified") is None)
    check("a record that is not an object is refused", raises(csa.evidence, ["not", "a", "record"]))
    check("a CSA Trust Profile that is not an object is refused", raises(csa.evidence, load(EXAMPLE), []))
    check(
        "a CSA Trust Profile URL with no CSA Trust Profile is refused", raises(csa.evidence, load(EXAMPLE), None, URL)
    )
    odd = csa.evidence(load(REFERENCED), {"certificationStatus": ["level2_iso42001"], "evaluatedCapabilities": {}}, URL)
    check(
        "a certification status or assessment list of the wrong JSON type is a problem",
        odd["csa_trust_profile_problems"] == 2 and "csa_certification_level" not in odd,
        odd["_source"],
    )
    odd = csa.evidence(edited(load(REFERENCED), status=["active"], capabilities=[{"capabilityType": 7}]))
    check(
        "a status or capability declaration of the wrong JSON type is a problem",
        odd["csa_record_problems"] == 2 and "csa_agent_active" not in odd and "csa_capabilities_declared" not in odd,
    )


# ---------------------------------------------------------------- variants


class Case(NamedTuple):
    name: str
    agent: dict[str, Any]
    trust: dict[str, Any] | None
    url: str | None
    as_of: str
    result: str  # the VTR standing result
    band: str  # the band both evaluators assign
    override: bool  # whether a hard rule was met
    expect: dict[str, Any]  # evidence fields and the values they must have, None meaning absent


def edited(base: dict[str, Any], **changes: Any) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in changes.items():
        if value is ...:
            out.pop(key, None)
        else:
            out[key] = value
    return out


def cases() -> list[Case]:
    example, ref, trust = load(EXAMPLE), load(REFERENCED), load(TRUST)
    third = [
        *ref["capabilities"],
        {"capabilityType": "redlining", "description": "Proposes edits", "scope": "contract_risk"},
    ]

    def caps(*results: str) -> list[dict[str, str]]:
        """CapabilityAssessment entries for the first declared capabilities, one result each."""
        return [
            {"capabilityType": c["capabilityType"], "result": x}
            for c, x in zip(ref["capabilities"], results, strict=False)
        ]

    return [
        Case(
            "the specification's example alone",
            example,
            None,
            None,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {
                "csa_record_problems": 0,
                "csa_agent_active": True,
                "csa_trust_profile_referenced": False,
                "csa_capabilities_declared": 2,
                "csa_certification_level": None,
                "csa_trust_profile_problems": None,
            },
        ),
        Case(
            "a certified agent",
            ref,
            trust,
            URL,
            AS_OF,
            "meets",
            "good",
            False,
            {
                "csa_certification_level": 2,
                "csa_certification_expired": False,
                "csa_certification_days_remaining": 131.0,
                "csa_capabilities_verified_ratio": 1.0,
                "csa_capabilities_unassessed": 0,
                "csa_trust_profile_ref_matches": True,
                "csa_record_modified_after_certification": False,
                "csa_known_limitations": 2,
                "csa_certification_conditions": 2,
                "csa_recertification_triggers": 5,
            },
        ),
        Case(
            "a certification inside 30 days of lapsing",
            ref,
            trust,
            URL,
            "2027-03-01T00:00:00Z",
            "meets",
            "review",
            False,
            {"csa_certification_days_remaining": 15.0, "csa_certification_expired": False},
        ),
        Case(
            "an expired certification",
            ref,
            trust,
            URL,
            "2027-04-01T00:00:00Z",
            "does_not_meet",
            "failing",
            True,
            {"csa_certification_expired": True, "csa_certification_days_remaining": -16.0},
        ),
        Case(
            "a certification on the day it lapses",
            ref,
            trust,
            URL,
            "2027-03-16T00:00:00Z",
            "does_not_meet",
            "failing",
            True,
            {"csa_certification_expired": True, "csa_certification_days_remaining": 0.0},
        ),
        Case(
            "a self-assessment",
            ref,
            edited(trust, certificationStatus="level1_self_assessment"),
            URL,
            AS_OF,
            "meets",
            "review",
            False,
            {"csa_certification_level": 1, "csa_certification_status": "level1_self_assessment"},
        ),
        Case(
            "no certification",
            ref,
            edited(trust, certificationStatus="none"),
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            False,
            {"csa_certification_level": 0},
        ),
        Case(
            "a contradicted capability",
            ref,
            edited(trust, evaluatedCapabilities=caps("verified", "contradicted")),
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_capabilities_contradicted": 1},
        ),
        Case(
            "a partly verified capability",
            ref,
            edited(trust, evaluatedCapabilities=caps("verified", "partially_verified")),
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            False,
            {"csa_capabilities_verified_ratio": 0.5},
        ),
        Case(
            "an unverified capability out of three",
            edited(ref, capabilities=third),
            edited(
                trust,
                evaluatedCapabilities=[
                    *caps("verified", "verified"),
                    {"capabilityType": "redlining", "result": "unverified"},
                ],
            ),
            URL,
            AS_OF,
            "meets",
            "review",
            False,
            {
                "csa_capabilities_unverified": 1,
                "csa_capabilities_verified_ratio": 0.666667,
                "csa_capabilities_unassessed": 0,
            },
        ),
        Case(
            "an assessment with no readable result",
            ref,
            edited(
                trust,
                evaluatedCapabilities=[caps("verified")[0], {"capabilityType": "risk_flagging", "result": "passed"}],
            ),
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            False,
            {"csa_capability_assessments_unreadable": 1, "csa_capabilities_verified_ratio": 0.5},
        ),
        Case(
            "a capability added after certification",
            edited(ref, capabilities=third, lastModifiedTimestamp="2026-06-01T09:00:00Z"),
            trust,
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_capabilities_unassessed": 1, "csa_record_modified_after_certification": True},
        ),
        Case(
            "an empty assessment list",
            ref,
            edited(trust, evaluatedCapabilities=[]),
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            False,
            {"csa_capabilities_assessed": 0, "csa_capabilities_unassessed": 2, "csa_capabilities_verified_ratio": None},
        ),
        Case(
            "a suspended agent",
            edited(ref, status="suspended"),
            trust,
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_agent_active": False, "csa_agent_status": "suspended"},
        ),
        Case(
            "a revoked agent",
            edited(ref, status="revoked"),
            trust,
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_agent_active": False},
        ),
        Case(
            "a record missing its status",
            edited(ref, status=...),
            trust,
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_record_problems": 1, "csa_agent_active": None, "csa_agent_status": None},
        ),
        Case(
            "a record missing its capabilities and owner",
            edited(ref, capabilities=..., ownerEmail=...),
            trust,
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_record_problems": 2, "csa_capabilities_declared": None, "csa_capabilities_unassessed": None},
        ),
        Case(
            "a record with malformed fields",
            edited(
                ref,
                status="retired",
                registrationTimestamp="2026-03-15T14:30:00",
                agentId="https://acme-corp.com/agent",
                agentVersion="v2",
                trustProfileRef="trust-profiles/contract-review-prod",
            ),
            trust,
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_record_problems": 5, "csa_trust_profile_referenced": False, "csa_trust_profile_ref_matches": False},
        ),
        Case(
            "a record modified before it was registered",
            edited(ref, lastModifiedTimestamp="2026-03-01T00:00:00Z"),
            trust,
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_record_problems": 1},
        ),
        Case(
            "a malformed CSA Trust Profile",
            ref,
            edited(trust, certificationStatus="level3", certificationExpiry="next year", knownLimitations="none"),
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {
                "csa_trust_profile_problems": 3,
                "csa_certification_level": None,
                "csa_certification_expired": None,
                "csa_known_limitations": None,
            },
        ),
        Case(
            "a CSA Trust Profile that expires before it was issued",
            ref,
            edited(trust, certificationExpiry="2026-01-01"),
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_trust_profile_problems": 1, "csa_certification_expired": True},
        ),
        Case(
            "a CSA Trust Profile fetched from another URL",
            ref,
            trust,
            "https://other.example.com/trust-profiles/x",
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_trust_profile_ref_matches": False},
        ),
        Case(
            "a CSA Trust Profile with no source URL",
            ref,
            trust,
            None,
            AS_OF,
            "incomplete",
            "failing",
            False,
            {"csa_trust_profile_ref_matches": None},
        ),
        Case(
            "an empty CSA Trust Profile",
            ref,
            {},
            URL,
            AS_OF,
            "incomplete",
            "failing",
            False,
            {"csa_trust_profile_problems": 0, "csa_certification_level": None},
        ),
        Case(
            "a CSA Trust Profile for a record with no reference",
            example,
            trust,
            URL,
            AS_OF,
            "does_not_meet",
            "failing",
            True,
            {"csa_trust_profile_referenced": False, "csa_trust_profile_ref_matches": False},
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


def evaluation_checks(tmp: Path) -> None:
    key = vtr.Key.generate()  # type: ignore[no-untyped-call]
    (tmp / "key.pem").write_text(key.pem())
    (tmp / "jwks.json").write_text(json.dumps(key.jwks()))
    profile = trp.load_profile(PROFILE)
    names = set()
    for c in cases():
        names.add(c.name)
        ev = csa.evidence(c.agent, c.trust, c.url, at(c.as_of))
        for field, value in c.expect.items():
            check(f"{c.name}: {field} is {value}", ev.get(field) == value, ev.get(field))
        check(f"{c.name}: the owner's email address never reaches the evidence", OWNER not in json.dumps(ev))
        check(
            f"{c.name}: the problem lists name every problem counted",
            len(ev["_source"]["record_problems"]) == ev["csa_record_problems"]
            and len(ev["_source"]["trust_profile_problems"]) == ev.get("csa_trust_profile_problems", 0),
        )
        ev_path = tmp / "evidence.json"
        ev_path.write_text(json.dumps(ev))
        py = trp.evaluate(profile, ev)
        js = node_output(ev_path)
        check(f"{c.name}: both evaluators write the same output", strip(py) == strip(js), (strip(py), strip(js)))
        check(
            f"{c.name}: both evaluators write the same result_hash",
            py["evaluation"]["result_hash"] == js["evaluation"]["result_hash"],
        )
        check(
            f"{c.name}: the evaluators assign {c.band}" + (" with hard override" if c.override else ""),
            py["standing"] == c.band and py["hard_override"] is c.override,
            (py["standing"], py["hard_override"]),
        )
        jws = subprocess.run(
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
                "spiffe://acme-corp.internal/agents/contract-review/prod",
                "--mode",
                "test",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        (tmp / "r.jws").write_text(jws)
        args = [
            str(tmp / "r.jws"),
            "--jwks",
            str(tmp / "jwks.json"),
            "--profile",
            str(PROFILE),
            "--evidence",
            str(ev_path),
        ]
        pv = subprocess.run(
            [sys.executable, str(ROOT / "vtr/tools/vtr_verify.py"), *args], capture_output=True, text=True
        )
        nv = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js"), *args], capture_output=True, text=True)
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
    check("every case has its own name", len(names) == len(cases()))


# ---------------------------------------------------------------- command line


def cli_checks(tmp: Path) -> None:
    adapter = [sys.executable, str(ROOT / "adapters/csa/csa_trp.py")]
    proc = subprocess.run(
        [*adapter, str(REFERENCED), "--trust-profile", str(TRUST), "--trust-profile-url", URL, "--as-of", AS_OF],
        capture_output=True,
        text=True,
    )
    check(
        "the command line writes the same evidence as the module",
        proc.returncode == 0 and json.loads(proc.stdout) == csa.evidence(load(REFERENCED), load(TRUST), URL, at(AS_OF)),
        proc.stderr,
    )
    again = subprocess.run(
        [*adapter, str(REFERENCED), "--trust-profile", str(TRUST), "--trust-profile-url", URL, "--as-of", AS_OF],
        capture_output=True,
        text=True,
    )
    check("the command line is deterministic for a given --as-of", again.stdout == proc.stdout)
    (tmp / "broken.json").write_text('{"agentId": ')
    (tmp / "array.json").write_text("[]")
    for name, args in (
        ("an agent record that is not JSON", [str(tmp / "broken.json")]),
        ("an agent record that is a JSON array", [str(tmp / "array.json")]),
        ("a CSA Trust Profile that is a JSON array", [str(EXAMPLE), "--trust-profile", str(tmp / "array.json")]),
        ("a CSA Trust Profile URL with no CSA Trust Profile", [str(EXAMPLE), "--trust-profile-url", URL]),
        ("an --as-of time that is not UTC", [str(EXAMPLE), "--as-of", "2026-11-05T00:00:00+01:00"]),
    ):
        p = subprocess.run([*adapter, *args], capture_output=True, text=True)
        check(f"the command line exits 2 on {name}", p.returncode == 2 and p.stderr.startswith("csa_trp:"), p.stderr)


def main() -> int:
    fixture_checks()
    unit_checks()
    with tempfile.TemporaryDirectory() as d:
        evaluation_checks(Path(d))
        cli_checks(Path(d))
    print(f"CSA Agent Registry adapter: {passed} checks passed" + (f", {len(failed)} failed" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
