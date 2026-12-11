#!/usr/bin/env python3
"""TRP evidence adapter for the Cloud Security Alliance (CSA) Agent Registry.

Reads one agent record (the Agent Profile of Section 2 of the CSA Agent Registry Specification) and, when given,
the CSA Trust Profile the registry keeps for that agent (Section 3), and writes one flat TRP (Trust Requirements
Profile) evidence object. Both reference evaluators and the VTR (Verifiable Trust Receipt) emitter then judge the
agent against a TRP profile such as profiles/csa-registered-agent.trp.json.

    python adapters/csa/csa_trp.py agent.json --trust-profile trust-profile.json \\
        --trust-profile-url https://registry.example.com/v1/agents/a/trust-profile --as-of 2026-11-05T00:00:00Z

A CSA Trust Profile and a TRP profile are different things. The CSA Trust Profile is the registry's record of an
agent's certification, written by a certification authority. A TRP profile states the requirements a relying party
judges evidence against. This adapter reads the first and writes evidence for the second.

The adapter reads only fields the specification names. The specification gives no member names inside a
CapabilityAssessment entry, so the adapter reads an entry's result as the one documented result value among its
top-level string members. It gives no member that names the agent inside the CSA Trust Profile, so the binding to the
agent comes from the agent record's trustProfileRef and the URL the caller fetched the CSA Trust Profile from.

A field is left out only when the records carry nothing to compute it from, so a TRP profile that declares it
reports the assessment incomplete instead of reading silence as a pass. Problems name fields and never copy values,
so an owner's email address or other record content never reaches the evidence.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SPEC = {
    "name": "Cloud Security Alliance Agent Registry Specification",
    "url": "https://labs.cloudsecurityalliance.org/agentic/agentic-agent-registry-specification-v1/",
    "dated": "2026-03-27",
    "status": "draft",
    "retrieved": "2026-11-04",
}
ADAPTER = {"name": "csa-agent-registry", "version": "1.0.0", "spec": SPEC}

# Section 2, Agent Profile Schema. Every field the table marks Mandatory, in table order.
MANDATORY = (
    "agentId",
    "displayName",
    "agentVersion",
    "frameworkId",
    "frameworkVersion",
    "foundationModelId",
    "foundationModelVersion",
    "capabilities",
    "toolAccessList",
    "permissionBoundaries",
    "owningOrganization",
    "ownerEmail",
    "deploymentContext",
    "behavioralFingerprints",
    "registrationTimestamp",
    "lastModifiedTimestamp",
    "status",
)
OPTIONAL = ("trustProfileRef", "lineageRef", "svid", "externalCertifications", "metadata")
STATUSES = ("active", "suspended", "deprecated", "revoked")

# Section 3, Trust Profiles. The table gives field names and descriptions and no types.
TRUST_PROFILE_FIELDS = (
    "certificationStatus",
    "certificationDate",
    "certificationExpiry",
    "certifyingBody",
    "evaluatedCapabilities",
    "knownLimitations",
    "certificationConditions",
    "recertificationTriggers",
    "aiCaiqRef",
    "iso42001CertRef",
    "behavioralTestResults",
    "trustProfileVersion",
    "vcProof",
)
CERTIFICATION_LEVELS = {"none": 0, "level1_self_assessment": 1, "level2_iso42001": 2, "level2_valid_ai_ted": 2}
ASSESSMENT_RESULTS = ("verified", "partially_verified", "unverified", "contradicted")
LISTS = {
    "knownLimitations": "csa_known_limitations",
    "certificationConditions": "csa_certification_conditions",
    "recertificationTriggers": "csa_recertification_triggers",
}

# Semantic Versioning 2.0.0, the regular expression semver.org publishes.
SEMVER = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?"
)
DATE_TIME = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:([Zz])|([+-])(\d{2}):(\d{2}))?"
)
DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
SECONDS_PER_DAY = 86400


class RecordError(ValueError):
    pass


def parse_utc(value: object, date_only: bool = False) -> dt.datetime | None:
    """An ISO 8601 time in UTC, or None when the value is not one. A time must end in Z or carry the offset +00:00 or
    -00:00. With date_only, a bare date is read as the start of that day in UTC, the way the specification describes
    certificationDate and certificationExpiry as a UTC date."""
    if not isinstance(value, str):
        return None
    m = DATE_TIME.fullmatch(value)
    try:
        if m:
            if not m.group(8) and not (m.group(9) and m.group(10) == "00" and m.group(11) == "00"):
                return None
            year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
            micro = int((m.group(7) or "0")[:6].ljust(6, "0"))
            return dt.datetime(year, month, day, hour, minute, second, micro, tzinfo=dt.timezone.utc)
        d = DATE.fullmatch(value)
        if date_only and d:
            return dt.datetime(int(d.group(1)), int(d.group(2)), int(d.group(3)), tzinfo=dt.timezone.utc)
    except ValueError:
        return None
    return None


def is_uri(value: object) -> bool:
    """An absolute URI with a scheme and something after it, such as https://host/path or spiffe://domain/path."""
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return False
    parts = urlsplit(value)
    return bool(parts.scheme) and bool(parts.netloc or parts.path)


def is_spiffe_id(value: object) -> bool:
    """A SPIFFE ID, spiffe:// followed by a trust domain, which Section 2 requires of agentId."""
    return (
        isinstance(value, str) and is_uri(value) and urlsplit(value).scheme == "spiffe" and bool(urlsplit(value).netloc)
    )


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _objects(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(x, dict) for x in value)


# Section 2 type column, as checks. A field that fails its check counts as a problem and is not read further.
AGENT_CHECKS: dict[str, tuple[str, Callable[[Any], bool]]] = {
    "agentId": ("is not a SPIFFE ID", is_spiffe_id),
    "displayName": ("is not a non-empty string", _text),
    "agentVersion": ("is not a semantic version", lambda v: isinstance(v, str) and SEMVER.fullmatch(v) is not None),
    "frameworkId": ("is not a URI", is_uri),
    "frameworkVersion": ("is not a non-empty string", _text),
    "foundationModelId": ("is not a non-empty string", _text),
    "foundationModelVersion": ("is not a non-empty string", _text),
    "capabilities": (
        "is not an array of capability declarations",
        lambda v: _objects(v) and all("capabilityType" not in x or _text(x["capabilityType"]) for x in v),
    ),
    "toolAccessList": ("is not an array of objects", _objects),
    "permissionBoundaries": ("is not an object", lambda v: isinstance(v, dict)),
    "owningOrganization": ("is not an object", lambda v: isinstance(v, dict)),
    "ownerEmail": ("is not a non-empty string", _text),
    "deploymentContext": ("is not an object", lambda v: isinstance(v, dict)),
    "behavioralFingerprints": ("is not an array of objects", _objects),
    "registrationTimestamp": ("is not an ISO 8601 time in UTC", lambda v: parse_utc(v) is not None),
    "lastModifiedTimestamp": ("is not an ISO 8601 time in UTC", lambda v: parse_utc(v) is not None),
    "status": ("is not one of active, suspended, deprecated or revoked", lambda v: v in STATUSES),
    "trustProfileRef": ("is not a URI", is_uri),
    "lineageRef": ("is not a URI", is_uri),
    "svid": ("is not a non-empty string", _text),
    "externalCertifications": ("is not an array", lambda v: isinstance(v, list)),
    "metadata": (
        "is not a map of strings",
        lambda v: isinstance(v, dict) and all(isinstance(x, str) for x in v.values()),
    ),
}


def check_agent(record: Mapping[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """Problems with an agent record, and the fields that passed their checks."""
    problems: list[str] = []
    good: dict[str, Any] = {}
    for name in MANDATORY + OPTIONAL:
        if name not in record:
            if name in MANDATORY:
                problems.append(f"{name} is missing")
            continue
        message, ok = AGENT_CHECKS[name]
        if ok(record[name]):
            good[name] = record[name]
        else:
            problems.append(f"{name} {message}")
    registered = parse_utc(good.get("registrationTimestamp"))
    modified = parse_utc(good.get("lastModifiedTimestamp"))
    if registered and modified and modified < registered:
        problems.append("lastModifiedTimestamp is earlier than registrationTimestamp")
    return problems, good


def assessment_result(entry: object) -> str | None:
    """The result of one CapabilityAssessment entry. The specification lists the result values and names no member
    for them, so the result is the one documented value among the entry's top-level string members, or None when
    there is none or more than one."""
    if not isinstance(entry, dict):
        return None
    found = {v for v in entry.values() if isinstance(v, str) and v in ASSESSMENT_RESULTS}
    return found.pop() if len(found) == 1 else None


def check_trust_profile(record: Mapping[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """Problems with a CSA Trust Profile, and the fields that passed their checks. The table gives no types, so the
    checks follow the descriptions. certificationStatus takes its four documented values, the two certification
    dates are UTC dates, evaluatedCapabilities is an array, the three list fields are lists and the two references
    are URIs."""
    problems: list[str] = []
    good: dict[str, Any] = {}
    status = record.get("certificationStatus")
    if "certificationStatus" in record:
        if isinstance(status, str) and status in CERTIFICATION_LEVELS:
            good["certificationStatus"] = status
        else:
            problems.append("certificationStatus is not one of the four documented values")
    for name in ("certificationDate", "certificationExpiry"):
        if name in record:
            t = parse_utc(record[name], date_only=True)
            if t is None:
                problems.append(f"{name} is not a UTC date")
            else:
                good[name] = t
    if (
        "certificationDate" in good
        and "certificationExpiry" in good
        and good["certificationExpiry"] < good["certificationDate"]
    ):
        problems.append("certificationExpiry is earlier than certificationDate")
    if "evaluatedCapabilities" in record:
        if isinstance(record["evaluatedCapabilities"], list):
            good["evaluatedCapabilities"] = record["evaluatedCapabilities"]
        else:
            problems.append("evaluatedCapabilities is not an array")
    for name in LISTS:
        if name in record:
            if isinstance(record[name], list):
                good[name] = record[name]
            else:
                problems.append(f"{name} is not a list")
    for name in ("aiCaiqRef", "iso42001CertRef"):
        if name in record and not is_uri(record[name]):
            problems.append(f"{name} is not a URI")
    if "trustProfileVersion" in record:
        version = record["trustProfileVersion"]
        if isinstance(version, str) and SEMVER.fullmatch(version):
            good["trustProfileVersion"] = version
        else:
            problems.append("trustProfileVersion is not a semantic version")
    return problems, good


def _days(delta: dt.timedelta) -> float:
    return round(delta.total_seconds() / SECONDS_PER_DAY, 3)


def evidence(
    agent: Mapping[str, Any],
    trust_profile: Mapping[str, Any] | None = None,
    trust_profile_url: str | None = None,
    as_of: dt.datetime | None = None,
) -> dict[str, Any]:
    """TRP evidence for one agent record and, when given, its CSA Trust Profile, measured at as_of (default now)."""
    if not isinstance(agent, Mapping):
        raise RecordError("the agent record is not a JSON object")
    if trust_profile is not None and not isinstance(trust_profile, Mapping):
        raise RecordError("the CSA Trust Profile is not a JSON object")
    if trust_profile_url is not None and trust_profile is None:
        raise RecordError("a CSA Trust Profile URL needs the CSA Trust Profile it names")
    now = as_of or dt.datetime.now(dt.timezone.utc)
    agent_problems, a = check_agent(agent)
    out: dict[str, Any] = {"csa_record_problems": len(agent_problems)}
    if "status" in a:
        out["csa_agent_status"] = a["status"]
        out["csa_agent_active"] = a["status"] == "active"
    ref = a.get("trustProfileRef")
    out["csa_trust_profile_referenced"] = ref is not None
    if "capabilities" in a:
        out["csa_capabilities_declared"] = len(a["capabilities"])
    trust_problems: list[str] = []
    t: dict[str, Any] = {}
    if trust_profile is not None:
        trust_problems, t = check_trust_profile(trust_profile)
        out["csa_trust_profile_problems"] = len(trust_problems)
        if trust_profile_url is not None:
            out["csa_trust_profile_ref_matches"] = ref is not None and ref == trust_profile_url
        if "certificationStatus" in t:
            out["csa_certification_status"] = t["certificationStatus"]
            out["csa_certification_level"] = CERTIFICATION_LEVELS[t["certificationStatus"]]
        if "certificationExpiry" in t:
            out["csa_certification_expired"] = now >= t["certificationExpiry"]
            out["csa_certification_days_remaining"] = _days(t["certificationExpiry"] - now)
        modified = parse_utc(a.get("lastModifiedTimestamp"))
        if "certificationDate" in t and modified is not None:
            out["csa_record_modified_after_certification"] = modified > t["certificationDate"]
        if "evaluatedCapabilities" in t:
            results = [assessment_result(e) for e in t["evaluatedCapabilities"]]
            assessed = len(results)
            out["csa_capabilities_assessed"] = assessed
            out["csa_capabilities_contradicted"] = results.count("contradicted")
            out["csa_capabilities_unverified"] = results.count("unverified")
            out["csa_capability_assessments_unreadable"] = results.count(None)
            if assessed:
                out["csa_capabilities_verified_ratio"] = round(results.count("verified") / assessed, 6)
            if "csa_capabilities_declared" in out:
                out["csa_capabilities_unassessed"] = max(out["csa_capabilities_declared"] - assessed, 0)
        for name, field in LISTS.items():
            if name in t:
                out[field] = len(t[name])
    out["_source"] = {
        "adapter": ADAPTER,
        "agent_id": a.get("agentId"),
        "agent_version": a.get("agentVersion"),
        "trust_profile_ref": ref,
        "trust_profile_url": trust_profile_url,
        "trust_profile_version": t.get("trustProfileVersion"),
        "as_of": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "record_problems": agent_problems,
        "trust_profile_problems": trust_problems,
        "unrecognized_fields": sorted(k for k in agent if k not in MANDATORY + OPTIONAL),
    }
    return out


def read_object(path: str, label: str) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as err:
        raise RecordError(f"the {label} is not JSON ({err.msg})") from None
    if not isinstance(value, dict):
        raise RecordError(f"the {label} is not a JSON object")
    return value


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Turn a CSA Agent Registry record into TRP evidence.")
    ap.add_argument("agent", help="the agent record, a CSA Agent Profile as JSON")
    ap.add_argument("--trust-profile", help="the CSA Trust Profile the registry keeps for the agent, as JSON")
    ap.add_argument("--trust-profile-url", help="the URL the CSA Trust Profile was fetched from")
    ap.add_argument("--as-of", help="ISO 8601 time in UTC the certification is judged at, default now")
    args = ap.parse_args(argv)
    try:
        as_of = parse_utc(args.as_of) if args.as_of else None
        if args.as_of and as_of is None:
            raise RecordError("--as-of is not an ISO 8601 time in UTC")
        agent = read_object(args.agent, "agent record")
        trust = read_object(args.trust_profile, "CSA Trust Profile") if args.trust_profile else None
        out = evidence(agent, trust, args.trust_profile_url, as_of)
    except RecordError as err:
        print(f"csa_trp: {err}", file=sys.stderr)
        return 2
    json.dump(out, sys.stdout, indent=2, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
