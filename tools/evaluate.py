"""Reference TRP evaluator.

Loads a Trust Requirements Profile, evaluates a data sample against its
scored signals, hard rules, and drift window, and produces a standing
from the profile's declared bands.

This is a reference implementation, not a production evaluation source.
It demonstrates that TRP profiles are machine-actionable: any conforming
evaluator reading the same profile and evidence reaches the same result.

Usage:
    python3 evaluate.py profiles/manufacturing-safety.json sample.json
    python3 evaluate.py --generate-sample profiles/manufacturing-safety.json
"""

from __future__ import annotations

import argparse
import calendar
import copy
import json
import math
import os
import re
import sys
from collections import deque
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
import hashlib
import datetime
from typing import Any


class UnsupportedProfileError(ValueError):
    """Raised when a profile uses a feature this evaluator does not support.

    Section 3.1 requires rejecting a specification version the consumer does
    not read, and Section 7.1 requires rejecting a profile that lists a
    critical extension the consumer does not implement.
    """


class InvalidProfileError(ValueError):
    """Raised when a profile breaks the rules a consumer MUST check.

    The Conformance section requires a consumer to reject an invalid document,
    so the evaluator checks every profile before it evaluates anything.
    """


class InvalidEvidenceError(ValueError):
    """Raised when the evidence is not a JSON object of named values."""


class DuplicateMemberError(ValueError):
    """Raised when one JSON object repeats a member name. JSON parsers differ
    on which duplicate they keep, so neither evaluator reads such a file."""

    def __init__(self) -> None:
        super().__init__("repeats a member name inside one object")


class InvalidJsonError(ValueError):
    """Raised when a file is not strict UTF-8 JSON."""


# The largest integer magnitude a double holds exactly. JSON integers beyond it
# read differently in Python and in JavaScript, so neither evaluator scores them.
SAFE_INTEGER = 2 ** 53


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON value")


MAX_DEPTH = 256  # the deepest nesting of arrays and objects either evaluator reads
_STRING = re.compile(r'"(?:[^"\\]|\\[\s\S])*"')


def json_depth(text: str) -> int:
    """The deepest nesting of arrays and objects in JSON text, counted outside strings."""
    depth = deepest = 0
    for c in re.findall(r"[\[\]{}]", _STRING.sub("", text)):
        depth += 1 if c in "[{" else -1
        deepest = max(deepest, depth)
    return deepest


_SURROGATE = re.compile("[\ud800-\udfff]")


def has_lone_surrogate(value: Any) -> bool:
    """Whether any string or member name in a JSON value holds a lone
    surrogate. A JSON escape such as \\ud800 can name one, and it has no UTF-8
    form, so Section 2 rules it out. json.loads joins a valid surrogate pair
    into one character, so every surrogate left over is a lone one."""
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if _SURROGATE.search(v):
                return True
        elif isinstance(v, dict):
            for k, x in v.items():
                if isinstance(k, str) and _SURROGATE.search(k):
                    return True
                stack.append(x)
        elif isinstance(v, list):
            stack.extend(v)
    return False


def parse_json(text: str | bytes) -> Any:
    """Parse JSON text, refusing NaN, Infinity and a repeated member name.
    A repeated name is reported only after the whole text parses, so text that
    is not JSON at all gets the same error in Python and in Node.js."""
    repeated = False

    def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal repeated
        obj = dict(pairs)
        if len(obj) != len(pairs):
            repeated = True
        return obj

    value = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=members)
    if repeated:
        raise DuplicateMemberError()
    return value


PARSE_DEPTH = 64  # the deepest nesting that parse_json_bounded reads, for objects that arrive from outside


def _unsafe_integer(value: Any) -> bool:
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, int) and not isinstance(v, bool):
            if abs(v) > SAFE_INTEGER:
                return True
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return False


def parse_json_nested(text: str | bytes, max_depth: int = PARSE_DEPTH) -> Any:
    """parse_json that first refuses nesting deeper than max_depth. A reader that checks the values itself, such as the receipt
    verifier, uses this one and keeps its own reasons for a large integer or a repeated member name."""
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    if json_depth(text) > max_depth:
        raise InvalidJsonError(f"the JSON is nested deeper than {max_depth} levels")
    return parse_json(text)


def parse_json_bounded(text: str | bytes, max_depth: int = PARSE_DEPTH) -> Any:
    """parse_json for an object that arrives from outside, such as an evidence source. It refuses, with one InvalidJsonError,
    nesting deeper than max_depth, an integer beyond 2^53 in magnitude and a lone surrogate. Both evaluators read the same
    limits, so an object that one refuses the other refuses."""
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    if json_depth(text) > max_depth:
        raise InvalidJsonError(f"the JSON is nested deeper than {max_depth} levels")
    try:
        value = parse_json(text)
    except InvalidJsonError:
        raise
    except (ValueError, RecursionError):
        raise InvalidJsonError("the JSON is not strict JSON within the limits") from None
    if _unsafe_integer(value) or has_lone_surrogate(value):
        raise InvalidJsonError("the JSON is not strict JSON within the limits")
    return value


def load_json(path: Path) -> Any:
    """Parse a JSON file as strict UTF-8 JSON, refusing NaN, Infinity, a
    repeated member name, lone surrogates and nesting deeper than MAX_DEPTH."""
    try:
        with open(path, encoding="utf-8", newline="") as f:
            text = f.read()
    except ValueError as exc:  # invalid UTF-8
        raise InvalidJsonError(f"{path}: not valid UTF-8 JSON") from exc
    if json_depth(text) > MAX_DEPTH:
        raise InvalidJsonError(f"{path}: nested deeper than {MAX_DEPTH} levels")
    try:
        value = parse_json(text)
    except DuplicateMemberError as exc:
        raise InvalidJsonError(f"{path}: {exc}") from exc
    except ValueError as exc:  # invalid JSON, NaN or Infinity
        raise InvalidJsonError(f"{path}: not valid UTF-8 JSON") from exc
    if has_lone_surrogate(value):
        raise InvalidJsonError(f"{path}: holds a lone surrogate, which UTF-8 cannot carry")
    return value


# ---------------------------------------------------------------------------
# Value types (Section 3.4)
# ---------------------------------------------------------------------------

def value_type(value: Any) -> str:
    """Return the TRP scalar type of a value: boolean, number, string or other.

    A boolean is never a number, even though Python treats bool as an int.
    A number is finite. NaN and infinity are "other", and so is an integer
    whose magnitude exceeds 2^53, which a double cannot carry exactly.
    """
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "number" if abs(value) <= SAFE_INTEGER else "other"
    if isinstance(value, float):
        return "number" if math.isfinite(value) else "other"
    if isinstance(value, str):
        return "string"
    return "other"


# ---------------------------------------------------------------------------
# Canonical JSON (RFC 8785)
# ---------------------------------------------------------------------------

def _canonical_number(value: int | float) -> str:
    """The ECMAScript form of a number, which RFC 8785 requires."""
    if isinstance(value, int):
        if abs(value) > 2 ** 53:
            raise ValueError("integers beyond 2^53 cannot be canonicalized exactly")
        return str(value)
    if not math.isfinite(value):
        raise ValueError("NaN and infinity have no JSON form")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    # repr gives the shortest digits that round-trip, as ECMAScript does.
    t = Decimal(repr(abs(value))).normalize().as_tuple()
    digits = "".join(map(str, t.digits)).rstrip("0") or "0"
    k = len(digits)
    n = t.exponent + len(t.digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        text = digits[0] + ("." + digits[1:] if k > 1 else "") + \
            "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + text


def canonical_json(value: Any) -> str:
    """The RFC 8785 JSON Canonicalization Scheme form of a JSON value.

    Keys sort by UTF-16 code units and numbers take their ECMAScript form, so
    the Node.js evaluator writes the same bytes for the same output.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _canonical_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(x) for x in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + canonical_json(value[k])
            for k in keys
        ) + "}"
    raise ValueError(f"{type(value).__name__} is not a JSON value")


# ---------------------------------------------------------------------------
# Profile loading
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScoredSignal:
    signal: str
    weight: float
    direction: str
    warning_threshold: float
    critical_threshold: float
    unit: str = ""
    on_missing: str = "incomplete"

    @property
    def low_is_bad(self) -> bool:
        return self.direction == "lower_is_unsafe"

    def severity(self, value: float) -> float:
        # Unsafe distance over the width of the warning range, from 0 at the
        # warning threshold to 1 at the critical threshold. When thresholds or
        # values lie so far apart that a difference overflows to infinity,
        # the same ratio is taken over halves, which gives the same result
        # wherever no difference overflows.
        w, c = self.warning_threshold, self.critical_threshold
        if self.low_is_bad:
            w, c, value = -w, -c, -value
        denom = c - w
        if denom == 0:
            return 0.0 if value <= w else 1.0
        num = value - w
        if not (math.isfinite(num) and math.isfinite(denom)):
            num, denom = value / 2 - w / 2, c / 2 - w / 2
        raw = num / denom
        if math.isnan(raw):
            return 1.0
        return max(0.0, min(1.0, raw))


@dataclass(frozen=True)
class HardRule:
    rule: str
    field_name: str
    condition: str
    value: Any = None
    action: str = "halt"

    def expected_type(self) -> str:
        """The type the inspected field must have for this condition."""
        if self.condition in ("is_true", "is_false"):
            return "boolean"
        if self.condition in ("less_than", "greater_than"):
            return "number"
        return value_type(self.value)

    def check(self, signals: dict[str, Any]) -> tuple[str, str | None]:
        """Three-valued check: triggered, not_triggered or inconclusive.

        Returns (outcome, reason). The reason is "missing" or "type_mismatch"
        when the outcome is inconclusive, and None otherwise.
        """
        if self.field_name not in signals:
            return "inconclusive", "missing"
        actual = signals[self.field_name]
        expected = self.expected_type()
        if expected == "other" or value_type(actual) != expected:
            return "inconclusive", "type_mismatch"
        if self.condition in ("less_than", "greater_than") and \
                value_type(self.value) != "number":
            return "inconclusive", "type_mismatch"

        if self.condition == "is_true":
            met = actual is True
        elif self.condition == "is_false":
            met = actual is False
        elif self.condition == "equals":
            met = actual == self.value
        elif self.condition == "not_equals":
            met = actual != self.value
        elif self.condition == "less_than":
            met = actual < self.value
        elif self.condition == "greater_than":
            met = actual > self.value
        else:
            return "inconclusive", "type_mismatch"
        return ("triggered" if met else "not_triggered"), None

    def triggered(self, signals: dict[str, Any]) -> bool:
        """True only when the condition is met. Kept for backward compatibility."""
        return self.check(signals)[0] == "triggered"


@dataclass(frozen=True)
class StandingBand:
    band: str
    severity: int
    range_desc: str = ""


@dataclass(frozen=True)
class Profile:
    trp_id: str
    spec_version: str
    version: str
    name: str
    scored_signals: tuple[ScoredSignal, ...]
    hard_rules: tuple[HardRule, ...]
    standing_bands: tuple[StandingBand, ...]
    minimum_acceptable_band: str = ""
    drift_window: int = 0
    drift_signals: tuple[str, ...] = ()
    response_bands: dict[str, str] = field(default_factory=dict)
    valid_from: tuple[int, str] | None = None
    valid_to: tuple[int, str] | None = None
    digest: str | None = None  # the digest of the resolved profile, in the form vtr/spec.md defines

    def in_force(self, now: int) -> bool:
        """Whether the profile is in force at `now`, whole seconds since the
        epoch (Section 3.1). A profile with no window is always in force."""
        if self.valid_from is not None and _compare_instants((now, ""), self.valid_from) < 0:
            return False
        if self.valid_to is not None and _compare_instants((now, ""), self.valid_to) > 0:
            return False
        return True


def load_profile(path: Path, base_dirs: Any = ()) -> Profile:
    path = Path(path)
    return profile_from_dict(load_json(path), source=path, base_dirs=base_dirs,
                             profile_dir=path.resolve().parent)


# ---------------------------------------------------------------------------
# Profile checks (Conformance, Sections 3 and 4)
# ---------------------------------------------------------------------------

SIGNAL_DIRECTIONS = ("higher_is_unsafe", "lower_is_unsafe")
ON_MISSING = ("ignore", "critical", "incomplete")
CONDITIONS = ("is_true", "is_false", "equals", "not_equals", "less_than", "greater_than")
ACTIONS = ("halt", "block_startup", "require_review")  # most restrictive first (Section 3.4)
# The specification versions this evaluator reads. Section 3.1 requires a
# consumer to reject a MAJOR version it does not support, and while the MAJOR
# version is 0 a MINOR version may break compatibility (Section 13), so the
# evaluator also refuses a MINOR version newer than it knows.
SPEC_VERSION = re.compile(r"0\.(5|6|7|8)(\.[0-9]+)?")
SUPPORTED_SPEC_VERSIONS = "0.5, 0.6, 0.7 and 0.8"
RESPONSES = ("full", "restricted", "suspended", "revoked")
REQUIRED_MEMBERS = ("trp_id", "spec_version", "version", "authority", "scope",
                    "standing_bands")
# Members a profile that uses `extends` may leave to its base.
INHERITABLE_MEMBERS = ("authority", "scope", "standing_bands")
TRP_ID = re.compile(r"[a-z0-9][a-z0-9-]*")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
RULE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
# ECMAScript whitespace, which is what \S excludes in the schema's patterns.
_WS = "\t\n\x0b\x0c\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
NAMESPACED = re.compile(f"https://[^{_WS}]+|urn:[A-Za-z0-9][A-Za-z0-9-]{{0,30}}[A-Za-z0-9]:[^{_WS}]+")
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
# The conformance classes a required party may claim (Section 16.1), and the foreign receipt types an evidence source
# may name (Section 3.9).
PARTY_CLASSES = ("urn:trp:class:receipt-issuer", "urn:trp:class:intermediary")
EVIDENCE_SOURCE_TYPES = ("scitt-signed-statement", "in-toto-svr", "vaara-receipt", "acta-receipt", "gaip-act-receipt")
JSON_POINTER = re.compile(r"(/([^~/]|~[01])*)*")
SUBJECT_TYPES = ("agent", "model", "user", "dataset", "workflow", "route", "service", "other")
CHECKED = "checked"  # a member whose rules check_profile applies on its own
# The members each kind of object may carry besides extension keys, and the
# type each member must have.
SHAPES: dict[str, dict[str, str]] = {
    "profile": {"$schema": "string", "$id": "string", "trp_id": CHECKED, "spec_version": CHECKED,
                "version": CHECKED, "name": "text", "description": "string", "authority": CHECKED,
                "author": "object", "created_at": "date-time", "valid_from": CHECKED,
                "valid_to": CHECKED, "license": "string", "taxonomy": "object", "scope": CHECKED,
                "scored_signals": CHECKED, "hard_rules": CHECKED, "drift": CHECKED,
                "standing_bands": CHECKED, "required_standing": CHECKED,
                "assurance_mapping": "array", "notes": "strings", "extends": CHECKED,
                "critical_extensions": CHECKED, "evidence_sources": CHECKED},
    "author": {"name": "string", "role": "string", "credential": "string"},
    "taxonomy": {"industry": "string", "use_case": "string"},
    "scope": {"subject_type": "subject type", "intended_use": "string", "boundary": "string",
              "jurisdiction": "strings", "out_of_scope": "strings"},
    "signal": {"signal": CHECKED, "weight": CHECKED, "direction": CHECKED,
               "warning_threshold": CHECKED, "critical_threshold": CHECKED, "unit": CHECKED,
               "reason": "string", "on_missing": CHECKED},
    "rule": {"rule": CHECKED, "field": CHECKED, "condition": CHECKED, "value": CHECKED,
             "action": CHECKED},
    "drift": {"window": CHECKED, "signals": CHECKED},
    "band": {"band": CHECKED, "severity": CHECKED, "range": "string"},
    "required_standing": {"minimum_acceptable_band": CHECKED, "source_requirement": "string",
                          "response_bands": CHECKED, "accepted_sources": CHECKED,
                          "required_parties": CHECKED, "max_receipt_age": CHECKED, "trust_anchors": CHECKED},
    "response_band": {"band": CHECKED, "response": CHECKED},
    "accepted_source": {"issuer": CHECKED, "keys": CHECKED},
    "required_party": {"party": CHECKED, "issuers": CHECKED, "class": CHECKED},
    "trust_anchor": {"issuer": CHECKED, "key": CHECKED},
    "evidence_source": {"source": CHECKED, "type": CHECKED, "issuer": CHECKED, "keys": CHECKED,
                        "fields": CHECKED, "max_age": CHECKED, "transparency": CHECKED, "key_status": CHECKED},
    "transparency": {"issuer": CHECKED, "keys": CHECKED},
    "assurance": {"framework": "string", "reference": "string"},
    "extends": {"trp_id": "string", "version": "string", "digest": "pin digest"},
}
PIN_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")  # the form of the digest member of an extends reference
TYPE_WORDS = {"string": "a string", "text": "a non-empty string", "date-time": "an RFC 3339 date-time",
              "object": "an object", "array": "an array", "strings": "an array of strings",
              "subject type": "a listed subject type or an https or urn name",
              "pin digest": "sha256: followed by 64 lowercase hexadecimal characters"}
DATE_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})"
)


def _is_object(v: Any) -> bool:
    return isinstance(v, dict)


def _is_number(v: Any) -> bool:
    return value_type(v) == "number"


def _is_integer(v: Any) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return abs(v) <= SAFE_INTEGER
    return isinstance(v, float) and math.isfinite(v) and v.is_integer() \
        and abs(v) <= SAFE_INTEGER


def _instant(text: Any) -> tuple[int, str] | None:
    """An RFC 3339 date-time as (seconds since the epoch, fraction digits)."""
    if not isinstance(text, str):
        return None
    m = DATE_TIME.fullmatch(text)
    if not m:
        return None
    y, mo, d, h, mi, sec = (int(m.group(i)) for i in range(1, 7))
    if not (y >= 1 and 1 <= mo <= 12 and 1 <= d <= calendar.monthrange(y, mo)[1] and h <= 23 and mi <= 59 and sec <= 60):
        return None
    days = (datetime.date(y, mo, 1) - datetime.date(1970, 1, 1)).days + d - 1
    seconds = days * 86400 + h * 3600 + mi * 60 + sec
    zone = m.group(8)
    if zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        seconds -= sign * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)
    return seconds, (m.group(7) or ".")[1:].rstrip("0")


def _compare_instants(a: tuple[int, str], b: tuple[int, str]) -> int:
    """-1, 0 or 1 as instant a is before, at or after instant b."""
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    width = max(len(a[1]), len(b[1]))
    fa, fb = a[1].ljust(width, "0"), b[1].ljust(width, "0")
    return (fa > fb) - (fa < fb)


def _has_type(v: Any, kind: str) -> bool:
    if kind == "string":
        return isinstance(v, str)
    if kind == "text":
        return isinstance(v, str) and v != ""
    if kind == "date-time":
        return _instant(v) is not None
    if kind == "object":
        return _is_object(v)
    if kind == "array":
        return isinstance(v, list)
    if kind == "strings":
        return isinstance(v, list) and all(isinstance(x, str) for x in v)
    if kind == "pin digest":
        return isinstance(v, str) and PIN_DIGEST.fullmatch(v) is not None
    return isinstance(v, str) and (v in SUBJECT_TYPES or NAMESPACED.fullmatch(v) is not None)


def _member_problems(obj: dict, where: str, kind: str, required: tuple = ()) -> list[str]:
    """Missing, mistyped and undefined members of one object, in a fixed order."""
    shape = SHAPES[kind]
    prefix = "" if where == "profile" else where + "."
    problems = [f"{where} is missing required member {name}" for name in required if name not in obj]
    for name, want in shape.items():
        if want != CHECKED and name in obj and not _has_type(obj[name], want):
            problems.append(f"{prefix}{name} must be {TYPE_WORDS[want]}")
    if any(k not in shape and not k.startswith("x_") and NAMESPACED.fullmatch(k) is None
           for k in obj):
        problems.append(f"{where} has a member the schema does not define")
    return problems


def _shape_problems(raw: dict) -> list[str]:
    """The schema's member rules, object by object, in document order of kinds."""
    problems = _member_problems(raw, "profile", "profile")
    for kind in ("author", "taxonomy"):
        if _is_object(raw.get(kind)):
            problems += _member_problems(raw[kind], kind, kind)
    if _is_object(raw.get("scope")):
        problems += _member_problems(raw["scope"], "scope", "scope", ("intended_use",))
    for key, kind in (("scored_signals", "signal"), ("hard_rules", "rule"),
                      ("standing_bands", "band"), ("assurance_mapping", "assurance")):
        items = raw.get(key)
        for i, item in enumerate(items if isinstance(items, list) else []):
            if _is_object(item):
                problems += _member_problems(item, f"{key}[{i}]", kind,
                                             ("framework",) if kind == "assurance" else ())
            elif kind == "assurance":
                problems.append(f"{key}[{i}] must be an object")
    if _is_object(raw.get("drift")):
        problems += _member_problems(raw["drift"], "drift", "drift")
    if "extends" in raw:
        if _is_object(raw["extends"]):
            problems += _member_problems(raw["extends"], "extends", "extends", ("trp_id", "version"))
        else:
            problems.append("extends must be an object")
    req = raw.get("required_standing")
    if _is_object(req):
        problems += _member_problems(req, "required_standing", "required_standing")
        rbs = req.get("response_bands")
        for i, rb in enumerate(rbs if isinstance(rbs, list) else []):
            if _is_object(rb):
                problems += _member_problems(rb, f"required_standing.response_bands[{i}]",
                                             "response_band")
        srcs = req.get("accepted_sources")
        for i, src in enumerate(srcs if isinstance(srcs, list) else []):
            if _is_object(src):
                problems += _member_problems(src, f"required_standing.accepted_sources[{i}]",
                                             "accepted_source")
        parties = req.get("required_parties")
        for i, party in enumerate(parties if isinstance(parties, list) else []):
            if _is_object(party):
                problems += _member_problems(party, f"required_standing.required_parties[{i}]",
                                             "required_party")
        anchors = req.get("trust_anchors")
        for i, anchor in enumerate(anchors if isinstance(anchors, list) else []):
            if _is_object(anchor):
                problems += _member_problems(anchor, f"required_standing.trust_anchors[{i}]", "trust_anchor")
    sources = raw.get("evidence_sources")
    for i, src in enumerate(sources if isinstance(sources, list) else []):
        if _is_object(src):
            problems += _member_problems(src, f"evidence_sources[{i}]", "evidence_source")
            if _is_object(src.get("transparency")):
                problems += _member_problems(src["transparency"], f"evidence_sources[{i}].transparency",
                                             "transparency")
    return problems


def _thumbprints(value: Any) -> bool:
    """Whether a value is a non-empty array of RFC 7638 thumbprints."""
    return (isinstance(value, list) and bool(value)
            and all(isinstance(k, str) and THUMBPRINT.fullmatch(k) for k in value))


def _party_problems(req: dict) -> list[str]:
    """required_standing.required_parties and max_receipt_age (Section 3.7)."""
    problems: list[str] = []
    if "required_parties" in req:
        parties = req["required_parties"]
        if not isinstance(parties, list) or not parties:
            problems.append("required_standing.required_parties must be a non-empty array")
            parties = []
        srcs = req.get("accepted_sources")
        accepted = ({s.get("issuer") for s in srcs if _is_object(s)}
                    if isinstance(srcs, list) and srcs and "trust_anchors" not in req else None)
        labels: set[str] = set()
        for i, party in enumerate(parties):
            where = f"required_standing.required_parties[{i}]"
            if not _is_object(party):
                problems.append(f"{where} must be an object")
                continue
            label = party.get("party")
            if not (isinstance(label, str) and RULE_ID.fullmatch(label)):
                problems.append(f"{where}.party must match [A-Za-z0-9][A-Za-z0-9_-]*")
            elif label in labels:
                problems.append(f"{where}.party repeats the name {label}")
            else:
                labels.add(label)
            issuers = party.get("issuers")
            if not (isinstance(issuers, list) and issuers
                    and all(isinstance(x, str) and x != "" for x in issuers)
                    and len(set(issuers)) == len(issuers)):
                problems.append(f"{where}.issuers must be a non-empty array of unique non-empty strings")
            elif accepted is not None:
                for x in issuers:
                    if x not in accepted:
                        problems.append(f"{where}.issuers names {x}, which accepted_sources does not list")
            if "class" in party and party["class"] not in PARTY_CLASSES:
                problems.append(f"{where}.class must be {PARTY_CLASSES[0]} or {PARTY_CLASSES[1]}")
    if "max_receipt_age" in req:
        age = req["max_receipt_age"]
        if not (_is_integer(age) and age >= 1):
            problems.append("required_standing.max_receipt_age must be an integer of at least 1")
    return problems


def _evidence_source_problems(raw: dict, references: bool, signal_names: set[str],
                              rule_fields: set[str]) -> list[str]:
    """evidence_sources (Section 3.9)."""
    srcs = raw["evidence_sources"]
    problems: list[str] = []
    if not isinstance(srcs, list) or not srcs:
        return ["evidence_sources must be a non-empty array"]
    labels: set[str] = set()
    mapped: set[str] = set()
    for i, src in enumerate(srcs):
        where = f"evidence_sources[{i}]"
        if not _is_object(src):
            problems.append(f"{where} must be an object")
            continue
        label = src.get("source")
        if not (isinstance(label, str) and RULE_ID.fullmatch(label)):
            problems.append(f"{where}.source must match [A-Za-z0-9][A-Za-z0-9_-]*")
        elif label in labels:
            problems.append(f"{where}.source repeats the name {label}")
        else:
            labels.add(label)
        kind = src.get("type")
        if kind not in EVIDENCE_SOURCE_TYPES:
            problems.append(f"{where}.type must be " + ", ".join(EVIDENCE_SOURCE_TYPES[:-1])
                            + f" or {EVIDENCE_SOURCE_TYPES[-1]}")
        if not (isinstance(src.get("issuer"), str) and src["issuer"] != ""):
            problems.append(f"{where}.issuer must be a non-empty string")
        if not _thumbprints(src.get("keys")):
            problems.append(f"{where}.keys must be a non-empty array of RFC 7638 thumbprints")
        fields = src.get("fields")
        if not (_is_object(fields) and fields):
            problems.append(f"{where}.fields must be an object with at least one member")
            fields = {}
        for name in sorted(fields, key=_utf16_key):
            selector = fields[name]
            if not isinstance(selector, str) or not (
                    JSON_POINTER.fullmatch(selector)
                    or (kind == "in-toto-svr" and selector.startswith("property:") and len(selector) > 9)):
                problems.append(f"{where}.fields.{name} must be a JSON Pointer, or property:NAME for in-toto-svr")
            if name in mapped:
                problems.append(f"{where}.fields maps {name}, which another evidence source maps")
            mapped.add(name)
            if references and name not in signal_names and name not in rule_fields:
                problems.append(f"{where}.fields maps {name}, which no scored signal or hard rule reads")
        if "max_age" in src and not (_is_integer(src["max_age"]) and src["max_age"] >= 1):
            problems.append(f"{where}.max_age must be an integer of at least 1")
        if "key_status" in src:
            ks = src["key_status"]
            if kind != "gaip-act-receipt":
                problems.append(f"{where}.key_status applies only to gaip-act-receipt")
            elif not (isinstance(ks, list) and ks and all(isinstance(x, str) and x != "" for x in ks)
                      and len(set(ks)) == len(ks)):
                problems.append(f"{where}.key_status must be a non-empty array of unique non-empty strings")
        if "transparency" in src:
            t = src["transparency"]
            if kind != "scitt-signed-statement":
                problems.append(f"{where}.transparency applies only to scitt-signed-statement")
            elif not _is_object(t):
                problems.append(f"{where}.transparency must be an object")
            else:
                if not (isinstance(t.get("issuer"), str) and t["issuer"] != ""):
                    problems.append(f"{where}.transparency.issuer must be a non-empty string")
                if not _thumbprints(t.get("keys")):
                    problems.append(f"{where}.transparency.keys must be a non-empty array of RFC 7638 thumbprints")
    return problems


def check_profile(raw: Any, references: bool = True) -> list[str]:
    """Every rule the profile breaks, in a fixed order, as short messages.

    The Node.js evaluator runs the same checks in the same order and writes
    the same messages, so both refuse the same profiles.

    A profile that uses `extends` inherits what it leaves out. `references` is
    False for such a profile before resolution, which checks only the members
    it declares and skips the required members it may inherit, the rule that a
    profile declares a signal or a rule, and the checks that follow a name to
    its declaration. The resolved profile is checked with `references` True.
    """
    if not _is_object(raw):
        return ["profile must be a JSON object"]
    if has_lone_surrogate(raw):
        return ["profile holds a lone surrogate, which UTF-8 cannot carry"]
    problems: list[str] = []
    for name in REQUIRED_MEMBERS:
        if not references and name in INHERITABLE_MEMBERS:
            continue
        if name not in raw:
            problems.append(f"missing required member {name}")
    if "trp_id" in raw and not (isinstance(raw["trp_id"], str)
                                and TRP_ID.fullmatch(raw["trp_id"])):
        problems.append("trp_id must match [a-z0-9][a-z0-9-]*")
    if "spec_version" in raw and not (isinstance(raw["spec_version"], str)
                                      and raw["spec_version"]):
        problems.append("spec_version must be a non-empty string")
    if "version" in raw and not (isinstance(raw["version"], str)
                                 and VERSION.fullmatch(raw["version"])):
        problems.append("version must be MAJOR.MINOR.PATCH")
    if "authority" in raw and not isinstance(raw["authority"], str):
        problems.append("authority must be a string")
    if "scope" in raw and not _is_object(raw["scope"]):
        problems.append("scope must be an object")

    signal_names: set[str] = set()
    signals = raw.get("scored_signals", [])
    if not isinstance(signals, list):
        problems.append("scored_signals must be an array")
        signals = []
    rules = raw.get("hard_rules", [])
    if not isinstance(rules, list):
        problems.append("hard_rules must be an array")
        rules = []
    if references and not signals and not rules:
        problems.append("profile must declare at least one scored signal or hard rule")
    for i, s in enumerate(signals):
        where = f"scored_signals[{i}]"
        if not _is_object(s):
            problems.append(f"{where} must be an object")
            continue
        if not isinstance(s.get("signal"), str):
            problems.append(f"{where}.signal must be a string")
        elif s["signal"] in signal_names:
            problems.append(f"{where}.signal repeats the name {s['signal']}")
        else:
            signal_names.add(s["signal"])
        if "weight" in s and not (_is_number(s["weight"]) and s["weight"] >= 0):
            problems.append(f"{where}.weight must be a finite number of at least 0")
        if s.get("direction") not in SIGNAL_DIRECTIONS:
            problems.append(f"{where}.direction must be higher_is_unsafe or lower_is_unsafe")
        thresholds_ok = True
        for t in ("warning_threshold", "critical_threshold"):
            if not _is_number(s.get(t)):
                problems.append(f"{where}.{t} must be a finite number")
                thresholds_ok = False
        if thresholds_ok and s.get("direction") in SIGNAL_DIRECTIONS:
            w, c = s["warning_threshold"], s["critical_threshold"]
            if (s["direction"] == "higher_is_unsafe" and c < w) or \
                    (s["direction"] == "lower_is_unsafe" and c > w):
                problems.append(f"{where}.critical_threshold must be at least as far "
                                "in the unsafe direction as warning_threshold")
        if "on_missing" in s and s["on_missing"] not in ON_MISSING:
            problems.append(f"{where}.on_missing must be ignore, critical or incomplete")
        if "unit" in s and not isinstance(s["unit"], str):
            problems.append(f"{where}.unit must be a string")

    rule_names: set[str] = set()
    for i, r in enumerate(rules):
        where = f"hard_rules[{i}]"
        if not _is_object(r):
            problems.append(f"{where} must be an object")
            continue
        if not (isinstance(r.get("rule"), str) and RULE_ID.fullmatch(r["rule"])):
            problems.append(f"{where}.rule must match [A-Za-z0-9][A-Za-z0-9_-]*")
        elif r["rule"] in rule_names:
            problems.append(f"{where}.rule repeats the name {r['rule']}")
        else:
            rule_names.add(r["rule"])
        if not isinstance(r.get("field"), str):
            problems.append(f"{where}.field must be a string")
        if r.get("condition") not in CONDITIONS:
            problems.append(f"{where}.condition is not a defined condition")
        if r.get("action") not in ACTIONS:
            problems.append(f"{where}.action must be halt, block_startup or require_review")
        if "value" in r and value_type(r["value"]) not in ("string", "number", "boolean"):
            problems.append(f"{where}.value must be a string, a finite number "
                            "within 2^53 or a boolean")

    bands = raw.get("standing_bands")
    band_names: set[str] = set()
    severities: set[float] = set()
    if "standing_bands" in raw and not (isinstance(bands, list) and bands):
        problems.append("standing_bands must be an array with at least one band")
    for i, b in enumerate(bands if isinstance(bands, list) else []):
        where = f"standing_bands[{i}]"
        if not _is_object(b):
            problems.append(f"{where} must be an object")
            continue
        if not isinstance(b.get("band"), str):
            problems.append(f"{where}.band must be a string")
        elif b["band"] in band_names:
            problems.append(f"{where}.band repeats the name {b['band']}")
        else:
            band_names.add(b["band"])
        sev = b.get("severity")
        if not (_is_integer(sev) and 0 <= sev <= 10):
            problems.append(f"{where}.severity must be an integer from 0 to 10")
        elif sev in severities:
            problems.append(f"{where}.severity repeats the severity {int(sev)}")
        else:
            severities.add(sev)

    if "required_standing" in raw:
        req = raw["required_standing"]
        if not _is_object(req):
            problems.append("required_standing must be an object")
        else:
            floor = req.get("minimum_acceptable_band")
            if not isinstance(floor, str):
                problems.append("required_standing.minimum_acceptable_band must be a string")
            elif references and floor not in band_names:
                problems.append("required_standing.minimum_acceptable_band "
                                f"names the undeclared band {floor}")
            rbs = req.get("response_bands", [])
            if not isinstance(rbs, list):
                problems.append("required_standing.response_bands must be an array")
                rbs = []
            for i, rb in enumerate(rbs):
                where = f"required_standing.response_bands[{i}]"
                if not _is_object(rb):
                    problems.append(f"{where} must be an object")
                    continue
                if not isinstance(rb.get("band"), str):
                    problems.append(f"{where}.band must be a string")
                elif references and rb["band"] not in band_names:
                    problems.append(f"{where}.band names the undeclared band {rb['band']}")
                if rb.get("response") not in RESPONSES:
                    problems.append(f"{where}.response must be full, restricted, "
                                    "suspended or revoked")
            if "accepted_sources" in req:
                srcs = req["accepted_sources"]
                if not isinstance(srcs, list) or not srcs:
                    problems.append("required_standing.accepted_sources must be a non-empty array")
                    srcs = []
                for i, src in enumerate(srcs):
                    where = f"required_standing.accepted_sources[{i}]"
                    if not _is_object(src):
                        problems.append(f"{where} must be an object")
                        continue
                    issuer = src.get("issuer")
                    if not isinstance(issuer, str) or issuer == "":
                        problems.append(f"{where}.issuer must be a non-empty string")
                    if "keys" in src:
                        keys = src["keys"]
                        if (not isinstance(keys, list) or not keys
                                or not all(isinstance(k, str) and THUMBPRINT.fullmatch(k) for k in keys)):
                            problems.append(f"{where}.keys must be a non-empty array of RFC 7638 thumbprints")
                    elif isinstance(issuer, str) and not issuer.startswith("https://"):
                        problems.append(f"{where}.keys is required when the issuer is not an https URI")
            if "trust_anchors" in req:
                anchors = req["trust_anchors"]
                if not isinstance(anchors, list) or not anchors:
                    problems.append("required_standing.trust_anchors must be a non-empty array")
                    anchors = []
                for i, anchor in enumerate(anchors):
                    where = f"required_standing.trust_anchors[{i}]"
                    if not _is_object(anchor):
                        problems.append(f"{where} must be an object")
                        continue
                    issuer = anchor.get("issuer")
                    if not isinstance(issuer, str) or issuer == "":
                        problems.append(f"{where}.issuer must be a non-empty string")
                    key = anchor.get("key")
                    if not (isinstance(key, str) and THUMBPRINT.fullmatch(key)):
                        problems.append(f"{where}.key must be an RFC 7638 thumbprint")
            problems += _party_problems(req)

    if "drift" in raw:
        drift = raw["drift"]
        if not _is_object(drift):
            problems.append("drift must be an object")
        else:
            window = drift.get("window")
            if not (_is_integer(window) and window >= 2):
                problems.append("drift.window must be an integer of at least 2")
            names = drift.get("signals")
            if not isinstance(names, list):
                problems.append("drift.signals must be an array")
                names = []
            for i, n in enumerate(names):
                if not isinstance(n, str):
                    problems.append(f"drift.signals[{i}] must be a string")
                elif references and n not in signal_names:
                    problems.append(f"drift.signals[{i}] names the undeclared signal {n}")

    start, end = _instant(raw.get("valid_from")), _instant(raw.get("valid_to"))
    for name, instant in (("valid_from", start), ("valid_to", end)):
        if name in raw and instant is None:
            problems.append(f"{name} must be an RFC 3339 date-time")
    if start is not None and end is not None and _compare_instants(end, start) < 0:
        problems.append("valid_to must be at or after valid_from")
    if "critical_extensions" in raw:
        crit = raw["critical_extensions"]
        if (not isinstance(crit, list) or not crit
                or not all(isinstance(c, str) for c in crit) or len(set(crit)) != len(crit)):
            problems.append("critical_extensions must be a non-empty array of unique strings")
        else:
            for i, name in enumerate(crit):
                if not (name.startswith("x_") or NAMESPACED.fullmatch(name)):
                    problems.append(f"critical_extensions[{i}] must name an extension member (x_ or a URI key)")
                elif references and name not in raw:
                    problems.append(f"critical_extensions[{i}] names {name}, which is not present in the profile")
    if "evidence_sources" in raw:
        rule_fields = {r["field"] for r in rules if _is_object(r) and isinstance(r.get("field"), str)}
        problems += _evidence_source_problems(raw, references, signal_names, rule_fields)
    problems += _shape_problems(raw)
    return problems


# ---------------------------------------------------------------------------
# Inheritance (Section 7)
# ---------------------------------------------------------------------------

MAX_EXTENDS_DEPTH = 16  # the most bases one chain of `extends` may name
MAX_PROFILE_FILE_BYTES = 4 * 1024 * 1024  # a larger file is never read as a base
SKIPPED_FOLDERS = (".git", "node_modules")  # the lookup never descends into these


def packaged_packs_dir() -> Path:
    """The packs folder beside this file's folder, in a source checkout and in an installed package."""
    return Path(__file__).resolve().parent.parent / "packs"


def _utf16_key(name: str) -> bytes:
    return name.encode("utf-16-be", "surrogatepass")


def _json_files(folder: Path) -> list[Path]:
    """Every *.json file under a folder, in a fixed order. The walk skips links,
    hidden version control folders and node_modules, and reads no file above
    MAX_PROFILE_FILE_BYTES."""
    found: list[Path] = []
    for here, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = sorted((d for d in dirs if d not in SKIPPED_FOLDERS), key=_utf16_key)
        for name in sorted(files, key=_utf16_key):
            path = Path(here) / name
            if name.endswith(".json") and not path.is_symlink():
                try:
                    if path.stat().st_size <= MAX_PROFILE_FILE_BYTES:
                        found.append(path)
                except OSError:
                    continue
    return found


class BaseIndex:
    """The profiles found in the lookup folders, read once and in a fixed order."""

    def __init__(self, folders: list[Path]):
        self.entries: list[tuple[str, str, dict]] = []
        seen: set[str] = set()
        for folder in folders:
            if not folder.is_dir():
                continue
            for path in _json_files(folder):
                real = str(path.resolve())
                if real in seen:
                    continue
                seen.add(real)
                try:
                    doc = load_json(path)
                except (InvalidJsonError, OSError):
                    continue
                if _is_object(doc) and isinstance(doc.get("trp_id"), str) \
                        and isinstance(doc.get("version"), str):
                    self.entries.append((doc["trp_id"], doc["version"], doc))

    def find(self, trp_id: str, version: str) -> tuple[dict | None, list[str]]:
        """The first profile with this trp_id and version, and the sorted versions found for the trp_id."""
        versions: set[str] = set()
        for entry_id, entry_version, doc in self.entries:
            if entry_id == trp_id:
                if entry_version == version:
                    return doc, []
                versions.add(entry_version)
        return None, sorted(versions, key=_utf16_key)


def _merge_by(base: list, child: list, key: str) -> list:
    """Base entries in order, each replaced in place by the child entry with the same
    identifier, followed by the child entries with new identifiers."""
    merged = list(base)
    position = {e[key]: i for i, e in enumerate(merged)}
    for entry in child:
        if entry[key] in position:
            merged[position[entry[key]]] = entry
        else:
            position[entry[key]] = len(merged)
            merged.append(entry)
    return merged


def _merge_profile(base: dict, child: dict) -> dict:
    """One step of Section 7. `base` is already resolved."""
    merged = copy.deepcopy(base)
    for name, value in child.items():
        if name == "extends":
            continue
        if name == "scored_signals":
            merged[name] = _merge_by(merged.get(name, []), copy.deepcopy(value), "signal")
        elif name == "hard_rules":
            merged[name] = _merge_by(merged.get(name, []), copy.deepcopy(value), "rule")
        elif name == "critical_extensions":
            merged[name] = list(merged.get(name, [])) + [
                c for c in value if c not in merged.get(name, [])]
        else:
            merged[name] = copy.deepcopy(value)
    return merged


def profile_digest(raw: dict) -> str:
    """The digest of a profile as vtr/spec.md defines it: SHA-256 of the RFC 8785
    canonical form, written as base64url without padding."""
    import base64
    raw_digest = hashlib.sha256(canonical_json(raw).encode("utf-8")).digest()
    return base64.urlsafe_b64encode(raw_digest).decode("ascii").rstrip("=")


def pack_digest(profile: dict) -> str:
    """The digest of a pack, the one a review signs: the profile digest of the profile without x_pack.review and
    x_pack.status, because both members record the review state that follows from signed reviews."""
    copied = copy.deepcopy(profile)
    meta = copied.get("x_pack")
    if isinstance(meta, dict):
        meta.pop("review", None)
        meta.pop("status", None)
    return profile_digest(copied)


def pack_digest_pin(profile: dict) -> str:
    """The pack digest in the form of the digest member of an extends reference and of a catalog entry, the
    word sha256, a colon and the same SHA-256 bytes as pack_digest in 64 lowercase hexadecimal characters."""
    import base64
    text = pack_digest(profile)
    return "sha256:" + base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).hex()


def _digest_or_none(raw: dict) -> str | None:
    """The profile digest, or None when the profile holds a number that has no canonical form."""
    try:
        return profile_digest(raw)
    except ValueError:
        return None


def resolve_profile(raw: Any, source: Any = "profile", base_dirs: Any = (),
                    profile_dir: Any = None) -> dict:
    """The profile that Section 7 inheritance produces from `raw`, with no `extends`
    member and every inherited field in place. A profile without `extends` is
    checked and returned as it is.

    Bases come from the folders in `base_dirs`, then `profile_dir`, then the
    packs folder of this package, with no network lookup. Every failure
    raises InvalidProfileError with a message the Node.js evaluator repeats."""
    path = source
    if not _is_object(raw) or "extends" not in raw:
        problems = check_profile(raw)
        if problems:
            raise InvalidProfileError(f"{path}: invalid profile: " + "; ".join(problems))
        return raw
    problems = check_profile(raw, references=False)
    if problems:
        raise InvalidProfileError(f"{path}: invalid profile: " + "; ".join(problems))

    folders = [Path(d) for d in base_dirs]
    if profile_dir is not None:
        folders.append(Path(profile_dir))
    folders.append(packaged_packs_dir())
    index: BaseIndex | None = None

    chain = [raw]
    names = [f"{raw['trp_id']}@{raw['version']}"]
    current = raw
    while "extends" in current:
        if len(chain) - 1 >= MAX_EXTENDS_DEPTH:
            raise InvalidProfileError(
                f"{path}: extends chain is deeper than {MAX_EXTENDS_DEPTH} levels")
        ref = current["extends"]
        name = f"{ref['trp_id']}@{ref['version']}"
        if name in names:
            raise InvalidProfileError(
                f"{path}: extends cycle: " + " -> ".join(names + [name]))
        if index is None:
            index = BaseIndex(folders)
        base, versions = index.find(ref["trp_id"], ref["version"])
        if base is None:
            if versions:
                raise InvalidProfileError(
                    f"{path}: extends base version mismatch: {name} was requested "
                    f"and only {ref['trp_id']} versions {', '.join(versions)} were found")
            raise InvalidProfileError(f"{path}: extends base not found: {name}")
        try:
            actual = pack_digest_pin(base)
        except ValueError:
            actual = "no digest, because the base holds a number with no canonical form"
        if ref.get("digest") is not None and ref["digest"] != actual:
            raise InvalidProfileError(
                f"{path}: extends base digest mismatch: {name} expected {ref['digest']} and found {actual}")
        problems = check_profile(base, references="extends" not in base)
        if problems:
            raise InvalidProfileError(
                f"{path}: invalid base profile {name}: " + "; ".join(problems))
        chain.append(base)
        names.append(name)
        current = base

    resolved = chain[-1]
    for child in reversed(chain[:-1]):
        resolved = _merge_profile(resolved, child)
    problems = check_profile(resolved)
    if problems:
        raise InvalidProfileError(f"{path}: invalid resolved profile: " + "; ".join(problems))
    return resolved


def load_resolved(path: Path, base_dirs: Any = ()) -> dict:
    """The resolved profile document in a file."""
    path = Path(path)
    return resolve_profile(load_json(path), source=path, base_dirs=base_dirs,
                           profile_dir=path.resolve().parent)


def profile_from_dict(raw: dict, source: Any = "profile", base_dirs: Any = (),
                      profile_dir: Any = None) -> Profile:
    """A profile from an already parsed profile document. Inheritance resolves first."""
    path = source
    raw = resolve_profile(raw, source, base_dirs, profile_dir)
    if not SPEC_VERSION.fullmatch(raw["spec_version"]):
        raise UnsupportedProfileError(
            f"{path}: profile targets specification version {raw['spec_version']}, "
            f"and this reference evaluator reads versions {SUPPORTED_SPEC_VERSIONS}. "
            "Section 3.1 requires rejecting a version the consumer does not support."
        )
    if "critical_extensions" in raw:
        raise UnsupportedProfileError(
            f"{path}: critical extension not supported: {raw['critical_extensions'][0]}"
        )

    signals = tuple(
        ScoredSignal(
            signal=s["signal"],
            weight=s.get("weight", 1),  # Section 3.3: an absent weight is 1
            direction=s["direction"],
            warning_threshold=s["warning_threshold"],
            critical_threshold=s["critical_threshold"],
            unit=s.get("unit", ""),
            on_missing=s.get("on_missing", "incomplete"),
        )
        for s in raw.get("scored_signals", [])
    )

    rules = tuple(
        HardRule(
            rule=r["rule"],
            field_name=r["field"],
            condition=r["condition"],
            value=r.get("value"),
            action=r["action"],
        )
        for r in raw.get("hard_rules", [])
    )

    bands = tuple(
        StandingBand(
            band=b["band"],
            severity=b["severity"],
            range_desc=b.get("range", ""),
        )
        for b in raw.get("standing_bands", [])
    )

    drift = raw.get("drift", {})
    req = raw.get("required_standing", {})
    resp = {}
    for rb in req.get("response_bands", []):
        resp[rb["band"]] = rb["response"]

    return Profile(
        trp_id=raw["trp_id"],
        spec_version=raw.get("spec_version", ""),
        version=raw.get("version", ""),
        name=raw.get("name", ""),
        scored_signals=signals,
        hard_rules=rules,
        standing_bands=bands,
        minimum_acceptable_band=req.get("minimum_acceptable_band", ""),
        drift_window=int(drift.get("window", 0)),
        drift_signals=tuple(drift.get("signals", [])),
        response_bands=resp,
        valid_from=_instant(raw.get("valid_from")),
        valid_to=_instant(raw.get("valid_to")),
        digest=_digest_or_none(raw),
    )


# ---------------------------------------------------------------------------
# Drift detection
# ---------------------------------------------------------------------------

class DriftDetector:
    def __init__(self, window: int, signals: tuple[str, ...]):
        self.window = window
        self.signals = signals
        self.history: dict[str, deque[float]] = {
            s: deque(maxlen=window) for s in signals
        }

    def update(self, signal: str, value: float) -> dict[str, Any] | None:
        if signal not in self.history:
            return None
        self.history[signal].append(value)
        if len(self.history[signal]) < self.window:
            return {"signal": signal, "samples": len(self.history[signal]),
                    "window": self.window, "drift_detected": False,
                    "reason": "insufficient samples"}
        avg = sum(self.history[signal]) / len(self.history[signal])
        return {"signal": signal, "moving_average": round(avg, 4),
                "window": self.window, "drift_detected": False}


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def evaluate(profile: Profile, signals: dict[str, Any],
             drift_detector: DriftDetector | None = None) -> dict[str, Any]:
    if not isinstance(signals, dict):
        raise InvalidEvidenceError("evidence must be a JSON object of named values")
    if has_lone_surrogate(signals):
        raise InvalidEvidenceError("evidence holds a lone surrogate, which UTF-8 cannot carry")
    result: dict[str, Any] = {
        "trp_id": profile.trp_id,
        "trp_version": profile.version,
    }

    # 1. Hard rules (checked first, override everything)
    triggered_rules = []
    inconclusive_rules = []
    for rule in profile.hard_rules:
        outcome, reason = rule.check(signals)
        if outcome == "triggered":
            triggered_rules.append({
                "rule": rule.rule,
                "action": rule.action,
                "field": rule.field_name,
                "condition": rule.condition,
            })
        elif outcome == "inconclusive":
            inconclusive_rules.append({
                "rule": rule.rule,
                "field": rule.field_name,
                "condition": rule.condition,
                "reason": reason,
            })

    result["hard_rules_triggered"] = triggered_rules
    result["hard_rules_inconclusive"] = inconclusive_rules
    hard_override = len(triggered_rules) > 0

    # 2. Scored signals
    total_weight = sum(s.weight for s in profile.scored_signals)
    weighted_penalty = 0.0
    signal_results = []
    missing_signals = []

    for ss in profile.scored_signals:
        # Section 3.3: a scored signal value is a finite JSON number. A value
        # of any other type is never scored. The signal is handled like an
        # absent one, so its on_missing governs, and the entry carries the
        # reason type_mismatch.
        present = ss.signal in signals
        if not present or value_type(signals[ss.signal]) != "number":
            entry = {
                "signal": ss.signal,
                "on_missing": ss.on_missing,
            }
            if present:
                entry["reason"] = "type_mismatch"
            missing_signals.append(entry)
            if ss.on_missing == "critical":
                weighted_penalty += ss.weight
            continue

        value = float(signals[ss.signal])
        sev = ss.severity(value)
        penalty = ss.weight * sev
        weighted_penalty += penalty

        in_warning = sev > 0
        in_critical = (
            value <= ss.critical_threshold if ss.low_is_bad
            else value >= ss.critical_threshold
        )

        signal_results.append({
            "signal": ss.signal,
            "value": value,
            "unit": ss.unit,
            "severity": round(sev, 4),
            "penalty": round(penalty, 4),
            "in_warning": in_warning,
            "in_critical": in_critical,
        })

        # Update drift detector
        if drift_detector and ss.signal in drift_detector.history:
            drift_detector.update(ss.signal, value)

    # 3. Aggregate penalty (internal, not exposed in output)
    result["signal_results"] = signal_results
    result["missing_signals"] = missing_signals

    # 4. Standing band assignment
    sorted_bands = sorted(profile.standing_bands, key=lambda b: b.severity)
    worst_band = sorted_bands[-1].band if sorted_bands else "failing"

    # Section 3.3: a signal with weight 0 is informational. It is reported
    # above and never moves the band, whatever its value or on_missing.
    informational = {s.signal for s in profile.scored_signals if s.weight == 0}
    banded = [s for s in signal_results if s["signal"] not in informational]
    banded_missing = [m for m in missing_signals if m["signal"] not in informational]

    # A critical condition is a value in the critical range, or an absent or
    # mistyped signal whose on_missing is critical (Section 3.3).
    any_critical = any(s["in_critical"] for s in banded) or any(
        m["on_missing"] == "critical" for m in banded_missing
    )
    any_warning = any(s["in_warning"] for s in banded)
    has_incomplete = any(
        m["on_missing"] == "incomplete" for m in banded_missing
    ) or len(inconclusive_rules) > 0

    # Conditions in order of precedence. A triggered hard rule comes first,
    # and a critical condition comes next and sets the worst band whatever
    # other evidence is missing, so both rank ahead of an incomplete
    # assessment.
    if hard_override:
        assigned_band = worst_band
    elif any_critical:
        assigned_band = worst_band
    elif has_incomplete:
        assigned_band = worst_band
    elif any_warning:
        # Middle band (or worst if only two)
        mid = len(sorted_bands) // 2
        assigned_band = sorted_bands[mid].band if sorted_bands else "review"
    else:
        # Best band
        assigned_band = sorted_bands[0].band if sorted_bands else "good"

    result["standing"] = assigned_band
    result["hard_override"] = hard_override
    result["response"] = profile.response_bands.get(assigned_band, "unknown")
    # Section 3.4: the most restrictive action among the rules that fired
    # governs. It is reported apart from the response, which follows the band,
    # because a profile with one band gives a fired rule no worse band.
    fired = {r["action"] for r in triggered_rules}
    result["governing_action"] = next((a for a in ACTIONS if a in fired), None)

    # 5. Drift evidence
    if drift_detector:
        result["drift"] = {
            s: {"moving_average": round(
                sum(drift_detector.history[s]) / len(drift_detector.history[s]), 4
            ) if drift_detector.history[s] else None,
                "samples": len(drift_detector.history[s]),
                "window": drift_detector.window}
            for s in drift_detector.signals
        }

    # 6. Evaluation metadata (provenance and tamper detection). result_hash
    # is the SHA-256 of the RFC 8785 canonical form of everything above, the
    # same bytes the Node.js evaluator hashes.
    result_payload = canonical_json(result)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    result["evaluation"] = {
        "profile_id": profile.trp_id,
        "profile_version": profile.version,
        "profile_digest": profile.digest,
        "spec_version": profile.spec_version,
        "evaluator": "trp-reference-python",
        "evaluated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "in_force": profile.in_force(int(now.timestamp())),
        "result_hash": hashlib.sha256(result_payload.encode("utf-8")).hexdigest(),
    }

    return result


# ---------------------------------------------------------------------------
# Sample data generation
# ---------------------------------------------------------------------------

def generate_sample(profile: Profile) -> dict[str, Any]:
    """Generate a sample data point with all signals at normal values."""
    sample: dict[str, Any] = {}
    for ss in profile.scored_signals:
        if ss.low_is_bad:
            # Normal = well above warning threshold
            sample[ss.signal] = round(
                ss.warning_threshold * 1.2, 4
            )
        else:
            # Normal = well below warning threshold
            sample[ss.signal] = round(
                ss.warning_threshold * 0.8, 4
            )

    # Give every hard rule field a safe value of the right type, so a
    # generated sample never leaves a rule inconclusive.
    # A field that is also a scored signal keeps its safe signal value when
    # that value already leaves the rule unmet.
    for rule in profile.hard_rules:
        if rule.field_name in sample and \
                rule.check(sample)[0] == "not_triggered":
            continue
        sample[rule.field_name] = safe_rule_value(rule)

    return sample


def safe_rule_value(rule: HardRule) -> Any:
    """A value of the expected type that does not meet the rule's condition."""
    if rule.condition == "is_true":
        return False
    if rule.condition == "is_false":
        return True
    if rule.condition in ("less_than", "greater_than", "not_equals"):
        # The boundary value itself is not less than, not greater than,
        # and not unequal, so it never triggers these conditions.
        return rule.value
    if rule.condition == "equals":
        kind = value_type(rule.value)
        if kind == "boolean":
            return not rule.value
        if kind == "number":
            return rule.value + 1
        if kind == "string":
            return "__safe__" if rule.value != "__safe__" else "__safe_value__"
    return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate a data sample against a TRP profile."
    )
    parser.add_argument("profile", type=Path, help="Path to the TRP profile JSON.")
    parser.add_argument("sample", type=Path, nargs="?",
                        help="Path to the sample data JSON.")
    parser.add_argument("--generate-sample", action="store_true",
                        help="Generate and print a sample with safe values.")
    parser.add_argument("--base-dir", dest="base_dirs", action="append", default=[], metavar="DIR",
                        help="Folder to search for the base of an extends profile. May repeat. "
                        "The profile's own folder and the packaged packs follow.")
    parser.add_argument("--resolve-only", action="store_true",
                        help="Print the resolved profile as canonical JSON and stop.")
    args = parser.parse_args()

    try:
        if args.resolve_only:
            try:
                print(canonical_json(load_resolved(args.profile, args.base_dirs)))
            except ValueError as exc:
                if isinstance(exc, (UnsupportedProfileError, InvalidProfileError, InvalidJsonError)):
                    raise
                raise InvalidProfileError(f"{args.profile}: {exc}") from exc
            return
        profile = load_profile(args.profile, args.base_dirs)
    except (UnsupportedProfileError, InvalidProfileError, InvalidJsonError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)

    if args.generate_sample:
        sample = generate_sample(profile)
        print(json.dumps(sample, indent=2))
        return

    if not args.sample:
        parser.error("Provide a sample data file or use --generate-sample.")

    try:
        signals = load_json(args.sample)
    except InvalidJsonError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)

    drift = None
    if profile.drift_window > 0:
        drift = DriftDetector(profile.drift_window, profile.drift_signals)

    try:
        result = evaluate(profile, signals, drift)
    except InvalidEvidenceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
