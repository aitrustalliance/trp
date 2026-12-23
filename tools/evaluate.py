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
    """parse_json for an object that arrives from outside, such as a statement, a token payload or a halt feed. It refuses, with one
    InvalidJsonError, nesting deeper than max_depth, an integer beyond 2^53 in magnitude (the limit value_type applies) and a lone
    surrogate. Both evaluators read the same limits, so an object that one refuses the other refuses."""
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
    if _unsafe_integer(value):
        raise InvalidJsonError("the JSON is not strict JSON within the limits")
    if has_lone_surrogate(value):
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


def evidence_pointer(evidence: Any, pointer: str) -> tuple[bool, Any]:
    """Resolve an RFC 6901 JSON Pointer through object members only (Section 3.4).

    A token that meets an array, a scalar or an absent member finds nothing.
    """
    node = evidence
    for token in pointer.split("/")[1:]:
        name = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or name not in node:
            return False, None
        node = node[name]
    return True, node


def pointer_for(name: str) -> str:
    """The JSON Pointer to one top-level evidence member."""
    return "/" + name.replace("~", "~0").replace("/", "~1")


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
    experimental: bool = False  # Section 17.10: the signal contributes at most the middle band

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
    field_name: str | None
    condition: str
    value: Any = None
    action: str = "halt"
    # For not_all_equal only, the (source, path) pairs whose values must be equal (Section 3.4).
    sources: tuple[tuple[str, str], ...] = ()

    def expected_type(self) -> str:
        """The type the inspected field must have for this condition."""
        if self.condition == "not_all_equal":
            return "string"
        if self.condition in ("is_true", "is_false"):
            return "boolean"
        if self.condition in ("less_than", "greater_than"):
            return "number"
        return value_type(self.value)

    def check(self, signals: dict[str, Any]) -> tuple[str, str | None]:
        """Three-valued check: triggered, not_triggered or inconclusive.

        Returns (outcome, reason). The reason is "missing" or "type_mismatch"
        when the outcome is inconclusive, and None otherwise. For not_all_equal
        the reason is followed by a colon, a space and the labels of the sources
        it names (Section 3.4).
        """
        if self.condition == "not_all_equal":
            return self._check_bound(signals)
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

    def _check_bound(self, evidence: dict[str, Any]) -> tuple[str, str | None]:
        """not_all_equal. Each named value is a string and all of them must be equal."""
        values: list[str] = []
        missing: list[str] = []
        mistyped: list[str] = []
        for label, path in self.sources:
            found, value = evidence_pointer(evidence, path)
            if not found:
                missing.append(label)
            elif not isinstance(value, str):
                mistyped.append(label)
            else:
                values.append(value)
        if len(set(values)) > 1:
            return "triggered", None
        if missing:
            return "inconclusive", "missing: " + ", ".join(dict.fromkeys(missing))
        if mistyped:
            return "inconclusive", "type_mismatch: " + ", ".join(dict.fromkeys(mistyped))
        return "not_triggered", None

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
CONDITIONS = ("is_true", "is_false", "equals", "not_equals", "less_than", "greater_than", "not_all_equal")
ACTIONS = ("halt", "block_startup", "require_review")  # most restrictive first (Section 3.4)
# The specification versions this evaluator reads. Section 3.1 requires a
# consumer to reject a MAJOR version it does not support, and while the MAJOR
# version is 0 a MINOR version may break compatibility (Section 13), so the
# evaluator also refuses a MINOR version newer than it knows.
SPEC_VERSION = re.compile(r"0\.(5|6|7|8|9)(\.[0-9]+)?")
SUPPORTED_SPEC_VERSIONS = "0.5, 0.6, 0.7, 0.8 and 0.9"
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
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# The conformance classes a required party may claim (Section 16.1), and the foreign receipt types an evidence source
# may name (Section 3.9).
PARTY_CLASSES = ("urn:trp:class:receipt-issuer", "urn:trp:class:intermediary")
EVIDENCE_SOURCE_TYPES = ("scitt-signed-statement", "in-toto-svr", "vaara-receipt", "acta-receipt", "gaip-act-receipt",
                         "model-signing", "lineage-record", "selfmod-chain", "control-evaluation", "spawn-graph",
                         "oauth-act-chain", "halt-state", "gpu-attestation", "tee-attestation", "model-inspection", "action-log")
SELFMOD_ROLES = ("owner_keys", "recorder_keys", "observer_keys")  # a selfmod-chain source lists the keys of each role apart
ROLES_BY_TYPE = {"selfmod-chain": SELFMOD_ROLES, "action-log": ("owner_keys", "recorder_keys", "approver_keys")}  # an action-log source lists three roles apart
REQUIRED_ROLES = {"selfmod-chain": SELFMOD_ROLES, "action-log": ("owner_keys", "recorder_keys")}  # approver_keys is optional for an action-log source
ALL_ROLES = SELFMOD_ROLES + ("approver_keys",)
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
                "critical_extensions": CHECKED, "evidence_sources": CHECKED, "halt": "object"},
    "author": {"name": "string", "role": "string", "credential": "string"},
    "taxonomy": {"industry": "string", "use_case": "string"},
    "scope": {"subject_type": "subject type", "intended_use": "string", "boundary": "string",
              "jurisdiction": "strings", "out_of_scope": "strings"},
    "signal": {"signal": CHECKED, "weight": CHECKED, "direction": CHECKED,
               "warning_threshold": CHECKED, "critical_threshold": CHECKED, "unit": CHECKED,
               "reason": "string", "on_missing": CHECKED, "final": CHECKED, "experimental": CHECKED, "method": CHECKED},
    "rule": {"rule": CHECKED, "field": CHECKED, "condition": CHECKED, "value": CHECKED,
             "action": CHECKED, "sources": CHECKED, "final": CHECKED},
    "bound_source": {"source": CHECKED, "path": CHECKED},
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
                        "fields": CHECKED, "max_age": CHECKED, "transparency": CHECKED, "key_status": CHECKED,
                        "lineage": CHECKED, "owner_keys": CHECKED, "recorder_keys": CHECKED, "observer_keys": CHECKED, "approver_keys": CHECKED,
                        "min_sequence": CHECKED, "approval_max_age": CHECKED, "agent_id": CHECKED, "x_aud": CHECKED, "x_typ": CHECKED},
    "transparency": {"issuer": CHECKED, "keys": CHECKED},
    "assurance": {"framework": "string", "reference": "string"},
    "extends": {"trp_id": "string", "version": "string", "digest": "pin digest"},
}
MAX_EXTENDS_BASES = 16  # the most bases one extends array may name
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
    for i, item in enumerate(raw.get("hard_rules") if isinstance(raw.get("hard_rules"), list) else []):
        srcs = item.get("sources") if _is_object(item) else None
        for j, entry in enumerate(srcs if isinstance(srcs, list) else []):
            if _is_object(entry):
                problems += _member_problems(entry, f"hard_rules[{i}].sources[{j}]", "bound_source")
    if _is_object(raw.get("drift")):
        problems += _member_problems(raw["drift"], "drift", "drift")
    if "extends" in raw:
        ext = raw["extends"]
        if _is_object(ext):
            problems += _member_problems(ext, "extends", "extends", ("trp_id", "version"))
        elif isinstance(ext, list):
            if not ext or len(ext) > MAX_EXTENDS_BASES:
                problems.append(f"extends must name from 1 to {MAX_EXTENDS_BASES} bases")
            seen_refs: set[tuple] = set()
            for i, ref in enumerate(ext):
                if _is_object(ref):
                    problems += _member_problems(ref, f"extends[{i}]", "extends", ("trp_id", "version"))
                    key = (ref.get("trp_id"), ref.get("version"))
                    if isinstance(key[0], str) and isinstance(key[1], str):
                        if key in seen_refs:
                            problems.append(f"extends[{i}] repeats the base {key[0]}@{key[1]}")
                        seen_refs.add(key)
                else:
                    problems.append(f"extends[{i}] must be an object")
        else:
            problems.append("extends must be an object or an array of objects")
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


def _binding_problems(rule: dict, where: str, raw: dict, references: bool) -> list[str]:
    """The sources of a not_all_equal rule (Section 3.4)."""
    srcs = rule.get("sources")
    if not (isinstance(srcs, list) and len(srcs) >= 2):
        return [f"{where}.sources must be an array of at least two objects"]
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    mapped: dict[str, set[str]] = {}
    if references and isinstance(raw.get("evidence_sources"), list):
        for src in raw["evidence_sources"]:
            if _is_object(src) and isinstance(src.get("source"), str) and _is_object(src.get("fields")):
                mapped[src["source"]] = {pointer_for(n) for n in src["fields"]}
    for j, entry in enumerate(srcs):
        at = f"{where}.sources[{j}]"
        if not _is_object(entry):
            problems.append(f"{at} must be an object")
            continue
        label, path = entry.get("source"), entry.get("path")
        if not (isinstance(label, str) and RULE_ID.fullmatch(label)):
            problems.append(f"{at}.source must match [A-Za-z0-9][A-Za-z0-9_-]*")
        if not (isinstance(path, str) and path.startswith("/") and JSON_POINTER.fullmatch(path)):
            problems.append(f"{at}.path must be a non-empty JSON Pointer")
        if isinstance(label, str) and isinstance(path, str):
            if (label, path) in seen:
                problems.append(f"{at} repeats the source {label} and the path {path}")
            seen.add((label, path))
            if label in mapped and path not in mapped[label]:
                problems.append(f"{at}.path {path} is not a field that the evidence source {label} maps")
    return problems


# Experimental fields (Section 17.10): the fields a model-inspection source maps, the fields a lineage-record source maps from the
# derivation evidence, and the evidence names in this list. A signature check, the weights binding and the computed assurance level
# are cryptographic facts, so model_inspection_verified, model_inspection_weights_bound and model_inspection_assurance_level are not listed.
EXPERIMENTAL_NAMES = frozenset((
    "model_inspection_score", "model_inspection_baseline_z", "model_inspection_metric",
    "lineage_derivation_methods", "lineage_derivation_scores",
    "lineage_derivation_weight_fingerprint", "lineage_derivation_injected_fingerprint", "lineage_derivation_representation_similarity"))
LINEAGE_DERIVATION_POINTERS = ("/lineage_derivation_methods", "/lineage_derivation_scores")


def experimental_fields(raw: dict) -> set[str]:
    """The evidence field names the profile maps from experimental sources."""
    out: set[str] = set()
    srcs = raw.get("evidence_sources")
    for src in srcs if isinstance(srcs, list) else []:
        if not (_is_object(src) and _is_object(src.get("fields"))):
            continue
        for name, selector in src["fields"].items():
            if (src.get("type") == "model-inspection" and isinstance(selector, str) and selector.startswith("/")
                    and _first_token(selector) in EXPERIMENTAL_NAMES) or (
                    src.get("type") == "lineage-record" and isinstance(selector, str)
                    and any(selector == p or selector.startswith(p + "/") for p in LINEAGE_DERIVATION_POINTERS)):
                out.add(name)
    return out


def _is_experimental(name: str, mapped: set[str]) -> bool:
    return name in mapped or name in EXPERIMENTAL_NAMES


def _first_token(path: str) -> str:
    return path[1:].split("/")[0].replace("~1", "/").replace("~0", "~")


# whitespace, controls and invisible marks, the same set that the self-modification source treats as blank
BLANK = re.compile(r"[\x00-\x20\x7f-\xa0\u1680\u180e\u2000-\u200f\u2028-\u202f\u205f-\u2064\u3000\ufeff]*\Z")


def _method_ok(m: Any) -> bool:
    return (_is_object(m) and all(k in ("digest", "baseline", "limits") or k.startswith("x_") for k in m)
            and isinstance(m.get("digest"), str) and SHA256_HEX.fullmatch(m["digest"]) is not None
            and all(isinstance(m.get(k), str) and BLANK.match(m[k]) is None for k in ("baseline", "limits")))


def _experimental_problems(raw: dict, signals: list, rules: list) -> list[str]:
    """The experimental evidence rule (Sections 3.9 and 17.10). A hard rule cannot rest only on experimental fields, and a
    scored signal that reads one declares itself experimental and names its method."""
    mapped = experimental_fields(raw)
    problems: list[str] = []
    for i, s in enumerate(signals):
        if not _is_object(s):
            continue
        where = f"scored_signals[{i}]"
        if "experimental" in s and not isinstance(s["experimental"], bool):
            problems.append(f"{where}.experimental must be a boolean")
        if "method" in s and not _method_ok(s["method"]):
            problems.append(f"{where}.method must be an object with digest (64 lower-case hexadecimal characters), "
                            "baseline and limits (non-empty strings)")
        reads = isinstance(s.get("signal"), str) and _is_experimental(s["signal"], mapped)
        if reads and s.get("experimental") is not True:
            problems.append(f"{where} reads the experimental field {s['signal']}, so it must set experimental to true")
        if (reads or s.get("experimental") is True) and "method" not in s:
            problems.append(f"{where} is experimental and needs a method object with digest, baseline and limits")
    for i, r in enumerate(rules):
        if not _is_object(r):
            continue
        if r.get("condition") == "not_all_equal":
            srcs = r.get("sources")
            names = [_first_token(e["path"]) for e in srcs if _is_object(e) and isinstance(e.get("path"), str)
                     and e["path"].startswith("/")] if isinstance(srcs, list) else []
        else:
            names = [r["field"]] if isinstance(r.get("field"), str) else []
        if any(_is_experimental(n, mapped) for n in names):
            problems.append(f"hard_rules[{i}]: a hard rule cannot read an experimental field")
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
        if "lineage" in src:
            lin = src["lineage"]
            if kind != "lineage-record":
                problems.append(f"{where}.lineage applies only to lineage-record")
            elif not _is_object(lin):
                problems.append(f"{where}.lineage must be an object")
            else:
                if not (isinstance(lin.get("root_digest"), str) and SHA256_HEX.fullmatch(lin["root_digest"])):
                    problems.append(f"{where}.lineage.root_digest must be 64 lower-case hexadecimal characters")
                ap = lin.get("approvers")
                if not (isinstance(ap, list) and all(isinstance(x, str) and THUMBPRINT.fullmatch(x) for x in ap)
                        and len(set(ap)) == len(ap)):
                    problems.append(f"{where}.lineage.approvers must be an array of unique RFC 7638 thumbprints")
                hd = lin.get("harness_digests")
                if not (isinstance(hd, list) and hd and all(isinstance(x, str) and SHA256_HEX.fullmatch(x) for x in hd)
                        and len(set(hd)) == len(hd)):
                    problems.append(f"{where}.lineage.harness_digests must be a non-empty array of unique 64 character "
                                    "lower-case hexadecimal digests")
        elif kind == "lineage-record":
            problems.append(f"{where}.lineage is required for lineage-record")
        if "min_sequence" in src:
            if kind not in ("selfmod-chain", "spawn-graph", "action-log"):
                problems.append(f"{where}.min_sequence applies only to a source type that carries a sequence number")
            elif not (_is_integer(src["min_sequence"]) and 0 <= src["min_sequence"] <= 9007199254740991):
                problems.append(f"{where}.min_sequence must be a whole number of at least 0")
        if kind == "action-log":
            if "max_age" not in src:
                problems.append(f"{where}.max_age is required for action-log")
            if not (isinstance(src.get("agent_id"), str) and src["agent_id"] != ""):
                problems.append(f"{where}.agent_id is required for action-log and must be a non-empty string")
        elif "agent_id" in src:
            problems.append(f"{where}.agent_id applies only to the source type action-log")
        if "approval_max_age" in src:
            if kind != "action-log":
                problems.append(f"{where}.approval_max_age applies only to the source type action-log")
            elif not (_is_integer(src["approval_max_age"]) and 0 <= src["approval_max_age"] <= 9007199254740991):
                problems.append(f"{where}.approval_max_age must be a whole number of at least 0")
        for member in ("x_aud", "x_typ"):
            if member in src:
                if kind != "oauth-act-chain":
                    problems.append(f"{where}.{member} applies only to oauth-act-chain")
                elif not (isinstance(src[member], str) and src[member] != ""):
                    problems.append(f"{where}.{member} must be a non-empty string")
        roles = {}
        wanted = ROLES_BY_TYPE.get(kind, ()) if isinstance(kind, str) else ()
        required = REQUIRED_ROLES.get(kind, ()) if isinstance(kind, str) else ()
        for role in ALL_ROLES:
            if role in src:
                if role not in wanted:
                    problems.append(f"{where}.{role} applies only to " + " and ".join(t for t, r in ROLES_BY_TYPE.items() if role in r))
                elif not _thumbprints(src[role]):
                    problems.append(f"{where}.{role} must be a non-empty array of RFC 7638 thumbprints")
                else:
                    roles[role] = src[role]
            elif role in required:
                problems.append(f"{where}.{role} is required for {kind}")
        if required and all(r in roles for r in required) and len(roles) == len([r for r in wanted if r in src]) \
                and _thumbprints(src.get("keys")) and set(src["keys"]) != {k for r in roles.values() for k in r}:
            names = list(roles)
            problems.append(f"{where}.keys must list exactly the keys of " + ", ".join(names[:-1]) + " and " + names[-1])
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
        if "final" in s and not isinstance(s["final"], bool):
            problems.append(f"{where}.final must be a boolean")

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
        bound = r.get("condition") == "not_all_equal"
        if bound:
            if "field" in r or "value" in r:
                problems.append(f"{where} uses not_all_equal, which takes sources and no field or value")
            problems += _binding_problems(r, where, raw, references)
        else:
            if not isinstance(r.get("field"), str):
                problems.append(f"{where}.field must be a string")
            if "sources" in r:
                problems.append(f"{where}.sources applies only to the condition not_all_equal")
        if r.get("condition") not in CONDITIONS:
            problems.append(f"{where}.condition is not a defined condition")
        if r.get("action") not in ACTIONS:
            problems.append(f"{where}.action must be halt, block_startup or require_review")
        if "final" in r and not isinstance(r["final"], bool):
            problems.append(f"{where}.final must be a boolean")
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
        for r in rules:
            if _is_object(r) and r.get("condition") == "not_all_equal" and isinstance(r.get("sources"), list):
                for entry in r["sources"]:
                    path = entry.get("path") if _is_object(entry) else None
                    if isinstance(path, str) and path.startswith("/") and path.count("/") == 1:
                        rule_fields.add(path[1:].replace("~1", "/").replace("~0", "~"))
        problems += _evidence_source_problems(raw, references, signal_names, rule_fields)
    if references:
        problems += _experimental_problems(raw, signals, rules)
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


# ---------------------------------------------------------------------------
# Strictness (Section 7.3)
# ---------------------------------------------------------------------------

ACTION_RANK = {"require_review": 1, "block_startup": 2, "halt": 3}
RESPONSE_RANK = {"full": 0, "restricted": 1, "suspended": 2, "revoked": 3}
ON_MISSING_RANK = {"ignore": 0, "incomplete": 1, "critical": 2}
MAX_COMPOSED_BASES = 64  # the most distinct bases one resolution may read
KINDS = {
    "scored_signals": ("signal", "scored signal"),
    "hard_rules": ("rule", "hard rule"),
}


def _definition(entry: dict) -> str:
    """The canonical form of an entry without final, reason and extension members."""
    return canonical_json({k: v for k, v in entry.items()
                           if k not in ("final", "reason") and not k.startswith("x_")
                           and NAMESPACED.fullmatch(k) is None})


def _violation_set(rule: dict) -> tuple | None:
    """The set of values a rule treats as a violation, as (kind, type, value), or None for not_all_equal."""
    cond = rule["condition"]
    if cond == "is_true":
        return ("eq", "boolean", True)
    if cond == "is_false":
        return ("eq", "boolean", False)
    value = rule.get("value")
    kind = {"equals": "eq", "not_equals": "ne", "less_than": "lt", "greater_than": "gt"}.get(cond)
    vtype = value_type(value)
    if kind is None or vtype == "other":
        return ("none", "other", None)
    if vtype == "boolean" and kind == "ne":
        return ("eq", "boolean", not value)
    return (kind, vtype, value)


def _contains(a: tuple, b: tuple) -> bool:
    """Whether the violation set a includes every value of the violation set b."""
    ka, ta, va = a
    kb, tb, vb = b
    if ka == "none" or kb == "none" or ta != tb:
        return False
    if ta == "boolean":
        return ka == "eq" and kb == "eq" and va == vb
    if ka == "eq":
        return kb == "eq" and va == vb
    if ka == "ne":
        if kb == "eq":
            return va != vb
        if kb == "ne":
            return va == vb
        if ta != "number":
            return False
        return va >= vb if kb == "lt" else va <= vb
    if ta != "number":
        return False
    if ka == "lt":
        return (kb == "lt" and va >= vb) or (kb == "eq" and vb < va)
    return (kb == "gt" and va <= vb) or (kb == "eq" and vb > va)


def _source_keys(rule: dict) -> set:
    return {(e["source"], e["path"]) for e in rule.get("sources", [])}


def _weaker_members(kind: str, child: dict, base: dict, bands: dict | None = None) -> list[str]:
    """The members in which `child` is strictly less strict than `base`, where the two compare."""
    out: list[str] = []
    if kind == "hard_rules":
        if ACTION_RANK[child["action"]] < ACTION_RANK[base["action"]]:
            out.append("action")
        if child["condition"] == "not_all_equal" and base["condition"] == "not_all_equal":
            cs, bs = _source_keys(child), _source_keys(base)
            if cs < bs:
                out.append("sources")
        elif child["condition"] != "not_all_equal" and base["condition"] != "not_all_equal" \
                and child.get("field") == base.get("field"):
            cset, bset = _violation_set(child), _violation_set(base)
            if _contains(bset, cset) and not _contains(cset, bset):
                out.append("condition" if child["condition"] != base["condition"] else "value")
        return out
    if ON_MISSING_RANK[child.get("on_missing", "incomplete")] < ON_MISSING_RANK[base.get("on_missing", "incomplete")]:
        out.append("on_missing")
    if child.get("weight", 1) == 0 and base.get("weight", 1) != 0:
        out.append("weight")
    if child["direction"] == base["direction"] and child.get("unit", "") == base.get("unit", ""):
        sign = 1 if child["direction"] == "lower_is_unsafe" else -1
        for name in ("warning_threshold", "critical_threshold"):
            if sign * child[name] < sign * base[name]:
                out.append(name)
    return out


def _at_least_as_strict(kind: str, a: dict, b: dict) -> bool:
    """Whether entry a is at least as strict as entry b (Section 7.3)."""
    if _weaker_members(kind, a, b):
        return False
    if kind == "hard_rules":
        if a["condition"] == "not_all_equal" or b["condition"] == "not_all_equal":
            return a["condition"] == b["condition"] and _source_keys(a) >= _source_keys(b)
        return a.get("field") == b.get("field") and _contains(_violation_set(a), _violation_set(b))
    return (a["direction"] == b["direction"] and a.get("unit", "") == b.get("unit", ""))


def _band_severity(bands: Any, name: Any) -> Any:
    for b in bands if isinstance(bands, list) else []:
        if _is_object(b) and b.get("band") == name:
            return b.get("severity")
    return None


def _standing_weaker(child: dict, base: dict, bands: Any) -> list[str]:
    """The required_standing members in which child is less strict than base."""
    out: list[str] = []
    cs = _band_severity(bands, child.get("minimum_acceptable_band"))
    bs = _band_severity(bands, base.get("minimum_acceptable_band"))
    if cs is not None and bs is not None and cs > bs:
        out.append("required_standing.minimum_acceptable_band")
    child_resp = {rb["band"]: rb["response"] for rb in child.get("response_bands", [])}
    for rb in base.get("response_bands", []):
        got = child_resp.get(rb["band"])
        if got is None or RESPONSE_RANK[got] < RESPONSE_RANK[rb["response"]]:
            out.append(f"required_standing.response_bands[{rb['band']}]")
    return out


def _stricter_standing(early: dict, late: dict, bands: Any) -> dict:
    """The merge of required_standing from two bases. The later base replaces members whole,
    except that the minimum band and each response take the stricter value."""
    merged = copy.deepcopy(early)
    for name, value in late.items():
        if name not in ("minimum_acceptable_band", "response_bands"):
            merged[name] = copy.deepcopy(value)
    if "minimum_acceptable_band" in late:
        e, l = early.get("minimum_acceptable_band"), late["minimum_acceptable_band"]
        es, ls = _band_severity(bands, e), _band_severity(bands, l)
        merged["minimum_acceptable_band"] = e if (es is not None and ls is not None and es < ls) else l
    if "response_bands" in late:
        out = list(merged.get("response_bands", []))
        pos = {rb["band"]: i for i, rb in enumerate(out)}
        for rb in late["response_bands"]:
            if rb["band"] in pos:
                if RESPONSE_RANK[rb["response"]] > RESPONSE_RANK[out[pos[rb["band"]]]["response"]]:
                    out[pos[rb["band"]]] = copy.deepcopy(rb)
            else:
                pos[rb["band"]] = len(out)
                out.append(copy.deepcopy(rb))
        merged["response_bands"] = out
    return merged


# ---------------------------------------------------------------------------
# Provenance and coverage (Section 7.4)
# ---------------------------------------------------------------------------

def _doc_name(doc: dict) -> str:
    return f"{doc['trp_id']}@{doc['version']}"


def _doc_covers(doc: dict, requirement: str) -> list[tuple]:
    """The (framework, version, identifier) clauses the x_pack crosswalk of a profile gives a requirement."""
    out: list[tuple] = []
    meta = doc.get("x_pack")
    cross = meta.get("crosswalk") if _is_object(meta) else None
    for fw in cross if isinstance(cross, list) else []:
        if not (_is_object(fw) and isinstance(fw.get("framework"), str) and isinstance(fw.get("version"), str)
                and isinstance(fw.get("mappings"), list)):
            continue
        for m in fw["mappings"]:
            if _is_object(m) and m.get("requirement") == requirement and isinstance(m.get("identifiers"), list):
                for ident in m["identifiers"]:
                    if isinstance(ident, str) and (fw["framework"], fw["version"], ident) not in out:
                        out.append((fw["framework"], fw["version"], ident))
    return out


def _union(a: list, b: list) -> list:
    return a + [x for x in b if x not in a]


def _new_prov(doc: dict, key: str, entry: dict) -> dict:
    name = _doc_name(doc)
    return {"origin": name, "contrib": [name], "covers": _doc_covers(doc, entry[KINDS[key][0]])}


class _Resolution:
    """The profile, the provenance of each entry and the bases read, for one profile."""

    def __init__(self, profile: dict, prov: dict, bases: list[str]):
        self.profile, self.prov, self.bases = profile, prov, bases


def _refs(raw: dict) -> list[dict]:
    ext = raw["extends"]
    return ext if isinstance(ext, list) else [ext]


def _merge_entries(key: str, states: list, name: str, path: Any) -> tuple[list | None, dict, dict]:
    """Merge the entries of one list member across bases in array order (Section 7.3).
    Returns the merged list, the provenance by identifier and the unresolved conflicts."""
    idkey, label = KINDS[key]
    order: list[str] = []
    variants: dict[str, list] = {}
    present = False
    for st in states:
        if key not in st.profile:
            continue
        present = True
        for entry in st.profile[key]:
            ident = entry[idkey]
            new = {"entry": copy.deepcopy(entry), "prov": copy.deepcopy(st.prov[key][ident])}
            if ident not in variants:
                order.append(ident)
                variants[ident] = [new]
                continue
            current = variants[ident]
            same = next((v for v in current if _definition(v["entry"]) == _definition(new["entry"])), None)
            if same is not None:
                same["prov"]["contrib"] = _union(same["prov"]["contrib"], new["prov"]["contrib"])
                same["prov"]["covers"] = _union(same["prov"]["covers"], new["prov"]["covers"])
                if new["entry"].get("final") is True:
                    same["entry"]["final"] = True
                continue
            new_final = new["entry"].get("final") is True
            dominating = next((v for v in current
                               if _at_least_as_strict(key, v["entry"], new["entry"])
                               and not (new_final and v["entry"].get("final") is not True
                                        and _at_least_as_strict(key, new["entry"], v["entry"]))), None)
            if dominating is not None:
                if new["entry"].get("final") is True:
                    raise InvalidProfileError(
                        f"{path}: {label} {ident} from base {new['prov']['origin']} is final and base "
                        f"{dominating['prov']['origin']} gives it a different definition")
                dominating["prov"]["contrib"] = _union(dominating["prov"]["contrib"], new["prov"]["contrib"])
                dominating["prov"]["covers"] = _union(dominating["prov"]["covers"], new["prov"]["covers"])
                continue
            keep = []
            for v in current:
                if _at_least_as_strict(key, new["entry"], v["entry"]):
                    if v["entry"].get("final") is True:
                        raise InvalidProfileError(
                            f"{path}: {label} {ident} from base {v['prov']['origin']} is final and base "
                            f"{new['prov']['origin']} gives it a different definition")
                    new["prov"]["contrib"] = _union(new["prov"]["contrib"], v["prov"]["contrib"])
                    new["prov"]["covers"] = _union(new["prov"]["covers"], v["prov"]["covers"])
                else:
                    keep.append(v)
            if new["entry"].get("final") is True and keep:
                raise InvalidProfileError(
                    f"{path}: {label} {ident} from base {new['prov']['origin']} is final and base "
                    f"{keep[0]['prov']['origin']} gives it a different definition")
            for v in keep:
                if v["entry"].get("final") is True:
                    raise InvalidProfileError(
                        f"{path}: {label} {ident} from base {v['prov']['origin']} is final and base "
                        f"{new['prov']['origin']} gives it a different definition")
            variants[ident] = keep + [new]
    if not present:
        return None, {}, {}
    merged, prov, conflicts = [], {}, {}
    for ident in order:
        vs = variants[ident]
        merged.append(vs[0]["entry"])
        prov[ident] = vs[0]["prov"]
        if len(vs) > 1:
            conflicts[ident] = vs
    return merged, prov, conflicts


def _apply_child(raw: dict, name: str, base: _Resolution, conflicts: dict, path: Any) -> _Resolution:
    """Apply a profile over its merged bases (Section 7.3)."""
    profile = copy.deepcopy(base.profile)
    prov = copy.deepcopy(base.prov)
    bands = raw["standing_bands"] if "standing_bands" in raw else profile.get("standing_bands")
    for member, value in raw.items():
        if member == "extends":
            continue
        if member in KINDS:
            idkey, label = KINDS[member]
            entries = profile.get(member)
            existing = {e[idkey]: i for i, e in enumerate(entries or [])}
            merged = list(entries) if entries is not None else []
            mprov = prov.setdefault(member, {})
            for entry in value:
                ident = entry[idkey]
                new_prov = _new_prov(raw, member, entry)
                if ident not in existing:
                    existing[ident] = len(merged)
                    merged.append(copy.deepcopy(entry))
                    mprov[ident] = new_prov
                    continue
                at = existing[ident]
                found = conflicts.get(member, {}).get(ident)
                if found:
                    for v in found:
                        if v["entry"].get("final") is True:
                            raise InvalidProfileError(
                                f"{path}: {name} replaces {label} {ident}, which base {v['prov']['origin']} marks final")
                    for v in found:
                        weak = _weaker_members(member, entry, v["entry"])
                        if weak:
                            raise InvalidProfileError(
                                f"{path}: {name} weakens {label} {ident} of base {v['prov']['origin']} in {', '.join(weak)}")
                        if not _at_least_as_strict(member, entry, v["entry"]):
                            raise InvalidProfileError(
                                f"{path}: {name} declares {label} {ident}, which is not at least as strict as "
                                f"the definition in base {v['prov']['origin']}")
                    for v in found:
                        new_prov["contrib"] = _union(new_prov["contrib"], v["prov"]["contrib"])
                        new_prov["covers"] = _union(new_prov["covers"], v["prov"]["covers"])
                    del conflicts[member][ident]
                    merged[at] = copy.deepcopy(entry)
                    mprov[ident] = new_prov
                    continue
                old, old_prov = merged[at], mprov[ident]
                if _definition(old) == _definition(entry):
                    if old.get("final") is True and entry.get("final") is not True:
                        entry = dict(entry, final=True)
                    merged[at] = copy.deepcopy(entry)
                    old_prov["contrib"] = _union(new_prov["contrib"], old_prov["contrib"])
                    old_prov["covers"] = _union(new_prov["covers"], old_prov["covers"])
                    continue
                if old.get("final") is True:
                    raise InvalidProfileError(
                        f"{path}: {name} replaces {label} {ident}, which base {old_prov['origin']} marks final")
                weak = _weaker_members(member, entry, old)
                if weak:
                    raise InvalidProfileError(
                        f"{path}: {name} weakens {label} {ident} of base {old_prov['origin']} in {', '.join(weak)}")
                if _at_least_as_strict(member, entry, old):
                    new_prov["contrib"] = _union(new_prov["contrib"], old_prov["contrib"])
                    new_prov["covers"] = _union(new_prov["covers"], old_prov["covers"])
                merged[at] = copy.deepcopy(entry)
                mprov[ident] = new_prov
            profile[member] = merged
            if conflicts.get(member) == {}:
                del conflicts[member]
        elif member == "critical_extensions":
            have = list(profile.get(member, []))
            profile[member] = have + [c for c in value if c not in have]
        elif member == "required_standing" and _is_object(profile.get(member)):
            weak = _standing_weaker(value, profile[member], bands)
            if weak:
                raise InvalidProfileError(
                    f"{path}: {name} weakens a base in {', '.join(weak)}")
            profile[member] = copy.deepcopy(value)
        else:
            profile[member] = copy.deepcopy(value)
    for member in KINDS:
        for ident, vs in conflicts.get(member, {}).items():
            names = " and ".join(v["prov"]["origin"] for v in vs)
            raise InvalidProfileError(
                f"{path}: bases {names} define {KINDS[member][1]} {ident} differently, and {name} "
                f"must declare it at least as strict as each")
    return _Resolution(profile, prov, base.bases)


def _merge_bases(states: list, name: str, path: Any) -> tuple[_Resolution, dict]:
    """Merge resolved bases in array order. A later base replaces a single-valued member, except
    that required_standing takes the stricter minimum band and responses."""
    profile: dict = {}
    for st in states:
        for member, value in st.profile.items():
            if member in KINDS:
                continue
            if member == "critical_extensions":
                have = list(profile.get(member, []))
                profile[member] = have + [c for c in value if c not in have]
            elif member == "required_standing" and _is_object(profile.get(member)):
                bands = st.profile.get("standing_bands", profile.get("standing_bands"))
                profile[member] = _stricter_standing(profile[member], value, bands)
            else:
                profile[member] = copy.deepcopy(value)
    prov: dict = {}
    conflicts: dict = {}
    for key in KINDS:
        merged, p, c = _merge_entries(key, states, name, path)
        if merged is not None:
            profile[key] = merged
            prov[key] = p
            if c:
                conflicts[key] = c
    bases: list[str] = []
    for st in states:
        bases = _union(bases, st.bases)
    return _Resolution(profile, prov, bases), conflicts


def _check_pin(ref: dict, base_name: str, actual: str, path: Any) -> None:
    """Refuses a base whose digest differs from the digest the reference pins. A reference with no digest member pins nothing."""
    want = ref.get("digest")
    if want is not None and want != actual:
        raise InvalidProfileError(f"{path}: extends base digest mismatch: {base_name} expected {want} and found {actual}")


def _resolve_doc(doc: dict, ancestry: list[str], ctx: dict) -> _Resolution:
    """The resolution of a profile whose own checks passed. `ancestry` holds the names from the top profile down to doc."""
    name = _doc_name(doc)
    path = ctx["path"]
    if "extends" not in doc:
        profile = copy.deepcopy(doc)
        prov = {}
        for key, (idkey, _label) in KINDS.items():
            if key in profile:
                prov[key] = {e[idkey]: _new_prov(doc, key, e) for e in profile[key]}
        return _Resolution(profile, prov, [])
    states = []
    for ref in _refs(doc):
        base_name = f"{ref['trp_id']}@{ref['version']}"
        if len(ancestry) - 1 >= MAX_EXTENDS_DEPTH:
            raise InvalidProfileError(f"{path}: extends chain is deeper than {MAX_EXTENDS_DEPTH} levels")
        if base_name in ancestry:
            raise InvalidProfileError(f"{path}: extends cycle: " + " -> ".join(ancestry + [base_name]))
        if base_name in ctx["cache"]:
            _check_pin(ref, base_name, ctx["pins"][base_name], path)
            states.append(ctx["cache"][base_name])
            continue
        if ctx["index"] is None:
            ctx["index"] = BaseIndex(ctx["folders"])
        base, versions = ctx["index"].find(ref["trp_id"], ref["version"])
        if base is None:
            if versions:
                raise InvalidProfileError(
                    f"{path}: extends base version mismatch: {base_name} was requested "
                    f"and only {ref['trp_id']} versions {', '.join(versions)} were found")
            raise InvalidProfileError(f"{path}: extends base not found: {base_name}")
        try:
            actual = pack_digest_pin(base)
        except ValueError:
            actual = "no digest, because the base holds a number with no canonical form"
        ctx["pins"][base_name] = actual
        _check_pin(ref, base_name, actual, path)
        problems = check_profile(base, references="extends" not in base)
        if problems:
            raise InvalidProfileError(f"{path}: invalid base profile {base_name}: " + "; ".join(problems))
        ctx["count"] += 1
        if ctx["count"] > MAX_COMPOSED_BASES:
            raise InvalidProfileError(f"{path}: extends reads more than {MAX_COMPOSED_BASES} bases")
        st = _resolve_doc(base, ancestry + [base_name], ctx)
        st = _Resolution(st.profile, st.prov, _union(st.bases, [base_name]))
        ctx["cache"][base_name] = st
        states.append(st)
    merged, conflicts = _merge_bases(states, name, path)
    return _apply_child(doc, name, merged, conflicts, path)


def resolve_with_provenance(raw: Any, source: Any = "profile", base_dirs: Any = (),
                            profile_dir: Any = None) -> tuple[dict, dict, list[str]]:
    """The resolved profile, the provenance by list member and identifier, and the bases read."""
    path = source
    if not _is_object(raw) or "extends" not in raw:
        problems = check_profile(raw)
        if problems:
            raise InvalidProfileError(f"{path}: invalid profile: " + "; ".join(problems))
        res = _resolve_doc(raw, [_doc_name(raw)], {"path": path})
        return res.profile, res.prov, []
    problems = check_profile(raw, references=False)
    if problems:
        raise InvalidProfileError(f"{path}: invalid profile: " + "; ".join(problems))
    folders = [Path(d) for d in base_dirs]
    if profile_dir is not None:
        folders.append(Path(profile_dir))
    folders.append(packaged_packs_dir())
    ctx = {"path": path, "folders": folders, "index": None, "cache": {}, "pins": {}, "count": 0}
    res = _resolve_doc(raw, [_doc_name(raw)], ctx)
    problems = check_profile(res.profile)
    if problems:
        raise InvalidProfileError(f"{path}: invalid resolved profile: " + "; ".join(problems))
    return res.profile, res.prov, res.bases


def resolve_profile(raw: Any, source: Any = "profile", base_dirs: Any = (),
                    profile_dir: Any = None) -> dict:
    """The profile that Section 7 inheritance produces from `raw`, with no `extends`
    member and every inherited field in place. A profile without `extends` is
    checked and returned as it is.

    Bases come from the folders in `base_dirs`, then `profile_dir`, then the
    packs folder of this package, with no network lookup. Every failure
    raises InvalidProfileError with a message the Node.js evaluator repeats."""
    if not _is_object(raw) or "extends" not in raw:
        problems = check_profile(raw)
        if problems:
            raise InvalidProfileError(f"{source}: invalid profile: " + "; ".join(problems))
        return raw
    return resolve_with_provenance(raw, source, base_dirs, profile_dir)[0]


def _cover_records(covers: list) -> list[dict]:
    out: list[dict] = []
    for fw, ver, ident in covers:
        rec = next((r for r in out if r["framework"] == fw and r["version"] == ver), None)
        if rec is None:
            rec = {"framework": fw, "version": ver, "identifiers": []}
            out.append(rec)
        rec["identifiers"].append(ident)
    return out


def compose_profile(raw: Any, source: Any = "profile", base_dirs: Any = (), profile_dir: Any = None) -> dict:
    """The resolved profile with the x_composition member (Section 7.4)."""
    profile, prov, bases = resolve_with_provenance(raw, source, base_dirs, profile_dir)
    record: dict = {"version": 1, "bases": []}
    for b in bases:
        trp_id, _, version = b.rpartition("@")
        record["bases"].append({"trp_id": trp_id, "version": version})
    for key, (idkey, _label) in KINDS.items():
        if key not in profile:
            continue
        table: dict = {}
        for entry in profile[key]:
            p = prov[key][entry[idkey]]
            contrib = []
            for c in p["contrib"]:
                trp_id, _, version = c.rpartition("@")
                contrib.append({"trp_id": trp_id, "version": version})
            table[entry[idkey]] = {"contributed_by": contrib, "covers": _cover_records(p["covers"])}
        record[key] = table
    out = copy.deepcopy(profile)
    if _is_object(raw) and "extends" in raw and "x_pack" not in raw:
        out.pop("x_pack", None)
    out["x_composition"] = record
    return out


def coverage_table(composed: dict) -> dict:
    """Clauses covered by at least one requirement, by framework, and the requirements with no clause."""
    record = composed["x_composition"]
    frameworks: list[dict] = []
    uncovered: list[str] = []
    for key, (idkey, _label) in KINDS.items():
        for entry in composed.get(key, []):
            ident = entry[idkey]
            covers = record[key][ident]["covers"]
            if not covers:
                uncovered.append(ident)
            for rec in covers:
                fw = next((f for f in frameworks if f["framework"] == rec["framework"]
                           and f["version"] == rec["version"]), None)
                if fw is None:
                    fw = {"framework": rec["framework"], "version": rec["version"], "clauses": []}
                    frameworks.append(fw)
                for clause in rec["identifiers"]:
                    row = next((c for c in fw["clauses"] if c["clause"] == clause), None)
                    if row is None:
                        row = {"clause": clause, "requirements": []}
                        fw["clauses"].append(row)
                    row["requirements"].append(ident)
    return {"frameworks": frameworks, "requirements_without_clause": uncovered}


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
            experimental=s.get("experimental") is True,
        )
        for s in raw.get("scored_signals", [])
    )

    rules = tuple(
        HardRule(
            rule=r["rule"],
            field_name=r.get("field"),
            condition=r["condition"],
            value=r.get("value"),
            action=r["action"],
            sources=tuple((e["source"], e["path"]) for e in r.get("sources", ())),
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

def _rule_target(rule: HardRule) -> dict[str, Any]:
    """What a rule inspects, as the result reports it."""
    if rule.condition == "not_all_equal":
        return {"sources": [{"source": label, "path": path} for label, path in rule.sources]}
    return {"field": rule.field_name}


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
            entry = {"rule": rule.rule, "action": rule.action, **_rule_target(rule), "condition": rule.condition}
            triggered_rules.append(entry)
        elif outcome == "inconclusive":
            entry = {"rule": rule.rule, **_rule_target(rule), "condition": rule.condition, "reason": reason}
            inconclusive_rules.append(entry)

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

    # Section 17.10: an experimental signal contributes at most the middle band. Its critical value, and its absence when on_missing
    # is critical or incomplete, count as a warning and never as a critical or incomplete condition.
    experimental = {s.signal for s in profile.scored_signals if s.experimental}
    firm = [s for s in banded if s["signal"] not in experimental]
    firm_missing = [m for m in banded_missing if m["signal"] not in experimental]

    # A critical condition is a value in the critical range, or an absent or
    # mistyped signal whose on_missing is critical (Section 3.3).
    any_critical = any(s["in_critical"] for s in firm) or any(
        m["on_missing"] == "critical" for m in firm_missing
    )
    any_warning = any(s["in_warning"] for s in banded) or any(
        m["on_missing"] in ("critical", "incomplete") for m in banded_missing if m["signal"] in experimental
    )
    has_incomplete = any(
        m["on_missing"] == "incomplete" for m in firm_missing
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
        if rule.condition == "not_all_equal":
            if rule.check(sample)[0] == "not_triggered":
                continue
            shared = next((v for _, path in rule.sources
                           for found, v in [evidence_pointer(sample, path)] if found and isinstance(v, str)),
                          "0" * 64)
            for _, path in rule.sources:
                _set_pointer(sample, path, shared)
            continue
        if rule.field_name in sample and \
                rule.check(sample)[0] == "not_triggered":
            continue
        sample[rule.field_name] = safe_rule_value(rule)

    return sample


def _set_pointer(evidence: dict[str, Any], pointer: str, value: Any) -> None:
    """Set the member a pointer names, making an object of each missing or non-object step."""
    tokens = [t.replace("~1", "/").replace("~0", "~") for t in pointer.split("/")[1:]]
    node = evidence
    for token in tokens[:-1]:
        if not isinstance(node.get(token), dict):
            node[token] = {}
        node = node[token]
    node[tokens[-1]] = value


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
    parser.add_argument("--composition", action="store_true",
                        help="With --resolve-only, add the x_composition record of Section 7.4.")
    args = parser.parse_args()

    try:
        if args.resolve_only:
            try:
                if args.composition:
                    print(canonical_json(compose_profile(
                        load_json(args.profile), args.profile, args.base_dirs,
                        Path(args.profile).resolve().parent)))
                else:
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
