#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""OpenTelemetry ingest for TRP (Trust Requirements Profile) evidence.

Reads OpenTelemetry spans for generative AI calls and produces TRP evidence, a flat JSON object of named signal
values, with the Python standard library alone. The evidence can then be evaluated against a profile with the
reference evaluator, and the evaluation can be issued as a VTR (Verifiable Trust Receipt).

    python adapters/otel/trp_otel_ingest.py ingest spans.otlp.json > evidence.json
    python adapters/otel/trp_otel_ingest.py evaluate spans.otlp.json --profile trp.json
    python adapters/otel/trp_otel_ingest.py evaluate spans.otlp.json --profile trp.json \\
        --key issuer.pem --iss https://evaluator.example.com --sub urn:example:agent:7 --receipt-out receipts.jws

ingest_mapping.json states which span attributes feed which evidence signal. An adopter edits that file, or passes
another one with --mapping, and changes no code. The attribute names in the shipped mapping come from the OpenTelemetry
generative AI semantic conventions, which that file pins to one commit. Every gen_ai.* name is marked development
there, so a later release can rename them.

Input is an OTLP (OpenTelemetry Protocol) JSON file, the encoding trp_otel.py writes, or a list of span dictionaries
in either the OTLP form or the flat form that normalize_span() describes. When the OpenTelemetry Python SDK is
installed, SpanCollector is a SpanProcessor that keeps finished spans in memory for evidence_from_spans().

Telemetry is evidence about what an application reported. The adapter cannot tell whether an application reported
all of its calls, so a profile should treat a missing signal as incomplete, which is the default, and a receipt
issued from this evidence carries the mode observed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import sys
import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

HERE = Path(__file__).resolve().parent
if not TYPE_CHECKING and (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
    from ..vtr import vtr
    from . import trp_otel  # the export adapter, for OTLP value decoding
else:  # run from the source tree
    sys.path.insert(0, str(HERE))
    import trp_otel  # the export adapter, for OTLP value decoding and the reference library path

    import vtr  # the VTR reference library in vtr/tools

DEFAULT_MAPPING = HERE / "ingest_mapping.json"
SAFE_INTEGER = 2**53
STATUS_NAMES = {0: "UNSET", 1: "OK", 2: "ERROR"}
AGGREGATES = ("count", "sum", "min", "max", "mean", "distinct_count", "any", "ratio")
NUMERIC_AGGREGATES = ("sum", "min", "max", "mean")
OPERATORS = ("equals", "not_equals", "in", "not_in", "exists", "intersects")
PSEUDO = ("@duration_ms", "@status", "@name", "@trace_id")
MAPPING_KEYS = {"mapping_version", "conventions", "exclude_attribute_prefixes", "span_classes", "signals"}
SIGNAL_KEYS = {"name", "class", "aggregate", "attribute", "where", "when_empty", "round"}


class IngestError(ValueError):
    pass


# A normalized span. The keys are trace_id and span_id as lowercase hex, name, start_time_unix_nano and
# end_time_unix_nano as integers or None, status_code as UNSET, OK or ERROR, attributes and resource as dictionaries.
Span = dict[str, Any]


@dataclass
class Report:
    """What an ingest read and what it left out, so a reviewer can see the basis of the evidence."""

    spans_read: int = 0
    spans_excluded: int = 0
    spans_not_genai: int = 0
    spans_selected_out: int = 0
    spans_used: int = 0
    window: dict[str, str] | None = None
    signals_omitted: list[dict[str, str]] = field(default_factory=list)
    values_ignored: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "spans_read": self.spans_read,
            "spans_excluded": self.spans_excluded,
            "spans_not_genai": self.spans_not_genai,
            "spans_selected_out": self.spans_selected_out,
            "spans_used": self.spans_used,
            "window": self.window,
            "signals_omitted": self.signals_omitted,
            "values_ignored": self.values_ignored,
        }


@dataclass
class Ingest:
    evidence: dict[str, Any]
    report: Report


# ---------------------------------------------------------------- spans


def _hex_id(value: Any, size: int) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return format(value, f"0{size * 2}x")
    return str(value or "").lower()


def _nano(value: Any) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise IngestError("a span time is not an integer or a decimal string")
    try:
        return int(value)
    except ValueError:
        raise IngestError("a span time is not an integer or a decimal string") from None


def _status(value: Any) -> str:
    code = value.get("code") if isinstance(value, Mapping) else value
    if code is None:
        return "UNSET"
    if isinstance(code, str):
        name = code.removeprefix("STATUS_CODE_").upper()
        if name in STATUS_NAMES.values():
            return name
        raise IngestError(f"span status {code!r} is not UNSET, OK or ERROR")
    if isinstance(code, int) and not isinstance(code, bool) and code in STATUS_NAMES:
        return STATUS_NAMES[code]
    raise IngestError(f"span status {code!r} is not UNSET, OK or ERROR")


def _attributes(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return {str(k): (list(v) if isinstance(v, tuple) else v) for k, v in value.items()}
    if isinstance(value, list):
        try:
            return trp_otel.attributes_from_otlp(value)
        except (KeyError, TypeError, ValueError) as err:
            raise IngestError(f"span attributes are not OTLP key and value pairs ({err!r})") from None
    raise IngestError("span attributes are neither an object nor a list of OTLP key and value pairs")


def normalize_span(span: Mapping[str, Any], resource: Mapping[str, Any] | None = None) -> Span:
    """One normalized span from an OTLP JSON span or a flat span dictionary. The OTLP form uses traceId, spanId, name,
    startTimeUnixNano, endTimeUnixNano, status and attributes as a list of key and value pairs. The flat form uses
    trace_id, span_id, name, start_time_unix_nano, end_time_unix_nano, status_code and attributes as an object. A flat
    span may also carry a resource object. A time is an integer or a decimal string, as proto3 JSON allows."""
    if not isinstance(span, Mapping):
        raise IngestError("a span is not a JSON object")

    def pick(*names: str) -> Any:
        return next((span[n] for n in names if n in span), None)

    status = pick("status_code", "status")
    own_resource = span.get("resource")
    merged: dict[str, Any] = dict(resource or {})
    if isinstance(own_resource, Mapping):
        merged.update(_attributes(own_resource.get("attributes", own_resource)))
    return {
        "trace_id": _hex_id(pick("trace_id", "traceId"), 16),
        "span_id": _hex_id(pick("span_id", "spanId"), 8),
        "name": str(span.get("name", "")),
        "start_time_unix_nano": _nano(pick("start_time_unix_nano", "startTimeUnixNano")),
        "end_time_unix_nano": _nano(pick("end_time_unix_nano", "endTimeUnixNano")),
        "status_code": _status(status),
        "attributes": _attributes(span.get("attributes")),
        "resource": merged,
    }


def spans_from_otlp(doc: Mapping[str, Any]) -> list[Span]:
    """Every span of an OTLP JSON ExportTraceServiceRequest, with its resource attributes."""
    if not isinstance(doc, Mapping) or "resourceSpans" not in doc:
        raise IngestError("the document is not an OTLP JSON trace export with resourceSpans")
    out: list[Span] = []
    for rs in doc["resourceSpans"]:
        resource = _attributes((rs.get("resource") or {}).get("attributes"))
        for ss in rs.get("scopeSpans", []):
            out.extend(normalize_span(s, resource) for s in ss.get("spans", []))
    return out


def spans_from_json(value: Any) -> list[Span]:
    """Spans from parsed JSON, which is an OTLP trace export, a list of spans or a list of OTLP trace exports."""
    if isinstance(value, Mapping):
        return spans_from_otlp(value)
    if isinstance(value, list):
        out: list[Span] = []
        for item in value:
            if isinstance(item, Mapping) and "resourceSpans" in item:
                out.extend(spans_from_otlp(item))
            else:
                out.append(normalize_span(item))
        return out
    raise IngestError("the input is neither an OTLP trace export nor a list of spans")


# ---------------------------------------------------------------- mapping


def _check_condition(cond: Any, where: str) -> None:
    if not isinstance(cond, dict):
        raise IngestError(f"{where}: a condition must be an object")
    if set(cond) in ({"any"}, {"all"}):
        group = cond.get("any", cond.get("all"))
        if not isinstance(group, list) or not group:
            raise IngestError(f"{where}: any and all need a non-empty list of conditions")
        for sub in group:
            _check_condition(sub, where)
        return
    ops = [k for k in cond if k in OPERATORS]
    extra = set(cond) - {"attribute", *OPERATORS}
    if extra or len(ops) != 1 or not isinstance(cond.get("attribute"), str):
        raise IngestError(f"{where}: a condition has an attribute and exactly one of {', '.join(OPERATORS)}")
    attribute = cond["attribute"]
    if attribute.startswith("@") and attribute not in PSEUDO:
        raise IngestError(f"{where}: {attribute} is not one of {', '.join(PSEUDO)}")
    op = ops[0]
    if op in ("in", "not_in", "intersects") and not isinstance(cond[op], list):
        raise IngestError(f"{where}: {op} needs a list")
    if op == "exists" and not isinstance(cond[op], bool):
        raise IngestError(f"{where}: exists needs true or false")


def check_mapping(mapping: Any) -> dict[str, Any]:
    """The mapping when it is well formed. Raises IngestError naming the first problem."""
    if not isinstance(mapping, dict):
        raise IngestError("the mapping must be a JSON object")
    unknown = set(mapping) - MAPPING_KEYS
    if unknown:
        raise IngestError(f"the mapping has unknown members {sorted(unknown)}")
    if mapping.get("mapping_version") != "1":
        raise IngestError("mapping_version must be the string 1")
    prefixes = mapping.get("exclude_attribute_prefixes", [])
    if not isinstance(prefixes, list) or any(not isinstance(p, str) or not p for p in prefixes):
        raise IngestError("exclude_attribute_prefixes must be a list of non-empty strings")
    classes = mapping.get("span_classes")
    if not isinstance(classes, dict) or not classes:
        raise IngestError("span_classes must be a non-empty object")
    for name, rule in classes.items():
        if not isinstance(rule, dict) or set(rule) not in ({"all"}, {"any"}):
            raise IngestError(f"span class {name} must be an object with all or any")
        _check_condition(rule, f"span class {name}")
    if "genai" not in classes:
        raise IngestError("span_classes must define genai, the class that marks a span as a generative AI call")
    signals = mapping.get("signals")
    if not isinstance(signals, list) or not signals:
        raise IngestError("signals must be a non-empty list")
    seen: set[str] = set()
    for sig in signals:
        if not isinstance(sig, dict) or set(sig) - SIGNAL_KEYS:
            raise IngestError(f"a signal has members outside {sorted(SIGNAL_KEYS)}")
        name = sig.get("name")
        if not isinstance(name, str) or not name or name in seen:
            raise IngestError("each signal needs a unique non-empty name")
        seen.add(name)
        where = f"signal {name}"
        if sig.get("class") not in classes:
            raise IngestError(f"{where}: class {sig.get('class')!r} is not a span class")
        agg = sig.get("aggregate")
        if agg not in AGGREGATES:
            raise IngestError(f"{where}: aggregate must be one of {', '.join(AGGREGATES)}")
        needs_attribute = agg in (*NUMERIC_AGGREGATES, "distinct_count")
        if needs_attribute != isinstance(sig.get("attribute"), str):
            raise IngestError(f"{where}: {agg} {'needs' if needs_attribute else 'takes no'} attribute")
        if agg in NUMERIC_AGGREGATES and sig["attribute"].startswith("@") and sig["attribute"] != "@duration_ms":
            raise IngestError(f"{where}: {agg} reads @duration_ms or a numeric attribute")
        if agg in ("any", "ratio") and not sig.get("where"):
            raise IngestError(f"{where}: {agg} needs a where list")
        for cond in sig.get("where", []):
            _check_condition(cond, where)
        if sig.get("when_empty", "omit") not in ("omit", "zero"):
            raise IngestError(f"{where}: when_empty must be omit or zero")
        if sig.get("when_empty") == "zero" and agg not in ("count", "any", "distinct_count"):
            raise IngestError(f"{where}: when_empty zero applies to count, any and distinct_count")
        digits = sig.get("round")
        if digits is not None and (isinstance(digits, bool) or not isinstance(digits, int) or not 0 <= digits <= 12):
            raise IngestError(f"{where}: round must be an integer from 0 to 12")
    return mapping


def load_mapping(path: str | Path | None = None) -> dict[str, Any]:
    target = Path(path) if path else DEFAULT_MAPPING
    try:
        return check_mapping(json.loads(target.read_text(encoding="utf-8")))
    except json.JSONDecodeError as err:
        raise IngestError(f"{target} is not JSON ({err.msg})") from None
    except OSError as err:
        raise IngestError(f"cannot read {target} ({err.strerror})") from None


# ---------------------------------------------------------------- conditions and aggregates

_ABSENT = object()


def _lookup(span: Span, attribute: str) -> Any:
    """The value of an attribute, a pseudo attribute starting with @, or the same name on the resource."""
    if attribute == "@duration_ms":
        start, end = span["start_time_unix_nano"], span["end_time_unix_nano"]
        return _ABSENT if start is None or end is None or end < start else (end - start) / 1_000_000
    if attribute == "@status":
        return span["status_code"]
    if attribute == "@name":
        return span["name"]
    if attribute == "@trace_id":
        return span["trace_id"]
    if attribute in span["attributes"]:
        return span["attributes"][attribute]
    return span["resource"].get(attribute, _ABSENT)


def _same(a: Any, b: Any) -> bool:
    """Equality that never treats a boolean as a number, as TRP Section 3.4 requires of a hard rule."""
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return bool(a == b)


def matches(span: Span, cond: Mapping[str, Any]) -> bool:
    """Whether a span satisfies a condition. A condition on an absent attribute is false, except not_equals and
    not_in, which are true there so that a call with no tool name never passes an allow list."""
    if "any" in cond:
        return any(matches(span, c) for c in cond["any"])
    if "all" in cond:
        return all(matches(span, c) for c in cond["all"])
    value = _lookup(span, cond["attribute"])
    present = value is not _ABSENT
    if "exists" in cond:
        return bool(present == cond["exists"])
    if "equals" in cond:
        return present and _same(value, cond["equals"])
    if "not_equals" in cond:
        return not present or not _same(value, cond["not_equals"])
    if "in" in cond:
        return present and any(_same(value, x) for x in cond["in"])
    if "not_in" in cond:
        return not present or not any(_same(value, x) for x in cond["not_in"])
    if "intersects" in cond:
        items = value if isinstance(value, (list, tuple)) else ([] if not present else [value])
        return any(_same(i, x) for i in items for x in cond["intersects"])
    raise IngestError("a condition has no operator")


def _numbers(spans: Sequence[Span], attribute: str, name: str, report: Report) -> list[int | float]:
    out: list[int | float] = []
    for s in spans:
        v = _lookup(s, attribute)
        if v is _ABSENT:
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or abs(v) > SAFE_INTEGER:
            report.values_ignored.append({"signal": name, "attribute": attribute, "reason": "not a finite JSON number"})
            continue
        out.append(v)
    return out


def _distinct(spans: Sequence[Span], attribute: str) -> int:
    seen: set[str] = set()
    for s in spans:
        v = _lookup(s, attribute)
        if v is not _ABSENT:
            seen.add(json.dumps(v, sort_keys=True))
    return len(seen)


def _rounded(value: float, digits: int | None) -> int | float:
    return value if digits is None else round(value, digits)


def _signal(sig: Mapping[str, Any], members: Sequence[Span], report: Report) -> tuple[bool, Any, str]:
    """(present, value, reason when absent) for one mapped signal over the spans of its class."""
    name, agg = sig["name"], sig["aggregate"]
    conds = sig.get("where", [])
    empty = sig.get("when_empty", "omit")
    digits = sig.get("round")
    if agg == "count":
        n = sum(1 for s in members if all(matches(s, c) for c in conds))
        return (True, n, "") if n or empty == "zero" else (False, None, "no span of the class")
    if agg == "any":
        hit = any(all(matches(s, c) for c in conds) for s in members)
        return (True, hit, "") if members or empty == "zero" else (False, None, "no span of the class")
    if not members:
        return (True, 0, "") if empty == "zero" else (False, None, "no span of the class")
    if agg == "ratio":
        hits = sum(1 for s in members if all(matches(s, c) for c in conds))
        return True, _rounded(hits / len(members), digits), ""
    if agg == "distinct_count":
        n = _distinct(members, sig["attribute"])
        return (True, n, "") if n or empty == "zero" else (False, None, f"no span carries {sig['attribute']}")
    values = _numbers(members, sig["attribute"], name, report)
    if not values:
        return False, None, f"no span carries a number in {sig['attribute']}"
    if agg == "sum":
        total = sum(values)
        return (True, total, "") if abs(total) <= SAFE_INTEGER else (False, None, "the sum passes 2^53")
    if agg == "max":
        return True, max(values), ""
    if agg == "min":
        return True, min(values), ""
    return True, _rounded(sum(values) / len(values), digits), ""


def _rfc3339(nano: int, up: bool) -> str:
    seconds = -(-nano // 1_000_000_000) if up else nano // 1_000_000_000
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def evidence_from_spans(
    spans: Iterable[Mapping[str, Any]],
    mapping: Mapping[str, Any] | None = None,
    select: Sequence[Mapping[str, Any]] | None = None,
) -> Ingest:
    """TRP evidence from spans. A span is an OTLP JSON span or a flat span dictionary, and normalize_span() describes
    both. mapping is the parsed ingest_mapping.json, and the shipped one is used when it is None. select is a list of
    conditions, each of which a span must satisfy to count, such as one trace or one agent. A signal with no input
    is left out of the evidence, so the profile's on_missing rule governs it, unless the mapping says when_empty zero.
    The evidence is empty when no span is a generative AI call."""
    mapped = check_mapping(dict(mapping)) if mapping is not None else load_mapping()
    for cond in select or []:
        _check_condition(cond, "select")
    report = Report()
    prefixes = tuple(mapped.get("exclude_attribute_prefixes", []))
    classes = mapped["span_classes"]
    used: list[Span] = []
    for raw in spans:
        report.spans_read += 1
        span: Span = dict(raw) if _is_normal(raw) else normalize_span(raw)
        if prefixes and any(k.startswith(prefixes) for k in span["attributes"]):
            report.spans_excluded += 1
        elif not matches(span, classes["genai"]):
            report.spans_not_genai += 1
        elif not all(matches(span, c) for c in select or []):
            report.spans_selected_out += 1
        else:
            used.append(span)
    report.spans_used = len(used)
    evidence: dict[str, Any] = {}
    if not used:
        return Ingest(evidence, report)
    starts = [s["start_time_unix_nano"] for s in used if s["start_time_unix_nano"] is not None]
    ends = [s["end_time_unix_nano"] for s in used if s["end_time_unix_nano"] is not None]
    if starts and ends:
        report.window = {"start": _rfc3339(min(starts), False), "end": _rfc3339(max(ends), True)}
    for sig in mapped["signals"]:
        members = [s for s in used if matches(s, classes[sig["class"]])]
        present, value, reason = _signal(sig, members, report)
        if present:
            evidence[sig["name"]] = value
        else:
            report.signals_omitted.append({"signal": sig["name"], "reason": reason})
    return Ingest(evidence, report)


def _is_normal(span: Any) -> bool:
    keys = {"trace_id", "span_id", "status_code", "resource", "start_time_unix_nano"}
    return isinstance(span, dict) and keys <= set(span)


# ---------------------------------------------------------------- the OpenTelemetry SDK, when installed

_SpanProcessorBase: Any
try:
    from opentelemetry.sdk.trace import SpanProcessor as _SpanProcessorBase

    SDK_PRESENT = True
except ImportError:  # the core path needs no OpenTelemetry package
    _SpanProcessorBase = object
    SDK_PRESENT = False


def span_from_readable(span: Any) -> Span:
    """A normalized span from a finished opentelemetry.sdk.trace.ReadableSpan."""
    ctx = span.get_span_context()
    status = span.status.status_code.name if span.status is not None else "UNSET"
    resource = dict(span.resource.attributes) if span.resource is not None else {}
    return {
        "trace_id": _hex_id(ctx.trace_id, 16),
        "span_id": _hex_id(ctx.span_id, 8),
        "name": span.name,
        "start_time_unix_nano": span.start_time,
        "end_time_unix_nano": span.end_time,
        "status_code": status,
        "attributes": _attributes(dict(span.attributes or {})),
        "resource": {k: (list(v) if isinstance(v, tuple) else v) for k, v in resource.items()},
    }


class SpanCollector(_SpanProcessorBase):  # type: ignore[misc]
    """A SpanProcessor that keeps every finished span in memory, so evidence() can read them at any time.

        provider.add_span_processor(collector := SpanCollector())
        ...
        result = collector.evidence()

    It needs opentelemetry-sdk. Memory grows with the span count, so call clear() after reading, or set max_spans, which
    drops the oldest span once the limit is reached and counts each drop in dropped. on_start and shutdown do nothing,
    and force_flush returns True because nothing is buffered for export."""

    def __init__(self, max_spans: int | None = None) -> None:
        if not SDK_PRESENT:
            raise IngestError("opentelemetry-sdk is not installed")
        super().__init__()
        if max_spans is not None and max_spans < 1:
            raise IngestError("max_spans must be at least 1")
        self.max_spans = max_spans
        self.dropped = 0
        self._spans: list[Span] = []
        self._lock = threading.Lock()

    def on_end(self, span: Any) -> None:
        item = span_from_readable(span)
        with self._lock:
            self._spans.append(item)
            if self.max_spans is not None and len(self._spans) > self.max_spans:
                del self._spans[0]
                self.dropped += 1

    def spans(self) -> list[Span]:
        with self._lock:
            return list(self._spans)

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()

    def evidence(
        self, mapping: Mapping[str, Any] | None = None, select: Sequence[Mapping[str, Any]] | None = None
    ) -> Ingest:
        return evidence_from_spans(self.spans(), mapping, select)


# ---------------------------------------------------------------- evaluation and receipts


def evaluate(profile: Mapping[str, Any], evidence: Mapping[str, Any]) -> dict[str, Any]:
    """The standing, coverage, per-requirement results and digests of evidence against a profile, from the reference
    evaluator in tools/evaluate.py."""
    try:
        d = vtr.determination(dict(profile), dict(evidence))  # type: ignore[no-untyped-call]
        return {
            "trp_ref": vtr.trp_ref(dict(profile)),  # type: ignore[no-untyped-call]
            "standing": d["standing"],
            "coverage": d["coverage"],
            "results": d["results"],
            "evidence_digest": vtr.digest(dict(evidence)),  # type: ignore[no-untyped-call]
            "result_digest": d["result_digest"],
        }
    except (KeyError, TypeError, ValueError) as err:
        raise IngestError(f"the reference evaluator cannot evaluate this profile and evidence ({err!r})") from None


def issue_receipt(
    profile: Mapping[str, Any],
    evidence: Mapping[str, Any],
    key: Any,
    iss: str,
    sub: str,
    window: Mapping[str, str] | None = None,
    iat: int | None = None,
) -> str:
    """A compact JWS receipt for the evaluation. The mode is observed, since the evidence came from telemetry an
    application reported after the fact. The window of the spans goes in when given."""
    optional: dict[str, Any] = {"window": dict(window)} if window else {}
    try:
        claims = vtr.claims_for(  # type: ignore[no-untyped-call]
            dict(profile), dict(evidence), iss=iss, sub=sub, mode="observed", iat=iat, **optional
        )
        return str(vtr.sign(claims, key))  # type: ignore[no-untyped-call]
    except (vtr.VTRError, KeyError, TypeError, ValueError) as err:
        raise IngestError(f"cannot issue the receipt ({err})") from None


# ---------------------------------------------------------------- command line


def _read_json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as err:
        raise IngestError(f"{path} is not JSON ({err.msg})") from None
    except OSError as err:
        raise IngestError(f"cannot read {path} ({err.strerror})") from None


def _dump(value: Any, path: str | None) -> None:
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _selection(args: argparse.Namespace) -> list[dict[str, Any]]:
    select: list[dict[str, Any]] = []
    if args.trace_id:
        select.append({"attribute": "@trace_id", "equals": args.trace_id.lower()})
    for item in args.where or []:
        name, sep, value = item.partition("=")
        if not sep or not name:
            raise IngestError(f"--where {item!r} must be ATTRIBUTE=VALUE")
        select.append({"attribute": name, "equals": value})
    return select


def _ingest_from_args(args: argparse.Namespace) -> Ingest:
    spans: list[Span] = []
    for path in args.files:
        spans.extend(spans_from_json(_read_json(path)))
    return evidence_from_spans(spans, load_mapping(args.mapping), _selection(args))


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("files", nargs="+", help="OTLP JSON trace files, or JSON lists of spans")
    p.add_argument("--mapping", help="a mapping file, default ingest_mapping.json beside this script")
    p.add_argument("--trace-id", help="use only the spans of this trace, 32 hex digits")
    p.add_argument("--where", action="append", metavar="ATTRIBUTE=VALUE", help="use only spans with this exact value")
    p.add_argument("--report", metavar="FILE", help="write what was read and left out to a file, default stderr")


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Turn OpenTelemetry generative AI spans into TRP evidence.")
    sub = ap.add_subparsers(dest="command", required=True)
    ing = sub.add_parser("ingest", help="write the evidence")
    _common(ing)
    ing.add_argument("-o", "--output", help="write the evidence to a file, default standard output")
    ev = sub.add_parser("evaluate", help="write the evidence, then evaluate it against a profile")
    _common(ev)
    ev.add_argument("--profile", required=True)
    ev.add_argument("--evidence-out", metavar="FILE", help="also write the evidence to a file")
    ev.add_argument("--key", help="a PEM signing key, which turns on receipt issue")
    ev.add_argument("--iss", help="receipt issuer, a URI")
    ev.add_argument("--sub", help="receipt subject, a URI")
    ev.add_argument("--receipt-out", help="append the compact JWS receipt to this file, default standard output")
    args = ap.parse_args(argv)
    try:
        result = _ingest_from_args(args)
        if args.report:
            _dump(result.report.as_dict(), args.report)
        else:
            print(json.dumps(result.report.as_dict(), ensure_ascii=False), file=sys.stderr)
        if args.command == "ingest":
            _dump(result.evidence, args.output)
            return 0
        if not result.evidence:
            raise IngestError("no span is a generative AI call, so there is no evidence to evaluate")
        profile = _read_json(args.profile)
        if args.evidence_out:
            _dump(result.evidence, args.evidence_out)
        out: dict[str, Any] = evaluate(profile, result.evidence)
        if args.key:
            if not (args.iss and args.sub):
                raise IngestError("a receipt needs --iss and --sub")
            signer = vtr.Key.load(args.key)  # type: ignore[no-untyped-call]
            receipt = issue_receipt(profile, result.evidence, signer, args.iss, args.sub, result.report.window)
            if args.receipt_out:
                with open(args.receipt_out, "a", encoding="utf-8") as f:
                    f.write(receipt + "\n")
            else:
                out["receipt"] = receipt
        _dump(out, None)
    except (IngestError, trp_otel.ExportError) as err:
        print(f"trp_otel_ingest: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
