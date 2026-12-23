#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the OpenTelemetry ingest of generative AI spans as TRP evidence.

The fixtures in adapters/otel/fixtures/ingest are spans built from the OpenTelemetry generative AI semantic
conventions. The check covers the mapping file and its validation, the evidence each fixture produces, the missing
value rules, the command line, a round trip through the export adapter and the reference evaluator, and the
SpanProcessor path. The SpanProcessor checks are skipped when opentelemetry-sdk is not installed, and the receipt
checks are skipped when the cryptography package is not installed.

    python tests/otel_ingest_check.py
    pip install "opentelemetry-sdk==1.45.2" cryptography && python tests/otel_ingest_check.py
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "adapters" / "otel"))
import trp_otel as otel  # noqa: E402
import trp_otel_ingest as ing  # noqa: E402

import vtr  # noqa: E402

ADAPTER = ROOT / "adapters" / "otel" / "trp_otel_ingest.py"
FIX = ROOT / "adapters" / "otel" / "fixtures" / "ingest"
TRAVEL = FIX / "travel-agent.otlp.json"
RISKY = FIX / "risky-run.otlp.json"
ALLOWLIST_MAPPING = FIX / "mapping-allowlist.json"
BASE_PROFILE = ROOT / "tests" / "profiles" / "valid" / "full-featured.json"

# Every attribute name the mapping and the fixtures read. The gen_ai.* names are in model/gen-ai/registry.yaml of the
# OpenTelemetry generative AI semantic conventions at commit 203e363943bd35b0f1d32cc9ba8bc17bb64b181d. The names
# error.type, server.address, server.port, service.name, http.request.method and url.full are in the model directory of
# OpenTelemetry semantic conventions v1.45.0, commit fb30ca17193b551473b1f43c315482918ab6987c.
VERIFIED = {
    "gen_ai.operation.name",
    "gen_ai.provider.name",
    "gen_ai.request.model",
    "gen_ai.request.max_tokens",
    "gen_ai.request.temperature",
    "gen_ai.response.id",
    "gen_ai.response.model",
    "gen_ai.response.finish_reasons",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    "gen_ai.agent.id",
    "gen_ai.agent.name",
    "gen_ai.conversation.id",
    "gen_ai.tool.name",
    "gen_ai.tool.type",
    "gen_ai.tool.call.id",
    "gen_ai.input.messages",
    "gen_ai.output.messages",
    "gen_ai.system_instructions",
    "error.type",
    "server.address",
    "server.port",
    "service.name",
    "http.request.method",
    "url.full",
}

TRAVEL_EVIDENCE: dict[str, Any] = {
    "inference_call_count": 3,
    "tool_call_count": 3,
    "agent_invocation_count": 1,
    "input_tokens_total": 2527,
    "output_tokens_total": 243,
    "output_tokens_max": 144,
    "inference_latency_ms_max": 1480.0,
    "inference_latency_ms_mean": 996.667,
    "tool_latency_ms_max": 640.0,
    "inference_error_rate": 0.0,
    "tool_error_rate": 0.333333,
    "truncated_response_rate": 0.0,
    "distinct_model_count": 2,
    "distinct_provider_count": 1,
    "distinct_tool_count": 3,
    "message_content_recorded": False,
}

passed = 0
skipped: list[str] = []
failed: list[str] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def raises(fn: Any, *args: Any, **kwargs: Any) -> bool:
    try:
        fn(*args, **kwargs)
    except ing.IngestError:
        return True
    return False


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def spans_of(path: Path) -> list[ing.Span]:
    return ing.spans_from_json(load(path))


def evidence_of(path: Path, mapping: Path | None = None) -> dict[str, Any]:
    return ing.evidence_from_spans(spans_of(path), ing.load_mapping(mapping)).evidence


def profile() -> dict[str, Any]:
    """The full-featured test profile with the scored signals and hard rules of the fixture fragment."""
    p = load(BASE_PROFILE)
    p.update(load(FIX / "profile-fragment.json"))
    p.pop("drift", None)
    p["trp_id"] = "genai-span-evidence"
    return dict(p)


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(ADAPTER), *args], capture_output=True, text=True, cwd=ROOT, check=False)


def attribute_names(doc: Any) -> set[str]:
    names: set[str] = set()
    if isinstance(doc, dict):
        if "key" in doc and "value" in doc and isinstance(doc["key"], str):
            names.add(doc["key"])
        if "attribute" in doc and isinstance(doc["attribute"], str):
            names.add(doc["attribute"])
        for v in doc.values():
            names |= attribute_names(v)
    elif isinstance(doc, list):
        for v in doc:
            names |= attribute_names(v)
    return {n for n in names if not n.startswith("@")}


# ---------------------------------------------------------------- the mapping file


def mapping_checks() -> None:
    mapping = ing.load_mapping()
    check("the shipped mapping is well formed", ing.check_mapping(mapping) is mapping)
    check("the mapping pins a commit of the conventions", len(mapping["conventions"]["commit"]) == 40)
    unverified = attribute_names(mapping["span_classes"]) | attribute_names(mapping["signals"])
    check("the mapping reads only verified attribute names", unverified <= VERIFIED, sorted(unverified - VERIFIED))
    for path in (TRAVEL, RISKY):
        names = attribute_names(load(path))
        check(f"{path.name} uses only verified attribute names", names <= VERIFIED, sorted(names - VERIFIED))
    check("the allow list mapping is well formed", ing.load_mapping(ALLOWLIST_MAPPING)["mapping_version"] == "1")
    signal_names = [s["name"] for s in mapping["signals"]]
    check("signal names are unique", len(signal_names) == len(set(signal_names)))

    def broken(edit: Any) -> dict[str, Any]:
        m = copy.deepcopy(mapping)
        edit(m)
        return dict(m)

    bad = {
        "an unknown member": lambda m: m.update(extra=1),
        "a wrong version": lambda m: m.update(mapping_version="2"),
        "no genai class": lambda m: m["span_classes"].pop("genai"),
        "an unknown class": lambda m: m["signals"][0].update({"class": "missing"}),
        "an unknown aggregate": lambda m: m["signals"][0].update(aggregate="median"),
        "a sum with no attribute": lambda m: m["signals"][3].pop("attribute"),
        "a count with an attribute": lambda m: m["signals"][0].update(attribute="x"),
        "a duplicate name": lambda m: m["signals"][1].update(name=m["signals"][0]["name"]),
        "an unknown pseudo attribute": lambda m: m["signals"][3].update(attribute="@size"),
        "a condition with two operators": lambda m: m["span_classes"]["tool"]["all"][0].update({"exists": True}),
        "an in with no list": lambda m: m["span_classes"]["inference"]["all"][0].update({"in": "chat"}),
        "a ratio with no where": lambda m: m["signals"][9].pop("where"),
        "when_empty zero on a sum": lambda m: m["signals"][3].update(when_empty="zero"),
        "a round of 13": lambda m: m["signals"][8].update({"round": 13}),
    }
    for label, edit in bad.items():
        check(f"the mapping check rejects {label}", raises(ing.check_mapping, broken(edit)))
    check("a mapping that is not an object is rejected", raises(ing.check_mapping, []))
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "m.json"
        p.write_text("{", encoding="utf-8")
        check("a mapping file that is not JSON is rejected", raises(ing.load_mapping, p))
    check("a missing mapping file is rejected", raises(ing.load_mapping, "/nonexistent/mapping.json"))


# ---------------------------------------------------------------- evidence from the fixtures


def evidence_checks() -> None:
    result = ing.evidence_from_spans(spans_of(TRAVEL))
    check("the travel agent trace produces the expected evidence", result.evidence == TRAVEL_EVIDENCE, result.evidence)
    check("the report counts the spans", (result.report.spans_read, result.report.spans_used) == (8, 7))
    check("the report counts the span that is not a generative AI call", result.report.spans_not_genai == 1)
    check(
        "the report window covers the spans",
        result.report.window == {"start": "2026-12-12T14:00:00Z", "end": "2026-12-12T14:00:05Z"},
        result.report.window,
    )
    check("the evidence has no member the reference evaluator cannot score", scorable(result.evidence))
    check("the evidence digest is stable", otel.digest(result.evidence) == otel.digest(dict(TRAVEL_EVIDENCE)))
    risky = evidence_of(RISKY)
    check("a truncated response shows in its rate", risky["truncated_response_rate"] == 1.0)
    check("recorded message content shows as true", risky["message_content_recorded"] is True)
    check("a failed tool call shows in the tool error rate", TRAVEL_EVIDENCE["tool_error_rate"] == 0.333333)
    allow = evidence_of(TRAVEL, ALLOWLIST_MAPPING)
    check(
        "the allow list mapping adds two signals",
        set(allow) - set(TRAVEL_EVIDENCE) == {"unlisted_tool_called", "unlisted_provider_used"},
    )
    check(
        "listed tools and providers give false",
        allow["unlisted_tool_called"] is False and allow["unlisted_provider_used"] is False,
    )
    risky_allow = evidence_of(RISKY, ALLOWLIST_MAPPING)
    check("an unlisted tool gives true", risky_allow["unlisted_tool_called"] is True)
    check("an unlisted provider gives true", risky_allow["unlisted_provider_used"] is True)
    combined = ing.evidence_from_spans(spans_of(TRAVEL) + spans_of(RISKY))
    check("two files combine into one evidence", combined.evidence["inference_call_count"] == 4)
    only = ing.evidence_from_spans(
        spans_of(TRAVEL) + spans_of(RISKY),
        select=[{"attribute": "@trace_id", "equals": "0af7651916cd43dd8448eb211c80319c"}],
    )
    check(
        "a trace selection keeps one trace", only.evidence == evidence_of(RISKY) and only.report.spans_selected_out == 7
    )
    by_attr = ing.evidence_from_spans(
        spans_of(TRAVEL), select=[{"attribute": "gen_ai.request.model", "equals": "gpt-4o-mini"}]
    )
    check("an attribute selection narrows the spans", by_attr.evidence["inference_call_count"] == 1)


def scorable(evidence: dict[str, Any]) -> bool:
    """Every value is a boolean or a finite number within 2^53, which the reference evaluator reads as a value."""
    import math

    for v in evidence.values():
        if isinstance(v, bool):
            continue
        if not isinstance(v, (int, float)) or not math.isfinite(v) or abs(v) > 2**53:
            return False
    return True


# ---------------------------------------------------------------- changing the mapping and the missing value rules


def mapping_change_checks() -> None:
    renamed = copy.deepcopy(ing.load_mapping())
    renamed["signals"] = [
        {"name": "prompt_tokens", "class": "inference", "aggregate": "sum", "attribute": "gen_ai.usage.input_tokens"},
        {
            "name": "calls_to_mini",
            "class": "inference",
            "aggregate": "count",
            "where": [{"attribute": "gen_ai.request.model", "equals": "gpt-4o-mini"}],
            "when_empty": "zero",
        },
    ]
    out = ing.evidence_from_spans(spans_of(TRAVEL), renamed).evidence
    check(
        "a changed mapping changes the signals with no code change",
        out == {"prompt_tokens": 2527, "calls_to_mini": 1},
        out,
    )

    swapped = copy.deepcopy(renamed)
    swapped["signals"][0]["attribute"] = "gen_ai.usage.output_tokens"
    check(
        "pointing a signal at another attribute changes its value",
        ing.evidence_from_spans(spans_of(TRAVEL), swapped).evidence["prompt_tokens"] == 243,
    )

    no_tokens = spans_of(TRAVEL)
    for s in no_tokens:
        s["attributes"].pop("gen_ai.usage.input_tokens", None)
    res = ing.evidence_from_spans(no_tokens)
    check("a signal with no input is left out of the evidence", "input_tokens_total" not in res.evidence)
    check(
        "the report names the signal left out",
        any(o["signal"] == "input_tokens_total" for o in res.report.signals_omitted),
    )

    wrong_type = spans_of(TRAVEL)
    wrong_type[1]["attributes"]["gen_ai.usage.input_tokens"] = True
    wrong_type[4]["attributes"]["gen_ai.usage.input_tokens"] = "905"
    res = ing.evidence_from_spans(wrong_type)
    check("a boolean and a string are never read as numbers", res.evidence["input_tokens_total"] == 1210, res.evidence)
    check("the report lists the ignored values", len(res.report.values_ignored) == 2)

    huge = spans_of(TRAVEL)
    huge[1]["attributes"]["gen_ai.usage.input_tokens"] = 2**53 + 1
    check("an integer beyond 2^53 is ignored", ing.evidence_from_spans(huge).evidence["input_tokens_total"] == 2115)

    check("input with no span gives empty evidence", ing.evidence_from_spans([]).evidence == {})
    plain = [s for s in spans_of(TRAVEL) if "gen_ai.operation.name" not in s["attributes"]]
    check("input with no generative AI span gives empty evidence", ing.evidence_from_spans(plain).evidence == {})

    no_tool = [s for s in spans_of(TRAVEL) if s["attributes"].get("gen_ai.operation.name") != "execute_tool"]
    res = ing.evidence_from_spans(no_tool, ing.load_mapping(ALLOWLIST_MAPPING))
    check("a count with when_empty zero reports zero", res.evidence["tool_call_count"] == 0)
    check("a ratio over no span is left out", "tool_error_rate" not in res.evidence)
    check("an any with when_empty zero reports false", res.evidence["unlisted_tool_called"] is False)

    nameless = spans_of(TRAVEL)
    for s in nameless:
        s["attributes"].pop("gen_ai.tool.name", None)
    res = ing.evidence_from_spans(nameless, ing.load_mapping(ALLOWLIST_MAPPING))
    check("a tool call with no name does not pass an allow list", res.evidence["unlisted_tool_called"] is True)

    flagged = spans_of(TRAVEL)
    flagged[3]["status_code"] = "ERROR"
    check(
        "a span status of ERROR counts as a failed call",
        ing.evidence_from_spans(flagged).evidence["tool_error_rate"] == 0.666667,
    )

    no_times = spans_of(TRAVEL)
    for s in no_times:
        s["end_time_unix_nano"] = None
    res = ing.evidence_from_spans(no_times)
    check("spans with no end time leave the latency signals out", "inference_latency_ms_max" not in res.evidence)
    check("spans with no end time leave the window out", res.report.window is None)


def span_form_checks() -> None:
    otlp = load(TRAVEL)["resourceSpans"][0]["scopeSpans"][0]["spans"]
    flat = [
        {
            "trace_id": s["traceId"],
            "span_id": s["spanId"],
            "name": s["name"],
            "start_time_unix_nano": int(s["startTimeUnixNano"]),
            "end_time_unix_nano": int(s["endTimeUnixNano"]),
            "status_code": "ERROR" if s.get("status", {}).get("code") == 2 else "UNSET",
            "attributes": otel.attributes_from_otlp(s["attributes"]),
        }
        for s in otlp
    ]
    check(
        "a flat span list gives the same evidence as the OTLP file",
        ing.evidence_from_spans(flat).evidence == TRAVEL_EVIDENCE,
    )
    check("a list of OTLP spans gives the same evidence", ing.evidence_from_spans(otlp).evidence == TRAVEL_EVIDENCE)
    named = copy.deepcopy(otlp)
    for s in named:
        if "status" in s:
            s["status"] = {"code": "STATUS_CODE_ERROR"}
    check("a status code written as its name is read", ing.evidence_from_spans(named).evidence == TRAVEL_EVIDENCE)
    check("a bad status code is rejected", raises(ing.normalize_span, {"name": "x", "status": {"code": 9}}))
    check("a bad span time is rejected", raises(ing.normalize_span, {"name": "x", "startTimeUnixNano": "soon"}))
    check("a span that is not an object is rejected", raises(ing.normalize_span, 5))
    check("a document that is not a trace export is rejected", raises(ing.spans_from_json, {"resourceLogs": []}))
    check("a scalar is rejected", raises(ing.spans_from_json, 5))
    resource_only = {
        "name": "chat",
        "attributes": {"gen_ai.operation.name": "chat"},
        "resource": {"service.name": "svc"},
    }
    kept = ing.normalize_span(resource_only)
    check("resource attributes are kept with the span", kept["resource"] == {"service.name": "svc"})
    by_service = ing.evidence_from_spans([resource_only], select=[{"attribute": "service.name", "equals": "svc"}])
    check("a selection can read a resource attribute", by_service.report.spans_used == 1)


# ---------------------------------------------------------------- evaluation


def evaluation_checks() -> None:
    p = profile()
    good = ing.evaluate(p, evidence_of(TRAVEL, ALLOWLIST_MAPPING))
    check(
        "the travel agent run meets the profile at the conditional band",
        good["standing"]["result"] == "meets" and good["standing"]["band"] == "conditional",
        good["standing"],
    )
    check("the travel agent run has full coverage", good["coverage"] == 1.0)
    check(
        "the tool error rate is a warning",
        {"clause": "signal:tool_error_rate", "outcome": "warning"} in good["results"],
    )
    bad = ing.evaluate(p, evidence_of(RISKY, ALLOWLIST_MAPPING))
    check(
        "the risky run does not meet the profile",
        bad["standing"]["result"] == "does_not_meet" and bad["standing"]["band"] == "untrusted",
        bad["standing"],
    )
    violated = {r["clause"] for r in bad["results"] if r["outcome"] == "violated"}
    check(
        "the risky run violates the three hard rules and the truncation signal",
        violated
        == {
            "rule:unlisted-tool-called",
            "rule:unlisted-provider-used",
            "rule:message-content-recorded",
            "signal:truncated_response_rate",
        },
        violated,
    )
    default_only = ing.evaluate(p, evidence_of(TRAVEL))
    check(
        "a profile rule with no signal behind it makes the standing incomplete",
        default_only["standing"]["result"] == "incomplete",
        default_only["standing"],
    )
    check(
        "the missing signals show as inconclusive",
        {"rule:unlisted-tool-called", "rule:unlisted-provider-used"}
        <= {r["clause"] for r in default_only["results"] if r["outcome"] == "inconclusive"},
    )
    check("evaluation rejects a profile the reference evaluator rejects", raises(ing.evaluate, {"trp_id": "x"}, {}))


# ---------------------------------------------------------------- command line


def cli_checks(tmp: Path) -> None:
    out = run_cli("ingest", str(TRAVEL))
    check("ingest writes the evidence", out.returncode == 0 and json.loads(out.stdout) == TRAVEL_EVIDENCE, out.stderr)
    check("ingest writes the report to standard error", json.loads(out.stderr)["spans_used"] == 7)
    target = tmp / "evidence.json"
    report = tmp / "report.json"
    out = run_cli(
        "ingest",
        str(TRAVEL),
        str(RISKY),
        "--trace-id",
        "0AF7651916CD43DD8448EB211C80319C",
        "-o",
        str(target),
        "--report",
        str(report),
    )
    check(
        "ingest writes a file and a report file",
        out.returncode == 0
        and json.loads(target.read_text())["tool_call_count"] == 1
        and json.loads(report.read_text())["spans_selected_out"] == 7,
        out.stderr,
    )
    out = run_cli("ingest", str(TRAVEL), "--where", "gen_ai.request.model=gpt-4o-mini")
    check("--where selects spans", json.loads(out.stdout)["inference_call_count"] == 1)
    out = run_cli("ingest", str(TRAVEL), "--mapping", str(ALLOWLIST_MAPPING))
    check("--mapping reads another mapping", "unlisted_tool_called" in json.loads(out.stdout))
    fragment = tmp / "profile.json"
    fragment.write_text(json.dumps(profile()), encoding="utf-8")
    out = run_cli(
        "evaluate",
        str(RISKY),
        "--profile",
        str(fragment),
        "--mapping",
        str(ALLOWLIST_MAPPING),
        "--evidence-out",
        str(tmp / "e2.json"),
    )
    result = json.loads(out.stdout)
    check(
        "evaluate prints the determination",
        out.returncode == 0 and result["standing"]["result"] == "does_not_meet",
        out.stderr,
    )
    check(
        "evaluate writes the evidence file", json.loads((tmp / "e2.json").read_text())["unlisted_tool_called"] is True
    )
    check(
        "the printed evidence digest matches the evidence",
        result["evidence_digest"] == otel.digest(json.loads((tmp / "e2.json").read_text())),
    )
    for label, args in {
        "a missing file": ["ingest", str(tmp / "none.json")],
        "a file that is not JSON": ["ingest", str(fragment.with_name("bad.json"))],
        "a bad --where": ["ingest", str(TRAVEL), "--where", "nonsense"],
        "a missing mapping": ["ingest", str(TRAVEL), "--mapping", str(tmp / "none.json")],
    }.items():
        if label == "a file that is not JSON":
            (tmp / "bad.json").write_text("{", encoding="utf-8")
            args = ["ingest", str(tmp / "bad.json")]
        got = run_cli(*args)
        check(f"{label} exits 2", got.returncode == 2 and "trp_otel_ingest:" in got.stderr, got.stderr)
    empty = tmp / "empty.json"
    empty.write_text(json.dumps({"resourceSpans": []}), encoding="utf-8")
    got = run_cli("evaluate", str(empty), "--profile", str(fragment))
    check("evaluate with no generative AI span exits 2", got.returncode == 2)
    got = run_cli("evaluate", str(TRAVEL), "--profile", str(fragment), "--key", str(tmp / "k.pem"))
    check("a key with no issuer exits 2", got.returncode == 2 and "--iss" in got.stderr)


# ---------------------------------------------------------------- round trip with the export adapter


def crypto_available() -> bool:
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return False
    return True


def roundtrip_checks(tmp: Path) -> None:
    if not crypto_available():
        skipped.append("round trip and receipt checks (cryptography is not installed)")
        return
    key = vtr.Key.generate("ES256")  # type: ignore[no-untyped-call]
    p = profile()
    mapping = ing.load_mapping(ALLOWLIST_MAPPING)
    base = ing.evidence_from_spans(spans_of(TRAVEL), mapping)

    # 1. Issue a receipt from the span evidence, then export the receipt as a span in the same trace.
    jws = ing.issue_receipt(
        p,
        base.evidence,
        key,
        "https://evaluator.example.test",
        "urn:example:agent:travel-assistant",
        base.report.window,
    )
    claims, header = otel.read_receipts(jws)[0]
    check("the receipt mode is observed", claims["mode"] == "observed")
    check("the receipt window is the window of the spans", claims["window"] == base.report.window)
    check(
        "the receipt carries the digest of the ingested evidence",
        claims["evidence_digest"] == otel.digest(base.evidence),
    )
    ok, reason = vtr.verify(jws, key.jwks(), profile=p, evidence=base.evidence)  # type: ignore[no-untyped-call]
    check("the receipt verifies against the profile and the ingested evidence", ok, reason)
    trace_id = "5b8efff798038103d269b633813fc60c"
    export = otel.otlp_traces(
        [otel.receipt_record(claims, header)], trace_id=trace_id, parent_span_id="00000000000000c1"
    )
    check("the exported receipt span rebuilds its digest", otel.check_export(export) == [])

    # 2. Put the exported receipt span back among the application spans. Ingest must not count it.
    mixed = spans_of(TRAVEL) + ing.spans_from_otlp(export)
    again = ing.evidence_from_spans(mixed, mapping)
    check(
        "the exported receipt span is left out of the evidence",
        again.report.spans_excluded == 1 and again.evidence == base.evidence,
    )
    alone = ing.evidence_from_spans(ing.spans_from_otlp(export), mapping)
    check("an export of receipts alone gives empty evidence", alone.evidence == {} and alone.report.spans_excluded == 1)

    # 3. Evaluate the second pass and export that evaluation too.
    second = ing.evaluate(p, again.evidence)
    check("the second pass reaches the standing of the receipt", second["standing"] == claims["standing"])
    check("the second pass reproduces the result digest", second["result_digest"] == claims["result_digest"])
    record = otel.evaluation_record(
        p, again.evidence, otel.unix_nano("2026-12-12T14:00:06Z"), "urn:example:agent:travel-assistant"
    )
    check("the evaluation exports and rebuilds", otel.check_export(otel.otlp_traces([record])) == [])

    # 4. The command line issues the same kind of receipt.
    pem = tmp / "issuer.pem"
    pem.write_text(key.pem(), encoding="utf-8")
    profile_path = tmp / "p.json"
    profile_path.write_text(json.dumps(p), encoding="utf-8")
    receipts = tmp / "receipts.jws"
    got = run_cli(
        "evaluate",
        str(TRAVEL),
        "--profile",
        str(profile_path),
        "--mapping",
        str(ALLOWLIST_MAPPING),
        "--key",
        str(pem),
        "--iss",
        "https://evaluator.example.test",
        "--sub",
        "urn:example:agent:travel-assistant",
        "--receipt-out",
        str(receipts),
    )
    lines = receipts.read_text().splitlines() if receipts.exists() else []
    check("the command line appends one receipt", got.returncode == 0 and len(lines) == 1, got.stderr)
    if lines:
        ok, reason = vtr.verify(lines[0], key.jwks(), profile=p, evidence=base.evidence)  # type: ignore[no-untyped-call]
        check("the command line receipt verifies", ok, reason)
        check(
            "the command line receipt exports",
            otel.check_export(otel.otlp_traces([otel.receipt_record(*otel.read_receipts(lines[0])[0])])) == [],
        )
    inline = run_cli(
        "evaluate",
        str(TRAVEL),
        "--profile",
        str(profile_path),
        "--mapping",
        str(ALLOWLIST_MAPPING),
        "--key",
        str(pem),
        "--iss",
        "https://evaluator.example.test",
        "--sub",
        "urn:example:agent:travel-assistant",
    )
    check("without --receipt-out the receipt is in the output", "receipt" in json.loads(inline.stdout))


# ---------------------------------------------------------------- the SpanProcessor and the SDK


def no_sdk_checks() -> None:
    code = (
        "import sys, json\n"
        "sys.modules['opentelemetry'] = None\n"
        f"sys.path.insert(0, {str(ROOT / 'adapters' / 'otel')!r})\n"
        "import trp_otel_ingest as i\n"
        "assert i.SDK_PRESENT is False\n"
        f"r = i.evidence_from_spans(i.spans_from_json(json.load(open({str(TRAVEL)!r}))))\n"
        "assert r.evidence['tool_call_count'] == 3\n"
        "try:\n"
        "    i.SpanCollector()\n"
        "except i.IngestError:\n"
        "    print('ok')\n"
    )
    got = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, check=False)
    check(
        "the core path runs with no OpenTelemetry package and the collector says so",
        got.stdout.strip() == "ok",
        got.stderr,
    )


def sdk_checks() -> None:
    try:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
        from opentelemetry.trace import SpanKind, Status, StatusCode
    except ImportError:
        skipped.append("SpanProcessor checks (opentelemetry-sdk is not installed)")
        return
    check("the module sees the SDK", ing.SDK_PRESENT is True)
    check("SpanCollector is a SpanProcessor", issubclass(ing.SpanCollector, SpanProcessor))

    def replay(provider: Any, spans: list[ing.Span]) -> None:
        tracer = provider.get_tracer("trp-ingest-check")
        for s in spans:
            span = tracer.start_span(
                s["name"], kind=SpanKind.INTERNAL, attributes=s["attributes"], start_time=s["start_time_unix_nano"]
            )
            if s["status_code"] == "ERROR":
                span.set_status(Status(StatusCode.ERROR, "failed"))
            span.end(end_time=s["end_time_unix_nano"])

    provider = TracerProvider(resource=Resource.create({"service.name": "travel-assistant-api"}))
    collector = ing.SpanCollector()
    provider.add_span_processor(collector)
    replay(provider, spans_of(TRAVEL))
    got = collector.evidence()
    check("the collector produces the evidence of the file", got.evidence == TRAVEL_EVIDENCE, got.evidence)
    check("the collector keeps eight spans", len(collector.spans()) == 8)
    check("the collector reads status ERROR", sum(1 for s in collector.spans() if s["status_code"] == "ERROR") == 1)
    check(
        "the collector reads the resource",
        collector.spans()[0]["resource"].get("service.name") == "travel-assistant-api",
    )
    first = collector.spans()[0]
    check(
        "the collector writes identifiers as lowercase hex",
        len(first["trace_id"]) == 32 and len(first["span_id"]) == 16 and first["trace_id"] == first["trace_id"].lower(),
    )
    check(
        "the collector accepts a mapping",
        "unlisted_tool_called" in collector.evidence(ing.load_mapping(ALLOWLIST_MAPPING)).evidence,
    )
    check(
        "the collector accepts a selection",
        collector.evidence(select=[{"attribute": "gen_ai.tool.name", "equals": "get_weather"}]).evidence[
            "tool_call_count"
        ]
        == 1,
    )
    check("force_flush reports success", collector.force_flush() is True)
    collector.clear()
    check("clear empties the collector", collector.spans() == [] and collector.evidence().evidence == {})

    small = ing.SpanCollector(max_spans=2)
    p2 = TracerProvider()
    p2.add_span_processor(small)
    replay(p2, spans_of(TRAVEL)[:5])
    check("max_spans keeps the newest spans and counts the rest", len(small.spans()) == 2 and small.dropped == 3)
    check("max_spans below 1 is rejected", raises(ing.SpanCollector, max_spans=0))

    # The collector sees spans an instrumented application ends under a parent, with identifiers from the SDK.
    p3 = TracerProvider()
    live = ing.SpanCollector()
    p3.add_span_processor(live)
    tracer = p3.get_tracer("trp-ingest-check")
    outer = tracer.start_as_current_span("invoke_agent demo", attributes={"gen_ai.operation.name": "invoke_agent"})
    inner_attributes: dict[str, Any] = {
        "gen_ai.operation.name": "chat",
        "gen_ai.usage.input_tokens": 7,
        "gen_ai.response.finish_reasons": ["stop"],
    }
    with outer, tracer.start_as_current_span("chat demo-model", attributes=inner_attributes):
        pass
    out = live.evidence().evidence
    check(
        "spans ended inside a context reach the collector",
        out["inference_call_count"] == 1 and out["input_tokens_total"] == 7 and out["agent_invocation_count"] == 1,
        out,
    )
    check(
        "an array attribute stored as a tuple reads as a list",
        live.spans()[0]["attributes"]["gen_ai.response.finish_reasons"] == ["stop"],
    )
    check("the SDK span identifiers differ per span", len({s["span_id"] for s in live.spans()}) == 2)


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        mapping_checks()
        evidence_checks()
        mapping_change_checks()
        span_form_checks()
        evaluation_checks()
        cli_checks(Path(d))
        roundtrip_checks(Path(d))
    no_sdk_checks()
    sdk_checks()
    for s in skipped:
        print(f"SKIP  {s}")
    print(
        f"OpenTelemetry ingest: {passed} checks passed"
        + (f", {len(failed)} failed" if failed else "")
        + (f", {len(skipped)} skipped" if skipped else "")
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
