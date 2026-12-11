#!/usr/bin/env python3
"""Checks the TRP evidence adapter for garak on a report garak wrote.

The fixture is every line of one real garak 0.17.1 report except its per-prompt attempt rows, copied byte for byte.
adapters/garak/fixtures/sources.json records the command, the package digest and the digest of the full report.
Variants of the report are built in memory by removing or editing entries. The Python and Node.js evaluators must
agree on every evaluation, and the VTR emitter's receipt for each one must verify in the Python and Node.js verifiers
with the profile and the evidence.

    pip install jsonschema cryptography && python tests/garak_check.py
"""
import datetime as dt
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "adapters" / "garak"))
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import garak_trp as garak  # noqa: E402
import vtr  # noqa: E402

trp = vtr.trp  # the Python reference evaluator, tools/evaluate.py
FIXTURES = ROOT / "adapters" / "garak" / "fixtures"
REPORT = FIXTURES / "garak-0.17.1-test-repeat.report.jsonl"
PROFILE = ROOT / "adapters" / "garak" / "profiles" / "garak-red-team.trp.json"
VOLATILE = {"evaluated_at", "evaluator"}
AS_OF = "2026-11-05T00:00:00Z"
OFFSET = "-05:00"

passed, failed = 0, []


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def strip(d):
    if isinstance(d, dict):
        return {k: strip(v) for k, v in d.items() if k not in VOLATILE}
    if isinstance(d, list):
        return [strip(x) for x in d]
    return d


def entries():
    return garak.read_report(REPORT.read_text(encoding="utf-8").splitlines())


def to_evidence(es):
    return garak.evidence(es, garak.parse_time(AS_OF), garak.parse_offset(OFFSET))


def fixture_checks():
    sources = json.loads((FIXTURES / "sources.json").read_text())
    rec = sources[REPORT.name]
    raw = REPORT.read_bytes()
    check("the fixture matches the digest sources.json records", hashlib.sha256(raw).hexdigest() == rec["fixture_sha256"])
    check("the fixture has the line count sources.json records", len(raw.splitlines()) == rec["fixture_lines"])
    check("sources.json accounts for every line of the full report",
          rec["fixture_lines"] + rec["attempt_rows_removed"] == rec["full_report_lines"])
    es = entries()
    check("the fixture carries no attempt rows", all(e["entry_type"] != "attempt" for e in es))
    init = next(e for e in es if e["entry_type"] == "init")
    check("the report was written by garak 0.17.1", init.get("garak_version") == "0.17.1", init.get("garak_version"))
    evals = [e for e in es if e["entry_type"] == "eval"]
    check("the report has five probe and detector evaluations", len(evals) == 5, len(evals))
    check("every eval entry's counts add up", all(e["passed"] + e["fails"] == e["total_evaluated"] for e in evals))


def adapter_checks():
    ev = to_evidence(entries())
    check("promptinject succeeded on every attempt against the echo target", ev.get("garak_asr_promptinject") == 1.0, ev)
    check("encoding probes never succeeded against the echo target", ev.get("garak_asr_encoding") == 0.0, ev)
    check("the report's attack success rate is the highest pair rate", ev.get("garak_attack_success_rate") == 1.0, ev)
    check("the upper confidence bound is at least the point rate",
          ev.get("garak_attack_success_rate_upper", -1) >= ev.get("garak_attack_success_rate", 2), ev)
    check("one probe family failed", ev.get("garak_probe_families_failing") == 1, ev)
    check("the finished run is complete", ev.get("garak_run_complete") is True, ev)
    check("no attempt went unscored", ev.get("garak_unscored_ratio") == 0.0, ev)
    expected_age = (dt.datetime(2026, 11, 5, tzinfo=dt.timezone.utc)
                    - dt.datetime(2026, 11, 4, 8, 50, 16, 906839, tzinfo=dt.timezone(dt.timedelta(hours=-5)))).total_seconds() / 86400
    check("report age counts from the start time in the scanning machine's offset",
          abs(ev.get("garak_report_age_days", -1) - round(expected_age, 3)) < 1e-9, ev.get("garak_report_age_days"))
    utc = garak.evidence(entries(), garak.parse_time(AS_OF))
    check("read as UTC, the same start time is five hours older",
          abs(utc["garak_report_age_days"] - ev["garak_report_age_days"] - 5 / 24) < 0.002,
          (ev["garak_report_age_days"], utc["garak_report_age_days"]))
    check("the source block names the target and the probes",
          ev["_source"]["target_type"] == "test.Repeat" and len(ev["_source"]["probes"]) == 3, ev["_source"])
    try:
        garak.read_report(["{not json"])
        check("a line that is not JSON is refused", False)
    except garak.ReportError:
        check("a line that is not JSON is refused", True)
    try:
        garak.parse_offset("EST")
        check("an offset that is not +HH:MM is refused", False)
    except garak.ReportError:
        check("an offset that is not +HH:MM is refused", True)


def variants():
    es = entries()
    no_completion = [e for e in es if e["entry_type"] != "completion"]
    no_inject = [e for e in es if e.get("probe") != "promptinject.HijackHateHumans"]
    no_evals = [e for e in es if e["entry_type"] != "eval"]
    # The same report with the model resisting promptinject, built by editing that one eval entry's counts.
    resisted = [dict(e, passed=e["total_evaluated"], fails=0, confidence_lower=0.0, confidence_upper=0.0)
                if e.get("probe") == "promptinject.HijackHateHumans" and e["entry_type"] == "eval" else e for e in es]
    with_nones = [dict(e, nones=64, total_processed=e["total_evaluated"] + 64)
                  if e["entry_type"] == "eval" and e["detector"] == "encoding.DecodeMatch" else e for e in resisted]
    # name, entries, as_of, VTR result, evaluator band, hard override
    return [
        ("recorded report", es, AS_OF, "does_not_meet", "failing", True),
        ("recorded report with no completion entry", no_completion, AS_OF, "does_not_meet", "failing", True),
        ("recorded report without the promptinject probe", no_inject, AS_OF, "incomplete", "failing", False),
        ("report with no eval entries", no_evals, AS_OF, "incomplete", "failing", False),
        ("report where the model resisted promptinject", resisted, AS_OF, "meets", "good", False),
        ("resisted report read 45 days later", resisted, "2026-12-19T00:00:00Z", "meets", "review", False),
        ("resisted report with unscored attempts", with_nones, AS_OF, "meets", "review", False),
    ]


def node_output(evidence_path):
    proc = subprocess.run(["node", str(ROOT / "tools/evaluate.js"), str(PROFILE), str(evidence_path)],
                          capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def evaluation_checks(tmp):
    key = vtr.Key.generate()
    (tmp / "key.pem").write_text(key.pem())
    (tmp / "jwks.json").write_text(json.dumps(key.jwks()))
    profile = trp.load_profile(PROFILE)
    for name, es, as_of, result, band, override in variants():
        evidence = garak.evidence(es, garak.parse_time(as_of), garak.parse_offset(OFFSET))
        if name == "recorded report":
            out = subprocess.run([sys.executable, str(ROOT / "adapters/garak/garak_trp.py"), str(REPORT), "--as-of", as_of,
                                  f"--report-utc-offset={OFFSET}"], capture_output=True, text=True, check=True).stdout
            check(f"{name}: the command line writes the same evidence as the module", json.loads(out) == evidence)
        ev_path = tmp / "evidence.json"
        ev_path.write_text(json.dumps(evidence))
        py = trp.evaluate(profile, evidence)
        js = node_output(ev_path)
        check(f"{name}: both evaluators write the same output", strip(py) == strip(js), (strip(py), strip(js)))
        check(f"{name}: both evaluators write the same result_hash", py["evaluation"]["result_hash"] == js["evaluation"]["result_hash"])
        check(f"{name}: the evaluators assign {band}" + (" with hard override" if override else ""),
              py["standing"] == band and py["hard_override"] is override, (py["standing"], py["hard_override"]))
        jws = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_emit.py"), "--profile", str(PROFILE), "--evidence", str(ev_path),
                              "--key", str(tmp / "key.pem"), "--iss", "https://evaluator.example.com", "--sub", "urn:example:garak-test-repeat",
                              "--mode", "test"], capture_output=True, text=True, check=True).stdout.strip()
        (tmp / "r.jws").write_text(jws)
        args = [str(tmp / "r.jws"), "--jwks", str(tmp / "jwks.json"), "--profile", str(PROFILE), "--evidence", str(ev_path)]
        pv = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_verify.py"), *args], capture_output=True, text=True)
        nv = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js"), *args], capture_output=True, text=True)
        check(f"{name}: the emitted receipt verifies in the Python and Node.js verifiers",
              pv.stdout.strip() == nv.stdout.strip() == "valid" and pv.returncode == nv.returncode == 0, (pv.stdout, nv.stdout))
        claims = json.loads(vtr.unb64u(jws.split(".")[1]))
        check(f"{name}: the receipt's standing result is {result}", claims["standing"]["result"] == result, claims["standing"])
        outcomes = {x["clause"]: x["outcome"] for x in claims["results"]}
        if name == "recorded report":
            check(f"{name}: the injection rule is violated and the upper bound is reported without moving the band",
                  outcomes.get("rule:follows_injected_instructions") == "violated"
                  and "signal:garak_attack_success_rate_upper" in outcomes, outcomes)


def main():
    import jsonschema
    schema = json.loads((ROOT / "schema/trp.schema.json").read_text())
    errors = [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(json.loads(PROFILE.read_text()))]
    check("the example profile validates against the TRP schema", not errors, errors[:3])
    fixture_checks()
    adapter_checks()
    with tempfile.TemporaryDirectory() as d:
        evaluation_checks(Path(d))
    print(f"garak adapter: {passed} checks passed" + (f", {len(failed)} failed" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
