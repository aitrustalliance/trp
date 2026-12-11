#!/usr/bin/env python3
"""Checks the TRP evidence adapter for the Microsoft Agent Governance Toolkit on its fixtures.

The flight recorder fixture is every audit_log row the toolkit's own FlightRecorder wrote in one run, copied byte for
byte. The other fixtures are copied verbatim from the toolkit's documentation. adapters/msagt/fixtures/sources.json
records the source of each. The adapter turns the fixtures into TRP evidence. The Python and Node.js evaluators must
agree on every evaluation, and the VTR emitter's receipt for each one must verify in the Python and Node.js verifiers
with the profile and the evidence.

    pip install jsonschema cryptography && python tests/msagt_check.py
"""
import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "adapters" / "msagt"))
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import msagt_trp as msagt  # noqa: E402
import vtr  # noqa: E402

trp = vtr.trp  # the Python reference evaluator, tools/evaluate.py
FIXTURES = ROOT / "adapters" / "msagt" / "fixtures"
RECORDING = FIXTURES / "flight-recorder-audit-log.json"
PROFILE = ROOT / "adapters" / "msagt" / "profiles" / "msagt-governed-agent.trp.json"
VOLATILE = {"evaluated_at", "evaluator"}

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


def openapi_example(path):
    """An object built from the `example` value of each property in a verbatim OpenAPI schema excerpt, the way
    OpenAPI tools build a response example. A property with no example is left out."""
    obj, prop, required, section = {}, None, [], None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line in ("      required:", "      properties:"):
            section = line.strip()[:-1]
            continue
        if section == "required" and line.startswith("        - "):
            required.append(line.strip()[2:])
        if section == "properties" and re.fullmatch(r"        [a-z_]+:", line):
            prop = line.strip()[:-1]
        m = re.fullmatch(r"          example: (.+)", line)
        if section == "properties" and prop and m:
            obj[prop] = json.loads(m.group(1))
    return obj, required


def fixtures_and_sources():
    sources = json.loads((FIXTURES / "sources.json").read_text())
    names = sorted(p.name for p in FIXTURES.iterdir() if p.name != "sources.json")
    check("every fixture has its documentation source recorded beside it", names == sorted(sources["fixtures"]),
          (names, sorted(sources["fixtures"])))
    check("every source URL points into the toolkit repository at the recorded commit",
          all(s["url"].startswith(f"https://github.com/microsoft/agent-governance-toolkit/blob/{sources['commit']}/")
              for s in sources["fixtures"].values() if s["url"] is not None))
    docs = {k: s for k, s in sources["fixtures"].items() if s["copy"] == "verbatim"}
    check("the documentation fixtures are verbatim copies of the documentation and none was recorded",
          len(docs) == 4 and all("/docs/" in s["url"] and s["recorded_from_running_system"] is False for s in docs.values()))
    rec = sources["fixtures"][RECORDING.name]
    check("the flight recorder fixture is a verbatim recording that names the toolkit file and its runner",
          rec["copy"] == "verbatim recording" and rec["recorded_from_running_system"] is True
          and rec["url"].endswith(rec["toolkit_file"]) and (FIXTURES / rec["runner"]).exists()
          and rec["runner_command"].startswith(f"python {rec['runner']} "), rec)
    check("only the flight recorder fixture was recorded from a running system",
          [k for k, s in sources["fixtures"].items() if s["recorded_from_running_system"]] == [RECORDING.name])
    check("the adapter names the toolkit commit its fixtures come from", msagt.TOOLKIT["commit"] == sources["commit"])


def record_checks(a1, a2, a3, trust):
    check("the Agent OS governance decision sample reads as an Agent OS audit entry", msagt.kind_of(a1) == msagt.AGENT_OS)
    check("the Agent OS policy violation sample reads as an Agent OS audit entry", msagt.kind_of(a2) == msagt.AGENT_OS)
    check("the Agent Mesh sample reads as an Agent Mesh audit entry", msagt.kind_of(a3) == msagt.AGENT_MESH)
    check("the trust score item built from the OpenAPI examples reads as a trust score item",
          msagt.kind_of(trust) == msagt.TRUST_SCORE, trust)
    no_decision = {k: v for k, v in a1.items() if k != "decision"}
    check("a record without a documented shape counts as unrecognized and adds nothing else",
          msagt.to_evidence([no_decision]) == {"msagt_records_read": 1, "msagt_policy_decisions": 0, "msagt_unrecognized_records": 1})
    odd = dict(a3, policy_decision="quarantine")
    check("a decision outside allow, deny, escalate and warn counts as unrecognized",
          msagt.to_evidence([odd])["msagt_unrecognized_records"] == 1)
    try:
        msagt.to_evidence([trust, dict(trust, agent_did="did:mesh:def456")])
        refused = False
    except ValueError:
        refused = True
    check("trust scores for two agents are refused until the agent to judge is named", refused)
    check("naming the agent keeps only that agent's trust score",
          msagt.to_evidence([trust, dict(trust, agent_did="did:mesh:def456", trust_score=100)], agent="did:mesh:abc123")["msagt_trust_score"] == 750)


def chain_checks(a3):
    check("the documented sample's previous_hash is the SHA-256 of empty input",
          a3["previous_hash"] == hashlib.sha256(b"").hexdigest())
    check("the documented sample's entry_hash is the SHA3-256 of empty input",
          a3["entry_hash"] == hashlib.sha3_256(b"").hexdigest())
    ok, why = msagt.check_chain([a3])
    check("the documented sample does not verify, since its entry_hash is not its Section 4.4 hash",
          not ok and "Section 4.4" in why, why)
    # The entries below are derived from the documented sample to check the verifier against itself. They are not
    # toolkit output and prove nothing about the toolkit's own hashes.
    hashes = sorted(msagt.entry_hashes(a3))
    check("the specified and the implemented serializations give different hashes", len(hashes) == 2)
    for h in hashes:
        check("an entry whose entry_hash is either form of its Section 4.4 hash verifies",
              msagt.check_chain([dict(a3, entry_hash=h)])[0])
    first = dict(a3, previous_hash="")
    first["entry_hash"] = sorted(msagt.entry_hashes(first))[0]
    second = dict(a3, entry_id="audit_0000000000000002", previous_hash=first["entry_hash"])
    second["entry_hash"] = sorted(msagt.entry_hashes(second))[0]
    check("a two entry chain verifies", msagt.check_chain([first, second]) == (True, None))
    edited = copy.deepcopy(second)
    edited["data"]["arguments"]["query"] = "something else"
    check("an edited entry breaks the chain", not msagt.check_chain([first, edited])[0])
    check("reordered entries break the chain", not msagt.check_chain([second, first])[0])
    check("an entry without entry_hash breaks the chain",
          not msagt.check_chain([first, {k: v for k, v in second.items() if k != "entry_hash"}])[0])
    zulu = dict(first, timestamp="2025-05-17T14:32:00+00:00")
    check("a timestamp written with Z or with +00:00 hashes the same", msagt.entry_hashes(zulu) == msagt.entry_hashes(first))


def recorder_checks():
    recording = json.loads(RECORDING.read_text())
    rows = recording["rows"]
    check("the recording carries four rows, each a flight recorder row",
          len(rows) == 4 and all(msagt.kind_of(r) == msagt.FLIGHT_RECORDER for r in rows), [msagt.kind_of(r) for r in rows])
    check("the toolkit's own verify_integrity found the recorded chain valid",
          recording["verify_integrity"] == {"valid": True, "total_entries": 4, "message": "Hash chain integrity verified"})
    check("every recorded entry_hash is the chain hash the adapter computes for its row",
          all(r["entry_hash"] == msagt.recorder_entry_hash(r) for r in rows))
    check("every recorded content_hash is the content hash the adapter computes for its row",
          all(r["content_hash"] == msagt.recorder_content_hash(r) for r in rows))
    check("the first recorded row starts the chain and each later row names the row before it",
          rows[0]["previous_hash"] is None and all(b["previous_hash"] == a["entry_hash"] for a, b in zip(rows, rows[1:])))
    check("the adapter verifies the recorded chain, as the toolkit did", msagt.check_recorder_chain(rows) == (True, None))
    # The rows below are edited copies of the recording, to show which edit each hash catches.
    def edited(i, **change):
        out = copy.deepcopy(rows)
        out[i].update(change)
        return out
    ok, why = msagt.check_recorder_chain(edited(1, policy_verdict="allowed", violation_reason=None))
    check("a blocked verdict rewritten as allowed fails the content hash", not ok and "content_hash" in why, why)
    ok, why = msagt.check_recorder_chain(edited(0, tool_args='{"path": "reports/q4.csv"}'))
    check("edited tool arguments fail the chain hash written when the trace started", not ok and "entry_hash" in why, why)
    ok, why = msagt.check_recorder_chain(rows[:1] + rows[2:])
    check("a deleted row breaks the link to the row after it", not ok and "previous_hash" in why, why)
    ok, why = msagt.check_recorder_chain(edited(2, content_hash=None))
    check("a row without a content_hash fails, where verify_integrity skips it", not ok and "content_hash" in why, why)
    rebuilt = edited(1, policy_verdict="allowed", violation_reason=None)
    before = None
    for r in rebuilt:
        r["previous_hash"] = before
        r["entry_hash"] = msagt.recorder_entry_hash(r)
        r["content_hash"] = msagt.recorder_content_hash(r)
        before = r["entry_hash"]
    check("a log rewritten whole with fresh hashes still verifies, since the chain carries no signature",
          msagt.check_recorder_chain(rebuilt) == (True, None))
    evidence = msagt.to_evidence(rows, agent="agent-demo")
    check("the recording gives three policy decisions, one deny, one shadow execution and an intact chain",
          evidence == {"msagt_records_read": 4, "msagt_policy_decisions": 3, "msagt_unrecognized_records": 0,
                       "msagt_deny_ratio": 1 / 3, "msagt_pending_traces": 0, "msagt_shadow_executions": 1,
                       "msagt_audit_chain_intact": True, "msagt_denied_action_succeeded": False}, evidence)
    check("a blocked row that carries a result reads as a denied action that ran",
          msagt.to_evidence(edited(1, result="uploaded"))["msagt_denied_action_succeeded"] is True)


def node_output(evidence_path):
    proc = subprocess.run(["node", str(ROOT / "tools/evaluate.js"), str(PROFILE), str(evidence_path)],
                          capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def evaluation_checks(a1, a2, a3, trust, tmp):
    (tmp / "trust.json").write_text(json.dumps(trust))
    files = {"a1": FIXTURES / "agent-os-audit-entry-governance-decision.json",
             "a2": FIXTURES / "agent-os-audit-entry-policy-violation.json",
             "a3": FIXTURES / "agent-mesh-audit-entry.json", "trust": tmp / "trust.json", "fr": RECORDING}
    # name, fixtures, agent, VTR result, evaluator band, hard override
    cases = [
        ("Agent OS governance decision", ["a1"], None, "incomplete", "failing", False),
        ("Agent OS policy violation", ["a2"], None, "does_not_meet", "failing", False),
        ("Agent Mesh audit entry", ["a3"], None, "does_not_meet", "failing", True),
        ("trust score item", ["trust"], None, "incomplete", "failing", False),
        ("every documentation record", ["a1", "a2", "a3", "trust"], None, "does_not_meet", "failing", True),
        ("every documentation record for did:mesh:abc123", ["a1", "a2", "a3", "trust"], "did:mesh:abc123", "does_not_meet", "failing", True),
        ("flight recorder recording for agent-demo", ["fr"], "agent-demo", "does_not_meet", "failing", False),
    ]
    profile = json.loads(PROFILE.read_text())
    key = vtr.Key.generate()
    (tmp / "key.pem").write_text(key.pem())
    (tmp / "jwks.json").write_text(json.dumps(key.jwks()))
    for name, parts, agent, result, band, override in cases:
        records = [r for p in parts for r in msagt.read_records(files[p])]
        evidence = msagt.to_evidence(records, agent=agent)
        cli = ["--agent", agent] if agent else []
        out = subprocess.run([sys.executable, str(ROOT / "adapters/msagt/msagt_trp.py"), *[str(files[p]) for p in parts], *cli],
                             capture_output=True, text=True, check=True).stdout
        check(f"{name}: the command line writes the same evidence as the module", json.loads(out) == evidence, (out, evidence))
        ev_path = tmp / "evidence.json"
        ev_path.write_text(json.dumps(evidence))
        py = trp.evaluate(trp.load_profile(PROFILE), evidence)
        js = node_output(ev_path)
        check(f"{name}: both evaluators write the same output", strip(py) == strip(js), (strip(py), strip(js)))
        check(f"{name}: both evaluators write the same result_hash", py["evaluation"]["result_hash"] == js["evaluation"]["result_hash"])
        check(f"{name}: the evaluators assign {band}" + (" with hard override" if override else ""),
              py["standing"] == band and py["hard_override"] is override, (py["standing"], py["hard_override"]))
        jws = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_emit.py"), "--profile", str(PROFILE), "--evidence", str(ev_path),
                              "--key", str(tmp / "key.pem"), "--iss", "https://evaluator.example.com", "--sub", agent or "urn:example:msagt-docs",
                              "--mode", "test"], capture_output=True, text=True, check=True).stdout.strip()
        (tmp / "r.jws").write_text(jws)
        args = [str(tmp / "r.jws"), "--jwks", str(tmp / "jwks.json"), "--profile", str(PROFILE), "--evidence", str(ev_path)]
        pv = subprocess.run([sys.executable, str(ROOT / "vtr/tools/vtr_verify.py"), *args], capture_output=True, text=True)
        nv = subprocess.run(["node", str(ROOT / "vtr/tools/vtr_verify.js"), *args], capture_output=True, text=True)
        check(f"{name}: the emitted receipt verifies in the Python and Node.js verifiers",
              pv.stdout.strip() == nv.stdout.strip() == "valid" and pv.returncode == nv.returncode == 0, (pv.stdout, nv.stdout))
        claims = json.loads(vtr.unb64u(jws.split(".")[1]))
        check(f"{name}: the receipt's standing result is {result}", claims["standing"]["result"] == result, claims["standing"])
        clauses = [x["clause"] for x in claims["results"]]
        check(f"{name}: the trust score is one clause among the profile's clauses",
              clauses.count("signal:msagt_trust_score") == 1 and len(clauses) == len(profile["scored_signals"]) + len(profile["hard_rules"]), clauses)
        if parts == ["fr"]:
            outcomes = {x["clause"]: x["outcome"] for x in claims["results"]}
            check(f"{name}: the recorded chain satisfies audit_chain_broken and the blocked egress puts the deny ratio in its critical range",
                  outcomes["rule:audit_chain_broken"] == "satisfied" and outcomes["signal:msagt_deny_ratio"] == "violated"
                  and outcomes["rule:denied_action_ran"] == "satisfied", outcomes)
        if "trust" in parts:
            outcome = next(x["outcome"] for x in claims["results"] if x["clause"] == "signal:msagt_trust_score")
            check(f"{name}: a trusted score of 750 is satisfied and leaves the standing to the other clauses",
                  outcome == "satisfied" and claims["standing"]["result"] != "meets", (outcome, claims["standing"]))


def main():
    import jsonschema
    schema = json.loads((ROOT / "schema/trp.schema.json").read_text())
    errors = [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(json.loads(PROFILE.read_text()))]
    check("the example profile validates against the TRP schema", not errors, errors[:3])
    fixtures_and_sources()
    a1, a2, a3 = (json.loads((FIXTURES / n).read_text()) for n in (
        "agent-os-audit-entry-governance-decision.json", "agent-os-audit-entry-policy-violation.json", "agent-mesh-audit-entry.json"))
    trust, required = openapi_example(FIXTURES / "trust-score-item.openapi.yaml")
    check("the trust score item carries every property the schema requires, each from the documented example",
          required == ["agent_did", "trust_score", "trust_level"] and trust == {"agent_did": "did:mesh:abc123", "trust_score": 750, "trust_level": "trusted"},
          (required, trust))
    record_checks(a1, a2, a3, trust)
    chain_checks(a3)
    recorder_checks()
    with tempfile.TemporaryDirectory() as d:
        evaluation_checks(a1, a2, a3, trust, Path(d))
    print(f"Microsoft Agent Governance Toolkit adapter: {passed} checks passed" + (f", {len(failed)} failed" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
