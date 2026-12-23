#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Conformance harness for independent TRP evaluators and VTR verifiers.

Runs one or two commands, each written to the contract in conformance/CONTRACT.md, against the
test vectors of this repository and reports pass, fail and skip for every section. It uses only the
Python standard library.

    python3 conformance/run.py --impl "./my-impl"
    python3 conformance/run.py --evaluator "node my-eval.js" --verifier "./my-verifier"
    python3 conformance/run.py --impl "./my-impl" --level core --json report.json
    python3 conformance/run.py --list

A command that exits with code 3 on a case reports that the case is unsupported, and the harness
records a skip. A skip never counts as a pass. With --require-full any skip or failure makes the
exit code 1, and without it only a failure does.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "conformance"
SPEC_VERSION = "0.8"
HARNESS_VERSION = 1
TIMEOUT_SECONDS = 120

LEVELS = {
    "core": "Core Evaluator",
    "full": "Full Evaluator",
    "verifier": "Receipt Verifier",
    "relying-party": "Relying Party",
}
ROLE_OF_LEVEL = {"core": "evaluator", "full": "evaluator", "verifier": "verifier", "relying-party": "verifier"}


class Skip(Exception):
    """The implementation reported that it does not support the case."""


class Fail(Exception):
    """The case ran and the implementation gave a wrong answer."""


class Runner:
    """Runs one implementation command."""

    def __init__(self, command: list[str], exact: bool):
        self.command = command
        self.exact = exact

    def call(self, args: list[str], stdin: bytes | None = None) -> tuple[int, str, str]:
        try:
            run = subprocess.run(self.command + [str(a) for a in args], capture_output=True, input=stdin,
                                 timeout=TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            raise Fail(f"no answer within {TIMEOUT_SECONDS} seconds") from None
        except OSError as err:
            raise Fail(f"the command could not run: {err}") from None
        out = run.stdout.decode("utf-8", "replace")
        err = run.stderr.decode("utf-8", "replace")
        if run.returncode == 3:
            raise Skip((err or out).strip().splitlines()[0] if (err or out).strip() else "exit code 3")
        return run.returncode, out, err


# ----------------------------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------------------------

def load(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def rel(path: Path) -> str:
    return str(Path(path).relative_to(ROOT))


class Scratch:
    """Numbered folders under one temporary folder, one per case."""

    def __init__(self):
        self._dir = tempfile.TemporaryDirectory(prefix="trp-conformance-")
        self._n = 0

    def new(self) -> Path:
        self._n += 1
        path = Path(self._dir.name) / str(self._n)
        path.mkdir()
        return path

    def close(self):
        self._dir.cleanup()


SCRATCH = Scratch()


def write_json(path: Path, value) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def b64url_decode(text: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def parse_json_output(out: str, what: str):
    try:
        return json.loads(out)
    except ValueError:
        raise Fail(f"{what} is not JSON: {out.strip()[:120]!r}") from None


def expect_refusal(runner: Runner, args: list[str], message: str | None) -> None:
    code, _, err = runner.call(args)
    if code != 2:
        raise Fail(f"exit code {code}, expected 2")
    if runner.exact and message and message not in err:
        raise Fail(f"expected the message {message!r}, got {err.strip()[:160]!r}")


# ----------------------------------------------------------------------------------------------
# Evaluator sections
# ----------------------------------------------------------------------------------------------

PROFILES = ROOT / "tests" / "profiles"
EVIDENCE = ROOT / "tests" / "evidence"
EXTENDS = ROOT / "tests" / "extends"
HEALTHY = EVIDENCE / "all-healthy.json"


def case_profile_path(name, profiles_dir: Path):
    """The profile an evidence file names in _profile. A bare name is a test profile and a name with a
    slash is relative to the repository root. Anything that leaves its base is refused."""
    if not isinstance(name, str) or not name or Path(name).is_absolute():
        return None
    base = (ROOT if "/" in name else profiles_dir).resolve()
    other = (base / name).resolve()
    return other if other.is_relative_to(base) else None


def evidence_case(path: Path):
    def run(runner: Runner):
        data = load(path)
        expected = data.get("_expected_standing")
        if expected is None:
            raise Fail("the evidence file names no _expected_standing")
        profile = PROFILES / "valid" / "full-featured.json"
        if "_profile" in data:
            profile = case_profile_path(data["_profile"], PROFILES / "valid")
            if profile is None or not profile.exists():
                raise Fail(f"_profile {data['_profile']!r} is not usable")
        tmp = SCRATCH.new()
        evidence = write_json(tmp / "evidence.json", {k: v for k, v in data.items() if not k.startswith("_")})
        code, out, err = runner.call(["evaluate", profile, evidence])
        if code != 0:
            raise Fail(f"exit code {code}: {err.strip()[:160]}")
        result = parse_json_output(out, "the output")
        if result.get("standing") != expected:
            raise Fail(f"standing {result.get('standing')!r}, expected {expected!r}")
        if data.get("_expected_response") and result.get("response") != data["_expected_response"]:
            raise Fail(f"response {result.get('response')!r}, expected {data['_expected_response']!r}")
        if data.get("_expected_hard_override") is not None and result.get("hard_override") != data["_expected_hard_override"]:
            raise Fail(f"hard_override {result.get('hard_override')!r}, expected {data['_expected_hard_override']!r}")
        if "_expected_governing_action" in data:
            action = data["_expected_governing_action"]
        elif not result.get("hard_rules_triggered"):
            action = None
        else:
            action = result.get("governing_action")
        if "governing_action" not in result or result["governing_action"] != action:
            raise Fail(f"governing_action {result.get('governing_action')!r}, expected {action!r}")
        got = sorted(r.get("rule") for r in result.get("hard_rules_inconclusive", []) if isinstance(r, dict))
        want = sorted(data.get("_expected_inconclusive_rules", []))
        if got != want:
            raise Fail(f"hard_rules_inconclusive {got}, expected {want}")
        if "_expected_missing_signals" in data and result.get("missing_signals") != data["_expected_missing_signals"]:
            raise Fail(f"missing_signals {result.get('missing_signals')!r}, expected {data['_expected_missing_signals']!r}")
    return rel(path), run


def sec_bands():
    return [evidence_case(p) for p in sorted(EVIDENCE.glob("*.json")) if p.name.startswith("bands-")]


def sec_evidence():
    return [evidence_case(p) for p in sorted(EVIDENCE.glob("*.json")) if not p.name.startswith("bands-")]


def uses_full_features(profile: dict) -> bool:
    return "extends" in profile or "critical_extensions" in profile


def sec_valid_profiles():
    cases = []
    for path in sorted((PROFILES / "valid").glob("*.json")):
        if uses_full_features(load(path)):
            continue

        def run(runner, path=path):
            code, out, err = runner.call(["evaluate", path, HEALTHY_STRIPPED()])
            if code != 0:
                raise Fail(f"exit code {code}: {err.strip()[:160]}")
            if not isinstance(parse_json_output(out, "the output").get("standing"), str):
                raise Fail("the output has no standing")
        cases.append((rel(path), run))
    return cases


_healthy_cache: list[Path] = []


def HEALTHY_STRIPPED() -> Path:
    if not _healthy_cache:
        data = load(HEALTHY)
        _healthy_cache.append(write_json(SCRATCH.new() / "healthy.json", {k: v for k, v in data.items() if not k.startswith("_")}))
    return _healthy_cache[0]


CRITICAL_PREFIX = ("critical-extension",)
SOURCE_PREFIX = ("evidence-source", "required-party")


def refused_cases(prefixes: tuple | None):
    """Refused profiles. None selects the core ones, which carry neither prefix."""
    cases = []
    for folder in ("invalid", "refused"):
        for path in sorted((PROFILES / folder).glob("*.json")):
            named = path.name.startswith(CRITICAL_PREFIX + SOURCE_PREFIX)
            if (prefixes is None and named) or (prefixes is not None and not path.name.startswith(prefixes)):
                continue

            def run(runner, path=path):
                expect_refusal(runner, ["evaluate", path, HEALTHY_STRIPPED()], load(path).get("x_test_expected_message"))
            cases.append((rel(path), run))
    return cases


def sec_refused_core():
    return refused_cases(None)


def sec_refused_critical():
    return refused_cases(CRITICAL_PREFIX)


def sec_refused_sources():
    return refused_cases(SOURCE_PREFIX)


BAD_EVIDENCE = {
    "array": b"[1]",
    "nan": b'{"error_rate": NaN}',
    "infinity": b'{"error_rate": Infinity}',
    "invalid-utf8": b'{"error_rate": 0.1, "note": "\xff"}',
    "byte-order-mark": b'\xef\xbb\xbf{"error_rate": 0.1}',
    "trailing-comma": b'{"error_rate": 0.1,}',
    "lone-surrogate": b'{"error_rate": 0.1, "note": "\\ud800"}',
    "duplicate-member": b'{"error_rate": 0.1, "error_rate": 0.9}',
}


def sec_bad_evidence():
    cases = []
    for label, data in BAD_EVIDENCE.items():
        def run(runner, label=label, data=data):
            path = SCRATCH.new() / f"{label}.json"
            path.write_bytes(data)
            expect_refusal(runner, ["evaluate", PROFILES / "valid" / "minimal.json", path], None)
        cases.append((f"evidence/{label}", run))
    return cases


def resolved_problem(resolved: dict, expect: dict) -> str | None:
    """The first way a resolved profile differs from what an extends case expects, or None."""
    if "extends" in resolved:
        return "the resolved profile still has an extends member"
    signals = {s["signal"]: s for s in resolved.get("scored_signals", [])}
    rules = {r["rule"]: r for r in resolved.get("hard_rules", [])}
    if "signal_order" in expect and [s["signal"] for s in resolved.get("scored_signals", [])] != expect["signal_order"]:
        return f"signal order {[s['signal'] for s in resolved.get('scored_signals', [])]}"
    if "rule_order" in expect and [r["rule"] for r in resolved.get("hard_rules", [])] != expect["rule_order"]:
        return f"rule order {[r['rule'] for r in resolved.get('hard_rules', [])]}"
    for kind, table in (("signals", signals), ("rules", rules)):
        for name, fields in expect.get(kind, {}).items():
            for key, value in fields.items():
                if table.get(name, {}).get(key) != value:
                    return f"{kind[:-1]} {name} has {key} {table.get(name, {}).get(key)!r}, expected {value!r}"
    for key, value in expect.get("members", {}).items():
        if resolved.get(key) != value:
            return f"member {key} is {resolved.get(key)!r}, expected {value!r}"
    if "critical_extensions" in expect and resolved.get("critical_extensions") != expect["critical_extensions"]:
        return f"critical_extensions is {resolved.get('critical_extensions')!r}"
    return None


def extends_run(runner: Runner, profile: Path, base_dirs: list[str], expect: dict) -> None:
    flags = [a for d in base_dirs for a in ("--base-dir", d)]
    if "error" in expect:
        expect_refusal(runner, ["resolve", *flags, profile], expect["error"])
        return
    code, out, err = runner.call(["resolve", *flags, profile])
    if code != 0:
        raise Fail(f"exit code {code}: {err.strip()[:160]}")
    problem = resolved_problem(parse_json_output(out, "the resolved profile"), expect)
    if problem:
        raise Fail(problem)
    if "evaluation_error" in expect:
        expect_refusal(runner, ["evaluate", *flags, profile, HEALTHY_STRIPPED()], expect["evaluation_error"])


def sec_extends():
    cases = []
    for case in sorted(p for p in EXTENDS.iterdir() if p.is_dir()):
        expect = load(case / "expect.json")
        profile = case / expect.get("profile", "child.json")
        base_dirs = [str(case / expect["base_dir"])] if "base_dir" in expect else []
        cases.append((f"extends/{case.name}", lambda r, p=profile, b=base_dirs, e=expect: extends_run(r, p, b, e)))
        if "error_without_base_dir" in expect:
            cases.append((f"extends/{case.name}/without-base-dir",
                          lambda r, p=profile, e=expect: extends_run(r, p, [], {"error": e["error_without_base_dir"]})))
    for bases, expect in ((16, {"signal_order": ["s0"]}), (17, {"error": "extends chain is deeper than 16 levels"})):
        def run(runner, bases=bases, expect=expect):
            tmp = SCRATCH.new()
            for i in range(bases + 1):
                doc = {"trp_id": f"depth-{i}", "spec_version": "0.8", "version": "1.0.0",
                       "authority": "aitrustalliance.com", "scope": {"intended_use": "Depth limit test."},
                       "scored_signals": [{"signal": "s0", "weight": 1, "direction": "higher_is_unsafe",
                                           "warning_threshold": 1, "critical_threshold": 2}],
                       "standing_bands": [{"band": "good", "severity": 0}]}
                if i < bases:
                    doc["extends"] = {"trp_id": f"depth-{i + 1}", "version": "1.0.0"}
                write_json(tmp / f"depth-{i}.json", doc)
            extends_run(runner, tmp / "depth-0.json", [], expect)
        cases.append((f"extends/depth-{bases}-bases", run))
    for path in sorted((PROFILES / "valid").glob("*.json")):
        if "extends" in load(path):
            cases.append((f"extends/valid/{path.name}", lambda r, p=path: extends_run(r, p, [], {})))
    return cases


WINDOWS = {
    "no-window": ({}, True),
    "open-window": ({"valid_from": "2000-01-01T00:00:00Z", "valid_to": "2999-12-31T23:59:59Z"}, True),
    "expired": ({"valid_to": "2001-01-01T00:00:00.5+01:00"}, False),
    "not-yet": ({"valid_from": "2999-01-01T00:00:00Z"}, False),
}


def sec_validity_window():
    base = load(PROFILES / "valid" / "minimal.json")
    cases = []
    for label, (window, expected) in WINDOWS.items():
        def run(runner, label=label, window=window, expected=expected):
            tmp = SCRATCH.new()
            profile = write_json(tmp / "profile.json", dict(base, **window))
            evidence = write_json(tmp / "evidence.json", {"error_rate": 0.01})
            code, out, err = runner.call(["evaluate", profile, evidence])
            if code != 0:
                raise Fail(f"exit code {code}: {err.strip()[:160]}")
            got = parse_json_output(out, "the output").get("evaluation", {}).get("in_force")
            if got is not expected:
                raise Fail(f"evaluation.in_force {got!r}, expected {expected!r}")
        cases.append((f"validity-window/{label}", run))
    return cases


MULTI = ROOT / "tests" / "multi_party"


def foreign_case(path: Path):
    def run(runner: Runner):
        c = load(path)
        tmp = SCRATCH.new()
        args = ["import-evidence", MULTI / c["profile"], "--keys", write_json(tmp / "keys.json", c["issuer_keys"]),
                "--now", str(c["now"]), "--evidence", write_json(tmp / "base.json", c["evidence"]),
                "--anchors", write_json(tmp / "anchors.json", c["anchors"])]
        if c["subject"] is not None:
            args += ["--subject", c["subject"]]
        for label, obj in c["objects"].items():
            f = tmp / f"{label}.obj"
            f.write_bytes(b64url_decode(obj) if label == "registry" else json.dumps(obj).encode())
            args += ["--source", f"{label}={f}"]
        code, out, err = runner.call(args)
        if code != 0:
            raise Fail(f"exit code {code}: {err.strip()[:160]}")
        got = parse_json_output(out, "the output")
        want = c["output"]
        if runner.exact:
            if got != want:
                raise Fail("the output differs from the stored evidence and report")
        else:
            statuses = {r.get("source"): r.get("status") for r in got.get("report", [])}
            if got.get("evidence") != want["evidence"] or statuses != c["expect"]["sources"]:
                raise Fail("the evidence or the source statuses differ")
    return f"foreign/{path.stem}", run


def sec_evidence_sources():
    return [foreign_case(p) for p in sorted((MULTI / "foreign").glob("*.json"))]


# ----------------------------------------------------------------------------------------------
# Verifier sections
# ----------------------------------------------------------------------------------------------

def as_path(value, tmp: Path, name: str) -> Path:
    """A vector member that is a path from the repository root or an inline JSON value."""
    if isinstance(value, str):
        return ROOT / value
    return write_json(tmp / name, value)


def receipt_args(t: dict, receipt_key: str, tmp: Path) -> list:
    r = t[receipt_key]
    receipt = tmp / "receipt"
    receipt.write_text(r if isinstance(r, str) else json.dumps(r), encoding="utf-8")
    args = ["verify", receipt, "--jwks", as_path(t["jwks"], tmp, "jwks.json")]
    if t.get("profile"):
        args += ["--profile", as_path(t["profile"], tmp, "profile.json")]
    if t.get("evidence"):
        args += ["--evidence", as_path(t["evidence"], tmp, "evidence.json")]
    if t.get("allow_eddsa"):
        args.append("--allow-eddsa")
    o = t.get("options", {})
    for key, flag in (("now", "--now"), ("max_age", "--max-age"), ("clock_skew", "--clock-skew"), ("expect_nonce", "--expect-nonce")):
        if key in o:
            args += [flag, str(o[key])]
    for key, flag in (("require_nonce", "--require-nonce"), ("require_timestamp", "--require-timestamp"),
                      ("require_inclusion", "--require-inclusion"), ("require_pq", "--require-pq"),
                      ("require_attested_mode", "--require-attested-mode")):
        if o.get(key):
            args.append(flag)
    if "key_status" in o:
        f = tmp / "key-status.jwt"
        f.write_text(o["key_status"], encoding="utf-8")
        args += ["--key-status", f]
    if "transparency_keys" in o:
        args += ["--transparency-keys", write_json(tmp / "transparency-keys.json", o["transparency_keys"])]
    if "attesters" in o:
        args += ["--attesters", write_json(tmp / "attesters.json", o["attesters"])]
    if "mode_attestations" in o:
        args += ["--mode-attestations", write_json(tmp / "mode-attestations.json", o["mode_attestations"])]
    for cert in o.get("tsa_certs", []):
        args += ["--tsa-cert", ROOT / cert]
    return args


def verify_case(path: Path, receipt_key: str):
    def run(runner: Runner):
        t = load(path)
        code, out, err = runner.call(receipt_args(t, receipt_key, SCRATCH.new()))
        want_valid = t["expect"] == "valid"
        if code != (0 if want_valid else 1):
            raise Fail(f"exit code {code}, expected {0 if want_valid else 1}: {out.strip()[:120]}{err.strip()[:120]}")
        if runner.exact and out.strip() != t["expect"]:
            raise Fail(f"printed {out.strip()[:200]!r}, expected {t['expect']!r}")
    return rel(path), run


def verify_cases(folders: list[Path], key: str):
    return [verify_case(p, key) for folder in folders for p in sorted(folder.glob("*.json"))]


VECTORS = ROOT / "vtr" / "vectors"


def sec_receipts():
    return verify_cases([VECTORS / "valid", VECTORS / "invalid"], "receipt")


def sec_cose():
    return verify_cases([VECTORS / "cose" / "valid", VECTORS / "cose" / "invalid"], "input")


def sec_accepted_sources():
    return verify_cases([HERE / "vectors" / "accepted-sources"], "receipt")


PQ = VECTORS / "post-quantum"


def pq_uses_key_checks(path: Path) -> bool:
    """True for a post-quantum vector about a key validity window or a key status list, which belongs to the Relying Party level."""
    t = load(path)
    inline = t["jwks"]["keys"] if isinstance(t["jwks"], dict) else []
    return "key_status" in t.get("options", {}) or any("nbf" in k or "exp" in k for k in inline)


def sec_post_quantum():
    return [verify_case(p, "receipt") for folder in ("valid", "invalid") for p in sorted((PQ / folder).glob("*.json"))
            if not pq_uses_key_checks(p)]


def sec_post_quantum_keys():
    return [verify_case(p, "receipt") for folder in ("valid", "invalid") for p in sorted((PQ / folder).glob("*.json"))
            if pq_uses_key_checks(p)]


def sec_relying_party():
    return verify_cases([VECTORS / "relying-party" / "valid", VECTORS / "relying-party" / "invalid"], "receipt")


def sec_mode_attestation():
    return verify_cases([VECTORS / "mode-attestation" / "valid", VECTORS / "mode-attestation" / "invalid"], "receipt")


def sec_issuer_log():
    return verify_cases([VECTORS / "log" / "valid", VECTORS / "log" / "invalid"], "input")


def set_case(path: Path):
    def run(runner: Runner):
        c = load(path)
        keys = load(MULTI / "issuers.json")
        tmp = SCRATCH.new()
        files = []
        for i, r in enumerate(c["receipts"]):
            f = tmp / f"r{i}"
            f.write_text(r if isinstance(r, str) else json.dumps(r), encoding="utf-8")
            files.append(f)
        if not files:
            files = [write_json(tmp / "empty.json", [])]
        args = ["verify-set", "--profile", MULTI / c["profile"],
                "--keys", write_json(tmp / "keys.json", {i: k for i, k in keys.items() if i != c["keys_without"]}),
                "--policy", write_json(tmp / "policy.json", c["policy"]), *files]
        code, out, err = runner.call(args)
        want = c["output"]
        want_code = 0 if c["expect"]["result"] == "meets" else 1
        if code != want_code:
            raise Fail(f"exit code {code}, expected {want_code}: {err.strip()[:160]}")
        got = parse_json_output(out, "the result")
        if runner.exact:
            if got != want:
                raise Fail("the result object differs from the stored one")
        elif got.get("result") != want["result"]:
            raise Fail(f"result {got.get('result')!r}, expected {want['result']!r}")
    return f"sets/{path.stem}", run


def sec_receipt_sets():
    return [set_case(p) for p in sorted((MULTI / "sets").glob("*.json"))]


def delegation_case(path: Path):
    """A delegation vector is a receipt set with admission statements and delegation grants. It runs through
    verify-set, with the statements, the grants and the signed key status lists in the policy file."""
    def run(runner: Runner):
        c = load(path)
        tmp = SCRATCH.new()
        files = []
        for i, r in enumerate(c["receipts"]):
            f = tmp / f"r{i}"
            f.write_text(r if isinstance(r, str) else json.dumps(r), encoding="utf-8")
            files.append(f)
        policy = {"subject": c["subject"], "now": c["now"], "allow_eddsa": c["allow_eddsa"],
                  "admissions": c["admissions"], "grants": c["grants"]}
        if c.get("key_status"):
            policy["key_status"] = c["key_status"]
        args = ["verify-set", "--profile", write_json(tmp / "profile.json", c["profile"]),
                "--keys", write_json(tmp / "keys.json", c["issuer_keys"]),
                "--policy", write_json(tmp / "policy.json", policy), *files]
        code, out, err = runner.call(args)
        want = c["output"]
        want_code = 0 if c["expect"]["result"] == "meets" else 1
        if code != want_code:
            raise Fail(f"exit code {code}, expected {want_code}: {err.strip()[:160]}")
        got = parse_json_output(out, "the result")
        if runner.exact:
            if got != want:
                raise Fail("the result object differs from the stored one")
        elif got.get("result") != want["result"]:
            raise Fail(f"result {got.get('result')!r}, expected {want['result']!r}")
    return rel(path), run


def sec_delegation():
    return [delegation_case(p) for folder in ("valid", "invalid") for p in sorted((VECTORS / "delegation" / folder).glob("*.json"))]


# id, level, title, builder
SECTIONS = [
    ("core/bands", "core", "Standing bands, Section 3.8", sec_bands),
    ("core/evidence", "core", "Evidence outcomes, hard rules and missing signals, Sections 3.3 and 3.4", sec_evidence),
    ("core/valid-profiles", "core", "Valid profiles are accepted", sec_valid_profiles),
    ("core/refused-profiles", "core", "Invalid profiles are refused", sec_refused_core),
    ("core/refused-evidence", "core", "Malformed evidence is refused", sec_bad_evidence),
    ("full/extends", "full", "Profile inheritance with extends, Section 7.2", sec_extends),
    ("full/refused-critical-extensions", "full", "Profiles refused for critical extensions, Section 7.1", sec_refused_critical),
    ("full/refused-evidence-sources", "full", "Profiles refused for evidence sources and required parties, Sections 3.7 and 3.9", sec_refused_sources),
    ("full/validity-window", "full", "Validity window, Section 3.1", sec_validity_window),
    ("full/evidence-sources", "full", "Evidence sources and foreign receipts, Section 3.9", sec_evidence_sources),
    ("verifier/receipts", "verifier", "Receipts in JWS form, signature, digests and claims", sec_receipts),
    ("verifier/cose", "verifier", "Receipts in COSE_Sign1 form", sec_cose),
    ("verifier/accepted-sources", "verifier", "Accepted sources in a profile", sec_accepted_sources),
    ("verifier/post-quantum", "verifier", "ML-DSA, COSE and hybrid receipts, and the option --require-pq", sec_post_quantum),
    ("relying-party/key-time-freshness", "relying-party", "Key windows, key status, time stamps, freshness and nonces", sec_relying_party),
    ("relying-party/issuer-log", "relying-party", "Issuer log inclusion, consistency, copies and anchors", sec_issuer_log),
    ("relying-party/mode-attestation", "relying-party", "Mode attestation and the option --require-attested-mode", sec_mode_attestation),
    ("relying-party/receipt-sets", "relying-party", "Receipt sets, Section 16.2", sec_receipt_sets),
    ("relying-party/delegation", "relying-party", "Trust anchor chains and delegation chains, Section 16.3", sec_delegation),
    ("relying-party/post-quantum-keys", "relying-party", "Key windows and key status for ML-DSA keys", sec_post_quantum_keys),
]


# ----------------------------------------------------------------------------------------------
# Running and reporting
# ----------------------------------------------------------------------------------------------

def run_section(runner: Runner, cases: list) -> dict:
    counts = {"pass": 0, "fail": 0, "skip": 0}
    failures, skips = [], []
    if not cases:
        counts["fail"] += 1
        failures.append({"case": "(section)", "detail": "no vectors found, so the section proves nothing"})
    for name, fn in cases:
        try:
            fn(runner)
            counts["pass"] += 1
        except Skip as why:
            counts["skip"] += 1
            skips.append({"case": name, "reason": str(why)})
        except Fail as why:
            counts["fail"] += 1
            failures.append({"case": name, "detail": str(why)})
        except Exception as err:  # a harness or vector problem is a failure, never a pass
            counts["fail"] += 1
            failures.append({"case": name, "detail": f"harness error {type(err).__name__}: {err}"})
    return {**counts, "total": len(cases) or 1, "failures": failures, "skips": skips}


def badge(role: str, sections: list[dict], exact: bool) -> str | None:
    rows = [s for s in sections if ROLE_OF_LEVEL[s["level"]] == role]
    if not rows:
        return None
    passed = sum(s["pass"] for s in rows)
    total = sum(s["total"] for s in rows)
    skipped = sum(s["skip"] for s in rows)
    line = f"TRP {SPEC_VERSION} {role}: {passed} of {total}"
    if skipped:
        line += f", {skipped} skipped"
    if not exact:
        line += ", decisions only"
    return line


def level_status(sections: list[dict], level: str) -> str:
    rows = [s for s in sections if s["level"] == level]
    if not rows:
        return "not run"
    if any(s["fail"] for s in rows):
        return "fail"
    if any(s["skip"] for s in rows):
        return "incomplete"
    return "pass"


def main() -> int:
    ap = argparse.ArgumentParser(description="Run a TRP evaluator or VTR verifier through the conformance vectors.")
    ap.add_argument("--impl", help="command that provides every subcommand of the contract")
    ap.add_argument("--evaluator", help="command that provides evaluate, resolve and import-evidence")
    ap.add_argument("--verifier", help="command that provides verify and verify-set")
    ap.add_argument("--level", help=f"comma separated levels to run, from {', '.join(LEVELS)}. Default is every level the commands cover.")
    ap.add_argument("--match", choices=("exact", "decision"), default="exact",
                    help="exact compares printed reasons, messages and result objects. decision compares only exit codes, "
                    "results and statuses, for an implementation still working toward exact text.")
    ap.add_argument("--json", metavar="FILE", help="write the machine-readable summary here")
    ap.add_argument("--require-full", action="store_true", help="exit 1 on any skip as well as any failure")
    ap.add_argument("--list", action="store_true", help="list sections and case counts, then stop")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every failure and skip")
    a = ap.parse_args()

    selected = [l.strip() for l in a.level.split(",")] if a.level else list(LEVELS)
    for level in selected:
        if level not in LEVELS:
            ap.error(f"unknown level {level!r}")

    if a.list:
        for sid, level, title, build in SECTIONS:
            print(f"{sid:36} {LEVELS[level]:18} {len(build()):4}  {title}")
        return 0

    commands = {"evaluator": a.evaluator or a.impl, "verifier": a.verifier or a.impl}
    if not any(commands.values()):
        ap.error("give --impl, or --evaluator and --verifier")
    runners = {role: Runner(shlex.split(cmd), a.match == "exact") for role, cmd in commands.items() if cmd}

    results = []
    for sid, level, title, build in SECTIONS:
        role = ROLE_OF_LEVEL[level]
        if level not in selected or role not in runners:
            continue
        row = {"id": sid, "level": level, "title": title, **run_section(runners[role], build())}
        results.append(row)
        status = "FAIL" if row["fail"] else ("SKIP" if row["skip"] == row["total"] else "pass" if not row["skip"] else "part")
        print(f"{status:5} {sid:36} pass {row['pass']:3}  fail {row['fail']:3}  skip {row['skip']:3}  of {row['total']:3}")
        shown = row["failures"] if a.verbose else row["failures"][:5]
        for f in shown:
            print(f"        FAIL {f['case']}: {f['detail']}")
        if len(row["failures"]) > len(shown):
            print(f"        and {len(row['failures']) - len(shown)} more failures, use -v to list them")
        if a.verbose:
            for s in row["skips"]:
                print(f"        SKIP {s['case']}: {s['reason']}")
    SCRATCH.close()

    exact = a.match == "exact"
    print()
    levels = {l: level_status(results, l) for l in LEVELS}
    for level, status in levels.items():
        print(f"{LEVELS[level]:18} {status}")
    print()
    badges = {role: badge(role, results, exact) for role in ("evaluator", "verifier")}
    for line in badges.values():
        if line:
            print(line)

    failed = sum(r["fail"] for r in results)
    skipped = sum(r["skip"] for r in results)
    if a.json:
        summary = {
            "harness_version": HARNESS_VERSION, "spec_version": SPEC_VERSION, "match": a.match,
            "commands": {role: commands[role] for role in runners},
            "levels": {LEVELS[l]: s for l, s in levels.items()},
            "badges": {k: v for k, v in badges.items() if v},
            "totals": {"pass": sum(r["pass"] for r in results), "fail": failed, "skip": skipped,
                       "total": sum(r["total"] for r in results)},
            "sections": results,
        }
        Path(a.json).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 1 if failed or (a.require_full and skipped) else 0


if __name__ == "__main__":
    sys.exit(main())
