#!/usr/bin/env python3
"""TRP conformance test suite.

Validates that:
1. Valid profiles pass JSON Schema validation.
2. Invalid profiles are rejected by JSON Schema validation.
3. Example profiles in examples/ pass JSON Schema validation.
4. The reference evaluator produces deterministic, expected results
   when run against known evidence samples.

Requirements:
    pip install jsonschema

Usage:
    python3 tests/run_conformance.py
    python3 tests/run_conformance.py --verbose
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import jsonschema
except ImportError:
    print("ERROR: jsonschema is required.  pip install jsonschema")
    sys.exit(1)

# Add project root to path so we can import the evaluator
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

from evaluate import (  # noqa: E402
    load_profile, evaluate, DriftDetector, UnsupportedProfileError,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_schema() -> dict:
    schema_path = PROJECT_ROOT / "schema" / "trp.schema.json"
    with open(schema_path) as f:
        return json.load(f)


def validate_profile(profile_data: dict, schema: dict) -> list[str]:
    """Return a list of validation error messages (empty = valid)."""
    validator = jsonschema.Draft202012Validator(schema)
    return [e.message for e in validator.iter_errors(profile_data)]


class Results:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.errors: list[str] = []

    def ok(self, name: str, verbose: bool):
        self.passed += 1
        if verbose:
            print(f"  PASS  {name}")

    def fail(self, name: str, reason: str, verbose: bool):
        self.failed += 1
        msg = f"  FAIL  {name}: {reason}"
        self.errors.append(msg)
        if verbose:
            print(msg)

    @property
    def total(self):
        return self.passed + self.failed


# ---------------------------------------------------------------------------
# Test groups
# ---------------------------------------------------------------------------

def test_valid_profiles(schema: dict, results: Results, verbose: bool):
    """Every file in tests/profiles/valid/ must pass schema validation."""
    valid_dir = PROJECT_ROOT / "tests" / "profiles" / "valid"
    if not valid_dir.exists():
        results.fail("valid_profiles", "directory not found", verbose)
        return

    files = sorted(valid_dir.glob("*.json"))
    if not files:
        results.fail("valid_profiles", "no test files found", verbose)
        return

    for path in files:
        with open(path) as f:
            data = json.load(f)
        errors = validate_profile(data, schema)
        if errors:
            results.fail(
                f"valid/{path.name}",
                f"should validate but got: {errors[0]}",
                verbose,
            )
        else:
            results.ok(f"valid/{path.name}", verbose)


def test_invalid_profiles(schema: dict, results: Results, verbose: bool):
    """Every file in tests/profiles/invalid/ must fail schema validation."""
    invalid_dir = PROJECT_ROOT / "tests" / "profiles" / "invalid"
    if not invalid_dir.exists():
        results.fail("invalid_profiles", "directory not found", verbose)
        return

    files = sorted(invalid_dir.glob("*.json"))
    if not files:
        results.fail("invalid_profiles", "no test files found", verbose)
        return

    for path in files:
        with open(path) as f:
            data = json.load(f)
        errors = validate_profile(data, schema)
        if errors:
            results.ok(f"invalid/{path.name}", verbose)
        else:
            results.fail(
                f"invalid/{path.name}",
                "should be rejected but passed validation",
                verbose,
            )


def test_example_profiles(schema: dict, results: Results, verbose: bool):
    """Every profile in examples/ must pass schema validation."""
    examples_dir = PROJECT_ROOT / "examples"
    if not examples_dir.exists():
        results.fail("example_profiles", "examples/ not found", verbose)
        return

    files = sorted(examples_dir.rglob("trp.json"))
    if not files:
        results.fail("example_profiles", "no trp.json found in examples/", verbose)
        return

    for path in files:
        rel = path.relative_to(PROJECT_ROOT)
        with open(path) as f:
            data = json.load(f)
        errors = validate_profile(data, schema)
        if errors:
            results.fail(str(rel), f"schema error: {errors[0]}", verbose)
        else:
            results.ok(str(rel), verbose)


def test_evaluator_determinism(results: Results, verbose: bool):
    """Run the reference evaluator against known evidence samples and
    verify that the standing and response match the expected values
    embedded in each evidence file. A sample is evaluated against
    full-featured.json unless its _profile names another valid profile or,
    with a path from the repository root, an example profile."""
    profiles_dir = PROJECT_ROOT / "tests" / "profiles" / "valid"
    profile_path = profiles_dir / "full-featured.json"
    evidence_dir = PROJECT_ROOT / "tests" / "evidence"

    if not profile_path.exists():
        results.fail("evaluator", "full-featured.json not found", verbose)
        return

    profile = load_profile(profile_path)
    files = sorted(evidence_dir.glob("*.json"))

    if not files:
        results.fail("evaluator", "no evidence files found", verbose)
        return

    for path in files:
        with open(path) as f:
            data = json.load(f)

        expected_standing = data.get("_expected_standing")
        expected_response = data.get("_expected_response")
        expected_hard = data.get("_expected_hard_override")
        expected_inconclusive = data.get("_expected_inconclusive_rules", [])

        if expected_standing is None:
            results.fail(
                f"evidence/{path.name}",
                "missing _expected_standing in test file",
                verbose,
            )
            continue

        # Strip test metadata before evaluating
        signals = {
            k: v for k, v in data.items() if not k.startswith("_")
        }

        case_profile = profile
        if "_profile" in data:
            other = case_profile_path(data["_profile"], profiles_dir)
            if other is None:
                results.fail(f"evidence/{path.name}", f"_profile {data['_profile']} is outside its directory", verbose)
                continue
            if not other.exists():
                results.fail(f"evidence/{path.name}", f"_profile {data['_profile']} not found", verbose)
                continue
            case_profile = load_profile(other)

        drift = None
        if case_profile.drift_window > 0:
            drift = DriftDetector(case_profile.drift_window, case_profile.drift_signals)

        result = evaluate(case_profile, signals, drift)

        test_name = f"evidence/{path.name}"

        # Check standing
        if result["standing"] != expected_standing:
            results.fail(
                test_name,
                f"standing: expected '{expected_standing}', got '{result['standing']}'",
                verbose,
            )
            continue

        # Check response
        if expected_response and result.get("response") != expected_response:
            results.fail(
                test_name,
                f"response: expected '{expected_response}', got '{result.get('response')}'",
                verbose,
            )
            continue

        # Check hard override
        if expected_hard is not None and result.get("hard_override") != expected_hard:
            results.fail(
                test_name,
                f"hard_override: expected {expected_hard}, got {result.get('hard_override')}",
                verbose,
            )
            continue

        # Check the governing action, the most restrictive action among the
        # rules that fired, or null when none fired (Section 3.4)
        if "_expected_governing_action" in data:
            expected_action = data["_expected_governing_action"]
        elif not result.get("hard_rules_triggered"):
            expected_action = None
        else:
            expected_action = result.get("governing_action")
        if "governing_action" not in result or \
                result["governing_action"] != expected_action:
            results.fail(
                test_name,
                f"governing_action: expected {expected_action}, "
                f"got {result.get('governing_action')}",
                verbose,
            )
            continue

        # Check inconclusive hard rules (Section 3.4)
        got_inconclusive = sorted(
            r["rule"] for r in result.get("hard_rules_inconclusive", [])
        )
        if got_inconclusive != sorted(expected_inconclusive):
            results.fail(
                test_name,
                f"inconclusive rules: expected {sorted(expected_inconclusive)}, "
                f"got {got_inconclusive}",
                verbose,
            )
            continue

        # Check missing and mistyped scored signals (Section 3.3)
        expected_missing = data.get("_expected_missing_signals")
        if expected_missing is not None and \
                result.get("missing_signals") != expected_missing:
            results.fail(
                test_name,
                f"missing signals: expected {expected_missing}, "
                f"got {result.get('missing_signals')}",
                verbose,
            )
            continue

        results.ok(test_name, verbose)

    # Determinism check: run the same evaluation twice and compare
    with open(evidence_dir / "all-healthy.json") as f:
        healthy = {k: v for k, v in json.load(f).items() if not k.startswith("_")}

    r1 = evaluate(profile, healthy)
    r2 = evaluate(profile, healthy)
    if r1 == r2:
        results.ok("evaluator/determinism-check", verbose)
    else:
        results.fail(
            "evaluator/determinism-check",
            "same input produced different output",
            verbose,
        )


EXTENDS_DIR = PROJECT_ROOT / "tests" / "extends"


def run_both(args: list[str]) -> dict:
    """Run the Python and the Node.js evaluator with the same arguments."""
    commands = {
        "python": [sys.executable, str(PROJECT_ROOT / "tools" / "evaluate.py")],
        "node": ["node", str(PROJECT_ROOT / "tools" / "evaluate.js")],
    }
    return {lang: subprocess.run(cmd + args, capture_output=True, text=True)
            for lang, cmd in commands.items()}


def check_expected_members(resolved: dict, expect: dict) -> str | None:
    """The first way a resolved profile differs from what a case expects, or None."""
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


def extends_case(results: Results, verbose: bool, name: str, profile: Path, base_dirs: list[str],
                 expect: dict) -> None:
    """One inheritance case. Both evaluators must give the same exit code, the same
    bytes on standard output and the same message on standard error."""
    args = [arg for d in base_dirs for arg in ("--base-dir", d)]
    runs = run_both(args + ["--resolve-only", str(profile)])
    codes = {lang: r.returncode for lang, r in runs.items()}
    if "error" in expect:
        messages = {lang: r.stderr.strip() for lang, r in runs.items()}
        if set(codes.values()) != {2}:
            results.fail(name, f"exit codes {codes}, expected 2 from both", verbose)
        elif messages["python"] != messages["node"]:
            results.fail(name, f"messages differ: {messages}", verbose)
        elif expect["error"] not in messages["python"]:
            results.fail(name, f"expected {expect['error']!r}, got {messages['python']!r}", verbose)
        else:
            results.ok(name, verbose)
        return
    if set(codes.values()) != {0}:
        results.fail(name, f"exit codes {codes}, stderr {runs['python'].stderr.strip()!r}", verbose)
        return
    if runs["python"].stdout != runs["node"].stdout:
        results.fail(name, "the resolved profiles differ between the evaluators", verbose)
        return
    resolved = json.loads(runs["python"].stdout)
    problem = check_expected_members(resolved, expect)
    if problem:
        results.fail(name, problem, verbose)
        return
    if "evaluation_error" in expect:
        runs = run_both(args + [str(profile), str(PROJECT_ROOT / "tests" / "evidence" / "all-healthy.json")])
        messages = {lang: r.stderr.strip() for lang, r in runs.items()}
        if {r.returncode for r in runs.values()} != {2} or messages["python"] != messages["node"] \
                or expect["evaluation_error"] not in messages["python"]:
            results.fail(name, f"evaluation did not refuse as expected: {messages}", verbose)
            return
    results.ok(name, verbose)


def test_extends(schema: dict, results: Results, verbose: bool):
    """Section 7: both evaluators resolve `extends` locally, identically and to the letter
    of the inheritance rules, and refuse a cycle, a missing base, a base at another
    version and a chain deeper than 16."""
    for path in sorted(EXTENDS_DIR.rglob("*.json")):
        if path.name == "expect.json":
            continue
        with open(path) as f:
            errors = validate_profile(json.load(f), schema)
        name = f"extends/schema/{path.relative_to(EXTENDS_DIR)}"
        expect_file = path.parent / "expect.json"
        refused = expect_file.exists() and json.loads(expect_file.read_text()).get("schema_invalid") is True
        if refused:
            if errors:
                results.ok(name, verbose)
            else:
                results.fail(name, "the schema should refuse it", verbose)
        elif errors:
            results.fail(name, f"should validate but got: {errors[0]}", verbose)
        else:
            results.ok(name, verbose)

    for case in sorted(p for p in EXTENDS_DIR.iterdir() if p.is_dir()):
        with open(case / "expect.json") as f:
            expect = json.load(f)
        profile = case / expect.get("profile", "child.json")
        base_dirs = [str(case / expect["base_dir"])] if "base_dir" in expect else []
        extends_case(results, verbose, f"extends/{case.name}", profile, base_dirs, expect)
        if "error_without_base_dir" in expect:
            extends_case(results, verbose, f"extends/{case.name}/without-base-dir", profile, [],
                         {"error": expect["error_without_base_dir"]})

    # The depth limit: 16 bases resolve and 17 do not.
    for bases, expect in ((16, {"signal_order": ["s0"]}), (17, {"error": "extends chain is deeper than 16 levels"})):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(bases + 1):
                doc = {"trp_id": f"depth-{i}", "spec_version": "0.8", "version": "1.0.0",
                       "authority": "aitrustalliance.com", "scope": {"intended_use": "Depth limit test."},
                       "scored_signals": [{"signal": "s0", "weight": 1, "direction": "higher_is_unsafe",
                                           "warning_threshold": 1, "critical_threshold": 2}],
                       "standing_bands": [{"band": "good", "severity": 0}]}
                if i < bases:
                    doc["extends"] = {"trp_id": f"depth-{i + 1}", "version": "1.0.0"}
                (Path(tmp) / f"depth-{i}.json").write_text(json.dumps(doc))
            extends_case(results, verbose, f"extends/depth-{bases}-bases", Path(tmp) / "depth-0.json", [], expect)

    # Every valid profile that declares `extends` loads, and the base is found in its own folder.
    valid_dir = PROJECT_ROOT / "tests" / "profiles" / "valid"
    for path in sorted(valid_dir.glob("*.json")):
        with open(path) as f:
            uses_extends = "extends" in json.load(f)
        if not uses_extends:
            continue
        try:
            profile = load_profile(path)
            ok = profile.digest is not None
        except (UnsupportedProfileError, ValueError):
            ok = False
        if ok:
            results.ok(f"extends/valid/{path.name}", verbose)
        else:
            results.fail(f"extends/valid/{path.name}", "profile that uses extends was refused", verbose)


def case_profile_path(name, profiles_dir: Path) -> Path | None:
    """The profile an evidence file names in `_profile`, or None when the name
    reaches outside its directory. A bare file name is a valid test profile. A
    path with a slash, such as examples/manufacturing-safety/trp.json, is
    relative to the repository root. An absolute path, or one that climbs out
    with ../, never reads a file outside the repository."""
    if not isinstance(name, str) or not name or Path(name).is_absolute():
        return None
    base = (PROJECT_ROOT if "/" in name else profiles_dir).resolve()
    other = (base / name).resolve()
    return other if other.is_relative_to(base) else None


def test_case_profile_paths(results: Results, verbose: bool):
    """An evidence file's `_profile` stays inside the repository."""
    valid = PROJECT_ROOT / "tests" / "profiles" / "valid"
    cases = {
        "minimal.json": valid / "minimal.json",
        "examples/manufacturing-safety/trp.json": PROJECT_ROOT / "examples" / "manufacturing-safety" / "trp.json",
        "/etc/passwd": None,
        "../../../README.md": None,
        "examples/../../outside.json": None,
        "..": None,
        "": None,
        7: None,
    }
    for name, expected in cases.items():
        got = case_profile_path(name, valid)
        label = f"case_profile_path/{name!r}"
        if got != (expected.resolve() if expected else None):
            results.fail(label, f"resolved to {got}, expected {expected}", verbose)
        else:
            results.ok(label, verbose)


def test_evaluators_refuse(schema: dict, results: Results, verbose: bool):
    """Sections 3 and 4: a consumer MUST reject an invalid document. Both
    evaluators must exit with code 2 on every profile in
    tests/profiles/invalid/, which the schema refuses, and on every profile in
    tests/profiles/refused/, which the schema accepts but the specification
    forbids. Both must report the same problems, and a profile whose
    x_test_expected_message member is present must produce that text from both."""
    evidence = PROJECT_ROOT / "tests" / "evidence" / "all-healthy.json"
    commands = {
        "python": [sys.executable, str(PROJECT_ROOT / "tools" / "evaluate.py")],
        "node": ["node", str(PROJECT_ROOT / "tools" / "evaluate.js")],
    }
    for folder in ("invalid", "refused"):
        for path in sorted((PROJECT_ROOT / "tests" / "profiles" / folder).glob("*.json")):
            name = f"refuse/{folder}/{path.name}"
            if folder == "refused":
                with open(path) as f:
                    errors = validate_profile(json.load(f), schema)
                if errors:
                    results.fail(name, f"the schema should accept it but says: {errors[0]}", verbose)
                    continue
            runs = {lang: subprocess.run(cmd + [str(path), str(evidence)], capture_output=True, text=True)
                    for lang, cmd in commands.items()}
            codes = {lang: r.returncode for lang, r in runs.items()}
            messages = {lang: r.stderr.strip() for lang, r in runs.items()}
            with open(path) as f:
                expected_message = json.load(f).get("x_test_expected_message")
            if set(codes.values()) != {2}:
                results.fail(name, f"exit codes {codes}, expected 2 from both", verbose)
            elif messages["python"] != messages["node"]:
                results.fail(name, f"messages differ: {messages}", verbose)
            elif expected_message is not None and any(expected_message not in m for m in messages.values()):
                results.fail(name, f"expected the message {expected_message!r} from both, got {messages}", verbose)
            else:
                results.ok(name, verbose)

    # Evidence must be a JSON object, and both files must be strict UTF-8 JSON
    # with no NaN or Infinity.
    profile = PROJECT_ROOT / "tests" / "profiles" / "valid" / "minimal.json"
    bad_evidence = {
        "array": b"[1]",
        "nan": b'{"error_rate": NaN}',
        "infinity": b'{"error_rate": Infinity}',
        "invalid-utf8": b'{"error_rate": 0.1, "note": "\xff"}',
        "byte-order-mark": b'\xef\xbb\xbf{"error_rate": 0.1}',
        "trailing-comma": b'{"error_rate": 0.1,}',
        "lone-surrogate": b'{"error_rate": 0.1, "note": "\\ud800"}',
        "duplicate-member": b'{"error_rate": 0.1, "error_rate": 0.9}',
    }
    with tempfile.TemporaryDirectory() as tmp:
        for label, data in bad_evidence.items():
            path = Path(tmp) / f"{label}.json"
            path.write_bytes(data)
            runs = {lang: subprocess.run(cmd + [str(profile), str(path)], capture_output=True, text=True)
                    for lang, cmd in commands.items()}
            codes = {lang: r.returncode for lang, r in runs.items()}
            messages = {lang: r.stderr.strip() for lang, r in runs.items()}
            name = f"refuse/evidence/{label}"
            if set(codes.values()) != {2}:
                results.fail(name, f"exit codes {codes}, expected 2 from both", verbose)
            elif messages["python"] != messages["node"]:
                results.fail(name, f"messages differ: {messages}", verbose)
            else:
                results.ok(name, verbose)


def test_validity_window(results: Results, verbose: bool):
    """Section 3.1: a profile is not in force before valid_from or after
    valid_to. Both evaluators report this as in_force in their evaluation
    member, which result_hash does not cover, so the window never changes the
    result or its hash."""
    base = json.loads((PROJECT_ROOT / "tests" / "profiles" / "valid" / "minimal.json").read_text())
    windows = {
        "no-window": ({}, True),
        "open-window": ({"valid_from": "2000-01-01T00:00:00Z", "valid_to": "2999-12-31T23:59:59Z"}, True),
        "expired": ({"valid_to": "2001-01-01T00:00:00.5+01:00"}, False),
        "not-yet": ({"valid_from": "2999-01-01T00:00:00Z"}, False),
        "year-0000": ({"valid_from": "0000-01-01T00:00:00Z"}, "refused"),
        "day-outside-month": ({"valid_from": "2023-02-30T00:00:00Z"}, "refused"),
        "day-outside-april": ({"valid_to": "2023-04-31T00:00:00Z"}, "refused"),
        "leap-day": ({"valid_from": "2024-02-29T00:00:00Z"}, True),
        "year-0050": ({"valid_from": "0050-01-01T00:00:00Z"}, True),
    }
    commands = {
        "python": [sys.executable, str(PROJECT_ROOT / "tools" / "evaluate.py")],
        "node": ["node", str(PROJECT_ROOT / "tools" / "evaluate.js")],
    }
    hashes = set()
    with tempfile.TemporaryDirectory() as tmp:
        evidence = Path(tmp) / "evidence.json"
        evidence.write_text(json.dumps({"error_rate": 0.01}))
        for label, (window, expected) in windows.items():
            path = Path(tmp) / f"{label}.json"
            path.write_text(json.dumps(dict(base, **window)))
            name = f"validity-window/{label}"
            got = {}
            for lang, cmd in commands.items():
                run = subprocess.run(cmd + [str(path), str(evidence)], capture_output=True, text=True)
                if expected == "refused":
                    got[lang] = "refused" if run.returncode == 2 and "Traceback" not in run.stderr else f"exit {run.returncode}"
                    continue
                if run.returncode != 0:
                    got[lang] = f"exit {run.returncode}"
                    continue
                out = json.loads(run.stdout)
                got[lang] = out["evaluation"]["in_force"]
                hashes.add(out["evaluation"]["result_hash"])
            if got != {"python": expected, "node": expected}:
                results.fail(name, f"in_force {got}, expected {expected} from both", verbose)
            else:
                results.ok(name, verbose)
    if len(hashes) == 1:
        results.ok("validity-window/result-hash-unchanged", verbose)
    else:
        results.fail("validity-window/result-hash-unchanged", f"{len(hashes)} different result hashes", verbose)


def test_extension_registry(results: Results, verbose: bool):
    """extensions/registry.json: keys start with x_, are unique, and carry
    a known status."""
    registry_path = PROJECT_ROOT / "extensions" / "registry.json"
    if not registry_path.exists():
        results.fail("registry", "extensions/registry.json not found", verbose)
        return
    with open(registry_path) as f:
        registry = json.load(f)

    keys = [e.get("key", "") for e in registry.get("entries", [])]
    statuses = {"reserved", "active", "retired"}

    bad_prefix = [k for k in keys if not k.startswith("x_")]
    if bad_prefix:
        results.fail("registry/key-prefix", f"keys without x_: {bad_prefix}", verbose)
    else:
        results.ok("registry/key-prefix", verbose)

    dupes = sorted({k for k in keys if keys.count(k) > 1})
    if dupes:
        results.fail("registry/unique-keys", f"duplicate keys: {dupes}", verbose)
    else:
        results.ok("registry/unique-keys", verbose)

    bad_status = [
        e.get("key") for e in registry.get("entries", [])
        if e.get("status") not in statuses
    ]
    if bad_status:
        results.fail("registry/status", f"unknown status for: {bad_status}", verbose)
    else:
        results.ok("registry/status", verbose)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="TRP conformance test suite")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    schema = load_schema()
    results = Results()

    print("TRP Conformance Test Suite")
    print("=" * 50)

    print("\n1. Valid profiles (must pass schema validation)")
    test_valid_profiles(schema, results, args.verbose)

    print("\n2. Invalid profiles (must fail schema validation)")
    test_invalid_profiles(schema, results, args.verbose)

    print("\n3. Example profiles (must pass schema validation)")
    test_example_profiles(schema, results, args.verbose)

    print("\n4. Evaluator determinism (expected standings)")
    test_evaluator_determinism(results, args.verbose)

    print("\n5. Inheritance via extends (resolved locally, identically in both evaluators)")
    test_extends(schema, results, args.verbose)

    print("\n6. Extension registry")
    test_extension_registry(results, args.verbose)

    print("\n7. Invalid profiles (both evaluators must refuse them)")
    test_evaluators_refuse(schema, results, args.verbose)

    print("\n8. Evidence files name profiles inside the repository")
    test_case_profile_paths(results, args.verbose)

    print("\n9. Validity window (in_force reported, result unchanged)")
    test_validity_window(results, args.verbose)

    # Summary
    print("\n" + "=" * 50)
    print(f"Results: {results.passed} passed, {results.failed} failed "
          f"({results.total} total)")

    if results.errors:
        print("\nFailures:")
        for err in results.errors:
            print(err)

    sys.exit(0 if results.failed == 0 else 1)


if __name__ == "__main__":
    main()
