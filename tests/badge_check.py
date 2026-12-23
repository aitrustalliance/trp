#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks tools/trp_badge.py.

Every band and response must map to the shields.io endpoint badge schema, the static Scalable Vector
Graphics (SVG) badge must be well formed Extensible Markup Language (XML), and a tampered or failed
receipt verification must never produce the word verified. The receipt cases run the real verifier
when the cryptography package is installed.

Usage: python tests/badge_check.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import trp_badge  # noqa: E402

PROFILE_PATH = ROOT / "examples" / "manufacturing-safety" / "trp.json"
EVIDENCE = ROOT / "vtr" / "vectors" / "evidence"
JWKS = ROOT / "vtr" / "vectors" / "keys" / "jwks.json"
RECEIPT_VECTOR = ROOT / "vtr" / "vectors" / "valid" / "es256-healthy.json"

# Fields and types from https://shields.io/badges/endpoint-badge
REQUIRED = {"schemaVersion": (int,), "label": (str,), "message": (str,)}
OPTIONAL = {
    "color": (str,),
    "labelColor": (str,),
    "isError": (bool,),
    "namedLogo": (str,),
    "logoSvg": (str,),
    "logoColor": (str,),
    "logoSize": (str,),
    "style": (str,),
}
STYLES = {"flat", "flat-square", "plastic", "for-the-badge", "social"}

problems: list[str] = []


def check(condition: bool, message: str) -> None:
    if not condition:
        problems.append(message)


def validate_endpoint(badge: dict, name: str) -> None:
    for field, types in REQUIRED.items():
        check(field in badge and isinstance(badge[field], types) and not isinstance(badge[field], bool),
              f"{name}: {field} is missing or has the wrong type")
    for field, value in badge.items():
        types = {**REQUIRED, **OPTIONAL}.get(field)
        check(types is not None, f"{name}: {field} is not a field of the endpoint schema")
        if types is not None:
            check(isinstance(value, types), f"{name}: {field} has the wrong type")
    check(badge.get("schemaVersion") == 1, f"{name}: schemaVersion must be 1")
    check(bool(badge.get("message")), f"{name}: message must not be empty")
    check(badge.get("color") in trp_badge.COLORS, f"{name}: color {badge.get('color')!r} is not a known named color")
    if "style" in badge:
        check(badge["style"] in STYLES, f"{name}: style is not a documented style")


def validate_svg(badge: dict, name: str) -> None:
    svg = trp_badge.render_svg(badge)
    try:
        root = ET.fromstring(svg)
    except ET.ParseError as exc:
        problems.append(f"{name}: the SVG is not well formed XML ({exc})")
        return
    check(root.tag == "{http://www.w3.org/2000/svg}svg", f"{name}: the root element is not svg")
    texts = ["".join(t.itertext()) for t in root.iter("{http://www.w3.org/2000/svg}text")]
    check(texts == [badge["label"], badge["message"]], f"{name}: the SVG text does not match the badge")


def result_for(band: str, response: str, in_force: bool = True) -> dict:
    return {"standing": band, "response": response, "evaluation": {"in_force": in_force}}


def main() -> int:
    profile = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
    bands = {b["band"]: b["severity"] for b in profile["standing_bands"]}
    minimum = profile["required_standing"]["minimum_acceptable_band"]
    responses = {rb["band"]: rb["response"] for rb in profile["required_standing"]["response_bands"]}

    # Every band of the example profile, with and without the profile.
    for band, severity in bands.items():
        result = result_for(band, responses[band])
        with_profile = trp_badge.build_badge(result, profile)
        validate_endpoint(with_profile, f"band {band} with profile")
        validate_svg(with_profile, f"band {band} with profile")
        expect = "meets" if severity <= bands[minimum] else "below"
        check(with_profile["message"].startswith(f"{expect} · {band}"),
              f"band {band}: message {with_profile['message']!r} should start with {expect} and the band")
        if expect == "below":
            check(with_profile["color"] == "red", f"band {band}: a standing below the requirement must be red")
        without_profile = trp_badge.build_badge(result)
        validate_endpoint(without_profile, f"band {band} without profile")
        validate_svg(without_profile, f"band {band} without profile")

    # Every response color, and the unknown response.
    for response, color in trp_badge.RESPONSE_COLORS.items():
        badge = trp_badge.build_badge(result_for("anyband", response))
        validate_endpoint(badge, f"response {response}")
        check(badge["color"] == color, f"response {response}: color should be {color}")
        word = "meets" if response == "full" else response
        check(badge["message"] == f"{word} · anyband", f"response {response}: message {badge['message']!r}")
    unknown = trp_badge.build_badge(result_for("anyband", "unknown"))
    validate_endpoint(unknown, "unknown response")
    check(unknown["color"] == "lightgrey" and unknown["message"].startswith("unknown"), "unknown response mapping")

    # A profile not in force.
    stale = trp_badge.build_badge(result_for("good", "full", in_force=False), profile)
    validate_endpoint(stale, "not in force")
    check(stale["message"].startswith("not in force") and stale["color"] == "lightgrey", "not in force mapping")

    # Receipt outcome mapping.
    healthy = result_for("good", "full")
    for outcome in ("success", "verified", "SUCCESS"):
        check(trp_badge.build_badge(healthy, profile, outcome)["message"] == "meets · good · verified",
              f"outcome {outcome} should read verified")
    for outcome in ("failure", "failed"):
        badge = trp_badge.build_badge(healthy, profile, outcome)
        check("verified" not in badge["message"], f"outcome {outcome} must never read verified")
        check(badge["message"].endswith("receipt failed") and badge["color"] == "red",
              f"outcome {outcome} should read receipt failed in red")
    for outcome in ("none", "skipped", "cancelled", ""):
        check("verified" not in trp_badge.build_badge(healthy, profile, outcome)["message"],
              f"outcome {outcome!r} must never read verified")
    try:
        trp_badge.build_badge(healthy, profile, "maybe")
        problems.append("an unknown receipt outcome must raise")
    except trp_badge.BadgeError:
        pass

    # Hostile band text stays valid JSON, valid XML and short.
    hostile = trp_badge.build_badge(result_for('<b>"&\n' + "x" * 80, "full"))
    validate_endpoint(hostile, "hostile band")
    validate_svg(hostile, "hostile band")
    check(len(hostile["message"]) < 60, "a long band name must be cut")

    # Malformed results are refused.
    for bad in ({}, {"standing": 3}, {"standing": ""}, []):
        try:
            trp_badge.build_badge(bad)
            problems.append(f"result {bad!r} must be refused")
        except trp_badge.BadgeError:
            pass

    check_receipts(profile)
    check_cli(profile)

    if problems:
        print(f"{len(problems)} problems")
        for p in problems:
            print(f"  {p}")
        return 1
    print("0 problems")
    return 0


def run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, cwd=ROOT)


def check_receipts(profile: dict) -> None:
    """Runs the real receipt verifier on a good, a tampered and a mismatched receipt."""
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("cryptography is not installed, so the receipt cases are skipped")
        return
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        jwt = json.loads(RECEIPT_VECTOR.read_text(encoding="utf-8"))["receipt"]
        header, payload, signature = jwt.split(".")
        flipped = signature[:-2] + ("AA" if signature[-2:] != "AA" else "BB")
        cases = {
            "good": (jwt, EVIDENCE / "healthy.json", True),
            "tampered signature": (f"{header}.{payload}.{flipped}", EVIDENCE / "healthy.json", False),
            "tampered payload": (f"{header}.{payload[:-2]}{'AA' if payload[-2:] != 'AA' else 'BB'}.{signature}",
                                 EVIDENCE / "healthy.json", False),
            "wrong evidence": (jwt, EVIDENCE / "estop.json", False),
        }
        for name, (token, evidence, should_pass) in cases.items():
            path = tmpdir / "r.jwt"
            path.write_text(token, encoding="utf-8")
            proc = run([sys.executable, str(ROOT / "vtr" / "tools" / "vtr_verify.py"), str(path), "--jwks", str(JWKS),
                        "--profile", str(PROFILE_PATH), "--evidence", str(evidence)])
            check((proc.returncode == 0) == should_pass, f"receipt case {name}: verifier returned {proc.returncode}")
            outcome = "success" if proc.returncode == 0 else "failure"
            badge = trp_badge.build_badge(result_for("good", "full"), profile, outcome)
            shows = "verified" in badge["message"].split(trp_badge.SEPARATOR)
            check(shows == should_pass, f"receipt case {name}: verified shown is {shows}")
            if not should_pass:
                check(badge["color"] == "red", f"receipt case {name}: a failed receipt must be red")


def check_cli(profile: dict) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        proc = run([sys.executable, str(ROOT / "tools" / "evaluate.py"), str(PROFILE_PATH), str(EVIDENCE / "healthy.json")])
        check(proc.returncode == 0, "evaluate.py failed on the healthy evidence")
        result_path = tmpdir / "result.json"
        result_path.write_text(proc.stdout, encoding="utf-8")
        out = tmpdir / "out"
        proc = run([sys.executable, str(ROOT / "tools" / "trp_badge.py"), str(result_path), "--profile", str(PROFILE_PATH),
                    "--receipt-outcome", "success", "--out-dir", str(out)])
        check(proc.returncode == 0, f"trp_badge.py failed {proc.stderr}")
        badge = json.loads((out / "trp-badge.json").read_text(encoding="utf-8"))
        validate_endpoint(badge, "cli output")
        check(badge["message"] == "meets · good · verified", f"cli message {badge['message']!r}")
        ET.parse(out / "trp-badge.svg")
        # Failing evidence goes the other way.
        proc = run([sys.executable, str(ROOT / "tools" / "evaluate.py"), str(PROFILE_PATH), str(EVIDENCE / "estop.json")])
        bad = proc.stdout
        (tmpdir / "bad.json").write_text(bad, encoding="utf-8")
        proc = run([sys.executable, str(ROOT / "tools" / "trp_badge.py"), str(tmpdir / "bad.json"), "--profile", str(PROFILE_PATH),
                    "--out-dir", str(tmpdir / "bad-out")])
        check(proc.returncode == 0, f"trp_badge.py failed on the estop evidence {proc.stderr}")
        badge = json.loads((tmpdir / "bad-out" / "trp-badge.json").read_text(encoding="utf-8"))
        check(badge["message"].startswith("below") and badge["color"] == "red", f"estop badge {badge}")
        # A missing file exits with 2 and writes nothing.
        proc = run([sys.executable, str(ROOT / "tools" / "trp_badge.py"), str(tmpdir / "none.json"), "--out-dir", str(tmpdir / "x")])
        check(proc.returncode == 2 and not (tmpdir / "x").exists(), "a missing result must exit 2 and write nothing")


if __name__ == "__main__":
    sys.exit(main())
