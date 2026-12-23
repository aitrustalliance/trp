#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the trp demo command from a source checkout and from an installed wheel.

The checks run the sovereignty demo, confirm the exit code and that each expected outcome appears in the text and in
the machine output, flip one byte in a copy of a committed receipt and confirm the command then exits nonzero, run the
printed trp verify commands by hand, and confirm that no private key exists anywhere in the repository outside
vtr/vectors/keys, which holds documented test keys. The wheel checks build the wheel into a temporary folder, install
it with the receipts extra in a fresh virtual environment and run the installed command. They print a skip message when
the build package is missing or the extra cannot be installed.

    pip install build cryptography && python tests/demo_check.py

Requirements: Python 3.10+ and the cryptography package.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "tools" / "trp_cli.py"
DATA = ROOT / "tools" / "demo" / "sovereignty"
KEY_DOCS = ROOT / "vtr" / "vectors" / "keys"
PEM_HEADER = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=\s]{40,}-----END [A-Z ]*PRIVATE KEY-----")  # a whole key block, so a header named in a rule or fixture is not a key
EXPECTED_TEXT = [
    "Owner profile model-deployment-owner",
    "Cloud Model Service    standing meets, response full, 8 of 8 requirements met, receipt verified",
    "Private Cloud          standing meets, response full, 8 of 8 requirements met, receipt verified",
    "Edge Device            standing meets, response full, 8 of 8 requirements met, receipt verified",
    "Region Move            hard stop, response suspended",
    "Model Family Swap      hard stop, response suspended",
    "Unlisted Issuer        receipt refused, the issuer is not an accepted source for this profile",
    "Unlisted Signing Key   receipt refused, the signing key is not an accepted key for this issuer",
    "Tampered Receipt       receipt refused, bad signature",
    "every expected pass passed and every expected failure failed",
]

failures: list[str] = []
passed = 0


def check(condition: bool, message: str) -> None:
    global passed
    if condition:
        passed += 1
    else:
        failures.append(message)
        print(f"FAIL  {message}")


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 180):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, timeout=timeout, stdin=subprocess.DEVNULL)


def check_demo(label: str, command: list[str], tmp: Path, cwd: Path | None = None) -> None:
    """Runs the demo through one command prefix, a source checkout or an installed script."""
    res = run([*command, "demo"], cwd=cwd)
    check(res.returncode == 0, f"{label}: demo exits 0 ({res.returncode})\n{res.stdout[-600:]}{res.stderr[-600:]}")
    for text in EXPECTED_TEXT:
        check(text in res.stdout, f"{label}: output has {text!r}")
    check(len(res.stdout.strip().splitlines()) < 40, f"{label}: output is under 40 lines")

    listing = run([*command, "demo", "--list"], cwd=cwd)
    check(listing.returncode == 0 and listing.stdout.startswith("sovereignty"), f"{label}: demo --list")

    machine = run([*command, "demo", "--json"], cwd=cwd)
    report = json.loads(machine.stdout) if machine.stdout.strip().startswith("{") else {}
    cases = {c["id"]: c for c in report.get("cases", [])}
    check(machine.returncode == 0 and report.get("ok") is True and len(cases) == 8, f"{label}: demo --json\n{machine.stderr[-400:]}")
    for cid in ("cloud-model-service", "private-cloud", "edge-device"):
        check(cases.get(cid, {}).get("receipt_verified") is True and cases[cid]["response"] == "full", f"{label}: {cid} verified")
    for cid in ("region-move", "family-swap"):
        c = cases.get(cid, {})
        check(c.get("response") == "suspended" and c.get("hard_rules_triggered"), f"{label}: {cid} is a hard stop")
    for cid in ("unlisted-issuer", "unlisted-key", "tampered"):
        check(cases.get(cid, {}).get("receipt_verified") is False, f"{label}: {cid} is refused")

    out = tmp / f"{label}-out"
    written = run([*command, "demo", "--out", str(out)], cwd=cwd)
    names = ["profile.json", "jwks.json", "evidence/cloud-model-service.json", "receipts/cloud-model-service.jws"]
    check(written.returncode == 0 and all((out / n).is_file() for n in names), f"{label}: demo --out writes the files")
    check(not list(out.rglob("*.pem")), f"{label}: demo --out writes no key file")

    # The printed commands run by hand.
    verify = [*command, "verify"]
    args = ["--jwks", str(out / "jwks.json"), "--profile", str(out / "profile.json")]
    ok = run([*verify, str(out / "receipts/cloud-model-service.jws"), *args, "--evidence", str(out / "evidence/cloud-model-service.json")], cwd=cwd)
    check(ok.returncode == 0 and ok.stdout.strip() == "valid", f"{label}: trp verify accepts a platform receipt ({ok.stdout.strip()})")
    bad = run([*verify, str(out / "receipts/tampered.jws"), *args, "--evidence", str(out / "evidence/tampered.json")], cwd=cwd)
    check(bad.returncode == 1 and "bad signature" in bad.stdout, f"{label}: trp verify refuses the tampered receipt ({bad.stdout.strip()})")

    # One flipped byte in a committed receipt makes the demo fail.
    copy = tmp / f"{label}-flip"
    shutil.copytree(out, copy)
    path = copy / "receipts" / "private-cloud.jws"
    head, body, sig = path.read_text(encoding="utf-8").strip().split(".")
    middle = len(body) // 2
    body = body[:middle] + ("B" if body[middle] != "B" else "C") + body[middle + 1:]
    path.write_text(".".join([head, body, sig]) + "\n", encoding="utf-8")
    flipped = run([*command, "demo", "--data", str(copy)], cwd=cwd)
    check(flipped.returncode != 0, f"{label}: a flipped byte in a receipt makes the demo exit nonzero ({flipped.returncode})")
    check("UNEXPECTED outcome in Private Cloud" in flipped.stdout, f"{label}: the output names the failed case\n{flipped.stdout[-400:]}")


def check_no_private_keys() -> None:
    listed = run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT)
    files = [ROOT / name for name in listed.stdout.split("\0") if name] if listed.returncode == 0 else [
        p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]
    found = []
    for path in files:
        if KEY_DOCS in path.parents or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if PEM_HEADER.search(text):
            found.append(str(path.relative_to(ROOT)))
    check(not found, f"no private key outside vtr/vectors/keys {found}")
    check(not list(DATA.rglob("*.pem")), "no key file in the demo data")
    # Only public members may appear in the demo key set.
    for key in json.loads((DATA / "jwks.json").read_text(encoding="utf-8"))["keys"]:
        check("d" not in key, f"the key set has no private member for {key.get('kid')}")


def check_wheel(tmp: Path) -> None:
    probe = run([sys.executable, "-c", "import build"])
    if probe.returncode != 0:
        print("SKIP: the build package is not installed (pip install build), the wheel checks are skipped")
        return
    dist = tmp / "dist"
    built = run([sys.executable, "-m", "build", "--wheel", "--outdir", str(dist), str(ROOT)], timeout=600)
    check(built.returncode == 0, "the wheel builds\n" + built.stderr[-800:])
    wheels = sorted(dist.glob("*.whl"))
    if built.returncode != 0 or not wheels:
        return
    venv = tmp / "venv"
    check(run([sys.executable, "-m", "venv", str(venv)]).returncode == 0, "fresh virtual environment")
    bin_dir = venv / ("Scripts" if sys.platform == "win32" else "bin")
    work = tmp / "installed-cwd"
    work.mkdir()
    bare = run([str(bin_dir / "pip"), "install", "--quiet", str(wheels[0])], timeout=600)
    check(bare.returncode == 0, "the wheel installs\n" + bare.stderr[-800:])
    if bare.returncode != 0:
        return
    hint = run([str(bin_dir / "trp"), "demo"], cwd=work)
    check(hint.returncode == 2 and "cryptography" in hint.stderr and "Traceback" not in hint.stderr,
          f"without the receipts extra the demo names the missing package ({hint.returncode})\n{hint.stderr[-400:]}")
    extra = run([str(bin_dir / "pip"), "install", "--quiet", f"{wheels[0]}[receipts]"], timeout=600)
    if extra.returncode != 0:
        print("SKIP: the receipts extra could not be installed, the installed demo checks are skipped")
        return
    check_demo("installed", [str(bin_dir / "trp")], tmp, cwd=work)
    site = run([str(bin_dir / "python"), "-c", "import trust_requirements_profile.tools as t; print(list(t.__path__)[0])"], cwd=work)
    packaged = Path(site.stdout.strip()) / "demo" / "sovereignty"
    check((packaged / "cases.json").is_file() and (packaged / "receipts" / "tampered.jws").is_file(), "the wheel carries the demo data")
    check(not list(packaged.rglob("*.pem")), "the wheel carries no key file")


def main() -> int:
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("SKIP: the cryptography package is not installed, the demo checks are skipped")
        return 0
    with tempfile.TemporaryDirectory(prefix="trp-demo-check-") as name:
        tmp = Path(name)
        check_demo("source", [sys.executable, str(CLI)], tmp)
        check_no_private_keys()
        check_wheel(tmp)
    print(f"{passed} checks passed, {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
