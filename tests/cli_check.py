#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the trp command (tools/trp_cli.py) from a source checkout and from an installed wheel.

The checks cover init, evaluate, verify, verify-set and the relying party options that both verifiers share. The wheel
checks build the wheel into a temporary folder, install it in a fresh virtual environment and run the installed
commands. They print a skip message when the build package is missing.

    pip install build && python tests/cli_check.py

Requirements: Python 3.10+ and Node.js 18+ for the evaluator comparison.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "tools" / "trp_cli.py"
VOLATILE = {"evaluated_at", "evaluator"}

sys.path.insert(0, str(ROOT / "tools"))
import trp_cli  # noqa: E402

DEFAULT_PACK = "nist-ai-rmf"

failures: list[str] = []
passed = 0


def check(condition: bool, message: str) -> None:
    global passed
    if condition:
        passed += 1
    else:
        failures.append(message)
        print(f"FAIL  {message}")


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 180, stdin: int | None = subprocess.DEVNULL):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, timeout=timeout, stdin=stdin)


def trp(*args: str, cwd: Path | None = None):
    return run([sys.executable, str(CLI), *args], cwd=cwd)


def strip(value):
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in VOLATILE}
    if isinstance(value, list):
        return [strip(x) for x in value]
    return value


def check_packs(tmp: Path) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    import evaluate
    import pack_library
    listing = trp("init", "--list")
    check(listing.returncode == 0 and DEFAULT_PACK in listing.stdout and "NIST AI RMF Core Functions" in
          listing.stdout and "draft" in listing.stdout, "init --list prints names, titles and status")
    index = json.loads((ROOT / "packs" / "index.json").read_text(encoding="utf-8"))
    for entry in index:
        check(set(entry) >= {"name", "title", "description", "file", "status", "digest"}, f"index entry {entry.get('name')}")
        check((ROOT / "packs" / entry["file"]).is_file(), f"pack file {entry['file']} exists")
    nist = json.loads((ROOT / "packs" / f"{DEFAULT_PACK}.trp.json").read_text(encoding="utf-8"))
    pin = pack_library.pack_digest_pin(nist)
    check(next(e for e in index if e["name"] == DEFAULT_PACK)["digest"] == pin, "the index digest is the pack digest")
    digest = trp("pack", "digest", str(ROOT / "packs" / f"{DEFAULT_PACK}.trp.json"), "--pin")
    check(digest.returncode == 0 and digest.stdout.strip() == pin, "pack digest --pin prints the sha256: form")
    check(trp("template", "digest", "x").returncode == 2, "trp template no longer exists")

    # Copy mode.
    target = tmp / "starter.trp.json"
    made = trp("init", "--template", DEFAULT_PACK, "--out", str(target))
    copied = json.loads(target.read_text(encoding="utf-8")) if target.is_file() else {}
    check(made.returncode == 0 and "x_pack" not in copied and
          copied == {**{k: v for k, v in nist.items() if k != "x_pack"}, "trp_id": f"my-{nist['trp_id']}"},
          "copy mode writes the pack without x_pack under its own trp_id my-PACK")
    check("urn:trp:pack" not in target.read_text(encoding="utf-8") and "x_pack" not in target.read_text(encoding="utf-8"),
          "the copy records nothing that links back to the pack")
    check(evaluate.check_profile(copied) == [], "the copy is a valid profile")
    check(trp("init", "--template", DEFAULT_PACK, "--out", str(target)).returncode == 2, "copy mode refuses to overwrite")
    check(trp("init", "--template", DEFAULT_PACK, "--out", str(target), "--force").returncode == 0, "copy mode --force")
    renamed = trp("init", "--template", DEFAULT_PACK, "--id", "mine", "--name", "Mine", "--out", str(tmp / "mine.trp.json"))
    mine = json.loads((tmp / "mine.trp.json").read_text(encoding="utf-8")) if renamed.returncode == 0 else {}
    check(mine.get("trp_id") == "mine" and mine.get("name") == "Mine", "copy mode --id and --name set the identity")
    unknown = trp("init", "--template", "no-such-pack", "--out", str(tmp / "n.json"))
    check(unknown.returncode == 2 and "no pack named no-such-pack" in unknown.stderr and DEFAULT_PACK in unknown.stderr,
          "an unknown pack name is refused and the known names are listed")
    check(trp("init", "--pack", "no-such-pack", "--id", "x", "--out", str(tmp / "n.json")).returncode == 2, "pack mode refuses an unknown pack")
    both = trp("init", "--pack", DEFAULT_PACK, "--template", DEFAULT_PACK, "--id", "x")
    check(both.returncode == 2 and "not allowed with" in both.stderr, "--pack and --template exclude each other")
    bare_dir = tmp / "bare-init"
    bare_dir.mkdir()
    bare = run([sys.executable, str(ROOT / "tools" / "trp_cli.py"), "init"], cwd=bare_dir)
    check(bare.returncode == 0 and (bare_dir / f"my-{nist['trp_id']}.trp.json").is_file(),
          "bare init copies the default pack under its own trp_id\n" + bare.stderr[-300:])
    noid = trp("init", "--pack", DEFAULT_PACK, "--out", str(tmp / "n.json"))
    noid_profile = json.loads((tmp / "n.json").read_text(encoding="utf-8")) if noid.returncode == 0 else {}
    check(noid_profile.get("trp_id") == "my-company", "--pack without --id defaults the trp_id to my-company")
    check(trp("init", "--pack", DEFAULT_PACK, "--id", "../x", "--out", str(tmp / "n.json")).returncode == 2, "--id refuses a path")

    # Pack mode with two packs.
    work = tmp / "company"
    work.mkdir()
    made = trp("init", "--pack", "nist-ai-rmf", "--pack", "urn:trp:pack:aitrustalliance:iso-42001", "--id", "acme", "--name", "Acme",
               cwd=work)
    company = json.loads((work / "acme.trp.json").read_text(encoding="utf-8")) if (work / "acme.trp.json").is_file() else {}
    iso = json.loads((ROOT / "packs" / "iso-42001.trp.json").read_text(encoding="utf-8"))
    want = [{"trp_id": "nist-ai-rmf", "version": nist["version"], "digest": pin},
            {"trp_id": "iso-42001", "version": iso["version"], "digest": pack_library.pack_digest_pin(iso)}]
    check(made.returncode == 0 and company.get("extends") == want and company.get("name") == "Acme"
          and company.get("trp_id") == "acme" and "x_pack" not in company, "init --pack writes extends with trp_id, version and digest")
    check("NIST AI Risk Management Framework 1.0" in made.stdout and "Clause" in made.stdout
          and "Requirements with no clause: none" in made.stdout, "init --pack prints the coverage table")
    check(made.stdout.strip().endswith("Next, run: trp compose acme.trp.json --coverage"), "init --pack prints the next command")
    compose = trp("compose", "acme.trp.json", "--coverage", cwd=work)
    check(compose.returncode == 0 and compose.stdout.strip() in made.stdout, "the printed table equals trp compose --coverage")
    composed = trp("compose", "acme.trp.json", cwd=work)
    check(composed.returncode == 0 and len(json.loads(composed.stdout)["hard_rules"]) > 0, "the company profile composes")
    evidence = json.loads((ROOT / "packs" / f"{DEFAULT_PACK}.evidence.example.json").read_text(encoding="utf-8"))
    iso_evidence = json.loads((ROOT / "packs" / "iso-42001.evidence.example.json").read_text(encoding="utf-8"))
    merged = {k: v for k, v in {**iso_evidence, **evidence}.items() if not k.startswith("_")}
    (work / "evidence.json").write_text(json.dumps(merged), encoding="utf-8")
    evaluated = trp("evaluate", "acme.trp.json", "evidence.json", cwd=work)
    check(evaluated.returncode == 0 and json.loads(evaluated.stdout)["standing"] == "meets",
          "the company profile evaluates with the evidence of both packs\n" + evaluated.stderr[-300:])
    again = trp("init", "--pack", "nist-ai-rmf", "--id", "acme", cwd=work)
    check(again.returncode == 2 and "exists" in again.stderr, "init --pack refuses to overwrite a file")
    check(trp("init", "--pack", "nist-ai-rmf", "--id", "acme", "--force", cwd=work).returncode == 0, "init --pack --force overwrites")
    one = json.loads((work / "acme.trp.json").read_text(encoding="utf-8"))
    check(one["extends"] == [want[0]], "--pack with one pack writes an array of one reference")
    custom = trp("init", "--pack", "nist-ai-rmf", "--id", "acme2", "--out", str(work / "custom.json"))
    check(custom.returncode == 0 and (work / "custom.json").is_file() and not (work / "acme2.trp.json").exists(), "--out names the file")
    twice = trp("init", "--pack", "nist-ai-rmf", "--pack", "nist-ai-rmf", "--id", "acme3", "--out", str(work / "t.json"))
    check(twice.returncode == 2 and "named twice" in twice.stderr and not (work / "t.json").exists(), "a pack named twice is refused")

    # A tampered built-in pack is not reachable, and a changed base fails the pin in both evaluators.
    base_dir = work / "changed"
    base_dir.mkdir()
    changed = dict(nist, name=nist["name"] + " changed")
    (base_dir / "nist.json").write_text(json.dumps(changed), encoding="utf-8")
    for tool in (["python", str(ROOT / "tools" / "evaluate.py")], ["node", str(ROOT / "tools" / "evaluate.js")]):
        pinned = run([sys.executable if tool[0] == "python" else "node", *tool[1:], "--base-dir", str(base_dir), "--resolve-only",
                      str(work / "acme.trp.json")])
        check(pinned.returncode == 2 and "extends base digest mismatch: nist-ai-rmf@0.1.0 expected " + pin in pinned.stderr
              and "and found sha256:" in pinned.stderr, f"{tool[0]} refuses a base that differs from the pinned digest")

    # Extra catalogs and pack paths.
    fixtures = ROOT / "tests" / "fixtures" / "packs"
    extra = fixtures / "vendor" / "index.json"
    vendor_pack = fixtures / "vendor" / "example-commercial.trp.json"
    listing = trp("init", "--catalog", str(extra), "--list")
    check(listing.returncode == 0 and "example-commercial" in listing.stdout and DEFAULT_PACK in listing.stdout,
          "an extra --catalog adds its packs to --list")
    check("example-commercial" not in trp("init", "--list").stdout, "the extra catalog is not read without --catalog")
    found = trp("init", "--catalog", str(extra), "--search", "commercial")
    check(found.returncode == 0 and "example-commercial" in found.stdout and DEFAULT_PACK not in found.stdout, "--search reads every catalog")
    shown = trp("init", "--catalog", str(extra), "--show", "urn:trp:pack:example:example-commercial")
    check(shown.returncode == 0 and "LicenseRef-Example-Commercial" in shown.stdout and "https://packs.example.com/" in shown.stdout
          and "digest sha256:" in shown.stdout, "--show prints the license, the source and the digest")
    ec = work / "ec"
    ec.mkdir()
    made = trp("init", "--catalog", str(extra), "--pack", "nist-ai-rmf", "--pack", "example-commercial", "--id", "ec", cwd=ec)
    ec_profile = json.loads((ec / "ec.trp.json").read_text(encoding="utf-8")) if (ec / "ec.trp.json").is_file() else {}
    vendor = json.loads(vendor_pack.read_text(encoding="utf-8"))
    check(made.returncode == 0 and ec_profile.get("extends", [{}, {}])[1] == {
        "trp_id": "example-commercial", "version": "1.0.0", "digest": pack_library.pack_digest_pin(vendor)},
        "a pack from an extra catalog is extended with its digest\n" + made.stderr[-300:])
    check("--base-dir" in made.stdout.splitlines()[-1] and str(fixtures / "vendor") in made.stdout, "the next command names the extra base folder")
    check(trp("compose", "ec.trp.json", "--coverage", cwd=ec).returncode == 2, "the extra base is not found without its folder")
    check(trp("compose", "ec.trp.json", "--coverage", "--base-dir", str(fixtures / "vendor"), cwd=ec).returncode == 0,
          "the printed base folder resolves the extra base")

    # A catalog entry with a source and no local file prints the source.
    lone = tmp / "lone"
    lone.mkdir()
    (lone / "index.json").write_bytes(extra.read_bytes())
    nofile = trp("init", "--catalog", str(lone / "index.json"), "--template", "example-commercial", "--out", str(tmp / "nf.json"))
    check(nofile.returncode == 2 and "https://packs.example.com/example-commercial.trp.json" in nofile.stderr
          and "--pack-path" in nofile.stderr and not (tmp / "nf.json").exists(), "a listed pack with no local file prints its source")
    store = tmp / "store"
    store.mkdir()
    (store / "example-commercial.trp.json").write_bytes(vendor_pack.read_bytes())
    ok = trp("init", "--catalog", str(lone / "index.json"), "--pack-path", str(store), "--template", "example-commercial",
             "--out", str(tmp / "ok.json"))
    check(ok.returncode == 0 and (tmp / "ok.json").is_file(), "a pack found in a --pack-path folder is used")
    ok_profile = json.loads((tmp / "ok.json").read_text(encoding="utf-8")) if ok.returncode == 0 else {}
    check(ok_profile.get("license") == "LicenseRef-Example-Commercial" and "x_pack" not in ok_profile, "the copy keeps the license member")

    # A tampered file in a pack-path folder is refused.
    tampered = json.loads(vendor_pack.read_text(encoding="utf-8"))
    tampered["scored_signals"][0]["critical_threshold"] = 0.9
    (store / "example-commercial.trp.json").write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    for mode in (["--template", "example-commercial"], ["--pack", "example-commercial", "--id", "z"]):
        refused = trp("init", "--catalog", str(lone / "index.json"), "--pack-path", str(store), *mode, "--out", str(tmp / "tamper.json"))
        check(refused.returncode == 2 and "digest" in refused.stderr and "refuses" in refused.stderr
              and not (tmp / "tamper.json").exists(), f"a tampered pack in a --pack-path folder is refused with {mode[0]}")

    # Two catalogs that list one pack and version with different digests are refused.
    conflict = trp("init", "--catalog", str(extra), "--catalog", str(fixtures / "conflict" / "index.json"), "--list")
    check(conflict.returncode == 2 and "urn:trp:pack:example:example-commercial" in conflict.stderr
          and "disagree" in conflict.stderr, "conflicting catalogs are refused")
    same = trp("init", "--catalog", str(extra), "--catalog", str(extra), "--list")
    check(same.returncode == 0, "the same catalog listed twice is not a conflict")
    bad = tmp / "bad-index.json"
    bad.write_text(json.dumps([{"name": "x"}]), encoding="utf-8")
    check(trp("init", "--catalog", str(bad), "--list").returncode == 2, "a malformed catalog is refused")
    check(trp("init", "--catalog", str(tmp / "absent.json"), "--list").returncode == 2, "a missing catalog is refused")


def check_verify_and_evaluate(tmp: Path) -> None:
    ev = trp("evaluate", str(ROOT / "examples/manufacturing-safety/trp.json"), str(ROOT / "vtr/vectors/evidence/healthy.json"))
    check(ev.returncode == 0 and json.loads(ev.stdout)["standing"] == "good", "evaluate wraps the reference evaluator")
    ext = ROOT / "tests/extends"
    evidence = ROOT / "tests/evidence/all-healthy.json"
    ev = trp("evaluate", "--base-dir", str(ext / "base-dir/lib"), str(ext / "base-dir/app/child.json"), str(evidence))
    check(ev.returncode == 0 and json.loads(ev.stdout)["evaluation"]["profile_digest"],
          "evaluate accepts a leading --base-dir and resolves the base")
    cycle = trp("evaluate", "--resolve-only", str(ext / "cycle/a.json"))
    check(cycle.returncode == 2 and "extends cycle: cycle-a@1.0.0 -> cycle-b@1.0.0 -> cycle-a@1.0.0" in cycle.stderr,
          "evaluate refuses a cycle with exit code 2")
    resolved = trp("evaluate", "--resolve-only", str(ext / "replace/child.json"))
    py = run([sys.executable, str(ROOT / "tools/evaluate.py"), "--resolve-only", str(ext / "replace/child.json")])
    check(resolved.returncode == 0 and resolved.stdout == py.stdout, "evaluate --resolve-only matches the evaluator")
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("SKIP: the cryptography package is not installed, the verify check is skipped")
        return
    receipt = json.loads((ROOT / "vtr/vectors/valid/es256-healthy.json").read_text(encoding="utf-8"))["receipt"]
    path = tmp / "healthy.jwt"
    path.write_text(receipt, encoding="utf-8")
    ok = trp("verify", str(path), "--jwks", str(ROOT / "vtr/vectors/keys/jwks.json"), "--profile",
             str(ROOT / "examples/manufacturing-safety/trp.json"), "--evidence",
             str(ROOT / "vtr/vectors/evidence/healthy.json"))
    check(ok.returncode == 0 and ok.stdout.strip() == "valid", f"verify accepts a valid receipt ({ok.stdout.strip()})")
    bad = trp("verify", str(path), "--jwks", str(ROOT / "vtr/vectors/keys/jwks.json"), "--profile",
              str(ROOT / "examples/manufacturing-safety/trp.json"), "--evidence",
              str(ROOT / "vtr/vectors/evidence/estop.json"))
    check(bad.returncode == 1, "verify refuses a receipt that does not match the evidence")


VECTOR_FOLDERS = ("relying-party", "log", "post-quantum", "mode-attestation")
PASS_THROUGH_OPTIONS = ("now", "max_age", "key_status", "tsa_certs", "expect_nonce", "require_nonce", "require_timestamp", "require_inclusion",
                        "transparency_keys", "require_pq", "require_attested_mode", "attesters", "mode_attestations")


def vector_for(option: str) -> list[tuple[str, Path]]:
    """One valid and one invalid vector that set the option, for each option the command passes through."""
    found: list[tuple[str, Path]] = []
    for kind in ("invalid", "valid"):
        for folder in VECTOR_FOLDERS:
            hits = [f for f in sorted((ROOT / "vtr/vectors" / folder / kind).glob("*.json"))
                    if json.loads(f.read_text(encoding="utf-8")).get("options", {}).get(option)]
            if hits:
                found.append((kind, hits[0]))
                break
    return found


def as_file(tmp: Path, name: str, value: Any) -> str:
    path = tmp / name
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return str(path)


def vector_arguments(t: dict, tmp: Path, as_set: bool) -> tuple[list[str], list[str]]:
    """The receipt file and the relying party flags that carry the options of one vector, spelled as the verifiers spell them."""
    o = t["options"]
    receipt = t["receipt"] if "receipt" in t else t["input"]
    flags: list[str] = ["--allow-eddsa"] if t.get("allow_eddsa") else []
    for key, flag in (("now", "--now"), ("max_age", "--max-age"), ("clock_skew", "--clock-skew"), ("expect_nonce", "--expect-nonce")):
        if key in o and not (as_set and key == "expect_nonce"):
            flags += [flag, str(o[key])]
    for key, flag in (("require_nonce", "--require-nonce"), ("require_timestamp", "--require-timestamp"), ("require_inclusion", "--require-inclusion"),
                      ("require_pq", "--require-pq"), ("require_attested_mode", "--require-attested-mode")):
        if o.get(key) and not (as_set and key == "require_nonce"):
            flags.append(flag)
    if "key_status" in o:
        status = {json.loads(base64.urlsafe_b64decode(receipt.split(".")[1] + "==")).get("iss"): o["key_status"]} if as_set else o["key_status"]
        flags += ["--key-status", as_file(tmp, "status", status)]
    for cert in o.get("tsa_certs", []):
        flags += ["--tsa-cert", str(ROOT / cert)]
    for key, flag in (("transparency_keys", "--transparency-keys"), ("attesters", "--attesters"), ("mode_attestations", "--mode-attestations")):
        if key in o:
            flags += [flag, as_file(tmp, key, o[key])]
    return [as_file(tmp, "receipt", receipt)], flags


def check_pass_through(tmp: Path) -> None:
    """Every relying party option of the verifiers reaches them through trp verify and trp verify-set with the same name."""
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("SKIP: the cryptography package is not installed, the relying party option checks are skipped")
        return
    verifier = str(ROOT / "vtr/tools/vtr_verify.py")
    for option in PASS_THROUGH_OPTIONS:
        cases = vector_for(option)
        check(len(cases) >= 1, f"a committed vector sets {option}")
        for kind, path in cases:
            t = json.loads(path.read_text(encoding="utf-8"))
            work = Path(tempfile.mkdtemp(dir=tmp))
            files, flags = vector_arguments(t, work, False)
            jwks = t["jwks"] if isinstance(t["jwks"], dict) else json.loads((ROOT / t["jwks"]).read_text(encoding="utf-8"))
            base = [files[0], "--jwks", as_file(work, "jwks.json", jwks), "--profile", str(ROOT / t["profile"]), "--evidence", str(ROOT / t["evidence"])]
            mine = trp("verify", *base, *flags)
            theirs = run([sys.executable, verifier, *base, *flags])
            label = f"trp verify passes {option} through on {kind}/{path.stem}"
            check(mine.returncode == theirs.returncode and mine.stdout == theirs.stdout, f"{label} ({mine.stdout.strip()!r} against {theirs.stdout.strip()!r})")
            if option != "require_pq" or theirs.returncode != 3:
                check(mine.stdout.strip() == t["expect"], f"{label} and prints the expected reason ({mine.stdout.strip()!r}, {mine.stderr.strip()!r})")
            if isinstance(t.get("receipt", t.get("input")), str) and t.get("receipt", t.get("input")).count(".") == 2:
                files, flags = vector_arguments(t, work, True)
                claims = json.loads(base64.urlsafe_b64decode(t.get("receipt", t.get("input")).split(".")[1] + "=="))
                iss, sub = claims["iss"], claims["sub"]
                keys = as_file(work, "keys.json", {iss: jwks})
                mine = trp("verify-set", str(ROOT / t["profile"]), files[0], "--keys", keys, "--subject", sub, *flags, "--json")
                theirs = run([sys.executable, verifier, "set", "--profile", str(ROOT / t["profile"]), "--keys", keys, "--subject", sub, *flags, files[0]])
                got, want = (json.loads(mine.stdout)["result"] if mine.stdout.startswith("{") else mine.stderr), json.loads(theirs.stdout)["result"] if theirs.stdout else theirs.stderr
                check(mine.returncode == theirs.returncode and got == want, f"trp verify-set passes {option} through on {kind}/{path.stem} ({got!r} against {want!r})")
                if kind == "invalid" and option in ("key_status", "require_pq", "require_inclusion", "require_attested_mode", "require_timestamp"):
                    check(want != "meets", f"{option} changes the verify-set result on {kind}/{path.stem}")
    # --clock-skew narrows or widens the tolerance for a receipt issued in the future.
    t = json.loads((ROOT / "vtr/vectors/relying-party/invalid/receipt-from-the-future.json").read_text(encoding="utf-8"))
    work = Path(tempfile.mkdtemp(dir=tmp))
    files, flags = vector_arguments(t, work, False)
    base = [files[0], "--jwks", as_file(work, "jwks.json", t["jwks"]), "--profile", str(ROOT / t["profile"]), "--evidence", str(ROOT / t["evidence"])]
    plain = trp("verify", *base, *flags)
    wide = trp("verify", *base, *flags, "--clock-skew", "3600")
    py = run([sys.executable, verifier, *base, *flags, "--clock-skew", "3600"])
    check(plain.returncode == 1 and wide.returncode == py.returncode and wide.stdout == py.stdout and wide.stdout.strip() != plain.stdout.strip(),
          f"trp verify passes --clock-skew through ({plain.stdout.strip()!r}, {wide.stdout.strip()!r})")
    claims = json.loads(base64.urlsafe_b64decode(t["receipt"].split(".")[1] + "=="))
    keys = as_file(work, "keys.json", {claims["iss"]: t["jwks"]})
    set_args = [str(ROOT / t["profile"]), files[0], "--keys", keys, "--subject", claims["sub"], *flags, "--json"]
    plain = trp("verify-set", *set_args)
    narrow = trp("verify-set", *set_args, "--clock-skew", "10")
    check(json.loads(plain.stdout)["result"] == "meets" and json.loads(narrow.stdout)["result"] != "meets",
          "trp verify-set passes --clock-skew through")
    # --nonce-store records a receipt on success, refuses the second presentation and needs --max-age.
    ok = json.loads((ROOT / "vtr/vectors/relying-party/valid/fresh-receipt.json").read_text(encoding="utf-8"))
    work = Path(tempfile.mkdtemp(dir=tmp))
    files, flags = vector_arguments(ok, work, False)
    base = [files[0], "--jwks", as_file(work, "jwks.json", ok["jwks"]), "--profile", str(ROOT / ok["profile"]), "--evidence", str(ROOT / ok["evidence"])]
    store = str(work / "nonces")
    age = ["--max-age", str(ok["options"].get("max_age", 100000000)), "--now", str(ok["options"]["now"])]
    first = trp("verify", *base, *age, "--nonce-store", store)
    second = trp("verify", *base, *age, "--nonce-store", store)
    check(first.returncode == 0 and first.stdout.strip() == "valid" and second.returncode == 1
          and second.stdout.strip() == "the receipt was already presented to this relying party",
          f"trp verify passes --nonce-store through ({first.stdout.strip()!r}, {second.stdout.strip()!r})")
    check(trp("verify", *base, "--nonce-store", store).returncode == 2, "trp verify --nonce-store without --max-age exits 2")
    claims = json.loads(base64.urlsafe_b64decode(ok["receipt"].split(".")[1] + "=="))
    keys = as_file(work, "keys.json", {claims["iss"]: ok["jwks"]})
    set_args = [str(ROOT / ok["profile"]), files[0], "--keys", keys, "--subject", claims["sub"], *age, "--nonce-store", str(work / "set-nonces"), "--json"]
    first, second = trp("verify-set", *set_args), trp("verify-set", *set_args)
    check(first.returncode == 0 and second.returncode == 1 and json.loads(second.stdout)["receipts"][0]["reason"] == "the receipt was already presented to this relying party",
          "trp verify-set passes --nonce-store through")
    check(trp("verify-set", str(ROOT / ok["profile"]), files[0], "--keys", keys, "--subject", claims["sub"], "--nonce-store", store).returncode == 2,
          "trp verify-set --nonce-store without --max-age exits 2")
    # The delegation inputs of verify-set reach the verifier, and a bad file is refused with exit code 2.
    missing = trp("verify-set", str(ROOT / ok["profile"]), files[0], "--keys", keys, "--grants", str(work / "absent.json"), "--admissions", str(work / "absent.json"))
    check(missing.returncode == 2, "trp verify-set reads --grants and --admissions")
    help_text = trp("verify", "--help").stdout + trp("verify-set", "--help").stdout
    for flag in ("--require-pq", "--require-attested-mode", "--attesters", "--mode-attestations", "--nonce-store", "--key-status", "--require-inclusion",
                 "--transparency-keys", "--max-age", "--clock-skew", "--require-nonce", "--expect-nonce", "--tsa-cert", "--require-timestamp", "--now"):
        check(flag in help_text, f"the help of verify and verify-set lists {flag}")


def check_wheel_otel(tmp: Path, bin_dir: Path, wheel: Path, work: Path) -> None:
    """The OpenTelemetry adapter imports from the installed wheel with and without the otel extra."""
    py = str(bin_dir / "python")
    spans = ROOT / "adapters/otel/fixtures/ingest/travel-agent.otlp.json"
    source = run([sys.executable, str(ROOT / "adapters/otel/trp_otel_ingest.py"), "ingest", str(spans)])
    probe = ("import trust_requirements_profile.otel.trp_otel as e, trust_requirements_profile.otel.trp_otel_ingest as i; "
             "assert e.vtr.__name__ == 'trust_requirements_profile.vtr.vtr', e.vtr.__name__; "
             "assert i.trp_otel is e and i.DEFAULT_MAPPING.is_file(), i.DEFAULT_MAPPING; "
             "print(i.SDK_PRESENT, e.sdk_available())")
    bare = run([py, "-c", probe], cwd=work)
    check(bare.returncode == 0 and bare.stdout.strip() == "False False",
          "installed OpenTelemetry adapter imports with no opentelemetry package\n" + bare.stderr[-500:])
    ingest = run([py, "-m", "trust_requirements_profile.otel.trp_otel_ingest", "ingest", str(spans)], cwd=work)
    check(ingest.returncode == 0 and source.returncode == 0 and ingest.stdout == source.stdout,
          "installed and source ingest output agree\n" + ingest.stderr[-500:])
    sdk = run([py, "-c", "import trust_requirements_profile.otel.trp_otel as e; e.sdk_tracer_provider()"], cwd=work)
    check(sdk.returncode != 0 and "opentelemetry-sdk is not installed" in sdk.stderr,
          "installed export names the missing opentelemetry-sdk\n" + sdk.stderr[-300:])
    found = run([py, "-c", "import trust_requirements_profile.otel as o, pathlib; "
                 "print(sorted(p.name for p in pathlib.Path(next(iter(o.__path__))).iterdir() if p.name != '__pycache__'))"], cwd=work)
    check(found.returncode == 0 and "fixtures" not in found.stdout and "ingest_mapping.json" in found.stdout,
          "the wheel carries the ingest mapping and no fixtures\n" + found.stdout + found.stderr[-300:])
    extra = run([str(bin_dir / "pip"), "install", "--quiet", f"{wheel}[otel]"], timeout=600)
    if extra.returncode != 0:
        print("SKIP: the otel extra could not be installed, the installed OpenTelemetry checks with the extra are skipped")
        return
    withsdk = run([py, "-c", probe], cwd=work)
    check(withsdk.returncode == 0 and withsdk.stdout.strip() == "True True",
          "installed OpenTelemetry adapter imports with the otel extra\n" + withsdk.stderr[-500:])
    provider = run([py, "-c", "import trust_requirements_profile.otel.trp_otel as e; e.sdk_tracer_provider(); "
                    "import opentelemetry.proto.trace.v1.trace_pb2"], cwd=work)
    check(provider.returncode == 0, "the otel extra provides the SDK and the OTLP message classes\n" + provider.stderr[-300:])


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
    pip = run([str(bin_dir / "pip"), "install", "--quiet", str(wheels[0])], timeout=600)
    check(pip.returncode == 0, "the wheel installs\n" + pip.stderr[-800:])
    if pip.returncode != 0:
        return
    work = tmp / "installed-cwd"
    work.mkdir()
    listing = run([str(bin_dir / "trp"), "init", "--list"], cwd=work)
    check(listing.returncode == 0 and DEFAULT_PACK in listing.stdout, "installed trp init --list\n" + listing.stderr)
    init = run([str(bin_dir / "trp"), "init", "--template", DEFAULT_PACK], cwd=work)
    check(init.returncode == 0 and (work / f"my-{DEFAULT_PACK}.trp.json").is_file(), "installed trp init")
    company_dir = tmp / "installed-company"
    company_dir.mkdir()
    packed = run([str(bin_dir / "trp"), "init", "--pack", DEFAULT_PACK, "--pack", "iso-42001", "--id", "installed-co"], cwd=company_dir)
    installed_profile = json.loads((company_dir / "installed-co.trp.json").read_text(encoding="utf-8")) if packed.returncode == 0 else {}
    sys.path.insert(0, str(ROOT / "tools"))
    import pack_library
    check(packed.returncode == 0 and [r["digest"] for r in installed_profile.get("extends", [])] == [
        pack_library.pack_digest_pin(json.loads((ROOT / "packs" / f"{n}.trp.json").read_text(encoding="utf-8")))
        for n in (DEFAULT_PACK, "iso-42001")] and "Requirements with no clause: none" in packed.stdout,
        "installed trp init --pack pins the packaged packs by digest\n" + packed.stderr[-400:])
    template_evidence = json.loads((ROOT / "packs" / f"{DEFAULT_PACK}.evidence.example.json").read_text(encoding="utf-8"))
    template_evidence_path = tmp / "template-evidence.json"
    template_evidence_path.write_text(json.dumps({k: v for k, v in template_evidence.items() if not k.startswith("_")}), encoding="utf-8")
    ev = run([str(bin_dir / "trp"), "evaluate", f"my-{DEFAULT_PACK}.trp.json", str(template_evidence_path)], cwd=work)
    check(ev.returncode == 0 and json.loads(ev.stdout)["standing"] == "meets", "installed trp evaluate\n" + ev.stderr[-500:])
    child = ROOT / "tests/extends/minimal-inherit/child.json"
    example = json.loads((ROOT / "packs/eu-ai-act-high-risk.evidence.example.json").read_text(encoding="utf-8"))
    example_path = tmp / "eu-evidence.json"
    example_path.write_text(json.dumps({k: v for k, v in example.items() if not k.startswith("_")}), encoding="utf-8")
    child_copy = work / "child.json"  # outside the repository, so the base comes from the packaged packs
    child_copy.write_bytes(child.read_bytes())
    ev = run([str(bin_dir / "trp"), "evaluate", "child.json", str(example_path)], cwd=work)
    got = json.loads(ev.stdout) if ev.returncode == 0 else {}
    check(ev.returncode == 0 and got.get("standing") == "meets" and got.get("trp_id") == "eu-ai-act-high-risk-inherited",
          "installed trp evaluate resolves a minimal child against the packaged packs\n" + ev.stderr[-500:])
    src = run([sys.executable, str(ROOT / "tools/evaluate.py"), str(child_copy), str(example_path)])
    check(src.returncode == 0 and ev.returncode == 0
          and strip(json.loads(src.stdout)) == strip(got), "installed and source evaluations of the child agree")

    server = run([str(bin_dir / "trp-mcp-server"), "--help"], cwd=work, timeout=60)
    check("MCP Python SDK is missing" in (server.stdout + server.stderr) and "Traceback" not in server.stderr,
          "trp-mcp-server starts and names the missing SDK when mcp is absent\n" + server.stderr[-500:])
    check_wheel_otel(tmp, bin_dir, wheels[0], work)
    extras = run([str(bin_dir / "pip"), "install", "--quiet", "mcp==2.3.0", "cryptography"], timeout=600)
    if extras.returncode != 0:
        print("SKIP: mcp and cryptography could not be installed, the installed server and verify checks are skipped")
        return
    imported = run([str(bin_dir / "python"), "-c",
                    "import trust_requirements_profile.mcp_server.trp_mcp_server as m; assert callable(m.main); "
                    "assert m.trp.__name__ == 'trust_requirements_profile.tools.evaluate', m.trp.__name__"], cwd=work)
    check(imported.returncode == 0, "installed server module imports\n" + imported.stderr[-500:])
    server = run([str(bin_dir / "trp-mcp-server")], cwd=work, timeout=60)
    check("Traceback" not in server.stderr and server.returncode == 0,
          f"trp-mcp-server runs and exits on closed input ({server.returncode})\n" + server.stderr[-500:])
    receipt = json.loads((ROOT / "vtr/vectors/valid/es256-healthy.json").read_text(encoding="utf-8"))["receipt"]
    path = tmp / "healthy-installed.jwt"
    path.write_text(receipt, encoding="utf-8")
    ok = run([str(bin_dir / "trp"), "verify", str(path), "--jwks", str(ROOT / "vtr/vectors/keys/jwks.json")], cwd=work)
    check(ok.returncode == 0 and ok.stdout.strip() == "valid", f"installed trp verify ({ok.stdout.strip()} {ok.stderr[-300:]})")


def check_weights_digest(tmp: Path) -> None:
    """The vectors of tests/weights_digest, made with model-signing 1.1.1, and the refusals the command makes."""
    vectors = json.loads((ROOT / "tests" / "weights_digest" / "vectors.json").read_text(encoding="utf-8"))["vectors"]
    for v in vectors:
        work = tmp / f"wd-{v['name']}"
        work.mkdir()
        for name, content in v["files"].items():
            f = work / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(base64.b64decode(content))
        for name in v["empty_folders"]:
            (work / name).mkdir(parents=True, exist_ok=True)
        extra = [x for i in v["ignore"] for x in ("--ignore", i)]
        got = run([sys.executable, str(CLI), "weights-digest", *v["arguments"], *extra, "--json"], cwd=work)
        data = json.loads(got.stdout) if got.returncode == 0 else {}
        check(got.returncode == 0 and data.get("root_digest_sha256") == v["expected"]["root_digest_sha256"]
              and data.get("files") == v["expected"]["files"], f"weights-digest vector {v['name']}\n{got.stderr[-300:]}")
        plain = run([sys.executable, str(CLI), "weights-digest", *v["arguments"], *extra], cwd=work)
        check(plain.stdout.strip() == v["expected"]["root_digest_sha256"], f"weights-digest plain output {v['name']}")
    work = tmp / "wd-refusals"
    (work / "m").mkdir(parents=True)
    (work / "m" / "w.bin").write_bytes(b"w")
    (work / "m" / "link.bin").symlink_to(work / "m" / "w.bin")
    refused = run([sys.executable, str(CLI), "weights-digest", "m"], cwd=work)
    check(refused.returncode == 2 and "symbolic link" in refused.stderr, "weights-digest refuses a symbolic link")
    (work / "e").mkdir()
    (work / "e" / ".git").mkdir()
    (work / "e" / ".git" / "x").write_bytes(b"x")
    empty = run([sys.executable, str(CLI), "weights-digest", "e"], cwd=work)
    check(empty.returncode == 2 and "no file is left" in empty.stderr, "weights-digest refuses a folder with no file to hash")
    both = run([sys.executable, str(CLI), "weights-digest", "m/w.bin", "e/.git/x"], cwd=work)
    check(both.returncode == 2 and "--root" in both.stderr, "weights-digest asks for --root with several files")
    missing = run([sys.executable, str(CLI), "weights-digest", "absent"], cwd=work)
    check(missing.returncode == 2, "weights-digest refuses a path that does not exist")
def check_without_cryptography(tmp: Path) -> None:
    """Every command that needs the cryptography package prints one error line and exits with 2 when it is missing."""
    venv = tmp / "venv-bare"
    made = run([sys.executable, "-m", "venv", str(venv)])
    check(made.returncode == 0, "bare virtual environment\n" + made.stderr[-500:])
    if made.returncode != 0:
        return
    python = venv / ("Scripts" if sys.platform == "win32" else "bin") / ("python.exe" if sys.platform == "win32" else "python")
    probe = run([str(python), "-c", "import cryptography"])
    check(probe.returncode != 0, "the bare virtual environment has no cryptography package")
    receipt = tmp / "bare-receipt.jwt"
    receipt.write_text("x", encoding="utf-8")
    jwks = str(ROOT / "vtr/vectors/keys/jwks.json")
    profile = str(ROOT / "packs" / f"{DEFAULT_PACK}.trp.json")
    commands = {
        "verify": ["verify", str(receipt), "--jwks", jwks],
        "verify-set": ["verify-set", profile, str(receipt), "--keys", jwks],
        "import-evidence": ["import-evidence", profile, "--keys", jwks],
        "demo": ["demo"],
    }
    for name, argv in commands.items():
        got = run([str(python), str(CLI), *argv], timeout=60)
        lines = [line for line in got.stderr.splitlines() if line.strip()]
        check(got.returncode == 2, f"trp {name} without cryptography exits with 2 ({got.returncode})\n" + got.stderr[-500:])
        check("Traceback" not in got.stderr and got.stdout == "", f"trp {name} without cryptography prints no traceback and nothing on stdout")
        check(len(lines) == 1 and lines[0].startswith("error: ") and "cryptography" in lines[0],
              f"trp {name} without cryptography prints one error line\n" + got.stderr[-500:])
        check('pip install "trust-requirements-profile[receipts]"' in got.stderr and 'pip install -e ".[receipts]"' in got.stderr
              and "uvx" not in got.stderr, f"trp {name} without cryptography names the install commands\n" + got.stderr[-500:])


def main() -> int:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        check_packs(tmp)
        check_without_cryptography(tmp)
        check_verify_and_evaluate(tmp)
        check_pass_through(tmp)
        check_weights_digest(tmp)
        check_wheel(tmp)
    if failures:
        print(f"trp command: {len(failures)} checks failed, {passed} passed")
        return 1
    print(f"trp command: {passed} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
