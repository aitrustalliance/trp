#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the starter profiles in packs/.

Every pack must validate against schema/trp.schema.json, and its x_pack member must validate against
schema/x-pack.schema.json and agree with the profile (version, license, extends, crosswalk requirements, review
level). Both reference evaluators must give the same result on every pack with its example evidence, the standing
must be the best band, and the result must equal the expected outcome in packs/NAME.expected.json. Every
index entry must resolve to a file, and every pack must carry the draft status and at least one
source URL. packs/index.json and packs/catalog.html must equal what tools/pack_library.py builds from the
packs. A review signed in a temporary folder with a temporary key checks the review rules, and no review file ships
in packs/reviews/ until a real reviewer signs one.

    pip install jsonschema cryptography && python tests/packs_check.py
"""
import copy
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "packs"
sys.path.insert(0, str(ROOT / "tools"))

from evaluate import load_profile, load_resolved, evaluate, canonical_json, profile_digest  # noqa: E402
import pack_library as library  # noqa: E402

PENDING = "draft"
VOLATILE = {"evaluated_at", "evaluator"}
failures = []


def check(label, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + ("" if ok else f"  {detail}"))
    if not ok:
        failures.append(label)


def strip(value):
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in VOLATILE}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value


def licenses() -> None:
    """The license member takes any SPDX expression, including LicenseRef- identifiers, and refuses a malformed one."""
    good = ["Apache-2.0", "MIT", "GPL-2.0+", "Apache-2.0 WITH LLVM-exception", "MIT OR Apache-2.0",
            "(MIT AND BSD-3-Clause) OR Apache-2.0", "LicenseRef-Example-Commercial",
            "LicenseRef-Acme-1.0 OR Apache-2.0", "DocumentRef-spdx-tool-1.2:LicenseRef-MyLicense"]
    bad = ["", " ", "MIT AND", "AND MIT", "MIT OR OR Apache-2.0", "(MIT", "MIT)", "MIT and Apache-2.0", "MIT WITH",
           "Apache 2.0", "MIT; Apache-2.0", "LicenseRef-", "+MIT"]
    check("every valid SPDX expression passes", all(library.check_license_expression(t) for t in good),
          str([t for t in good if not library.check_license_expression(t)]))
    check("every malformed SPDX expression fails", not any(library.check_license_expression(t) for t in bad),
          str([t for t in bad if library.check_license_expression(t)]))
    check("a non-string license fails", not library.check_license_expression(None) and not library.check_license_expression(5))


def fixtures(validator, validator_x) -> None:
    """The fixture pack under tests/fixtures/packs, licensed LicenseRef-Example-Commercial."""
    folder = ROOT / "tests" / "fixtures" / "packs"
    stale = subprocess.run([sys.executable, str(folder / "make_fixtures.py"), "--check"], capture_output=True, text=True)
    check("tests/fixtures/packs/make_fixtures.py --check passes", stale.returncode == 0, stale.stdout.strip()[:200])
    path = folder / "vendor" / "example-commercial.trp.json"
    profile = json.loads(path.read_text(encoding="utf-8"))
    errors = [e.message for e in validator.iter_errors(profile)]
    check("the commercial fixture validates against the profile schema", not errors, "; ".join(errors[:3]))
    errors = [e.message for e in validator_x.iter_errors(profile["x_pack"])]
    check("the commercial fixture x_pack validates against schema/x-pack.schema.json", not errors, "; ".join(errors[:3]))
    check("the fixture license is LicenseRef-Example-Commercial in the profile and in x_pack",
          profile["license"] == profile["x_pack"]["license"] == "LicenseRef-Example-Commercial"
          and library.check_license_expression(profile["x_pack"]["license"]))
    check("the fixture publisher is example and its name is a valid segment",
          library.parse_pack_id(profile["x_pack"]["id"]) == ("example", "example-commercial"))
    index = json.loads((folder / "vendor" / "index.json").read_text(encoding="utf-8"))
    library.check_index_entries(index, "vendor/index.json")
    check("the fixture index carries the pack digest and a source", index[0]["digest"] == library.pack_digest_pin(profile)
          and index[0]["source"].startswith("https://") and index[0]["license"] == "LicenseRef-Example-Commercial")
    for bad_id in ("urn:trp:" + "template:x", "urn:trp:pack:x", "urn:trp:pack:Example:x", "urn:trp:pack:a--b:x",
                   "urn:trp:pack:a:x:y", "urn:trp:pack::x"):
        check(f"the pack identifier {bad_id} is refused", library.parse_pack_id(bad_id) is None)
    for field, value in (("digest", "sha256:ABC"), ("source", "http://example.com/x"), ("id", "urn:trp:pack:example:other")):
        try:
            library.check_index_entries([dict(index[0], **{field: value})], "x")
            check(f"a catalog entry with a bad {field} is refused", False)
        except ValueError:
            check(f"a catalog entry with a bad {field} is refused", True)
    try:
        library.check_index_entries([{k: v for k, v in index[0].items() if k != "digest"}], "x")
        check("a catalog entry with no digest is refused", False)
    except ValueError:
        check("a catalog entry with no digest is refused", True)


def refine_pack(validator) -> None:
    """A child in tests/extends/eu-ai-act-refine refines packs/eu-ai-act-high-risk.trp.json. It tightens
    one threshold and adds one rule. Both evaluators must resolve it to the pack with those two changes
    and evaluate the pack's example evidence on it."""
    child_path = ROOT / "tests" / "extends" / "eu-ai-act-refine" / "child.json"
    base = json.loads((PACKS / "eu-ai-act-high-risk.trp.json").read_text(encoding="utf-8"))
    child = json.loads(child_path.read_text(encoding="utf-8"))
    check("the refining child validates against the schema", not list(validator.iter_errors(child)))
    resolved = load_resolved(child_path)
    py_text = canonical_json(resolved)
    proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), "--resolve-only", str(child_path)],
                          capture_output=True, text=True)
    check("evaluate.js resolves the refining child to the same bytes", proc.stdout.strip() == py_text, proc.stderr.strip()[:200])
    base_signals = {s["signal"]: s for s in base["scored_signals"]}
    got_signals = {s["signal"]: s for s in resolved["scored_signals"]}
    check("every pack signal is kept", set(got_signals) == set(base_signals))
    changed = [n for n in base_signals if got_signals[n] != base_signals[n]]
    check("exactly one signal differs from the pack", changed == ["art9_2_days_since_risk_review"], str(changed))
    check("the tightened threshold is lower than the pack's",
          got_signals["art9_2_days_since_risk_review"]["warning_threshold"]
          < base_signals["art9_2_days_since_risk_review"]["warning_threshold"])
    base_rules = [r["rule"] for r in base["hard_rules"]]
    got_rules = [r["rule"] for r in resolved["hard_rules"]]
    check("the pack rules keep their order and the new rule follows them",
          got_rules == base_rules + ["art9_1_risk_owner_named"], str(got_rules[-2:]))
    check("the pack's x_pack status stays draft",
          resolved["x_pack"]["status"] == PENDING)
    check("the resolved profile has no extends member", "extends" not in resolved)
    evidence = json.loads((PACKS / "eu-ai-act-high-risk.evidence.example.json").read_text(encoding="utf-8"))
    evidence = {k: v for k, v in evidence.items() if not k.startswith("_")}
    evidence["art9_1_risk_owner_named"] = True
    loaded = load_profile(child_path)
    py = strip(evaluate(loaded, evidence))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "evidence.json"
        path.write_text(json.dumps(evidence), encoding="utf-8")
        proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), str(child_path), str(path)],
                              capture_output=True, text=True)
    check("the refined profile evaluates in both evaluators with the same result",
          proc.returncode == 0 and strip(json.loads(proc.stdout)) == py, proc.stderr.strip()[:200])
    check("the example evidence reaches the best band on the refined profile", py["standing"] == "meets", py["standing"])
    check("the result binds the digest of the resolved profile",
          py["evaluation"]["profile_digest"] == profile_digest(resolved) and loaded.digest == profile_digest(resolved))


def minimal_child() -> None:
    """A child with only its identity and the extends reference inherits the whole pack."""
    child_path = ROOT / "tests" / "extends" / "minimal-inherit" / "child.json"
    pack_path = PACKS / "eu-ai-act-high-risk.trp.json"
    evidence = json.loads((PACKS / "eu-ai-act-high-risk.evidence.example.json").read_text(encoding="utf-8"))
    evidence = {k: v for k, v in evidence.items() if not k.startswith("_")}
    child, base = strip(evaluate(load_profile(child_path), evidence)), strip(evaluate(load_profile(pack_path), evidence))
    check("a minimal child gives the pack's standing and response",
          (child["standing"], child["response"]) == (base["standing"], base["response"]))
    same = {k: v for k, v in child.items() if k not in ("trp_id", "evaluation")}
    check("a minimal child gives the pack's signals and rules, and only trp_id differs",
          same == {k: v for k, v in base.items() if k not in ("trp_id", "evaluation")}
          and child["trp_id"] != base["trp_id"])
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "evidence.json"
        path.write_text(json.dumps(evidence), encoding="utf-8")
        proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), str(child_path), str(path)],
                              capture_output=True, text=True)
    check("evaluate.js agrees on the minimal child",
          proc.returncode == 0 and strip(json.loads(proc.stdout)) == child, proc.stderr.strip()[:200])


def check_metadata(name, profile, entry, validator_x) -> None:
    """The x_pack member against its schema and against the profile that carries it."""
    meta = profile.get("x_pack", {})
    errors = [e.message for e in validator_x.iter_errors(meta)]
    check(f"{name} x_pack validates against schema/x-pack.schema.json", not errors, "; ".join(errors[:3]))
    if errors:
        return
    check(f"{name} id ends with its name", meta["id"] == f"urn:trp:pack:aitrustalliance:{name}")
    parts = meta["id"].split(":")
    segment = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
    check(f"{name} id is urn:trp:pack:PUBLISHER:NAME with a publisher and a name of lowercase words joined by hyphens",
          len(parts) == 5 and parts[:3] == ["urn", "trp", "pack"] and all(segment.match(p) for p in parts[3:]), meta["id"])
    check(f"{name} x_pack version equals the profile version", meta["version"] == profile["version"])
    check(f"{name} license is an SPDX expression and equals the profile license", meta["license"] == profile["license"]
          and library.check_license_expression(meta["license"]), meta["license"])
    check(f"{name} is published by aitrustalliance under the repository license",
          meta["id"].split(":")[3] == "aitrustalliance" and meta["license"] == "Apache-2.0"
          and "Apache License" in (ROOT / "LICENSE").read_text(encoding="utf-8")[:200])
    known = {r for r, _ in library.requirements(profile)}
    check(f"{name} has no rule and signal that share an identifier",
          len(known) == len(profile["hard_rules"]) + len(profile["scored_signals"]))
    seen = set()
    bad = []
    for c in meta["crosswalk"]:
        key = (c["framework"], c["version"])
        if key in seen:
            bad.append(f"duplicate framework {key}")
        seen.add(key)
        mapped = [m["requirement"] for m in c["mappings"]]
        bad += [f"unknown requirement {r}" for r in mapped if r not in known]
        bad += [f"requirement {r} mapped twice" for r in set(mapped) if mapped.count(r) > 1]
    check(f"{name} crosswalk names only its own requirements, once per framework", not bad, "; ".join(bad[:3]))
    if "extends" in meta or "extends" in profile:
        check(f"{name} x_pack extends matches the extends member of the profile",
              meta.get("extends", {}).get("version") == profile.get("extends", {}).get("version")
              and meta.get("extends", {}).get("id", "").endswith(":" + str(profile.get("extends", {}).get("trp_id"))))
    check(f"{name} has a stable digest that leaves out review and status",
          library.pack_digest(profile) == library.pack_digest(
              {**profile, "x_pack": {**meta, "review": {"level": "expert_reviewed"}, "status": "expert reviewed"}}))
    check(f"{name} digest changes when a rule changes",
          library.pack_digest(profile) != library.pack_digest(
              {**profile, "hard_rules": profile["hard_rules"][1:]}))


def check_expected(name, path, profile, loaded, tmp) -> None:
    """Both reference evaluators against packs/NAME.expected.json."""
    expected_path = PACKS / f"{name}.expected.json"
    check(f"{name} has an expected outcome file", expected_path.is_file())
    if not expected_path.is_file():
        return
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    check(f"{name} expected outcome names its evidence file", expected.get("evidence") == f"{name}.evidence.example.json")
    evidence = json.loads((PACKS / expected["evidence"]).read_text(encoding="utf-8"))
    check(f"{name} expected outcome lists every rule and signal",
          set(expected["hard_rules"]) == {r["rule"] for r in profile["hard_rules"]}
          and set(expected["signals"]) == {s["signal"] for s in profile["scored_signals"]})
    py = library.outcome_of(evaluate(loaded, evidence), profile, expected["evidence"])
    check(f"{name} python evaluator gives the expected outcome", py == expected)
    copy_path = Path(tmp) / "expected-evidence.json"
    copy_path.write_text(json.dumps(evidence), encoding="utf-8")
    proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), str(path), str(copy_path)], capture_output=True, text=True)
    js = library.outcome_of(json.loads(proc.stdout), profile, expected["evidence"]) if proc.returncode == 0 else None
    check(f"{name} node evaluator gives the expected outcome", js == expected, proc.stderr.strip()[:200])


def check_generated() -> None:
    """index.json and catalog.html equal what tools/pack_library.py builds, and the catalog loads nothing."""
    records = library.collect(PACKS)
    check("index.json equals the index built from the packs", (PACKS / "index.json").read_text(encoding="utf-8")
          == library.render_index(records))
    catalog = (PACKS / "catalog.html").read_text(encoding="utf-8")
    check("catalog.html equals the catalog built from the packs", catalog == library.render_catalog(records))
    check("catalog.html makes no external request",
          not re.search(r"(?i)(<script[^>]*\ssrc=|<link\b|<img\b|<iframe\b|@import|url\(|fetch\(|XMLHttpRequest|WebSocket|sendBeacon)", catalog))
    check("catalog.html has square corners and no side bar",
          not re.search(r"border-radius:\s*[1-9]|border-(left|right)\s*:\s*[0-9]+px\s+solid\s+(?!var\(--line\))", catalog)
          and "box-shadow" not in catalog)
    check("catalog.html lists every pack", all(r["entry"]["title"] in catalog for r in records))
    check("no review file ships and every pack is a draft",
          not list((PACKS / "reviews").glob("*/*.jws")) and all(r["entry"]["level"] == "draft" for r in records))
    for r in records:
        declared = r["profile"]["x_pack"]
        check(f"{r['entry']['name']} declares the level and status its reviews support",
              declared["review"]["level"] == r["entry"]["level"] and declared["status"] == r["entry"]["status"])
    proc = subprocess.run([sys.executable, str(ROOT / "tools" / "pack_library.py"), "--check"], capture_output=True, text=True)
    check("tools/pack_library.py --check passes", proc.returncode == 0, proc.stderr.strip()[:200])


def check_reviews(validator_review) -> None:
    """Signs reviews in a temporary folder with a temporary key and checks every rule of docs/PACK_LIBRARY.md."""
    try:
        vtr = library.load_vtr()
    except library.ReviewError as exc:
        check("the cryptography package is installed", False, str(exc))
        return
    name = "nist-ai-rmf"
    profile = json.loads((PACKS / f"{name}.trp.json").read_text(encoding="utf-8"))
    sources = [s["url"] for s in profile["x_pack"]["sources"]]
    everything = [{"requirement": r, "sources": sources} for r, _ in library.requirements(profile)]
    key = vtr.Key.generate("ES256")
    other = vtr.Key.generate("ES256")
    reviewers = {"https://reviewer.example": {"keys": [key.jwk()]}}

    def review(level, checked, **extra):
        return {"iss": "https://reviewer.example", "level": level, "reviewer": {"name": "Test Reviewer", "qualification": "Test fixture only"},
                "reviewed_on": "2026-12-14", "scope": {"checked": checked}, **extra}

    def verify(jws, prof=profile, keys=reviewers):
        try:
            return library.verify_review(jws, prof, keys, vtr), None
        except library.ReviewError as err:
            return None, str(err)

    full = library.sign_review(profile, review("expert_reviewed", everything), key, vtr, now=1_800_000_000)
    claims, reason = verify(full)
    check("a signed expert review that covers every requirement verifies", claims is not None, str(reason))
    check("the review claims validate against schema/pack-review.schema.json",
          claims is not None and not list(validator_review.iter_errors(claims)))
    check("the review header carries the typ trp-pack-review+jwt",
          json.loads(vtr.unb64u(full.split(".")[0]))["typ"] == library.REVIEW_TYP)
    check("an expert review supports the expert reviewed level",
          library.level_of([{"ok": True, "claims": claims}]) == "expert_reviewed")
    check("no valid review supports draft only", library.level_of([]) == "draft"
          and library.level_of([{"ok": False, "claims": None}]) == "draft")
    community = library.sign_review(profile, review("community_reviewed", everything[:2]), key, vtr, now=1_800_000_000)
    c2, reason = verify(community)
    check("a community review of two requirements verifies", c2 is not None, str(reason))
    check("the highest level of a community and an expert review is expert reviewed",
          library.level_of([{"ok": True, "claims": c2}, {"ok": True, "claims": claims}]) == "expert_reviewed")
    check("the level of a community review is community reviewed", library.level_of([{"ok": True, "claims": c2}]) == "community_reviewed")
    try:
        library.sign_review(profile, review("expert_reviewed", everything[:3]), key, vtr)
        check("an expert review that leaves out a requirement is refused at signing", False)
    except library.ReviewError:
        check("an expert review that leaves out a requirement is refused at signing", True)
    partial = vtr._jws(dict(claims, level="expert_reviewed", scope={"checked": everything[:3]}), key, library.REVIEW_TYP)
    check("a signed expert review that leaves out a requirement does not count", verify(partial)[0] is None)
    unknown = vtr._jws(dict(claims, scope={"checked": [{"requirement": "no_such_rule", "sources": []}]}), key, library.REVIEW_TYP)
    check("a review that names an unknown requirement does not count", verify(unknown)[0] is None)
    foreign = vtr._jws(dict(claims, scope={"checked": [{"requirement": everything[0]["requirement"], "sources": ["https://example.com/other"]}]}),
                       key, library.REVIEW_TYP)
    check("a review that names a source the pack does not list does not count", verify(foreign)[0] is None)
    check("a review signed by a key that is not the reviewer's does not count",
          verify(vtr._jws(claims, other, library.REVIEW_TYP))[0] is None)
    check("a review from an unlisted reviewer does not count", verify(full, keys={})[0] is None)
    check("a review with another typ does not count", verify(vtr._jws(claims, key, "vtr-mode-attestation+jwt"))[0] is None)
    head, body, sig = full.split(".")
    tampered_body = vtr.b64u(vtr.canonical(dict(claims, level="community_reviewed")).encode())
    check("a review with an edited payload does not count", verify(".".join([head, tampered_body, sig]))[0] is None)
    check("a review of another version does not count", verify(
        vtr._jws(dict(claims, pack_version="9.9.9"), key, library.REVIEW_TYP))[0] is None)
    edited = copy.deepcopy(profile)
    edited["hard_rules"][0]["x_evidence"] = edited["hard_rules"][0]["x_evidence"] + " Edited."
    check("editing the pack invalidates a review of the old digest", verify(full, edited)[1] is not None
          and "digest differs" in str(verify(full, edited)[1]))
    moved = copy.deepcopy(profile)
    moved["x_pack"]["review"] = {"level": "expert_reviewed"}
    moved["x_pack"]["status"] = "expert reviewed"
    check("changing only the review level and status keeps a review valid", verify(full, moved)[0] is not None)

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp) / "packs"
        (tdir / "reviews" / name).mkdir(parents=True)
        shutil.copy(PACKS / f"{name}.trp.json", tdir)
        (tdir / "reviews" / "reviewers.json").write_text(json.dumps(reviewers), encoding="utf-8")
        (tdir / "reviews" / name / "one.jws").write_text(full + "\n", encoding="utf-8")
        results = library.review_results(name, profile, tdir / "reviews", tdir / "reviews" / "reviewers.json")
        check("review_results reads a review file and reports it valid", [r["ok"] for r in results] == [True])
        cli = [sys.executable, str(ROOT / "tools" / "trp_cli.py"), "pack", "review-verify", name, "--packs", str(tdir)]
        proc = subprocess.run(cli, capture_output=True, text=True)
        check("trp pack review-verify reports the level of a declared draft as a mismatch",
              proc.returncode == 1 and "Expert Reviewed" in proc.stdout, proc.stdout[-200:] + proc.stderr[-200:])
        declared = json.loads((tdir / f"{name}.trp.json").read_text(encoding="utf-8"))
        declared["x_pack"]["review"]["level"] = "expert_reviewed"
        declared["x_pack"]["status"] = "expert reviewed"
        (tdir / f"{name}.trp.json").write_text(json.dumps(declared, indent=2) + "\n", encoding="utf-8")
        proc = subprocess.run(cli, capture_output=True, text=True)
        check("trp pack review-verify passes when the declared level equals the supported level",
              proc.returncode == 0 and "valid    one.jws" in proc.stdout, proc.stdout[-200:] + proc.stderr[-200:])
        declared["hard_rules"][0]["x_evidence"] += " Edited."
        (tdir / f"{name}.trp.json").write_text(json.dumps(declared, indent=2) + "\n", encoding="utf-8")
        proc = subprocess.run(cli, capture_output=True, text=True)
        check("trp pack review-verify refuses a review after the pack is edited",
              proc.returncode == 1 and "invalid  one.jws" in proc.stdout and "digest differs" in proc.stdout, proc.stdout[-300:])
        digest = subprocess.run([sys.executable, str(ROOT / "tools" / "trp_cli.py"), "pack", "digest", str(tdir / f"{name}.trp.json")],
                                capture_output=True, text=True)
        check("trp pack digest prints the digest of the file",
              digest.returncode == 0 and digest.stdout.strip() == library.pack_digest(declared), digest.stderr[-200:])
        pem = Path(tmp) / "reviewer.pem"
        pem.write_text(key.pem(), encoding="utf-8")
        shutil.copy(PACKS / f"{name}.trp.json", tdir)
        spec = Path(tmp) / "review.json"
        spec.write_text(json.dumps(review("community_reviewed", everything[:1])), encoding="utf-8")
        out = Path(tmp) / "signed.jws"
        signed = subprocess.run([sys.executable, str(ROOT / "tools" / "trp_cli.py"), "pack", "review-sign", name, "--packs", str(tdir),
                                 "--key", str(pem), "--review", str(spec), "--out", str(out)], capture_output=True, text=True)
        check("trp pack review-sign writes a review that verifies",
              signed.returncode == 0 and verify(out.read_text(encoding="utf-8").strip())[0] is not None, signed.stderr[-200:])


def check_cli_search() -> None:
    """trp init --search, --tag, --framework and --show read the generated index."""
    cli = [sys.executable, str(ROOT / "tools" / "trp_cli.py"), "init"]
    found = subprocess.run(cli + ["--search", "quantum"], capture_output=True, text=True)
    check("trp init --search finds a pack by a word of its title", found.returncode == 0 and "post-quantum-readiness" in found.stdout
          and "eu-ai-act-high-risk" not in found.stdout, found.stderr[-200:])
    found = subprocess.run(cli + ["--framework", "EU AI", "--tag", "eu"], capture_output=True, text=True)
    check("trp init --framework and --tag filter together", found.returncode == 0 and "eu-ai-act-high-risk" in found.stdout
          and "iso-42001" not in found.stdout, found.stderr[-200:])
    none = subprocess.run(cli + ["--search", "no-such-term-anywhere"], capture_output=True, text=True)
    check("trp init --search with no match exits 1", none.returncode == 1)
    shown = subprocess.run(cli + ["--show", "iso-42001"], capture_output=True, text=True)
    check("trp init --show prints requirements, crosswalk, review level and sources",
          shown.returncode == 0 and all(t in shown.stdout for t in ("Requirements", "Crosswalk", "review level Draft", "Sources", "Clause 8.2")),
          shown.stderr[-200:])
    gap = subprocess.run(cli + ["--show", "post-quantum-readiness"], capture_output=True, text=True)
    check("trp init --show says when no crosswalk is written", "none written" in gap.stdout)


def main() -> int:
    try:
        import jsonschema  # type: ignore[import-untyped]
    except ImportError:
        check("jsonschema is installed", False, "pip install jsonschema")
        return 1
    schema = json.loads((ROOT / "schema" / "trp.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    validator_x = jsonschema.Draft202012Validator(json.loads((ROOT / "schema" / "x-pack.schema.json").read_text(encoding="utf-8")))
    validator_review = jsonschema.Draft202012Validator(json.loads((ROOT / "schema" / "pack-review.schema.json").read_text(encoding="utf-8")))
    jsonschema.Draft202012Validator.check_schema(validator_x.schema)
    jsonschema.Draft202012Validator.check_schema(validator_review.schema)

    index = json.loads((PACKS / "index.json").read_text(encoding="utf-8"))
    check("index.json is a non-empty array", isinstance(index, list) and len(index) > 0)
    names = [e.get("name") for e in index]
    check("index names are unique", len(names) == len(set(names)))
    for entry in index:
        check(f"index entry {entry.get('name')} has name, title, description, file and status",
              all(isinstance(entry.get(k), str) and entry[k] for k in ("name", "title", "description", "file", "status")))
        check(f"index entry {entry.get('name')} has a digest in the form sha256: and 64 lowercase hexadecimal characters",
              isinstance(entry.get("digest"), str) and re.fullmatch(r"sha256:[0-9a-f]{64}", entry["digest"]) is not None)
        check(f"index entry {entry.get('name')} has no source, because the pack is in this repository", "source" not in entry)
        check(f"index entry {entry.get('name')} has id, version, level, license, tags, sectors and frameworks",
              all(isinstance(entry.get(k), str) and entry[k] for k in ("id", "version", "level", "license"))
              and all(isinstance(entry.get(k), list) for k in ("tags", "sectors", "frameworks")))

    present = []
    for entry in index:
        path = PACKS / entry["file"]
        check(f"index entry {entry['name']} resolves to {entry['file']}", path.is_file())
        if path.is_file():
            present.append((entry, path))

    on_disk = sorted(p.name[: -len(".trp.json")] for p in PACKS.glob("*.trp.json"))
    for name in on_disk:
        if name not in names:
            check(f"pack {name} is listed in index.json", False)

    with tempfile.TemporaryDirectory() as tmp:
        for entry, path in present:
            name = entry["name"]
            profile = json.loads(path.read_text(encoding="utf-8"))
            errors = [e.message for e in validator.iter_errors(profile)]
            check(f"{name} validates against the schema", not errors, "; ".join(errors[:3]))
            meta = profile.get("x_pack", {})
            check(f"{name} carries status {PENDING}", meta.get("status") == PENDING)
            check(f"{name} index status is {PENDING}", entry["status"] == PENDING)
            urls = [s.get("url", "") for s in meta.get("sources", [])]
            check(f"{name} lists at least one source URL", any(u.startswith("https://") for u in urls))
            check(f"{name} records a retrieval date", bool(meta.get("retrieved")))
            check(f"{name} lists the sources that were not read", isinstance(meta.get("not_read"), list))
            check_metadata(name, profile, entry, validator_x)

            evidence_path = PACKS / f"{name}.evidence.example.json"
            check(f"{name} has example evidence", evidence_path.is_file())
            if not evidence_path.is_file():
                continue
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
            loaded = load_profile(path)
            py = strip(evaluate(loaded, evidence))
            copy_path = Path(tmp) / "evidence.json"
            copy_path.write_text(json.dumps(evidence), encoding="utf-8")
            proc = subprocess.run(["node", str(ROOT / "tools" / "evaluate.js"), str(path), str(copy_path)],
                                  capture_output=True, text=True)
            check(f"{name} is accepted by evaluate.js", proc.returncode == 0, proc.stderr.strip()[:200])
            if proc.returncode == 0:
                js = strip(json.loads(proc.stdout))
                check(f"{name} evaluators agree", py == js)
            best = min(loaded.standing_bands, key=lambda b: b.severity).band
            check(f"{name} example evidence reaches the {best} band", py.get("standing") == best,
                  f"standing {py.get('standing')}")
            check_expected(name, path, profile, loaded, tmp)
            check(f"{name} example evidence leaves no rule triggered or inconclusive and no signal missing",
                  not py["hard_rules_triggered"] and not py["hard_rules_inconclusive"] and not py["missing_signals"])

    licenses()
    fixtures(validator, validator_x)
    refine_pack(validator)
    minimal_child()
    check_generated()
    check_cli_search()
    check_reviews(validator_review)

    print()
    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
