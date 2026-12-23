#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""The pack library of the TRP (Trust Requirements Profile) reference tools.

    python tools/pack_library.py [--packs DIR] [--check]

The command builds packs/index.json and packs/catalog.html from the packs themselves. Each pack file is
the single source of truth, and the index and the catalog are generated. With --check nothing is written, and the exit code
is 1 when a committed file differs from what the packs produce.

The module also holds the functions that the trp command uses for the library (docs/PACK_LIBRARY.md is normative).

pack_digest is the digest a review signs. It is the SHA-256 of the RFC 8785 canonical form of the profile without
x_pack.review and x_pack.status, written as base64url without padding. pack_digest_pin writes the same SHA-256 bytes as
sha256: and 64 lowercase hexadecimal characters for the digest member of an extends reference and of a catalog entry.
The two excluded members record the review state that follows from the signed reviews, so a new review changes neither
digest for the signed content.

A review is a compact JWS with typ trp-pack-review+jwt. It reuses the signing and opening functions, the key set
format and the key validity window of the Verifiable Trust Receipt mode attestation in vtr/tools/vtr.py. The mode
attestation claims name an enforcement point and a receipt issuer, so they cannot carry a pack digest or a scope, and a
new typ with its own claims was needed. The command reads the files under packs/reviews/, and the keys of each reviewer
come from packs/reviews/reviewers.json.

Python standard library only. Verifying a review needs the cryptography package.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

INSTALLED = (__package__ or "").split(".")[0] == "trust_requirements_profile"
if INSTALLED:
    from . import evaluate as trp
    ROOT = None
else:  # run from the source tree
    ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import evaluate as trp  # noqa: E402  the reference evaluator in tools/evaluate.py

LEVELS = ("draft", "community_reviewed", "expert_reviewed")
LEVEL_LABELS = {"draft": "Draft", "community_reviewed": "Community Reviewed", "expert_reviewed": "Expert Reviewed"}
STATUS_PENDING = "draft"
STATUS_EXPERT = "expert reviewed"
REVIEW_TYP = "trp-pack-review+jwt"
REVIEW_VERSION = "1"
PACK_ID = re.compile(r"^urn:trp:pack:[a-z0-9]+(-[a-z0-9]+)*:[a-z0-9]+(-[a-z0-9]+)*$")
PACK_SEGMENT = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
PIN = re.compile(r"^sha256:[0-9a-f]{64}$")
SPDX_ID = re.compile(r"^(?:LicenseRef-[A-Za-z0-9.-]+|DocumentRef-[A-Za-z0-9.-]+:LicenseRef-[A-Za-z0-9.-]+|(?!LicenseRef-|DocumentRef-)[A-Za-z0-9][A-Za-z0-9.-]*\+?)$")
SPDX_TOKEN = re.compile(r"\(|\)|[^\s()]+")
DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
DIGEST = re.compile(r"^[A-Za-z0-9_-]{43}$")
REVIEW_MEMBERS = {"review_version", "iss", "pack", "pack_version", "digest", "level", "reviewer", "reviewed_on",
                  "scope", "iat"}


def check_license_expression(text: Any) -> bool:
    """True when `text` is a syntactically valid SPDX license expression. The check reads the grammar only and keeps no list
    of license identifiers, so a license identifier from the SPDX list, a plus suffix, a LicenseRef- identifier for a
    proprietary license and the operators WITH, AND and OR with parentheses all pass. OR binds loosest and WITH binds
    tightest, and the operators are upper case."""
    if not isinstance(text, str) or not text.strip():
        return False
    tokens = SPDX_TOKEN.findall(text)
    if "".join(tokens) != "".join(text.split()):
        return False
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def simple() -> bool:
        nonlocal pos
        tok = peek()
        if tok is None or tok in ("AND", "OR", "WITH", ")"):
            return False
        pos += 1
        if tok == "(":
            if not expression() or peek() != ")":
                return False
            pos += 1
            return True
        if SPDX_ID.match(tok) is None:
            return False
        if peek() == "WITH":
            pos += 1
            exc = peek()
            if exc is None or exc in ("AND", "OR", "WITH", "(", ")") or SPDX_ID.match(exc) is None or exc.endswith("+"):
                return False
            pos += 1
        return True

    def conjunction() -> bool:
        nonlocal pos
        if not simple():
            return False
        while peek() == "AND":
            pos += 1
            if not simple():
                return False
        return True

    def expression() -> bool:
        nonlocal pos
        if not conjunction():
            return False
        while peek() == "OR":
            pos += 1
            if not conjunction():
                return False
        return True

    return expression() and pos == len(tokens)


def parse_pack_id(value: Any) -> tuple[str, str] | None:
    """(publisher, name) of urn:trp:pack:PUBLISHER:NAME, or None. Publisher and name each match PACK_SEGMENT."""
    if not isinstance(value, str):
        return None
    parts = value.split(":")
    if len(parts) == 5 and parts[:3] == ["urn", "trp", "pack"] and all(PACK_SEGMENT.match(p) for p in parts[3:]):
        return parts[3], parts[4]
    return None


class ReviewError(ValueError):
    """A review that does not count for a pack."""


# ---------------------------------------------------------------------------
# Packs
# ---------------------------------------------------------------------------


def default_packs_dir() -> Path:
    if INSTALLED:
        import importlib

        package = importlib.import_module("trust_requirements_profile.packs")
        for entry in package.__path__:
            if (Path(entry) / "index.json").is_file():
                return Path(entry)
        raise FileNotFoundError("the installed package has no packs/index.json")
    assert ROOT is not None
    return ROOT / "packs"


def pack_digest(profile: dict[str, Any]) -> str:
    """The digest that a review signs, over the profile without x_pack.review and x_pack.status. The function is
    tools/evaluate.py pack_digest, which the evaluators use to check a digest pin on an extends reference."""
    return trp.pack_digest(profile)


def pack_digest_pin(profile: dict[str, Any]) -> str:
    """The same digest as `sha256:` and 64 lowercase hexadecimal characters, the form of the digest member of an extends
    reference and of a catalog entry."""
    return trp.pack_digest_pin(profile)


def requirements(profile: dict[str, Any]) -> list[tuple[str, str]]:
    """Every rule and signal of a profile as (identifier, kind), rules first."""
    return ([(r["rule"], "hard rule") for r in profile.get("hard_rules", [])]
            + [(s["signal"], "scored signal") for s in profile.get("scored_signals", [])])


def load_packs(tdir: Path) -> list[tuple[str, Path, dict[str, Any]]]:
    """(name, path, profile) for each NAME.trp.json in the folder, sorted by name."""
    out = []
    for path in sorted(tdir.glob("*.trp.json")):
        out.append((path.name[: -len(".trp.json")], path, json.loads(path.read_text(encoding="utf-8"))))
    return out


# ---------------------------------------------------------------------------
# Reviews
# ---------------------------------------------------------------------------


def load_vtr() -> Any:
    try:
        if INSTALLED:
            from ..vtr import vtr
            return vtr
        assert ROOT is not None
        sys.path.insert(0, str(ROOT / "vtr" / "tools"))
        import vtr
        return vtr
    except ImportError as exc:
        raise ReviewError(f"checking a review needs the cryptography package ({exc})") from None


def read_reviewers(path: Path) -> dict[str, Any]:
    """The key sets of the reviewers, a JSON object that maps each reviewer identifier to {"keys": [JWK, ...]}."""
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must be a JSON object")
    return data


def check_review_claims(c: Any) -> None:
    """Raises ReviewError unless the claims have exactly the shape of schema/pack-review.schema.json."""
    def text(v: Any) -> bool:
        return isinstance(v, str) and bool(v)

    ok = (isinstance(c, dict) and set(c) == REVIEW_MEMBERS and c["review_version"] == REVIEW_VERSION and text(c["iss"])
          and isinstance(c["pack"], str) and bool(PACK_ID.match(c["pack"])) and text(c["pack_version"])
          and isinstance(c["digest"], str) and bool(DIGEST.match(c["digest"])) and c["level"] in LEVELS[1:]
          and isinstance(c["reviewed_on"], str) and bool(DATE.match(c["reviewed_on"]))
          and isinstance(c["iat"], int) and not isinstance(c["iat"], bool) and c["iat"] >= 0)
    if ok:
        r = c["reviewer"]
        ok = isinstance(r, dict) and set(r) == {"name", "qualification"} and text(r["name"]) and text(r["qualification"])
    if ok:
        s = c["scope"]
        ok = (isinstance(s, dict) and set(s) == {"checked"} and isinstance(s["checked"], list) and bool(s["checked"])
              and all(isinstance(e, dict) and set(e) == {"requirement", "sources"} and text(e["requirement"])
                      and isinstance(e["sources"], list) and len(set(e["sources"])) == len(e["sources"])
                      and all(isinstance(u, str) and u.startswith("https://") and " " not in u for u in e["sources"])
                      for e in s["checked"]))
    if not ok:
        raise ReviewError("the review claims are malformed")


def check_review_scope(c: dict[str, Any], profile: dict[str, Any]) -> None:
    """Raises ReviewError unless the scope of a review names rules, signals and sources that the pack has."""
    wanted = [name for name, _ in requirements(profile)]
    known = set(wanted)
    urls = {s["url"] for s in profile["x_pack"]["sources"]}
    seen: set[str] = set()
    for entry in c["scope"]["checked"]:
        if entry["requirement"] not in known:
            raise ReviewError(f"the scope names {entry['requirement']}, which is not a rule or signal of the pack")
        if entry["requirement"] in seen:
            raise ReviewError(f"the scope names {entry['requirement']} twice")
        seen.add(entry["requirement"])
        for url in entry["sources"]:
            if url not in urls:
                raise ReviewError(f"the scope names a source that the pack does not list ({url})")
    if c["level"] == "expert_reviewed":
        missing = [name for name in wanted if name not in seen]
        if missing:
            raise ReviewError(f"an expert review covers every requirement and this one leaves out {missing[0]}"
                              + (f" and {len(missing) - 1} more" if len(missing) > 1 else ""))


def sign_review(profile: dict[str, Any], review: dict[str, Any], key: Any, vtr: Any, now: int | None = None) -> str:
    """A compact JWS of a review. `review` carries iss, level, reviewer, reviewed_on and scope. The function adds the
    review version, the pack id and version, the pack digest and the signing time, and checks the claims."""
    meta = profile["x_pack"]
    claims = dict(review, review_version=REVIEW_VERSION, pack=meta["id"], pack_version=meta["version"],
                  digest=pack_digest(profile), iat=int(time.time()) if now is None else now)
    check_review_claims(claims)
    check_review_scope(claims, profile)
    return vtr._jws(claims, key, REVIEW_TYP)  # the signing function of every vtr statement type


def verify_review(jws: str, profile: dict[str, Any], reviewers: dict[str, Any], vtr: Any) -> dict[str, Any]:
    """The claims of a review that counts for this pack. Raises ReviewError with the reason when it does not."""
    peek = vtr._peek_statement(jws)
    if peek is None:
        raise ReviewError("not a compact JWS with a payload that is a JSON object")
    jwks = reviewers.get(peek["iss"])
    if not isinstance(jwks, dict):
        raise ReviewError(f"the reviewer {peek['iss']} has no key set in reviewers.json")
    try:
        header, claims, _, _ = vtr._open(jws, jwks, REVIEW_TYP, False)  # the opening function of every vtr statement type
    except vtr.VTRError as err:
        raise ReviewError(f"the signature or form is invalid ({err})") from None
    check_review_claims(claims)
    try:
        vtr._check_signer(jwks, header["kid"], claims["iss"], claims["iat"], None, "the review")
    except vtr.VTRError as err:
        raise ReviewError(str(err)) from None
    meta = profile["x_pack"]
    if claims["pack"] != meta["id"]:
        raise ReviewError(f"the review is about {claims['pack']}")
    if claims["digest"] != pack_digest(profile):
        raise ReviewError("the pack changed after this review, because the digest differs")
    if claims["pack_version"] != meta["version"]:
        raise ReviewError(f"the review is about version {claims['pack_version']} and the pack is {meta['version']}")
    check_review_scope(claims, profile)
    return claims


def review_files(reviews_dir: Path, name: str) -> list[Path]:
    folder = reviews_dir / name
    return sorted(folder.glob("*.jws")) if folder.is_dir() else []


def review_results(name: str, profile: dict[str, Any], reviews_dir: Path, reviewers_path: Path) -> list[dict[str, Any]]:
    """One result per review file, {"file", "ok", "reason", "claims"}. The cryptography package loads only when a file exists."""
    files = review_files(reviews_dir, name)
    if not files:
        return []
    vtr = load_vtr()
    reviewers = read_reviewers(reviewers_path)
    out = []
    for path in files:
        try:
            claims = verify_review(path.read_text(encoding="utf-8").strip(), profile, reviewers, vtr)
            out.append({"file": path.name, "ok": True, "reason": None, "claims": claims})
        except ReviewError as err:
            out.append({"file": path.name, "ok": False, "reason": str(err), "claims": None})
    return out


def level_of(results: list[dict[str, Any]]) -> str:
    """The highest level that a valid review supports. A pack with no valid review is a draft."""
    valid = [r["claims"]["level"] for r in results if r["ok"]]
    return max(valid, key=LEVELS.index) if valid else "draft"


def status_of(level: str) -> str:
    return STATUS_EXPERT if level == "expert_reviewed" else STATUS_PENDING


# ---------------------------------------------------------------------------
# Expected outcomes
# ---------------------------------------------------------------------------


def outcome_of(result: dict[str, Any], profile: dict[str, Any], evidence_file: str) -> dict[str, Any]:
    """The expected outcome of an evaluation as packs/NAME.expected.json records it. Each hard rule is satisfied,
    triggered or inconclusive, and each scored signal is ok, warning, critical or missing."""
    triggered = {r["rule"] for r in result["hard_rules_triggered"]}
    inconclusive = {r["rule"] for r in result["hard_rules_inconclusive"]}
    signals = {s["signal"]: s for s in result["signal_results"]}
    rules = {r["rule"]: "triggered" if r["rule"] in triggered else "inconclusive" if r["rule"] in inconclusive else "satisfied"
             for r in profile["hard_rules"]}
    levels = {}
    for s in profile["scored_signals"]:
        got = signals.get(s["signal"])
        levels[s["signal"]] = ("missing" if got is None or s["signal"] in result["missing_signals"]
                               else "critical" if got["in_critical"] else "warning" if got["in_warning"] else "ok")
    return {"evidence": evidence_file, "standing": result["standing"], "response": result["response"], "hard_rules": rules,
            "signals": levels}


# ---------------------------------------------------------------------------
# Index and catalog
# ---------------------------------------------------------------------------


def frameworks_of(profile: dict[str, Any]) -> list[str]:
    return sorted({c["framework"] for c in profile["x_pack"]["crosswalk"]})


def index_entry(name: str, profile: dict[str, Any], level: str, valid_reviews: int) -> dict[str, Any]:
    meta = profile["x_pack"]
    entry = {
        "name": name,
        "title": profile["name"],
        "description": profile["description"],
        "file": f"{name}.trp.json",
        "status": status_of(level),
        "id": meta["id"],
        "version": meta["version"],
        "level": level,
        "license": meta["license"],
        "digest": pack_digest_pin(profile),
        "tags": sorted(meta["tags"]),
        "sectors": sorted(meta["sectors"]),
        "frameworks": frameworks_of(profile),
        "requirements": len(requirements(profile)),
        "reviews": valid_reviews,
    }
    if "source" in meta:
        entry["source"] = meta["source"]
    return entry


def check_index_entries(entries: Any, origin: str) -> None:
    """Raises ValueError unless `entries` is a catalog index, a list of entries that each name a pack. An entry needs a name,
    a title, a file name with no folder, an identifier of the form urn:trp:pack:PUBLISHER:NAME, a version and a digest in
    the form sha256: and 64 lowercase hexadecimal characters. A source is optional and is an https URL."""
    if not isinstance(entries, list):
        raise ValueError(f"{origin} must be a JSON array of catalog entries")
    for i, e in enumerate(entries):
        where = f"{origin} entry {i}"
        if not isinstance(e, dict):
            raise ValueError(f"{where} must be an object")
        for key in ("name", "title", "file", "id", "version", "digest"):
            if not isinstance(e.get(key), str) or not e[key]:
                raise ValueError(f"{where} needs a non-empty string {key}")
        if not PACK_SEGMENT.match(e["name"]):
            raise ValueError(f"{where} has the name {e['name']!r}, which must be lowercase words joined by hyphens")
        if e["file"] != Path(e["file"]).name:
            raise ValueError(f"{where} has the file {e['file']!r}, which must be a file name with no folder")
        if parse_pack_id(e["id"]) is None:
            raise ValueError(f"{where} has the id {e['id']!r}, which must be urn:trp:pack:PUBLISHER:NAME")
        if parse_pack_id(e["id"])[1] != e["name"]:
            raise ValueError(f"{where} has the name {e['name']!r}, which must equal the last part of the id {e['id']}")
        if not PIN.match(e["digest"]):
            raise ValueError(f"{where} has a digest that is not sha256: followed by 64 lowercase hexadecimal characters")
        if "source" in e and not (isinstance(e["source"], str) and e["source"].startswith("https://") and " " not in e["source"]):
            raise ValueError(f"{where} has a source that is not an https:// URL")


def collect(tdir: Path, reviews_dir: Path | None = None, reviewers_path: Path | None = None) -> list[dict[str, Any]]:
    """Everything the index and the catalog show, one record per pack."""
    reviews_dir = reviews_dir or tdir / "reviews"
    reviewers_path = reviewers_path or reviews_dir / "reviewers.json"
    records = []
    for name, _, profile in load_packs(tdir):
        results = review_results(name, profile, reviews_dir, reviewers_path)
        level = level_of(results)
        valid = [r["claims"] for r in results if r["ok"]]
        meta = profile["x_pack"]
        records.append({
            "entry": index_entry(name, profile, level, len(valid)),
            "profile": profile,
            "detail": {
                "maintainers": meta["maintainers"],
                "extends": meta.get("extends"),
                "crosswalk": meta["crosswalk"],
                "sources": [{"title": s["title"], "url": s["url"], "retrieved": s["retrieved"]} for s in meta["sources"]],
                "not_read": meta["not_read"],
                "requirements": [{"id": i, "kind": k} for i, k in requirements(profile)],
                "reviews": [{"reviewer": c["reviewer"]["name"], "qualification": c["reviewer"]["qualification"],
                             "level": c["level"], "reviewed_on": c["reviewed_on"], "requirements_checked": len(c["scope"]["checked"])}
                            for c in valid],
            },
        })
    return records


def render_index(records: list[dict[str, Any]]) -> str:
    return json.dumps([r["entry"] for r in records], indent=2, ensure_ascii=False) + "\n"


CATALOG_STYLE = """
:root { color-scheme: light; --ink: #14181f; --muted: #4a5260; --line: #8b94a3; --paper: #ffffff; --band: #eef1f5; }
* { box-sizing: border-box; border-radius: 0; }
body { margin: 0; background: var(--paper); color: var(--ink); font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 74rem; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
h1 { font-size: 1.75rem; margin: 0 0 .25rem; }
h2 { font-size: 1.05rem; margin: 1.25rem 0 .4rem; }
p { margin: .25rem 0 .75rem; max-width: 60rem; }
.note { color: var(--muted); }
form { display: grid; grid-template-columns: 2fr repeat(4, 1fr); gap: .75rem; margin: 1.25rem 0; }
label { display: block; font-size: .85rem; color: var(--muted); margin-bottom: .2rem; }
input, select { width: 100%; padding: .5rem .6rem; border: 1px solid var(--line); background: var(--paper); color: var(--ink); font: inherit; }
:focus-visible { outline: 3px solid var(--ink); outline-offset: 2px; }
table { width: 100%; border-collapse: collapse; border: 1px solid var(--line); }
th, td { text-align: left; vertical-align: top; padding: .55rem .7rem; border-bottom: 1px solid var(--line); }
thead th { background: var(--band); font-size: .85rem; }
.name { font: inherit; background: none; border: 0; padding: 0; color: var(--ink); text-decoration: underline; cursor: pointer; text-align: left; }
.level { font-weight: 700; white-space: nowrap; }
.detail td { background: var(--band); }
.detail table { background: var(--paper); margin: .4rem 0 1rem; }
.detail dl { display: grid; grid-template-columns: 11rem 1fr; gap: .25rem .75rem; margin: .25rem 0 .5rem; }
.detail dt { color: var(--muted); }
.detail dd { margin: 0; }
.detail ul { margin: .25rem 0 .75rem; padding-left: 1.25rem; }
.empty { padding: 1rem; border: 1px solid var(--line); }
.mono { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: .85rem; overflow-wrap: anywhere; }
@media (max-width: 52rem) { form { grid-template-columns: 1fr 1fr; } .detail dl { grid-template-columns: 1fr; } }
"""

CATALOG_SCRIPT = r"""
const DATA = JSON.parse(document.getElementById("catalog-data").textContent);
const LABEL = DATA.levels;
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
const uniq = (key) => [...new Set(DATA.packs.flatMap((t) => t.entry[key]))].sort();

function fillSelect(select, values, labelOf) {
  for (const v of values) { const o = el("option", labelOf ? labelOf(v) : v); o.value = v; select.append(o); }
}
fillSelect($("tag"), uniq("tags"));
fillSelect($("sector"), uniq("sectors"));
fillSelect($("framework"), uniq("frameworks"));
fillSelect($("level"), Object.keys(LABEL), (v) => LABEL[v]);

function haystack(t) {
  const e = t.entry;
  const ids = t.detail.crosswalk.flatMap((c) => c.mappings.flatMap((m) => [m.requirement, ...m.identifiers]));
  return [e.name, e.title, e.description, e.id, ...e.tags, ...e.sectors, ...e.frameworks, ...ids].join(" ").toLowerCase();
}
function matches(t) {
  const q = $("q").value.trim().toLowerCase(), e = t.entry;
  return (!q || q.split(/\s+/).every((w) => haystack(t).includes(w)))
    && (!$("tag").value || e.tags.includes($("tag").value))
    && (!$("sector").value || e.sectors.includes($("sector").value))
    && (!$("framework").value || e.frameworks.includes($("framework").value))
    && (!$("level").value || e.level === $("level").value);
}
function pair(dl, term, value) { dl.append(el("dt", term), el("dd", value)); }
function detailRow(t) {
  const e = t.entry, d = t.detail, tr = el("tr", undefined, "detail"), td = el("td"); td.colSpan = 5;
  td.append(el("p", e.description));
  const dl = el("dl");
  pair(dl, "Identifier", e.id); pair(dl, "Version", e.version); pair(dl, "License", e.license);
  pair(dl, "Status", e.status); pair(dl, "Sectors", e.sectors.join(", "));
  pair(dl, "Maintainers", d.maintainers.map((m) => m.name + (m.contact ? " (" + m.contact + ")" : "")).join(", "));
  pair(dl, "Requirements", String(e.requirements) + " (hard rules and scored signals)");
  pair(dl, "Extends", d.extends ? d.extends.id + " " + d.extends.version : "None");
  if (e.source) pair(dl, "Source", e.source);
  pair(dl, "Digest", e.digest);
  pair(dl, "Adopt As A Pack", "trp init --pack " + e.name + " --id COMPANY_ID");
  pair(dl, "Adopt As A Template", "trp init --template " + e.name);
  td.append(dl);
  td.append(el("h2", "Review"));
  if (d.reviews.length === 0) {
    td.append(el("p", "No signed review of the current content exists. The pack is a draft and no reviewer has checked it against its sources."));
  } else {
    const ul = el("ul");
    for (const r of d.reviews) ul.append(el("li", LABEL[r.level] + " by " + r.reviewer + " on " + r.reviewed_on + ", qualification stated as: " + r.qualification + ". " + r.requirements_checked + " requirements checked."));
    td.append(ul);
  }
  td.append(el("h2", "Crosswalk"));
  if (d.crosswalk.length === 0) {
    td.append(el("p", "No crosswalk has been written for this pack. The sources it names do not state clauses for its requirements."));
  } else {
    const table = el("table"), head = el("thead"), hr = el("tr");
    for (const h of ["Framework", "Version", "Requirement", "Clause Or Control"]) hr.append(el("th", h));
    head.append(hr); table.append(head);
    const body = el("tbody");
    for (const c of d.crosswalk) for (const m of c.mappings) {
      const r = el("tr"); r.append(el("td", c.framework), el("td", c.version), el("td", m.requirement, "mono"), el("td", m.identifiers.join(", ")));
      body.append(r);
    }
    table.append(body); td.append(table);
  }
  td.append(el("h2", "Sources"));
  const src = el("ul");
  for (const s of d.sources) src.append(el("li", s.title + ", " + s.url + ", retrieved " + s.retrieved));
  td.append(src);
  if (d.not_read.length) {
    td.append(el("h2", "Not Read By The Author"));
    const nr = el("ul"); for (const n of d.not_read) nr.append(el("li", n)); td.append(nr);
  }
  tr.append(td);
  return tr;
}
function render() {
  const body = $("rows"), shown = DATA.packs.filter(matches);
  body.replaceChildren();
  $("count").textContent = shown.length + " of " + DATA.packs.length + " packs";
  $("empty").hidden = shown.length > 0;
  for (const t of shown) {
    const e = t.entry, tr = el("tr"), name = el("td"), button = el("button", e.title, "name");
    button.type = "button"; button.setAttribute("aria-expanded", "false");
    let detail = null;
    button.addEventListener("click", () => {
      if (detail) { detail.remove(); detail = null; button.setAttribute("aria-expanded", "false"); return; }
      detail = detailRow(t); tr.after(detail); button.setAttribute("aria-expanded", "true");
    });
    name.append(button, el("div", e.name, "mono"));
    tr.append(name, el("td", e.version), el("td", LABEL[e.level], "level"), el("td", e.frameworks.join(", ") || "None"), el("td", e.tags.join(", ")));
    body.append(tr);
  }
}
for (const id of ["q", "tag", "sector", "framework", "level"]) $(id).addEventListener("input", render);
$("clear").addEventListener("click", () => { for (const id of ["q", "tag", "sector", "framework", "level"]) $(id).value = ""; render(); });
render();
"""

CATALOG_PAGE = """<!DOCTYPE html>
<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->
<!-- Generated by tools/pack_library.py from the files in packs/. Do not edit by hand. -->
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TRP Pack Catalog</title>
<style>@@STYLE@@</style>
</head>
<body>
<main>
<h1>Pack Catalog</h1>
<p>Starter Trust Requirements Profiles for the AI Trust Alliance standard. Every pack is a starting point and none of them is legal advice, a certification or a statement that a system complies with a law or a standard. The review level shows what signed reviews of the current content support. A draft has no review.</p>
<form id="filters" onsubmit="return false">
<div><label for="q">Search</label><input id="q" type="search" autocomplete="off"></div>
<div><label for="tag">Tag</label><select id="tag"><option value="">Any</option></select></div>
<div><label for="sector">Sector</label><select id="sector"><option value="">Any</option></select></div>
<div><label for="framework">Framework</label><select id="framework"><option value="">Any</option></select></div>
<div><label for="level">Review Level</label><select id="level"><option value="">Any</option></select></div>
</form>
<p class="note"><span id="count"></span> <button type="button" id="clear" class="name">Clear filters</button></p>
<table>
<thead><tr><th scope="col">Pack</th><th scope="col">Version</th><th scope="col">Review Level</th><th scope="col">Frameworks</th><th scope="col">Tags</th></tr></thead>
<tbody id="rows"></tbody>
</table>
<p id="empty" class="empty" hidden>No pack matches these filters.</p>
</main>
<script type="application/json" id="catalog-data">@@DATA@@</script>
<script>@@SCRIPT@@</script>
</body>
</html>
"""


def render_catalog(records: list[dict[str, Any]]) -> str:
    data = {"levels": LEVEL_LABELS, "packs": [{"entry": r["entry"], "detail": r["detail"]} for r in records]}
    text = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return CATALOG_PAGE.replace("@@STYLE@@", CATALOG_STYLE).replace("@@SCRIPT@@", CATALOG_SCRIPT).replace("@@DATA@@", text)


def build(tdir: Path, check: bool = False) -> int:
    records = collect(tdir)
    outputs = {tdir / "index.json": render_index(records), tdir / "catalog.html": render_catalog(records)}
    stale = []
    for path, text in outputs.items():
        current = path.read_text(encoding="utf-8") if path.is_file() else None
        if current != text:
            stale.append(path.name)
            if not check:
                path.write_text(text, encoding="utf-8", newline="\n")
    if check:
        for name in stale:
            print(f"stale  {name} differs from what the packs produce. Run python tools/pack_library.py", file=sys.stderr)
        return 1 if stale else 0
    print("wrote " + ", ".join(stale) if stale else "index.json and catalog.html are current")
    return 0


# ---------------------------------------------------------------------------
# Search for the trp command
# ---------------------------------------------------------------------------


def search_entries(entries: list[dict[str, Any]], term: str | None = None, tag: str | None = None,
                   framework: str | None = None) -> list[dict[str, Any]]:
    """Entries that match every given filter. The term matches the name, title, description, tags, sectors and frameworks
    without regard to case, each word of the term on its own. The tag matches a whole tag. The framework matches a part of a
    framework name."""
    out = []
    for e in entries:
        text = " ".join([str(e.get("name", "")), str(e.get("title", "")), str(e.get("description", "")), *e.get("tags", []),
                         *e.get("sectors", []), *e.get("frameworks", [])]).lower()
        if term and not all(w in text for w in term.lower().split()):
            continue
        if tag and tag.lower() not in [t.lower() for t in e.get("tags", [])]:
            continue
        if framework and not any(framework.lower() in f.lower() for f in e.get("frameworks", [])):
            continue
        out.append(e)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build packs/index.json and packs/catalog.html from the packs.")
    parser.add_argument("--packs", help="the packs folder, default packs/ of the source tree")
    parser.add_argument("--check", action="store_true", help="write nothing and exit 1 when a generated file is stale")
    args = parser.parse_args(argv)
    try:
        return build(Path(args.packs) if args.packs else default_packs_dir(), args.check)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
