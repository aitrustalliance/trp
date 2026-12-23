#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""The trp command for the TRP (Trust Requirements Profile) reference tools.

    trp init [--pack NAME [--pack NAME ...]] [--id COMPANY_ID] [--name TEXT] [--out FILE] [--force]
    trp init --template NAME [--id COMPANY_ID] [--name TEXT] [--out FILE] [--force]
    trp init [--list] [--search TERM] [--tag TAG] [--framework NAME] [--show NAME]
    (init also takes --catalog FILE and --pack-path DIR, each repeatable)
    trp pack digest FILE [--pin]
    trp pack review-verify NAME [--reviews DIR] [--keys FILE] [--packs DIR]
    trp pack review-sign NAME --key PEM --review FILE --out FILE [--packs DIR]
    trp evaluate PROFILE EVIDENCE
    trp compose PROFILE [--base-dir DIR] [--out FILE] [--coverage]
    trp verify RECEIPT --jwks JWKS [--profile P --evidence E] [relying party options]
    trp verify-set PROFILE RECEIPT... --keys ISSUERS [--subject S] [--policy F] [--now T] [--max-age S]
                   [--admissions FILE] [--grants FILE] [relying party options] [--json]
    trp import-evidence PROFILE --keys ISSUERS --source LABEL=FILE ... [--evidence E] [--subject S] [--nonce N] [--anchors A] [--report FILE]
    trp weights-digest PATH... [--root DIR] [--ignore REL]... [--no-ignore-git] [--json]
    trp lineage keygen --out PREFIX [--alg ES256]
    trp lineage sign --key PEM --parent D --child D --run-manifest FILE --run-kind K --assurance-level L --started-at T
                     --finished-at T --out FILE [--approver PEM]... [--evaluations FILE]
    trp lineage verify RECORD... --jwks FILE --root D --loaded D [--run-manifest FILE]... [--approver THUMBPRINT]...
                       [--issuer-key THUMBPRINT]... [--harness D]... [--signed-weights D]... [--min-approvals N] [--json]
    trp demo [sovereignty] [--list] [--json] [--out DIR]

init --pack writes a company profile whose extends array names each chosen pack by trp_id, version and digest, checks that
the packs compose, prints the coverage table of trp compose --coverage and prints the next command to run. init --template
copies one pack into a profile that you own, without the x_pack member, so nothing links it back to the pack. Both read the
built-in catalog in packs/index.json and each catalog named with --catalog, find pack files beside their catalog or in a
--pack-path folder, and refuse a file whose digest differs from the catalog entry. A pack listed with a source and found in
no local folder prints the source, and the command makes no network request. Two catalogs that list one identifier and
version with different digests are refused. --list, --search, --tag and --framework list the packs that match every filter
given, and --show prints the requirements, the crosswalk, the review level and the sources of one pack. evaluate runs the
reference evaluator in tools/evaluate.py.

compose resolves a profile whose extends member names one base or an array of bases (TRP Section 7) and writes the
consolidated profile with an x_composition member that records which bases contributed each rule and signal and which
framework clauses each one covers, read from the x_pack.crosswalk member of each base. --out names the file to write. Without
--out and --coverage the profile prints to standard output. --coverage prints a table of the clauses covered by at least one
requirement for each framework, and the requirements with no clause. The exit code is 2 when the profile is refused.

pack digest prints the digest of a pack file that a review signs, over the profile without x_pack.review and
x_pack.status. --pin prints the same digest as sha256: and 64 hexadecimal characters. pack review-verify checks every review file of a pack under packs/reviews/ against that digest and
prints the review level the valid reviews support. pack review-sign signs a review that a reviewer wrote as a JSON file.
docs/PACK_LIBRARY.md describes the review files.

verify-set checks receipts from several issuers against one owner profile as a receipt set (TRP Section 16.2). The
set meets the profile only when every required party returned a valid, fresh receipt for the same subject and the same
profile digest whose standing is meets. A missing, refused or stale receipt never counts as a pass. --admissions and
--grants each name a JSON array of compact JWS, the admission statements that chain from the profile's trust anchors to
further issuers and the delegation grants that the receipts of delegates name (TRP Section 16.3).

The relying party options of verify and verify-set carry the names of the options of vtr/tools/vtr_verify.py.
Both take --now, --max-age, --clock-skew, --key-status, --tsa-cert, --require-timestamp, --require-inclusion,
--transparency-keys, --require-pq, --require-attested-mode, --attesters, --mode-attestations, --nonce-store, --halt and --expected-descendants.
--halt names the halt feed, liveness token and quiescence certificates that a profile with an halt declaration needs (docs/HALT.md).
--expected-descendants names a JSON object from each root authorization id to the instance ids the relying party expects under it. verify
alone takes --require-nonce and --expect-nonce. --nonce-store needs --max-age.

import-evidence checks receipts and attestations in other formats that the profile names in evidence_sources (a
SCITT signed statement, an in-toto Simple Verification Result, a Vaara receipt, an Acta receipt or an act log receipt
of draft-gaip-act-receipt-00) and prints the
evidence with the fields each verified source supplies (TRP Section 3.9). A source that fails a check supplies no
field, so the profile's on_missing and the inconclusive rule govern.

weights-digest prints the root digest of the weight files that an enforcement point loads, computed as the OpenSSF
model-signing 1.1.1 package computes the subject digest of a signature (TRP Section 3.10, Runtime Weight Digest). PATH is
one directory, or one or more files. The digest is the SHA-256 of the 32 byte SHA-256 digests of the files joined in the
order of their relative paths, compared component by component as strings of Unicode code points, with names written
with the separator / . By default the paths .git, .gitattributes, .github and .gitignore below the root are ignored, the
same default as model-signing. A symbolic link, a file that is neither regular nor a directory and a name that is not valid
Unicode are refused. The command makes no network request and uses the standard library only.

lineage keygen, sign and verify create and check signed model lineage records with local test keys (Section 17.2 of the specification).
sign writes one DSSE envelope with the operator's signature and one signature for each --approver key. verify checks the
records against the key set, walks them from --root to --loaded and exits 0 when the chain verifies, the run manifests are
present, the approvals reach --min-approvals (default 1) and every manifest names a --harness digest when any is given, 1
when a check fails and 2 when an input is refused.

demo runs a recorded story offline. One owner profile is honored by three platforms that each sign their own receipt,
and five cases that must fail are refused on the reader's machine. Every evaluation and verification runs when the
command runs, and the exit code is nonzero when any expected outcome fails.

The command runs from a source checkout and from an installed wheel. Python standard library only, except that verify
needs the cryptography package.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any

INSTALLED = (__package__ or "").split(".")[0] == "trust_requirements_profile"
if INSTALLED:
    from . import evaluate as trp
    from . import pack_library as library
    ROOT = None
else:  # run from the source tree
    ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import evaluate as trp  # noqa: E402  the reference evaluator in tools/evaluate.py
    import pack_library as library  # noqa: E402  the pack library functions in tools/pack_library.py

COMPANY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# ---------------------------------------------------------------------------
# Packs and catalogs. The command reads local files only and makes no network request.
# ---------------------------------------------------------------------------


def packs_dir() -> Path:
    """The folder that holds index.json and the pack profiles, in a source checkout or an installed package."""
    if INSTALLED:
        import importlib

        package = importlib.import_module("trust_requirements_profile.packs")
        for entry in package.__path__:
            if (Path(entry) / "index.json").is_file():
                return Path(entry)
        raise FileNotFoundError("the installed package has no packs/index.json")
    assert ROOT is not None
    return ROOT / "packs"


def read_catalog(path: Path, label: str) -> list[dict[str, Any]]:
    """The entries of one catalog index. Each entry also records the catalog it came from and the folder of that catalog."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read the catalog {label} ({exc.strerror or exc})") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"the catalog {label} is not valid JSON ({exc})") from None
    library.check_index_entries(data, label)
    return [dict(e, _catalog=label, _folder=path.resolve().parent) for e in data]


def check_catalog_conflicts(entries: list[dict[str, Any]]) -> None:
    """Refuses two entries that list one pack identifier at one version with different digests, in one catalog or in two."""
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for e in entries:
        key = (e["id"], e["version"])
        first = seen.setdefault(key, e)
        if first["digest"] != e["digest"]:
            raise ValueError(f"the catalogs disagree about {e['id']} version {e['version']}. {first['_catalog']} lists the digest "
                             f"{first['digest']} and {e['_catalog']} lists the digest {e['digest']}. One identifier and version "
                             f"must name one content, so remove one of the two catalogs")


def load_catalogs(extra: list[str] | None = None) -> list[dict[str, Any]]:
    """The built-in catalog followed by each catalog file named with --catalog, with conflicts refused."""
    entries = read_catalog(packs_dir() / "index.json", "packs/index.json")
    for name in extra or []:
        entries += read_catalog(Path(name), name)
    check_catalog_conflicts(entries)
    return entries


def version_key(version: str) -> tuple[int, ...]:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def find_entry(entries: list[dict[str, Any]], ref: str) -> dict[str, Any]:
    """The entry for a pack reference, a short name such as nist-ai-rmf or a full urn:trp:pack:PUBLISHER:NAME, with an optional
    @VERSION. Without a version the highest version wins. A short name that several publishers use is refused."""
    name, _, version = ref.partition("@")
    matches = [e for e in entries if (e["id"] == name if name.startswith("urn:") else e["name"] == name)]
    if version:
        matches = [e for e in matches if e["version"] == version]
    if not matches:
        known = ", ".join(sorted({e["name"] for e in entries}))
        raise KeyError(f"no pack named {ref}. Known packs are {known}")
    ids = sorted({e["id"] for e in matches})
    if len(ids) > 1:
        raise KeyError(f"the name {name} belongs to packs of several publishers, {', '.join(ids)}. Name one by its full identifier")
    return max(matches, key=lambda e: version_key(e["version"]))


def load_pack(entry: dict[str, Any], pack_paths: list[str] | None = None) -> tuple[dict[str, Any], Path]:
    """The pack profile and its path. The file comes from the folder of the catalog that lists it, then from each --pack-path
    folder in the order given. The digest of the file must equal the digest of the catalog entry. A listed pack with no local
    file and a source gets the source printed in the message, and no tool requests it."""
    for folder in [entry["_folder"], *[Path(p) for p in pack_paths or []]]:
        path = folder / entry["file"]
        if path.is_file():
            break
    else:
        if entry.get("source"):
            raise FileNotFoundError(
                f"the catalog {entry['_catalog']} lists {entry['id']} but no file {entry['file']} is on this machine. "
                f"The pack comes from {entry['source']}. Download it into a folder and pass the folder with --pack-path. "
                f"The trp command makes no network request")
        raise FileNotFoundError(f"the catalog {entry['_catalog']} lists {entry['id']} but no file {entry['file']} is in its folder "
                                f"or in a --pack-path folder")
    profile = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(profile, dict):
        raise ValueError(f"{path} must hold a JSON object")
    actual = library.pack_digest_pin(profile)
    if actual != entry["digest"]:
        raise ValueError(f"the digest of {path} is {actual} and the catalog {entry['_catalog']} lists {entry['digest']} for "
                         f"{entry['id']}. The file differs from the pack the catalog describes, so the command refuses it")
    meta = profile.get("x_pack")
    if not isinstance(meta, dict) or meta.get("id") != entry["id"] or meta.get("version") != entry["version"]:
        raise ValueError(f"{path} does not carry x_pack id {entry['id']} at version {entry['version']} as the catalog "
                         f"{entry['_catalog']} lists")
    return profile, path


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


def print_entries(entries: list[dict[str, Any]]) -> None:
    width = max((len(str(e["name"])) for e in entries), default=0)
    for e in entries:
        level = library.LEVEL_LABELS.get(e.get("level", "draft"), "Draft")
        print(f"{str(e['name']).ljust(width)}  {e['title']}  [{e.get('status', 'unknown')}] [{level}]  {e['id']}")


def cmd_show(entry: dict[str, Any], pack_paths: list[str]) -> int:
    profile, _ = load_pack(entry, pack_paths)
    name = entry["name"]
    meta = profile.get("x_pack", {})
    level = entry.get("level", meta.get("review", {}).get("level", "draft"))
    print(f"{profile['name']} ({name})")
    print(f"id {meta.get('id', 'none')}  version {profile.get('version')}  license {meta.get('license', profile.get('license'))}")
    print(f"digest {entry['digest']}")
    if entry.get("source"):
        print(f"source {entry['source']}")
    print(f"review level {library.LEVEL_LABELS.get(level, level)}  status {meta.get('status')}")
    print(f"tags {', '.join(meta.get('tags', [])) or 'none'}  sectors {', '.join(meta.get('sectors', [])) or 'none'}")
    if meta.get("extends"):
        print(f"extends {meta['extends']['id']} {meta['extends']['version']}")
    print(f"\n{profile.get('description', '')}")
    print("\nRequirements")
    for ident, kind in library.requirements(profile):
        print(f"  {ident}  ({kind})")
    print("\nCrosswalk")
    if not meta.get("crosswalk"):
        print("  none written")
    for c in meta.get("crosswalk", []):
        print(f"  {c['framework']}, {c['version']}")
        for m in c["mappings"]:
            print(f"    {m['requirement']}  {', '.join(m['identifiers'])}")
    print("\nSources")
    for src in meta.get("sources", []):
        print(f"  {src['title']}, {src['url']}, retrieved {src['retrieved']}")
    for item in meta.get("not_read", []):
        print(f"  not read  {item}")
    return 0


def write_new(out: Path, text: str, force: bool) -> None:
    if out.exists() and not force:
        raise FileExistsError(f"{out} exists. Pass --force to overwrite it")
    out.write_text(text, encoding="utf-8", newline="\n")


def render_profile(profile: dict[str, Any]) -> str:
    return json.dumps(profile, indent=2, ensure_ascii=False) + "\n"


DEFAULT_TEMPLATE = "nist-ai-rmf"  # pending decision TRP-652
DEFAULT_COMPANY_ID = "my-company"


INSTALL_CRYPTOGRAPHY = ('install it in the current environment with pip install "trust-requirements-profile[receipts]" '
                        'or, from a source checkout, pip install -e ".[receipts]"')


def missing_cryptography(command: str) -> int | None:
    """Exit code 2 after one error line when the cryptography package is absent, otherwise None."""
    try:
        import cryptography  # noqa: F401  the receipt library imports it only when it signs or verifies
    except ImportError:
        return fail(f"{command} needs the cryptography package, {INSTALL_CRYPTOGRAPHY}")
    return None


def init_template(args: argparse.Namespace, entries: list[dict[str, Any]]) -> int:
    """Copy mode. The new profile is the pack content without x_pack, owned by the user, with nothing that links back to
    the pack. --id and --name replace the identity members of the copy."""
    entry = find_entry(entries, args.template)
    profile, _ = load_pack(entry, args.pack_path)
    copy = {k: v for k, v in profile.items() if k != "x_pack"}
    new_id = args.id or f"my-{profile['trp_id']}"  # a copy never keeps the pack's trp_id, so it cannot shadow the pack
    if not COMPANY_ID.match(new_id):
        return fail(f"--id {new_id!r} must start with a letter or digit and hold only letters, digits, dots, hyphens and underscores")
    copy["trp_id"] = new_id
    if args.name:
        copy["name"] = args.name
    out = Path(args.out) if args.out else Path(f"{new_id}.trp.json")
    write_new(out, render_profile(copy), args.force)
    print(f"wrote {out}")
    return 0


def init_packs(args: argparse.Namespace, entries: list[dict[str, Any]]) -> int:
    """Pack mode. The new company profile extends each chosen pack by trp_id, version and digest and has an empty company layer."""
    if not args.id:
        args.id = DEFAULT_COMPANY_ID
    if not COMPANY_ID.match(args.id):
        return fail(f"--id {args.id!r} must start with a letter or digit and hold only letters, digits, dots, hyphens and underscores")
    refs: list[dict[str, str]] = []
    folders: list[Path] = []
    chosen: set[str] = set()
    for name in args.pack:
        entry = find_entry(entries, name)
        if entry["id"] in chosen:
            return fail(f"the pack {entry['id']} is named twice")
        chosen.add(entry["id"])
        profile, path = load_pack(entry, args.pack_path)
        refs.append({"trp_id": profile["trp_id"], "version": profile["version"], "digest": entry["digest"]})
        folder = path.resolve().parent
        if folder != packs_dir().resolve() and folder not in folders:
            folders.append(folder)
    new = {"trp_id": args.id, "spec_version": "0.8", "version": "0.1.0", "name": args.name or args.id,
           "description": "Company profile that extends " + ", ".join(r["trp_id"] for r in refs) + ".",
           "extends": refs}
    out = Path(args.out) if args.out else Path(f"{args.id}.trp.json")
    if out.exists() and not args.force:
        return fail(f"{out} exists. Pass --force to overwrite it")
    base_dirs = [str(f) for f in folders]
    trp.compose_profile(new, str(out), base_dirs, out.resolve().parent)  # refuses before anything is written
    write_new(out, render_profile(new), True)
    print(f"wrote {out}")
    for r in refs:
        print(f"extends {r['trp_id']} {r['version']} {r['digest']}")
    print()
    code = cmd_compose(argparse.Namespace(profile=str(out), base_dir=base_dirs, out=None, coverage=True))
    flags = "".join(f" --base-dir {shlex.quote(d)}" for d in base_dirs)
    print(f"\nNext, run: trp compose {shlex.quote(str(out))} --coverage{flags}")
    return code


def cmd_init(args: argparse.Namespace) -> int:
    try:
        entries = load_catalogs(args.catalog)
        if args.show:
            return cmd_show(find_entry(entries, args.show), args.pack_path)
        if args.list or args.search or args.tag or args.framework:
            found = library.search_entries(entries, args.search, args.tag, args.framework)
            print_entries(found)
            if not found:
                print("no pack matches", file=sys.stderr)
                return 1
            return 0
        if args.template:
            return init_template(args, entries)
        if args.pack:
            return init_packs(args, entries)
        args.template = DEFAULT_TEMPLATE  # bare trp init copies the default pack
        return init_template(args, entries)
    except (OSError, KeyError, ValueError, trp.UnsupportedProfileError, trp.InvalidProfileError, trp.InvalidJsonError) as exc:
        return fail(exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc))


def cmd_pack_digest(args: argparse.Namespace) -> int:
    try:
        profile = trp.load_json(args.file)
        if not isinstance(profile, dict):
            return fail("the file must hold a JSON object")
        print(library.pack_digest_pin(profile) if args.pin else library.pack_digest(profile))
    except (OSError, ValueError) as exc:
        return fail(str(exc))
    return 0


def reviews_paths(args: argparse.Namespace) -> tuple[Path, Path, Path]:
    tdir = Path(args.packs) if args.packs else packs_dir()
    reviews = Path(args.reviews) if getattr(args, "reviews", None) else tdir / "reviews"
    keys = Path(args.keys) if getattr(args, "keys", None) else reviews / "reviewers.json"
    return tdir, reviews, keys


def named_pack(tdir: Path, name: str) -> tuple[dict[str, Any], Path]:
    path = tdir / f"{name}.trp.json"
    if not path.is_file():
        known = ", ".join(n for n, _, _ in library.load_packs(tdir))
        raise KeyError(f"no pack named {name}. Known packs are {known}")
    return json.loads(path.read_text(encoding="utf-8")), path


def cmd_review_verify(args: argparse.Namespace) -> int:
    try:
        tdir, reviews, keys = reviews_paths(args)
        profile, _ = named_pack(tdir, args.name)
        results = library.review_results(args.name, profile, reviews, keys)
    except (OSError, KeyError, ValueError, library.ReviewError) as exc:
        return fail(str(exc))
    digest = library.pack_digest(profile)
    print(f"pack {args.name} digest {digest}")
    if not results:
        print("no review files")
    for r in results:
        if r["ok"]:
            c = r["claims"]
            print(f"valid    {r['file']}  {library.LEVEL_LABELS[c['level']]} by {c['reviewer']['name']} on {c['reviewed_on']}")
        else:
            print(f"invalid  {r['file']}  {r['reason']}")
    level = library.level_of(results)
    print(f"review level {library.LEVEL_LABELS[level]}")
    declared = profile.get("x_pack", {}).get("review", {}).get("level")
    if declared != level:
        print(f"the pack declares {declared} and the valid reviews support {level}", file=sys.stderr)
        return 1
    return 1 if any(not r["ok"] for r in results) else 0


def cmd_review_sign(args: argparse.Namespace) -> int:
    try:
        vtr = library.load_vtr()
        tdir, _, _ = reviews_paths(args)
        profile, _ = named_pack(tdir, args.name)
        review = trp.load_json(args.review)
        key = vtr.Key.load(args.key)
        jws = library.sign_review(profile, review, key, vtr)
        Path(args.out).write_text(jws + "\n", encoding="utf-8")
    except (OSError, KeyError, ValueError, library.ReviewError) as exc:
        return fail(str(exc))
    print(f"wrote {args.out}")
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    sys.argv = ["trp evaluate", *args.rest]
    trp.main()
    return 0


def coverage_text(table: dict[str, Any]) -> str:
    lines: list[str] = []
    for fw in table["frameworks"]:
        lines.append(f"{fw['framework']} {fw['version']}")
        width = max(len("Clause"), *(len(c["clause"]) for c in fw["clauses"]))
        lines.append(f"  {'Clause'.ljust(width)}  Requirements")
        for row in fw["clauses"]:
            lines.append(f"  {row['clause'].ljust(width)}  {', '.join(row['requirements'])}")
        lines.append("")
    if not table["frameworks"]:
        lines += ["No framework clause is covered.", ""]
    missing = table["requirements_without_clause"]
    lines.append("Requirements with no clause" + (": " + ", ".join(missing) if missing else ": none"))
    return "\n".join(lines)


def cmd_compose(args: argparse.Namespace) -> int:
    try:
        raw = trp.load_json(args.profile)
        composed = trp.compose_profile(raw, args.profile, args.base_dir, Path(args.profile).resolve().parent)
        text = json.dumps(composed, indent=2, ensure_ascii=False) + "\n"
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
    except (trp.UnsupportedProfileError, trp.InvalidProfileError, trp.InvalidJsonError, OSError) as exc:
        return fail(str(exc))
    if args.coverage:
        print(coverage_text(trp.coverage_table(composed)))
    elif not args.out:
        sys.stdout.write(text)
    return 0


GIT_PATHS = (".git", ".gitattributes", ".github", ".gitignore")
CHUNK = 1 << 20


class WeightsError(ValueError):
    """A set of weight files that cannot have a root digest."""


def _clean_relative(text: str) -> tuple[str, ...]:
    parts = tuple(text.split("/"))
    if text == "" or text.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise WeightsError(f"{text!r} is not a normalized relative path")
    return parts


def _name_parts(rel: Path) -> tuple[str, ...]:
    parts = rel.parts if rel.parts else (".",)
    for part in parts:
        try:
            part.encode("utf-8")
        except UnicodeEncodeError:
            raise WeightsError(f"{rel} is not valid Unicode") from None
    return tuple(parts)


def weights_manifest(paths: list[str], root: str | None = None, ignore: tuple[str, ...] = (),
                     ignore_git: bool = True) -> dict[str, Any]:
    """The file digests and the root digest of a model, as model-signing 1.1.1 derives them (TRP Section 3.10).

    One directory is walked in full. Files are named relative to root, or as "." when one file stands alone. The files
    are ordered by their path components as strings of code points, which is how model-signing orders the manifest,
    and the root digest is the SHA-256 of the file digests, 32 bytes each, in that order.
    """
    import hashlib
    ignored = [_clean_relative(x) for x in ((*GIT_PATHS,) if ignore_git else ()) + tuple(ignore)]
    if not paths:
        raise WeightsError("name a directory or at least one file")
    found: dict[tuple[str, ...], Path] = {}

    def skip(parts: tuple[str, ...]) -> bool:
        return any(parts[:len(i)] == i for i in ignored)

    first = Path(paths[0])
    if first.is_symlink():
        raise WeightsError(f"{first} is a symbolic link")
    if first.is_dir():
        if len(paths) != 1 or root is not None:
            raise WeightsError("a directory is the only PATH and takes no --root")
        top = first

        def walk(folder: Path) -> None:
            for child in sorted(folder.iterdir(), key=lambda c: c.name):
                parts = _name_parts(child.relative_to(top))
                if skip(parts):
                    continue
                if child.is_symlink():
                    raise WeightsError(f"{child} is a symbolic link")
                if child.is_dir():
                    walk(child)
                elif child.is_file():
                    found[parts] = child
                else:
                    raise WeightsError(f"{child} is neither a regular file nor a directory")

        walk(top)
    else:
        if root is None and len(paths) > 1:
            raise WeightsError("several files need --root, the folder their names are relative to")
        base = Path(root) if root is not None else None
        for text in paths:
            f = Path(text)
            if f.is_symlink():
                raise WeightsError(f"{f} is a symbolic link")
            if not f.is_file():
                raise WeightsError(f"{f} is not a regular file")
            if base is None:
                parts = (".",)
            else:
                try:
                    parts = _name_parts(f.resolve().relative_to(base.resolve()))
                except ValueError:
                    raise WeightsError(f"{f} is not below {base}") from None
            if skip(parts):
                continue
            if parts in found:
                raise WeightsError(f"{f} repeats the name {'/'.join(parts)}")
            found[parts] = f
    if not found:
        raise WeightsError("no file is left after the ignored paths")
    files = []
    root_hash = hashlib.sha256()
    for parts in sorted(found):
        h = hashlib.sha256()
        with open(found[parts], "rb") as fh:
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                h.update(chunk)
        root_hash.update(h.digest())
        files.append({"name": "/".join(parts), "sha256": h.hexdigest()})
    return {"root_digest_sha256": root_hash.hexdigest(), "files": files,
            "ignored": ["/".join(i) for i in ignored]}


def cmd_weights_digest(args: argparse.Namespace) -> int:
    try:
        result = weights_manifest(args.paths, args.root, tuple(args.ignore), not args.no_ignore_git)
    except (OSError, WeightsError) as exc:
        return fail(str(exc))
    print(json.dumps(result, indent=2) if args.json else result["root_digest_sha256"])
    return 0


def load_vtr() -> Any:
    if INSTALLED:
        from ..vtr import vtr
        return vtr
    assert ROOT is not None
    sys.path.insert(0, str(ROOT / "vtr" / "tools"))
    import vtr
    return vtr


def read_json_file(path: str | None) -> Any:
    return trp.load_json(path) if path else None


def relying_party_kwargs(vtr: Any, args: argparse.Namespace, key_status: Any, needs_age: bool = True) -> dict[str, Any]:
    """The relying party options that verify and verify-set share, under the names the verifier functions take."""
    kw: dict[str, Any] = {
        "now": args.now, "require_timestamp": args.require_timestamp, "require_inclusion": args.require_inclusion,
        "require_pq": args.require_pq, "require_attested_mode": args.require_attested_mode,
        "attesters": read_json_file(args.attesters), "mode_attestations": read_json_file(args.mode_attestations),
        "transparency_keys": read_json_file(args.transparency_keys), "key_status": key_status,
        "tsa_certs": [c for f in args.tsa_cert for c in vtr.load_certificates(Path(f).read_bytes())] or None,
        "halt": vtr.merge_expected_descendants(read_json_file(args.halt), read_json_file(args.expected_descendants)),
    }
    if args.clock_skew is not None:
        kw["clock_skew"] = args.clock_skew
    if args.nonce_store:
        if needs_age and args.max_age is None:
            raise ValueError(vtr.NONCE_STORE_NEEDS_AGE)
        kw["nonce_store"] = vtr.FileNonceStore(args.nonce_store, clock_skew=kw.get("clock_skew", vtr.DEFAULT_CLOCK_SKEW))
    return kw


def cmd_verify(args: argparse.Namespace) -> int:
    missing = missing_cryptography("verify")
    if missing is not None:
        return missing
    try:
        vtr = load_vtr()
    except ImportError as exc:
        return fail(f"verify needs the cryptography package ({exc}). {INSTALL_CRYPTOGRAPHY}")
    if args.halt and not args.profile:
        return fail("--halt needs --profile, because only a profile that declares halt applies a halt feed")
    if args.expected_descendants and not args.profile:
        return fail("--expected-descendants needs --profile, because only a profile that declares halt applies a halt feed")
    try:
        read = read_json_file  # strict UTF-8, no NaN or Infinity
        raw = Path(args.receipt).read_bytes()
        text = raw.decode("utf-8", "replace").strip()
        profile = trp.load_resolved(args.profile, args.base_dir) if args.profile else None
        kw = relying_party_kwargs(vtr, args, Path(args.key_status).read_text(encoding="utf-8").strip() if args.key_status else None)
        kw.update(profile=profile, evidence=read(args.evidence), allow_eddsa=args.allow_eddsa, max_age=args.max_age,
                  require_nonce=args.require_nonce, expect_nonce=args.expect_nonce)
        jwks = read(args.jwks)
        # A COSE_Sign1 file is either the bytes, which start with the tag byte 0xd2, or their base64url text.
        receipt = raw if raw[:1] == b"\xd2" else json.loads(text) if text.startswith("{") else text
        ok, reason = vtr.verify_any(receipt, jwks, **kw)
    except (OSError, ValueError) as exc:
        return fail(str(exc))
    if reason == vtr.PQ_UNAVAILABLE:  # the optional ML-DSA library is absent
        print(f"error: {reason}", file=sys.stderr)
        return 3
    print(reason)
    state = vtr._halt().receipt_report(receipt, jwks, profile, kw["halt"], args.now, args.allow_eddsa) if profile else None
    if state is not None:
        print("halt: " + vtr.canonical(state))
    return 0 if ok else 1


def render_set(result: dict[str, Any]) -> str:
    yes = {True: "yes", False: "no"}
    p = result["profile"]
    lines = [f"Receipt set for {result['subject']} against {p['id']} {p['version']}",
             f"Result      {result['result']}",
             f"Complete    {yes[result['complete']]}",
             f"Consistent  {yes[result['consistent']]}",
             f"Fresh       {yes[result['fresh']]}"
             + (f" (limit {result['max_receipt_age']} seconds)" if result["max_receipt_age"] is not None else ""),
             "", "Parties"]
    width = max((len(x["party"]) for x in result["parties"]), default=0)
    for x in result["parties"]:
        got = ", ".join(str(i) for i in x["receipts"])
        under = ", ".join(str(i) for i in x.get("delegates", []))
        lines.append(f"  {x['party'].ljust(width)}  {x['status']}" + (f", receipt {got}" if got else "")
                     + (f", delegate receipt {under}" if under else ""))
    if not result["parties"]:
        lines.append("  none")
    if "halt" in result:
        h = result["halt"]
        lines += ["", "Halt feed", f"  feed {'verified' if h['feed_verified'] else 'not verified'}, sequence {h['sequence']}, "
                  f"halt in effect {h['halt_in_effect']}, liveness age {h['liveness_age_seconds']}"
                  + (f", problem: {h['problem']}" if h["problem"] else "")]
    lines += ["", "Receipts"]
    for e in result["receipts"]:
        lines.append(f"  {e['index']}  {e['iss'] or 'unknown issuer'}  {e['status']}" + (f". {e['reason']}" if e["reason"] else "")
                     + (f"  delegated by {e['delegation']['root']} through {len(e['delegation']['chain'])} grant(s)" if "delegation" in e else ""))
    return "\n".join(lines)


def cmd_verify_set(args: argparse.Namespace) -> int:
    missing = missing_cryptography("verify-set")
    if missing is not None:
        return missing
    try:
        vtr = load_vtr()
    except ImportError as exc:
        return fail(f"verify-set needs the cryptography package ({exc}). {INSTALL_CRYPTOGRAPHY}")
    try:
        policy = trp.load_json(args.policy) if args.policy else {}
        if not isinstance(policy, dict):
            return fail("the policy must be a JSON object")
        receipts: list[Any] = []
        for path in args.receipts:
            text = Path(path).read_text(encoding="utf-8").strip()
            receipts += list(trp.parse_json_nested(text)) if text.startswith("[") else \
                [trp.parse_json_nested(text)] if text.startswith("{") else [text]
        key_status = trp.load_json(args.key_status) if args.key_status else policy.get("key_status")
        kw = relying_party_kwargs(vtr, args, key_status, needs_age=False)  # verify_set reads max_receipt_age from the policy too
        kw.pop("now")
        if args.clock_skew is None and policy.get("clock_skew") is not None:
            kw["clock_skew"] = policy["clock_skew"]
        result = vtr.verify_set(
            receipts, trp.load_json(args.keys), trp.load_resolved(args.profile, args.base_dir),
            args.subject if args.subject is not None else policy.get("subject"),
            now=args.now if args.now is not None else policy.get("now"),
            max_receipt_age=args.max_age if args.max_age is not None else policy.get("max_receipt_age"),
            required_parties=policy.get("required_parties"), modes=policy.get("modes", ["enforced"]),
            period=policy.get("period"), allow_eddsa=args.allow_eddsa or policy.get("allow_eddsa") is True,
            admissions=trp.load_json(args.admissions) if args.admissions else policy.get("admissions"),
            grants=trp.load_json(args.grants) if args.grants else policy.get("grants"),
            **{**kw, "require_pq": kw["require_pq"] or policy.get("require_pq") is True,
               "require_attested_mode": kw["require_attested_mode"] or policy.get("require_attested_mode") is True,
               "attesters": kw["attesters"] if args.attesters else policy.get("attesters"),
               "mode_attestations": kw["mode_attestations"] if args.mode_attestations else policy.get("mode_attestations"),
               "halt": kw["halt"] if args.halt else vtr.merge_expected_descendants(
                   policy.get("halt"), read_json_file(args.expected_descendants))})
    except (OSError, ValueError) as exc:
        return fail(str(exc))
    print(json.dumps(result, indent=2) if args.json else render_set(result))
    return 0 if result["result"] == "meets" else 1


def load_evidence_sources() -> Any:
    if INSTALLED:
        from ..vtr import evidence_sources
        return evidence_sources
    load_vtr()
    import evidence_sources
    return evidence_sources


def cmd_import_evidence(args: argparse.Namespace) -> int:
    missing = missing_cryptography("import-evidence")
    if missing is not None:
        return missing
    try:
        es = load_evidence_sources()
    except ImportError as exc:
        return fail(f"import-evidence needs the cryptography package ({exc}). {INSTALL_CRYPTOGRAPHY}")
    try:
        profile = trp.load_resolved(args.profile, args.base_dir)
        kinds = {s["source"]: s["type"] for s in profile.get("evidence_sources", [])}
        objects = {}
        for spec in args.source:
            label, sep, path = spec.partition("=")
            if not sep or label not in kinds:
                return fail(f"--source {spec} names no evidence source of the profile")
            objects[label] = es.read_object(path, kinds[label])
        result = es.evidence_from_sources(profile, objects, trp.load_json(args.keys),
                                          trp.load_json(args.evidence) if args.evidence else None, args.now, args.subject,
                                          trp.load_json(args.anchors) if args.anchors else None, args.nonce)
    except (OSError, ValueError) as exc:
        return fail(str(exc))
    for r in result["report"]:
        detail = ", ".join(r["fields"]) if r["status"] == "accepted" else r["reason"]
        print(f"{r['source']}  {r['type']}  {r['status']}" + (f"  {detail}" if detail else ""), file=sys.stderr)
    for name in result["removed"]:
        print(f"removed {name}, which an evidence source supplies", file=sys.stderr)
    if args.report:
        Path(args.report).write_text(json.dumps({"report": result["report"], "removed": result["removed"]}, indent=2) + "\n",
                                     encoding="utf-8")
    print(json.dumps(result["evidence"], indent=2))
    return 0


def cmd_lineage(args: argparse.Namespace) -> int:
    try:
        es = load_evidence_sources()
    except ImportError as exc:
        return fail(f"lineage needs the cryptography package ({exc}). Install trust-requirements-profile[receipts]")
    lin, vtr = es._lineage, es.vtr
    try:
        if args.lineage_command == "keygen":
            return lin.cli_keygen(args, vtr)
        if args.lineage_command == "sign":
            return lin.cli_sign(args, vtr, es)
        return lin.cli_verify(args, vtr, es)
    except (OSError, ValueError, KeyError) as exc:
        return fail(str(exc))


def cmd_demo(args: argparse.Namespace) -> int:
    if INSTALLED:
        from . import trp_demo
    else:
        import trp_demo
    return trp_demo.main_demo(args.name, args.list, args.json, args.out, args.data)


def add_relying_party_options(parser: argparse.ArgumentParser, key_status_help: str) -> None:
    """The options of vtr/tools/vtr_verify.py that verify and verify-set pass through, with the same names."""
    parser.add_argument("--now", type=int, help="verification time in Unix seconds, default the current time")
    parser.add_argument("--max-age", type=int, help="refuse a receipt whose iat is older than this many seconds")
    parser.add_argument("--clock-skew", type=int, help="seconds of clock difference to tolerate")
    parser.add_argument("--key-status", metavar="FILE", help=key_status_help)
    parser.add_argument("--tsa-cert", action="append", default=[], metavar="FILE",
                        help="a PEM or DER certificate of a trusted time-stamping authority, repeatable")
    parser.add_argument("--require-timestamp", action="store_true", help="refuse a receipt with no RFC 3161 time stamp token")
    parser.add_argument("--require-inclusion", action="store_true", help="refuse a receipt with no issuer log inclusion proof")
    parser.add_argument("--transparency-keys", metavar="FILE", help="JSON Web Key Set of the trusted SCITT transparency services")
    parser.add_argument("--require-pq", action="store_true", help="refuse a receipt with no valid ML-DSA signature")
    parser.add_argument("--require-attested-mode", action="store_true",
                        help="count an enforced receipt only when a valid mode attestation covers it")
    parser.add_argument("--attesters", metavar="FILE", help="JSON object mapping each accepted attester to its key set")
    parser.add_argument("--mode-attestations", metavar="FILE", help="JSON array of mode attestations, compact JWS")
    parser.add_argument("--nonce-store", metavar="PATH", help="file of the replay store, needs --max-age")
    parser.add_argument("--halt", metavar="FILE", help="JSON object with the halt feed, liveness token and quiescence certificates "
                        "that a profile with an halt declaration needs")
    parser.add_argument("--expected-descendants", metavar="FILE",
                        help="JSON object from each root authorization id to the instance ids the relying party expects under it")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="trp", description="Copy, evaluate and verify Trust Requirements Profiles with the "
                                     "reference tools.")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="write a company profile that extends packs, or copy a pack as a template",
                          description="Pack mode, --pack NAME --id COMPANY_ID, writes a company profile that extends each pack "
                          "by trp_id, version and digest. Copy mode, --template NAME, writes a copy of one pack that you own "
                          "with no link back to the pack. The command reads local files and makes no network request.")
    mode = init.add_mutually_exclusive_group()
    mode.add_argument("--pack", action="append", metavar="NAME", help="a pack to extend, a short name or a full "
                      "urn:trp:pack:PUBLISHER:NAME, repeatable")
    mode.add_argument("--template", metavar="NAME", help="a pack to copy into a profile that you own")
    init.add_argument("--id", metavar="COMPANY_ID", help="the trp_id of the new profile, default my-company with --pack and my-PACK with --template")
    init.add_argument("--name", metavar="DISPLAY_NAME", help="the display name of the new profile")
    init.add_argument("--catalog", action="append", default=[], metavar="FILE",
                      help="a catalog index to read in addition to the built-in one, repeatable")
    init.add_argument("--pack-path", action="append", default=[], metavar="DIR",
                      help="a folder that holds pack files listed in a catalog, repeatable")
    init.add_argument("--list", action="store_true", help="list the packs of every catalog")
    init.add_argument("--search", metavar="TERM", help="list the packs whose name, title, description, tags, sectors or "
                      "frameworks contain every word of TERM")
    init.add_argument("--tag", help="list the packs that carry this tag")
    init.add_argument("--framework", help="list the packs whose crosswalk names a framework that contains this text")
    init.add_argument("--show", metavar="NAME", help="print the requirements, crosswalk, review level and sources of a pack")
    init.add_argument("--out", help="file to write, default COMPANY_ID.trp.json with --pack and the pack file name with --template")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")
    init.set_defaults(func=cmd_init)

    tpl = sub.add_parser("pack", help="digest and review a pack",
                         description="Compute the digest of a pack and check or sign the reviews of a pack "
                         "(docs/PACK_LIBRARY.md).")
    tsub = tpl.add_subparsers(dest="pack_command", required=True)
    td = tsub.add_parser("digest", help="print the digest that a review signs")
    td.add_argument("file")
    td.add_argument("--pin", action="store_true", help="print the digest as sha256: and 64 hexadecimal characters, the form of "
                    "the digest member of an extends reference and of a catalog entry")
    td.set_defaults(func=cmd_pack_digest)
    for verb, helptext in (("review-verify", "check the reviews of a pack against its digest"),
                           ("review-sign", "sign a review of a pack")):
        sp = tsub.add_parser(verb, help=helptext)
        sp.add_argument("name", metavar="NAME", help="pack name")
        sp.add_argument("--packs", metavar="DIR", help="packs folder, default the packaged or source packs")
        if verb == "review-verify":
            sp.add_argument("--reviews", metavar="DIR", help="folder of review files, default reviews/ in the packs folder")
            sp.add_argument("--keys", metavar="FILE", help="reviewer key sets, default reviewers.json in the reviews folder")
            sp.set_defaults(func=cmd_review_verify)
        else:
            sp.add_argument("--key", required=True, metavar="PEM", help="the reviewer's private key, a PEM file")
            sp.add_argument("--review", required=True, metavar="FILE", help="JSON with iss, level, reviewer, reviewed_on and scope")
            sp.add_argument("--out", required=True, metavar="FILE", help="file that receives the compact JWS")
            sp.set_defaults(func=cmd_review_sign)

    ev = sub.add_parser("evaluate", help="evaluate evidence against a profile", add_help=False,
                        description="Usage trp evaluate [--base-dir DIR] [--resolve-only] PROFILE EVIDENCE. Runs tools/evaluate.py.")
    ev.add_argument("rest", nargs=argparse.REMAINDER)
    ev.set_defaults(func=cmd_evaluate)

    comp = sub.add_parser("compose", help="resolve a profile that extends one or more bases into one profile",
                          description="Resolve extends (TRP Section 7) and write the consolidated profile with its composition record.")
    comp.add_argument("profile")
    comp.add_argument("--base-dir", action="append", default=[], metavar="DIR",
                      help="folder to search for the bases, repeatable. The profile's folder and the packs follow.")
    comp.add_argument("--out", metavar="FILE", help="file that receives the consolidated profile")
    comp.add_argument("--coverage", action="store_true", help="print the clauses covered for each framework and the requirements with no clause")
    comp.set_defaults(func=cmd_compose)

    ver = sub.add_parser("verify", help="verify a Verifiable Trust Receipt")
    ver.add_argument("receipt")
    ver.add_argument("--jwks", required=True)
    ver.add_argument("--profile")
    ver.add_argument("--base-dir", action="append", default=[], metavar="DIR",
                     help="folder to search for the base of an extends profile, repeatable")
    ver.add_argument("--evidence")
    ver.add_argument("--allow-eddsa", action="store_true", help="accept Ed25519 signatures")
    add_relying_party_options(ver, "a signed key status list, the compact JWS an issuer publishes at /.well-known/vtr-key-status.jwt")
    ver.add_argument("--require-nonce", action="store_true", help="refuse a receipt that carries no nonce")
    ver.add_argument("--expect-nonce", help="refuse a receipt whose nonce is not this value")
    ver.set_defaults(func=cmd_verify)

    vset = sub.add_parser("verify-set", help="verify receipts from several issuers against one owner profile",
                          description="Verify a receipt set against one owner profile (TRP Section 16.2). The exit "
                          "code is 0 when the set meets the profile, 1 when it does not and 2 when an input is malformed.")
    vset.add_argument("profile")
    vset.add_argument("receipts", nargs="+", help="files with a compact JWS, a batched receipt or a JSON array of receipts")
    vset.add_argument("--keys", required=True, help="JSON object mapping each issuer to the key set you keep for it")
    vset.add_argument("--subject", help="the subject every receipt must name, or subject in the policy")
    vset.add_argument("--policy", help="JSON object with subject, now, max_receipt_age, required_parties, modes, "
                      "period, allow_eddsa, admissions, grants and halt")
    vset.add_argument("--admissions", metavar="FILE", help="JSON array of admission statements, compact JWS")
    vset.add_argument("--grants", metavar="FILE", help="JSON array of delegation grants, compact JWS")
    add_relying_party_options(vset, "JSON object mapping each issuer to its signed key status list")
    vset.add_argument("--base-dir", action="append", default=[], metavar="DIR",
                      help="folder to search for the base of an extends profile, repeatable")
    vset.add_argument("--allow-eddsa", action="store_true", help="accept Ed25519 signatures")
    vset.add_argument("--json", action="store_true", help="print the result object")
    vset.set_defaults(func=cmd_verify_set)

    imp = sub.add_parser("import-evidence", help="turn verified receipts in other formats into evidence",
                         description="Check each foreign receipt the profile names in evidence_sources and print the "
                         "evidence with the fields each verified source supplies (TRP Section 3.9).")
    imp.add_argument("profile")
    imp.add_argument("--keys", required=True, help="JSON object mapping each issuer to the key set you keep for it")
    imp.add_argument("--source", action="append", default=[], metavar="LABEL=FILE",
                     help="the foreign object for one evidence source, repeatable")
    imp.add_argument("--evidence", help="evidence the provider supplied directly")
    imp.add_argument("--subject", help="the subject every source must be about")
    imp.add_argument("--nonce", help="the nonce you issued for this evaluation, which gpu-attestation, tee-attestation and "
                     "model-inspection sources are checked against")
    imp.add_argument("--now", type=int, help="verification time in Unix seconds, default the current time")
    imp.add_argument("--anchors", help="JSON object mapping each act log service to the chain head digests you know "
                     "from its daily anchors")
    imp.add_argument("--report", help="file that receives the report for each source")
    imp.add_argument("--base-dir", action="append", default=[], metavar="DIR",
                     help="folder to search for the base of an extends profile, repeatable")
    imp.set_defaults(func=cmd_import_evidence)

    wd = sub.add_parser("weights-digest", help="compute the root digest of model weight files",
                        description="Print the root digest of the weight files an enforcement point loads, as model-signing "
                        "1.1.1 computes the subject digest of a signature (TRP Section 3.10).")
    wd.add_argument("paths", nargs="+", metavar="PATH", help="one directory, or one or more files")
    wd.add_argument("--root", help="the folder that file names are relative to, for several files")
    wd.add_argument("--ignore", action="append", default=[], metavar="REL",
                    help="a path below the root to leave out with everything under it, repeatable")
    wd.add_argument("--no-ignore-git", action="store_true",
                    help="hash .git, .gitattributes, .github and .gitignore too")
    wd.add_argument("--json", action="store_true", help="print every file digest and the ignored paths")
    wd.set_defaults(func=cmd_weights_digest)

    lg = sub.add_parser("lineage", help="sign and verify model lineage records",
                        description="Create and check signed model lineage records with local test keys (Section 17.2 of the specification).")
    lsub = lg.add_subparsers(dest="lineage_command", required=True)
    lk = lsub.add_parser("keygen", help="write a test key pair")
    lk.add_argument("--out", required=True, metavar="PREFIX", help="writes PREFIX.pem and PREFIX.jwk.json")
    lk.add_argument("--alg", default="ES256", choices=["ES256", "Ed25519"])
    ls = lsub.add_parser("sign", help="sign one lineage record")
    ls.add_argument("--key", required=True, metavar="PEM", help="the operator's private key")
    ls.add_argument("--approver", action="append", default=[], metavar="PEM", help="an approver's private key, repeatable")
    ls.add_argument("--parent", required=True)
    ls.add_argument("--child", required=True)
    ls.add_argument("--run-manifest", required=True, metavar="FILE")
    ls.add_argument("--run-kind", required=True, choices=["pretraining", "fine_tuning", "distillation", "merge", "agent_self_modification"])
    ls.add_argument("--evaluations", metavar="FILE", help="JSON array of evaluations")
    ls.add_argument("--assurance-level", default="L1", choices=["L1", "L2", "L3", "L4"])
    ls.add_argument("--started-at", required=True)
    ls.add_argument("--finished-at", required=True)
    ls.add_argument("--out", required=True)
    lv = lsub.add_parser("verify", help="check records and walk the chain")
    lv.add_argument("records", nargs="+", metavar="RECORD")
    lv.add_argument("--jwks", required=True, help="key set with the operator and approver public keys")
    lv.add_argument("--root", required=True, help="the declared root model digest")
    lv.add_argument("--loaded", required=True, help="the digest of the loaded weights")
    lv.add_argument("--run-manifest", action="append", default=[], metavar="FILE")
    lv.add_argument("--approver", action="append", default=[], metavar="THUMBPRINT")
    lv.add_argument("--issuer-key", action="append", default=[], metavar="THUMBPRINT")
    lv.add_argument("--harness", action="append", default=[], metavar="DIGEST")
    lv.add_argument("--signed-weights", action="append", default=[], metavar="DIGEST",
                    help="a weights digest whose signature you verified, for example with a model-signing source. The chain verifies only when --loaded is one of them")
    lv.add_argument("--min-approvals", type=int, default=1)
    lv.add_argument("--json", action="store_true")
    lg.set_defaults(func=cmd_lineage)

    demo = sub.add_parser("demo", help="run a recorded demo that verifies on your machine",
                          description="Run an offline demo. Every evaluation and receipt verification runs now, and the "
                          "exit code is 0 when each expected pass passes and each expected failure fails.")
    demo.add_argument("name", nargs="?", help="demo name, default sovereignty")
    demo.add_argument("--list", action="store_true", help="list the demos")
    demo.add_argument("--json", action="store_true", help="print machine output")
    demo.add_argument("--out", help="folder that receives the profile, evidence, receipts and key set, which the demo then verifies")
    demo.add_argument("--data", help="folder of demo data to run instead of the packaged data")
    demo.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "evaluate":
        # The evaluator reads its own options, including a leading --base-dir or --resolve-only.
        args = argparse.Namespace(command="evaluate", func=cmd_evaluate, rest=argv[1:])
    else:
        args = build_parser().parse_args(argv)
    code = args.func(args)
    sys.exit(code)


if __name__ == "__main__":
    main()
