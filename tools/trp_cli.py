#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""The trp command for the TRP (Trust Requirements Profile) reference tools.

    trp init [--template NAME] [--id COMPANY_ID] [--out FILE] [--force]
    trp init --list
    trp evaluate PROFILE EVIDENCE
    trp verify RECEIPT --jwks JWKS [--profile P --evidence E] [relying party options]
    trp verify-set PROFILE RECEIPT... --keys ISSUERS [--subject S] [--policy F] [--now T] [--max-age S]
                   [--admissions FILE] [--grants FILE] [relying party options] [--json]
    trp import-evidence PROFILE --keys ISSUERS --source LABEL=FILE ... [--evidence E] [--anchors A] [--report FILE]
    trp demo [sovereignty] [--list] [--json] [--out DIR]

init copies a starter pack into a profile that you own. The copy drops the x_pack member, takes its own trp_id, which is
my- followed by the trp_id of the pack unless --id names one, and goes to the file TRP_ID.trp.json unless --out names
one. evaluate runs the reference evaluator in tools/evaluate.py.

verify-set checks receipts from several issuers against one owner profile as a receipt set (TRP Section 16.2). The
set meets the profile only when every required party returned a valid, fresh receipt for the same subject and the same
profile digest whose standing is meets. A missing, refused or stale receipt never counts as a pass. --admissions and
--grants each name a JSON array of compact JWS, the admission statements that chain from the profile's trust anchors to
further issuers and the delegation grants that the receipts of delegates name (TRP Section 16.3).

The relying party options of verify and verify-set carry the names of the options of vtr/tools/vtr_verify.py.
Both take --now, --max-age, --clock-skew, --key-status, --tsa-cert, --require-timestamp, --require-inclusion,
--transparency-keys, --require-pq, --require-attested-mode, --attesters, --mode-attestations and --nonce-store. verify
alone takes --require-nonce and --expect-nonce. --nonce-store needs --max-age.

import-evidence checks receipts and attestations in other formats that the profile names in evidence_sources (a
SCITT signed statement, an in-toto Simple Verification Result, a Vaara receipt, an Acta receipt or an act log receipt
of draft-gaip-act-receipt-00) and prints the
evidence with the fields each verified source supplies (TRP Section 3.9). A source that fails a check supplies no
field, so the profile's on_missing and the inconclusive rule govern.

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
import sys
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

COMPANY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
DEFAULT_TEMPLATE = "nist-ai-rmf"

# ---------------------------------------------------------------------------
# Packs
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


def pack_index() -> list[dict[str, Any]]:
    entries = json.loads((packs_dir() / "index.json").read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise ValueError("packs/index.json must be a list")
    return entries


def pack_path(entry: dict[str, Any]) -> Path:
    file = entry["file"]
    if not isinstance(file, str) or file != Path(file).name:
        raise ValueError(f"pack file {file!r} must be a file name with no folder")
    return packs_dir() / file


def load_pack(name: str) -> tuple[dict[str, Any], Path]:
    for entry in pack_index():
        if entry.get("name") == name:
            path = pack_path(entry)
            return json.loads(path.read_text(encoding="utf-8")), path
    known = ", ".join(str(e.get("name")) for e in pack_index())
    raise KeyError(f"no pack named {name}. Known packs are {known}")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


INSTALL_CRYPTOGRAPHY = ('install it in the current environment with pip install "trust-requirements-profile[receipts]" '
                        'or, from a source checkout, pip install -e ".[receipts]"')


def missing_cryptography(command: str) -> int | None:
    """Exit code 2 after one error line when the cryptography package is absent, otherwise None."""
    try:
        import cryptography  # noqa: F401  the receipt library imports it only when it signs or verifies
    except ImportError:
        return fail(f"{command} needs the cryptography package, {INSTALL_CRYPTOGRAPHY}")
    return None


def init_template(args: argparse.Namespace) -> int:
    """Copy mode. The new profile is the pack content without x_pack, owned by the user, with nothing that links back to
    the pack. --id replaces the trp_id of the copy."""
    profile, _ = load_pack(args.template)
    copy = {k: v for k, v in profile.items() if k != "x_pack"}
    new_id = args.id or f"my-{profile['trp_id']}"  # a copy never keeps the pack's trp_id, so it cannot shadow the pack
    if not COMPANY_ID.match(new_id):
        return fail(f"--id {new_id!r} must start with a letter or digit and hold only letters, digits, dots, hyphens and underscores")
    copy["trp_id"] = new_id
    out = Path(args.out) if args.out else Path(f"{new_id}.trp.json")
    if out.exists() and not args.force:
        return fail(f"{out} exists. Pass --force to overwrite it")
    out.write_text(json.dumps(copy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    try:
        if args.list:
            entries = pack_index()
            width = max((len(str(e["name"])) for e in entries), default=0)
            for e in entries:
                print(f"{str(e['name']).ljust(width)}  {e['title']}  [{e['status']}]")
            return 0
        args.template = args.template or DEFAULT_TEMPLATE  # bare trp init copies the default pack
        return init_template(args)
    except (OSError, KeyError, ValueError) as exc:
        return fail(exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc))


def cmd_evaluate(args: argparse.Namespace) -> int:
    sys.argv = ["trp evaluate", *args.rest]
    trp.main()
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
               "mode_attestations": kw["mode_attestations"] if args.mode_attestations else policy.get("mode_attestations")})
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
                                          trp.load_json(args.anchors) if args.anchors else None)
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="trp", description="Copy, evaluate and verify Trust Requirements Profiles with the "
                                     "reference tools.")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="copy a starter pack into a profile that you own")
    init.add_argument("--template", metavar="NAME", help=f"the pack to copy, default {DEFAULT_TEMPLATE}")
    init.add_argument("--id", metavar="COMPANY_ID", help="the trp_id of the new profile, default my- followed by the trp_id of the pack")
    init.add_argument("--list", action="store_true", help="list the packs")
    init.add_argument("--out", help="file to write, default TRP_ID.trp.json in the current directory")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")
    init.set_defaults(func=cmd_init)

    ev = sub.add_parser("evaluate", help="evaluate evidence against a profile", add_help=False,
                        description="Usage trp evaluate [--base-dir DIR] [--resolve-only] PROFILE EVIDENCE. Runs tools/evaluate.py.")
    ev.add_argument("rest", nargs=argparse.REMAINDER)
    ev.set_defaults(func=cmd_evaluate)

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
                      "period, allow_eddsa, admissions and grants")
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
    imp.add_argument("--now", type=int, help="verification time in Unix seconds, default the current time")
    imp.add_argument("--anchors", help="JSON object mapping each act log service to the chain head digests you know "
                     "from its daily anchors")
    imp.add_argument("--report", help="file that receives the report for each source")
    imp.add_argument("--base-dir", action="append", default=[], metavar="DIR",
                     help="folder to search for the base of an extends profile, repeatable")
    imp.set_defaults(func=cmd_import_evidence)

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
