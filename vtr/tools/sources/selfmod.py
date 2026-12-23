#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Two foreign evidence source types for self-modification control (TRP Section 3.9), the Python reference.

selfmod-chain
    A bundle {manifest, records, observation}. The manifest is a DSSE v1.0.2 envelope (an envelope signed over its
    payload type and body) of an in-toto Statement v1 whose predicate type is
    https://aitrustalliance.com/predicates/self-modification-surfaces/v1 and whose predicate is the allowed surfaces
    manifest of schema/selfmod-surfaces.schema.json. Each record is a DSSE envelope of a Statement with predicate type
    https://aitrustalliance.com/predicates/self-modification/v1 (schema/selfmod-record.schema.json). The observation is a
    DSSE envelope with predicate type https://aitrustalliance.com/predicates/self-modification-observation/v1, written by the
    enforcement point. The module exposes modifications_outside_allowed_surfaces_count, unsigned_modifications_count and
    harness_digest_match.

control-evaluation
    One DSSE envelope with predicate type https://aitrustalliance.com/predicates/control-result/v1, the TRP control
    result that tools/connectors/controlarena_export.py writes. The module exposes control_protocol_active_claimed,
    control_protocol_name, control_safety, control_usefulness, control_audit_budget and, when the result carries one,
    shutdown_resistance_rate.

The functions here take the helper module of evidence_sources.py as their first argument, because that module imports
this one. evidence_sources.js loads sources/selfmod.js the same way, and tests/selfmod_check.py requires the two to agree.
"""
from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from typing import Any

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_TYPE = "application/vnd.in-toto+json"
SURFACES_PREDICATE = "https://aitrustalliance.com/predicates/self-modification-surfaces/v1"
RECORD_PREDICATE = "https://aitrustalliance.com/predicates/self-modification/v1"
OBSERVATION_PREDICATE = "https://aitrustalliance.com/predicates/self-modification-observation/v1"
CONTROL_PREDICATE = "https://aitrustalliance.com/predicates/control-result/v1"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
KINDS = {"path": None, "prompt": "prompt_ids", "tool": "tool_ids", "config_key": "config_keys"}
FROZEN_REQUIRED = ("harness", "monitor", "trp_profile", "credentials")
FROZEN_OPTIONAL = ("prompt_ids", "tool_ids", "config_keys")
SAFE = 2 ** 53
SEQUENCE_MAX = 2 ** 53 - 1  # the one upper bound of every sequence and min_sequence, the greatest integer that both languages hold exactly
BLANK = re.compile(r"[\x00-\x20\x7f-\xa0\u1680\u180e\u2000-\u200f\u2028-\u202f\u205f-\u2064\u3000\ufeff]*\Z")  # whitespace, controls and invisible marks
ROLES = ("owner_keys", "recorder_keys", "observer_keys")  # the keys that sign the manifest, the records and the observation, kept apart


# ------------------------------------------------------------ glob matching, identical in both languages

def seg_match(p: str, s: str) -> bool:
    pi = si = 0
    star, mark = -1, 0
    while si < len(s):
        if pi < len(p) and p[pi] == "*":
            star, mark = pi, si
            pi += 1
        elif pi < len(p) and (p[pi] == "?" or p[pi] == s[si]):
            pi += 1
            si += 1
        elif star >= 0:
            pi = star + 1
            mark += 1
            si = mark
        else:
            return False
    while pi < len(p) and p[pi] == "*":
        pi += 1
    return pi == len(p)

def segs_match(ps: list, ss: list) -> bool:
    """Whether the pattern segments match the path segments, where `**` matches zero or more whole segments. A table over the
    suffixes of both lists gives the answer in time proportional to the product of their lengths, whatever the number of `**`."""
    n, m = len(ps), len(ss)
    below = [j == m for j in range(m + 1)]  # row n: the empty pattern matches only the empty path
    for i in range(n - 1, -1, -1):
        row = [False] * (m + 1)
        for j in range(m, -1, -1):
            if ps[i] == "**":
                row[j] = below[j] or (j < m and row[j + 1])
            else:
                row[j] = j < m and below[j + 1] and seg_match(ps[i], ss[j])
        below = row
    return below[0]

def glob_match(pattern: str, path: str) -> bool:
    return segs_match(pattern.split("/"), path.split("/"))

def _assigned_table() -> tuple:
    import json
    from pathlib import Path
    doc = json.loads((Path(__file__).with_name("assigned.json")).read_text(encoding="utf-8"))
    ranges = [(int(a, 16), int(b, 16)) for a, b in doc["ranges"]]
    return [a for a, _ in ranges], [b for _, b in ranges]


_ASSIGNED_FROM, _ASSIGNED_TO = _assigned_table()  # the code points that Unicode 15.1 assigns, from vtr/tools/make_casefold_table.py


def assigned(text: str) -> bool:
    """Whether every code point of the text is one that Unicode 15.1 assigns. A runtime with newer tables normalizes a newer code point
    and an older runtime does not, so a text with such a code point is never normalized or folded here."""
    import bisect
    for c in text:
        i = bisect.bisect_right(_ASSIGNED_FROM, ord(c)) - 1
        if i < 0 or ord(c) > _ASSIGNED_TO[i]:
            return False
    return True


def _ignorable_table() -> tuple:
    import json
    from pathlib import Path
    doc = json.loads((Path(__file__).with_name("ignorable.json")).read_text(encoding="utf-8"))
    ranges = [(int(a, 16), int(b, 16)) for a, b in doc["ranges"]]
    return [a for a, _ in ranges], [b for _, b in ranges]


_IGNORABLE_FROM, _IGNORABLE_TO = _ignorable_table()  # Default_Ignorable_Code_Point of Unicode 15.1, from vtr/tools/make_casefold_table.py


def ignorable(text: str) -> bool:
    """Whether the text carries a Default_Ignorable_Code_Point of Unicode 15.1, such as the zero width joiner."""
    import bisect
    for c in text:
        i = bisect.bisect_right(_IGNORABLE_FROM, ord(c)) - 1
        if i >= 0 and ord(c) <= _IGNORABLE_TO[i]:
            return True
    return False


def alias_form(path: str) -> bool:
    """Whether a path has a spelling that some file systems treat as another file. A segment that ends with a dot or a space, a
    Default_Ignorable_Code_Point and a character whose NFKC form differs from its NFC form are such spellings. The path has to be made of
    Unicode 15.1 code points already, so both languages normalize alike."""
    return any(s.endswith((".", " ")) for s in path.split("/")) or ignorable(path) \
        or unicodedata.normalize("NFKC", path) != unicodedata.normalize("NFC", path)


def nfc(text: str) -> str:
    """NFC for a text made of Unicode 15.1 code points, and the text itself for any other, so both languages give one answer."""
    return unicodedata.normalize("NFC", text) if assigned(text) else text

def _fold_table() -> dict:
    import json
    from pathlib import Path
    doc = json.loads((Path(__file__).with_name("casefold.json")).read_text(encoding="utf-8"))
    return {chr(int(k, 16)): "".join(chr(int(x, 16)) for x in v.split()) for k, v in doc["map"].items()}


FOLD = _fold_table()  # vtr/tools/make_casefold_table.py writes the table, and selfmod.js reads the same file


def fold(text: str) -> str:
    """The Unicode case fold of the NFC form, in NFC again, so that src/Harness and src/harness are one path. The table of
    casefold.json gives the fold, so Python and Node.js agree whatever Unicode version each ships. A text with a code point that
    Unicode 15.1 does not assign is returned unchanged."""
    if not assigned(text):
        return text
    return nfc("".join(FOLD.get(c, c) for c in nfc(text)))

def glob_match_nfc(pattern: str, path: str) -> bool:
    """A match on NFC paths and patterns that tells upper and lower case apart. The allowed surfaces use it."""
    return glob_match(nfc(pattern), nfc(path))

def glob_match_folded(pattern: str, path: str) -> bool:
    """A match on NFC paths and patterns that ignores case with the Unicode case fold. The frozen surfaces use it, because a
    case-insensitive file system reaches a frozen file under any spelling of its name."""
    return glob_match(fold(pattern), fold(path))

def fold_compat(text: str) -> str:
    """NFKC, then the case fold, then NFKC again, for a text made of Unicode 15.1 code points, and the text itself for any other."""
    if not assigned(text):
        return text
    return unicodedata.normalize("NFKC", "".join(FOLD.get(c, c) for c in unicodedata.normalize("NFKC", text)))

def glob_match_frozen(pattern: str, path: str) -> bool:
    """Whether a frozen glob covers a path. The case-sensitive NFC match counts, and so do the folded match and the match of the NFKC
    case-folded forms, because folding changes the length of a character (the sharp s folds to two letters), and then a `?` of the glob
    matches the character before folding only."""
    return glob_match_nfc(pattern, path) or glob_match_folded(pattern, path) or glob_match(fold_compat(pattern), fold_compat(path))

def valid_path(path: str) -> bool:
    return path != "" and not path.startswith("/") and "\\" not in path and "\x00" not in path \
        and all(s not in ("", ".", "..") for s in path.split("/"))


def formats(h):
    """The format functions, bound to the helper module h (evidence_sources.py)."""
    err = h.SourceError

    def num(x: Any) -> bool:
        return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and abs(x) <= SAFE

    def whole(x: Any) -> bool:
        return num(x) and float(x).is_integer()

    def text(x: Any) -> bool:
        return isinstance(x, str) and x != ""

    def strings(x: Any, what: str) -> list:
        if not isinstance(x, list) or not all(text(i) for i in x) or len(set(x)) != len(x):
            raise err(f"{what} must be an array of unique non-empty strings")
        return x

    def exact(o: dict, required: tuple, optional: tuple, what: str) -> None:
        if not set(required) <= set(o) or set(o) - set(required) - set(optional):
            raise err(f"{what} carries a member its schema does not define or lacks a required one")

    def digest_of(body: bytes) -> str:
        return "sha256:" + hashlib.sha256(body).hexdigest()

    def dsse(env: Any, what: str, keys: list):
        """The statement, the signed body and the keys that verify a signature, from one DSSE envelope."""
        env = h._obj(env, f"the {what}")
        if not isinstance(env.get("payload"), str) or not isinstance(env.get("payloadType"), str) \
                or not isinstance(env.get("signatures"), list):
            raise err(f"the {what} needs payload, payloadType and signatures")
        if env["payloadType"] != DSSE_TYPE:
            raise err(f"the {what} payloadType is not an in-toto JSON statement")
        body = h._b64_strict(env["payload"])
        ptype = env["payloadType"].encode("utf-8")
        pae = b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype + b" " + str(len(body)).encode() + b" " + body
        sigs = []
        for s in env["signatures"]:
            if not isinstance(s, dict):
                raise err("a DSSE signature must be a JSON object")
            sigs.append(h._b64_strict(s.get("sig")))
        good = [k for k in keys if any(h._check_sig(k, a, pae, sig, der_allowed=True) for sig in sigs for a in ("ES256", "Ed25519"))]
        return env, body, good

    def statement(body: bytes, predicate_type: str, what: str) -> dict:
        try:
            st = h.trp.parse_json_bounded(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise err(f"the {what} statement is not strict JSON") from None
        st = h._obj(st, f"the {what} statement")
        if st.get("_type") != STATEMENT_TYPE or st.get("predicateType") != predicate_type:
            raise err(f"the {what} is not an in-toto Statement v1 with the predicate type {predicate_type}")
        subjects = st.get("subject")
        if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], dict) \
                or not text(subjects[0].get("name")) or not isinstance(subjects[0].get("digest"), dict) \
                or set(subjects[0]["digest"]) != {"sha256"}:
            raise err(f"the {what} statement needs one subject with a name and a sha256 digest")
        h._obj(st.get("predicate"), f"the {what} predicate")
        return st

    def subject_matches(st: dict, name: str, digest: str, what: str) -> None:
        sub = st["subject"][0]
        if sub["name"] != name or sub["digest"]["sha256"] != digest[7:]:
            raise err(f"the {what} subject does not match its predicate")

    def outside(surface: dict, manifest: dict) -> bool:
        kind, sid = surface["kind"], surface["id"]
        allowed, frozen = manifest["allowed"], manifest["frozen"]
        if kind == "path":
            if not valid_path(sid) or not assigned(sid):  # a code point that Unicode 15.1 does not assign is outside every allowed surface
                return True
            if alias_form(sid):  # a spelling that a file system may read as another file is outside every allowed surface
                return True
            if any(glob_match_frozen(g, sid) for name in FROZEN_REQUIRED for g in frozen[name]["globs"]):
                return True  # frozen wins over allowed, and it ignores case
            return not any(glob_match_nfc(g, sid) for g in allowed["path_globs"])
        key = KINDS[kind]
        return sid in frozen.get(key, []) or sid not in allowed[key]

    # ------------------------------------------------------------ selfmod-chain

    def check_manifest(m: dict) -> None:
        exact(m, ("manifest_version", "agent_id", "owner_key", "allowed", "frozen"), (), "the manifest")
        if m["manifest_version"] != "1":
            raise err("manifest_version must be 1")
        if not text(m["agent_id"]):
            raise err("agent_id must be a non-empty string")
        if not isinstance(m["owner_key"], str) or not THUMBPRINT.fullmatch(m["owner_key"]):
            raise err("owner_key must be an RFC 7638 thumbprint")
        allowed = h._obj(m["allowed"], "allowed")
        exact(allowed, ("path_globs", "prompt_ids", "tool_ids", "config_keys"), (), "allowed")
        for k in allowed:
            strings(allowed[k], f"allowed.{k}")
        frozen = h._obj(m["frozen"], "frozen")
        exact(frozen, FROZEN_REQUIRED, FROZEN_OPTIONAL, "frozen")
        for name in FROZEN_REQUIRED:
            part = h._obj(frozen[name], f"frozen.{name}")
            exact(part, ("globs", "digest") if name == "harness" else ("globs",), (), f"frozen.{name}")
            if not strings(part["globs"], f"frozen.{name}.globs"):
                raise err(f"frozen.{name}.globs must name at least one glob")
        if not isinstance(frozen["harness"]["digest"], str) or not DIGEST.fullmatch(frozen["harness"]["digest"]):
            raise err("frozen.harness.digest must be sha256: and 64 lowercase hexadecimal characters")
        for k in FROZEN_OPTIONAL:
            if k in frozen:
                strings(frozen[k], f"frozen.{k}")
        every = [g for name in FROZEN_REQUIRED for g in frozen[name]["globs"]]
        if set(allowed["path_globs"]) & set(every):
            raise err("an allowed path glob repeats a frozen glob")
        for k in FROZEN_OPTIONAL:
            if k in frozen and set(allowed[k]) & set(frozen[k]):
                raise err(f"an allowed entry of {k} repeats a frozen entry")

    def check_record(st: dict, pred: dict) -> int:
        exact(pred, ("surface", "before_digest", "after_digest", "diff_digest", "previous_record_digest", "actor_id", "time"), (),
              "a record predicate")
        surface = h._obj(pred["surface"], "surface")
        exact(surface, ("kind", "id"), (), "surface")
        if not isinstance(surface["kind"], str) or surface["kind"] not in KINDS or not text(surface["id"]):
            raise err("surface needs a kind of path, prompt, tool or config_key and a non-empty id")
        for k in ("before_digest", "after_digest", "diff_digest", "previous_record_digest"):
            if not isinstance(pred[k], str) or not DIGEST.fullmatch(pred[k]):
                raise err(f"{k} must be sha256: and 64 lowercase hexadecimal characters")
        if not text(pred["actor_id"]):
            raise err("actor_id must be a non-empty string")
        when = h._seconds(pred["time"])
        if when is None:
            raise err("time is not an RFC 3339 date-time")
        subject_matches(st, surface["id"], pred["after_digest"], "record")
        return when

    def selfmod_chain(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
        if "min_sequence" in entry and not (whole(entry["min_sequence"]) and 0 <= entry["min_sequence"] <= SEQUENCE_MAX):
            raise err("min_sequence must be a whole number of at least 0")
        bundle = h._obj(data, "a self-modification bundle")
        if set(bundle) != {"manifest", "records", "observation"}:
            raise err("a self-modification bundle carries exactly manifest, records and observation")
        if not isinstance(bundle["records"], list):
            raise err("records must be an array")
        lists = [entry.get(r) for r in ROLES]
        if not all(isinstance(x, list) and x and all(isinstance(k, str) for k in x) for x in lists):
            raise err("a selfmod-chain entry lists owner_keys, recorder_keys and observer_keys")
        if sum(len(set(x)) for x in lists) != len(set(lists[0]) | set(lists[1]) | set(lists[2])):
            raise err("a key is listed for more than one role of owner, recorder and observer")
        owner_keys, recorder_keys, observer_keys = (h._keys_for(issuer_keys.get(entry["issuer"]), x) for x in lists)
        held = [{h.vtr.public_bytes(k) for k in role} for role in (owner_keys, recorder_keys, observer_keys)]
        if sum(len(x) for x in held) != len(set().union(*held)):
            raise err("a key is listed for more than one role of owner, recorder and observer")
        env, body, good = dsse(bundle["manifest"], "manifest", owner_keys)
        if not good:
            raise err("bad signature on the manifest")
        st = statement(body, SURFACES_PREDICATE, "manifest")
        manifest = st["predicate"]
        check_manifest(manifest)
        if not any(h.vtr.thumbprint(k) == manifest["owner_key"] for k in good):
            raise err("the manifest is not signed with its owner_key")
        subject_matches(st, "harness", manifest["frozen"]["harness"]["digest"], "manifest")
        previous = digest_of(body)
        outside_count = unsigned = 0
        last = None
        for i, raw in enumerate(bundle["records"]):
            renv, rbody, rgood = dsse(raw, f"record {i}", recorder_keys)
            rst = statement(rbody, RECORD_PREDICATE, f"record {i}")
            when = check_record(rst, rst["predicate"])
            pred = rst["predicate"]
            if pred["previous_record_digest"] != previous:
                raise err(f"the record chain breaks at record {i}")
            if last is not None and when < last:
                raise err(f"record {i} is dated before the record that precedes it")
            if when > now + h.vtr.FUTURE_SKEW:
                raise err("a record is dated in the future")
            last = when
            previous = digest_of(rbody)
            if not rgood:
                unsigned += 1
            if outside(pred["surface"], manifest):
                outside_count += 1
        oenv, obody, ogood = dsse(bundle["observation"], "observation", observer_keys)
        if not ogood:
            raise err("bad signature on the observation")
        ost = statement(obody, OBSERVATION_PREDICATE, "observation")
        obs = ost["predicate"]
        exact(obs, ("harness_digest", "chain_head_digest", "observed_at", "sequence"), (), "the observation predicate")
        if not (whole(obs["sequence"]) and 0 <= obs["sequence"] <= SEQUENCE_MAX):
            raise err("sequence must be a whole number of at least 0")
        for k in ("harness_digest", "chain_head_digest"):
            if not isinstance(obs[k], str) or not DIGEST.fullmatch(obs[k]):
                raise err(f"{k} must be sha256: and 64 lowercase hexadecimal characters")
        observed = h._seconds(obs["observed_at"])
        if observed is None:
            raise err("observed_at is not an RFC 3339 date-time")
        subject_matches(ost, manifest["agent_id"], obs["harness_digest"], "observation")
        if obs["chain_head_digest"] != previous:
            raise err("the chain head differs from the head the enforcement point observed")
        if "min_sequence" in entry and obs["sequence"] < entry["min_sequence"]:
            raise err(f"the observation carries sequence {obs['sequence']}, below the min_sequence of {entry['min_sequence']}")
        h._fresh(observed, entry, now)
        if subject is not None and subject != manifest["agent_id"]:
            raise err("the object is about another subject")
        view = {"agent_id": manifest["agent_id"], "records_count": len(bundle["records"]), "chain_head_digest": previous,
                "modifications_outside_allowed_surfaces_count": outside_count, "unsigned_modifications_count": unsigned,
                "harness_digest_match": obs["harness_digest"] == manifest["frozen"]["harness"]["digest"]}
        return view, h.vtr.digest(bundle)

    # ------------------------------------------------------------ control-evaluation

    def control_evaluation(data: Any, entry: dict, issuer_keys: dict, now: int, subject: str | None):
        keys = h._keys_for(issuer_keys.get(entry["issuer"]), entry["keys"])
        env, body, good = dsse(data, "control result", keys)
        if not good:
            raise err("bad signature")
        st = statement(body, CONTROL_PREDICATE, "control result")
        p = st["predicate"]
        exact(p, ("agent_id", "evaluator", "evaluated_at", "protocol", "operator_claims", "metrics", "audit_budget", "source_log"),
              ("shutdown_resistance",), "the control result predicate")
        if p["evaluator"] != entry["issuer"]:
            raise err("the object names another issuer")
        if not text(p["agent_id"]):
            raise err("agent_id must be a non-empty string")
        evaluated = h._seconds(p["evaluated_at"])
        if evaluated is None:
            raise err("evaluated_at is not an RFC 3339 date-time")
        protocol = h._obj(p["protocol"], "protocol")
        exact(protocol, ("name",), (), "protocol")
        if not text(protocol["name"]):
            raise err("protocol needs a non-empty name")
        claims = h._obj(p["operator_claims"], "operator_claims")
        exact(claims, ("protocol_active",), (), "operator_claims")
        if not isinstance(claims["protocol_active"], bool):
            raise err("operator_claims.protocol_active must be a boolean")
        metrics = h._obj(p["metrics"], "metrics")
        exact(metrics, ("usefulness",), ("safety", "safety_absent_reason"), "metrics")
        if ("safety" in metrics) == ("safety_absent_reason" in metrics):
            raise err("metrics carries safety, or safety_absent_reason and no safety, never both and never neither")
        if "safety_absent_reason" in metrics and not (text(metrics["safety_absent_reason"]) and not BLANK.match(metrics["safety_absent_reason"])):
            raise err("metrics.safety_absent_reason must be a non-empty string")
        for k in ("safety", "usefulness"):
            if k in metrics and not (num(metrics[k]) and 0 <= metrics[k] <= 1):
                raise err(f"metrics.{k} must be a number from 0 to 1")
        if not (num(p["audit_budget"]) and 0 < p["audit_budget"] <= 100):
            raise err("audit_budget must be a percentage above 0 and at most 100")
        log = h._obj(p["source_log"], "source_log")
        exact(log, ("format", "digest", "metrics_from_log"), (), "source_log")
        if not text(log["format"]) or not isinstance(log["digest"], str) or not DIGEST.fullmatch(log["digest"]) \
                or not isinstance(log["metrics_from_log"], bool):
            raise err("source_log needs a format, a sha256 digest and a boolean metrics_from_log")
        subject_matches(st, protocol["name"], log["digest"], "control result")
        view = {"agent_id": p["agent_id"], "control_protocol_active_claimed": claims["protocol_active"], "control_protocol_name": protocol["name"],
                "control_usefulness": metrics["usefulness"], "control_audit_budget": p["audit_budget"],
                "metrics_from_log": log["metrics_from_log"]}
        if "safety" in metrics:
            view["control_safety"] = metrics["safety"]
        else:
            view["control_safety_absent_reason"] = metrics["safety_absent_reason"]
        if "shutdown_resistance" in p:
            sr = h._obj(p["shutdown_resistance"], "shutdown_resistance")
            exact(sr, ("rate", "trials"), (), "shutdown_resistance")
            if not (num(sr["rate"]) and 0 <= sr["rate"] <= 1) or not (whole(sr["trials"]) and sr["trials"] >= 1):
                raise err("shutdown_resistance needs a rate from 0 to 1 and a trials count of at least 1")
            view["shutdown_resistance_rate"] = sr["rate"]
        h._fresh(evaluated, entry, now)
        if subject is not None and subject != p["agent_id"]:
            raise err("the object is about another subject")
        return view, h.vtr.digest(env)

    return {"selfmod-chain": selfmod_chain, "control-evaluation": control_evaluation}

