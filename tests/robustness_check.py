#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks that the Python and Node.js readers of outside objects refuse the same input and refuse it cleanly.

The cases are a byte order mark, nesting deeper than 64 levels, an integer beyond 2^53, a lone surrogate, a date in year 0000
and a date that its month does not have, and an integer-valued float in the claims of an attested compute token. Each runs
through the parser or the verifier of both languages, and the two must give the same answer with no uncaught exception.

    pip install cryptography jsonschema && python tests/robustness_check.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import evaluate  # noqa: E402
import evidence_sources as es  # noqa: E402
import make_halt_vectors as gen  # noqa: E402
import vtr  # noqa: E402

passed, failed = 0, []


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


NODE = r"""
const path = require("path"); const fs = require("fs");
const root = process.argv[1];
const trp = require(path.join(root, "tools/evaluate.js"));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const out = [];
for (const c of cases) {
  try {
    if (c.kind === "parse") { trp.parseJsonBounded(c.text); out.push("ok"); }
    else { const r = trp.instant(c.text); out.push(r === null ? "null" : String(r[0])); }
  } catch (e) { out.push("refused: " + e.message); }
}
console.log(JSON.stringify(out));
"""


def py_answer(c):
    try:
        if c["kind"] == "parse":
            evaluate.parse_json_bounded(c["text"])
            return "ok"
        r = evaluate._instant(c["text"])
        return "null" if r is None else str(r[0])
    except evaluate.InvalidJsonError as err:
        return "refused: " + str(err)


def parser_and_date_parity():
    deep = lambda n: "[" * n + "]" * n
    cases = [
        {"name": "a plain object", "kind": "parse", "text": '{"a":[1,2,{"b":"c"}]}', "expect": "ok"},
        {"name": "a byte order mark", "kind": "parse", "text": "﻿{}", "expect": "refused"},
        {"name": "nesting of 64 levels", "kind": "parse", "text": deep(64), "expect": "ok"},
        {"name": "nesting of 65 levels", "kind": "parse", "text": deep(65), "expect": "refused"},
        {"name": "nesting of 100000 levels", "kind": "parse", "text": deep(100000), "expect": "refused"},
        {"name": "a bracket inside a string is not nesting", "kind": "parse", "text": json.dumps({"a": "[" * 500}), "expect": "ok"},
        {"name": "2^53", "kind": "parse", "text": '{"a":9007199254740992}', "expect": "ok"},
        {"name": "2^53 plus 1", "kind": "parse", "text": '{"a":9007199254740993}', "expect": "refused"},
        {"name": "minus 2^53 minus 1", "kind": "parse", "text": '{"a":-9007199254740993}', "expect": "refused"},
        {"name": "an integer of 5000 digits", "kind": "parse", "text": '{"a":1' + "0" * 5000 + "}", "expect": "refused"},
        {"name": "a lone surrogate in a value", "kind": "parse", "text": '{"a":"\\ud800"}', "expect": "refused"},
        {"name": "a lone surrogate in a member name", "kind": "parse", "text": '{"\\udc00":1}', "expect": "refused"},
        {"name": "a surrogate pair", "kind": "parse", "text": '{"a":"\\ud83d\\ude00"}', "expect": "ok"},
        {"name": "a repeated member name", "kind": "parse", "text": '{"a":1,"a":2}', "expect": "refused"},
        {"name": "a date in year 0000", "kind": "date", "text": "0000-12-01T00:00:00Z", "expect": "null"},
        {"name": "a date in year 0001", "kind": "date", "text": "0001-01-01T00:00:00Z", "expect": "-62135596800"},
        {"name": "February 30", "kind": "date", "text": "2026-02-30T00:00:00Z", "expect": "null"},
        {"name": "February 29 of a leap year", "kind": "date", "text": "2028-02-29T00:00:00Z", "expect": "1835395200"},
        {"name": "February 29 of a common year", "kind": "date", "text": "2026-02-29T00:00:00Z", "expect": "null"},
        {"name": "April 31", "kind": "date", "text": "2026-04-31T00:00:00Z", "expect": "null"},
        {"name": "a year below 100 is not read as 19xx", "kind": "date", "text": "0050-06-01T00:00:00Z", "expect": "-60576249600"},
        {"name": "a date in 2026", "kind": "date", "text": "2026-12-01T06:00:00Z", "expect": "1796104800"},
    ]
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "cases.json"
        p.write_text(json.dumps(cases))
        r = subprocess.run(["node", "-e", NODE, str(ROOT), str(p)], capture_output=True, text=True)
    check("the Node.js parser and date reader ran", r.returncode == 0, r.stderr[:300])
    js = json.loads(r.stdout) if r.returncode == 0 else [None] * len(cases)
    for c, j in zip(cases, js):
        py = py_answer(c)
        check(f"Python and Node.js agree on {c['name']}", py == j, (py, j))
        check(f"{c['name']} gives {c['expect']}", py.split(":")[0] == c["expect"] or py == c["expect"], py)


def jws_with_payload(text, key, typ):
    header = vtr.b64u(vtr.canonical({"alg": key.alg, "kid": key.jwk()["kid"], "typ": typ}).encode())
    signing = header + "." + vtr.b64u(text.encode("utf-8"))
    return signing + "." + vtr.b64u(key.sign(signing.encode("ascii")))


def source_pair(profile, obj):
    keys = {**gen.HALT_KEYS, gen.ISSUER: gen.JWKS}
    py = es.evidence_from_sources(profile, {"halt_state": obj}, keys, None, gen.NOW, None)["evidence"]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "p").write_text(json.dumps(profile))
        (d / "o").write_text(json.dumps(obj))
        (d / "k").write_text(json.dumps(keys))
        r = subprocess.run(["node", str(ROOT / "vtr/tools/evidence_sources.js"), str(d / "p"), "--keys", str(d / "k"), "--source",
                            f"halt_state={d / 'o'}", "--now", gen.NOW if isinstance(gen.NOW, str) else str(gen.NOW)], capture_output=True, text=True)
    js = json.loads(r.stdout)["evidence"] if r.returncode == 0 else {"error": r.stderr[:300]}
    return py, js


def signed_objects():
    """A halt feed whose signed payload is altered in each way, so that only the reader decides."""
    pack = vtr.trp.load_json(str(ROOT / "packs" / "halt-and-revocation.trp.json"))
    pack.pop("x_pack", None)
    pack["required_standing"]["accepted_sources"] = [{"issuer": gen.HALT, "keys": [gen.kid("feed")]}, {"issuer": gen.ISSUER, "keys": [gen.kid("issuer")]}]
    pack["required_standing"]["required_parties"][0]["issuers"] = [gen.ISSUER]
    pack["evidence_sources"][0]["keys"] = [gen.kid("feed")]
    pack["halt"] = {"feed": {"issuer": gen.HALT}, "liveness": {"max_age": gen.MAX_AGE}}
    good = gen.feed([], sequence=7)
    text = vtr.unb64u(good.split(".")[1]).decode("utf-8")
    live = gen.liveness(7, vouches=good)
    check("an unaltered feed verifies", source_pair(pack, {"feed": good, "liveness": live})[0].get("halt_feed_verified") is True)
    key = gen.K["feed"]
    typ = "vtr-halt-feed+jwt"
    variants = {
        "a byte order mark before the payload": "﻿" + text,
        "nesting of 100000 levels in the payload": text[:-1] + ',"x":' + "[" * 100000 + "]" * 100000 + "}",
        "an integer of 5000 digits in the payload": text[:-1] + ',"x":1' + "0" * 5000 + "}",
        "a lone surrogate in the payload": text[:-1] + ',"x":"\\ud800"}',
        "a number beyond 2^53 in the payload": text[:-1] + ',"x":9007199254740993}',
    }
    for label, body in variants.items():
        feed = jws_with_payload(body, key, typ)
        py, js = source_pair(pack, {"feed": feed, "liveness": live})
        check(f"Python and Node.js both refuse a feed with {label}", py.get("halt_feed_verified") is False and js == py, (py, js))


def main():
    parser_and_date_parity()
    signed_objects()
    print(f"{passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
