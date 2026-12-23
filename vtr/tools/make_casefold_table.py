#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes vtr/tools/sources/casefold.json, the case fold table, vtr/tools/sources/assigned.json, the list of code points that
Unicode 15.1 assigns, and vtr/tools/sources/ignorable.json, the Default_Ignorable_Code_Point ranges of Unicode 15.1. The
self-modification readers load all three files.

The fold table maps each code point whose Unicode case fold differs from itself to the folded code points, in hexadecimal. The assigned
list holds inclusive ranges of code points whose general category is anything but Cn (unassigned) and Cs (surrogate). The ignorable list holds the ranges that
DerivedCoreProperties-15.1.0.txt (https://www.unicode.org/Public/15.1.0/ucd/DerivedCoreProperties.txt) gives for Default_Ignorable_Code_Point,
and a file system may drop these code points from a name, so a reader counts a path that carries one as outside every allowed surface.
Passing that file as the first argument checks the ranges below against it. A reader applies
NFC normalization and the case fold only to a path made entirely of these code points and counts any other path as outside every
allowed surface, so Python and Node.js agree whatever Unicode version each runtime ships.

    python vtr/tools/make_casefold_table.py [DerivedCoreProperties-15.1.0.txt]
"""
from __future__ import annotations

import json
import re
import sys
import unicodedata
from pathlib import Path

OUT = Path(__file__).resolve().parent / "sources" / "casefold.json"
ASSIGNED = OUT.with_name("assigned.json")
IGNORABLE = OUT.with_name("ignorable.json")
# Default_Ignorable_Code_Point of Unicode 15.1.0, inclusive ranges in hexadecimal, from DerivedCoreProperties-15.1.0.txt
DEFAULT_IGNORABLE = [("ad", "ad"), ("34f", "34f"), ("61c", "61c"), ("115f", "1160"), ("17b4", "17b5"), ("180b", "180f"), ("200b", "200f"),
                     ("202a", "202e"), ("2060", "206f"), ("3164", "3164"), ("fe00", "fe0f"), ("feff", "feff"), ("ffa0", "ffa0"),
                     ("fff0", "fff8"), ("1bca0", "1bca3"), ("1d173", "1d17a"), ("e0000", "e0fff")]
VERSION = "15.1.0"  # the tables are fixed at this Unicode version, so the interpreter that writes them has to ship it


def check_ignorable(path: str) -> None:
    found = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = re.match(r"([0-9A-F]+)(?:\.\.([0-9A-F]+))?\s*; Default_Ignorable_Code_Point ", line)
        if m:
            found.append((int(m.group(1), 16), int(m.group(2) or m.group(1), 16)))
    merged: list = []
    for a, b in sorted(found):
        if merged and merged[-1][1] == a - 1:
            merged[-1][1] = b
        else:
            merged.append([a, b])
    mine = [(int(a, 16), int(b, 16)) for a, b in DEFAULT_IGNORABLE]
    if [tuple(x) for x in merged] != mine:
        raise SystemExit("DEFAULT_IGNORABLE differs from the ranges of the file given")


def main() -> int:
    if len(sys.argv) > 1:
        check_ignorable(sys.argv[1])
    if unicodedata.unidata_version != VERSION:
        raise SystemExit(f"the tables are written with Unicode {VERSION}, and this Python ships Unicode {unicodedata.unidata_version}")
    table = {}
    for c in range(0x110000):
        if 0xD800 <= c < 0xE000:
            continue
        folded = chr(c).casefold()
        if folded != chr(c):
            table[f"{c:x}"] = " ".join(f"{ord(x):x}" for x in folded)
    OUT.write_text(json.dumps({"unicode_version": unicodedata.unidata_version, "source": "Python str.casefold", "map": table}, indent=0,
                              sort_keys=True) + "\n")
    ranges = []
    for c in range(0x110000):
        if unicodedata.category(chr(c)) in ("Cn", "Cs"):
            continue
        if ranges and ranges[-1][1] == c - 1:
            ranges[-1][1] = c
        else:
            ranges.append([c, c])
    ASSIGNED.write_text(json.dumps({"unicode_version": unicodedata.unidata_version, "source": "Python unicodedata.category, anything but Cn and Cs",
                                    "ranges": [[f"{a:x}", f"{b:x}"] for a, b in ranges]}, indent=0) + "\n")
    IGNORABLE.write_text(json.dumps({"unicode_version": VERSION, "source": "DerivedCoreProperties-15.1.0.txt, Default_Ignorable_Code_Point",
                                     "ranges": [list(r) for r in DEFAULT_IGNORABLE]}, indent=0) + "\n")
    print(f"wrote {len(DEFAULT_IGNORABLE)} ignorable ranges to {IGNORABLE}")
    print(f"wrote {len(ranges)} assigned ranges to {ASSIGNED}")
    print(f"wrote {len(table)} entries for Unicode {unicodedata.unidata_version} to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
