#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the pack fixtures of tests/fixtures/packs.

    python tests/fixtures/packs/make_fixtures.py [--check]

vendor/example-commercial.trp.json is a pack of the publisher `example` under the proprietary license
LicenseRef-Example-Commercial. vendor/index.json is its catalog index, built by tools/pack_library.py, with a source
URL that no tool requests. conflict/index.json lists the same pack identifier and version with another digest, so a
second catalog conflicts with the first. With --check nothing is written and the exit code is 1 when a file is stale.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import pack_library as library  # noqa: E402

SOURCE = "https://packs.example.com/example-commercial.trp.json"

PACK = {
    "trp_id": "example-commercial",
    "spec_version": "0.8",
    "version": "1.0.0",
    "name": "Example Commercial Pack",
    "description": "A fixture pack of the publisher example under a proprietary license, used to test distribution fields.",
    "authority": "example.com",
    "license": "LicenseRef-Example-Commercial",
    "scope": {"intended_use": "Fixture for the catalog, digest and license tests. It is not a requirement set for any system."},
    "scored_signals": [
        {"signal": "error_rate", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 0.05,
         "critical_threshold": 0.2, "unit": "ratio"}
    ],
    "hard_rules": [
        {"rule": "secret-committed", "field": "secret_committed", "condition": "is_true", "action": "halt"}
    ],
    "standing_bands": [
        {"band": "meets", "severity": 0, "range": "no hard rule met and every signal within its acceptable range"},
        {"band": "review", "severity": 1, "range": "one or more signals in the warning range"},
        {"band": "does_not_meet", "severity": 2, "range": "a signal in the critical range, a hard rule met, or evidence missing"},
    ],
    "required_standing": {
        "minimum_acceptable_band": "review",
        "response_bands": [
            {"band": "meets", "response": "full"},
            {"band": "review", "response": "restricted"},
            {"band": "does_not_meet", "response": "suspended"},
        ],
    },
    "x_pack": {
        "id": "urn:trp:pack:example:example-commercial",
        "version": "1.0.0",
        "status": "draft",
        "license": "LicenseRef-Example-Commercial",
        "source": SOURCE,
        "maintainers": [{"name": "Example Publisher"}],
        "tags": ["fixture"],
        "sectors": ["cross-industry"],
        "crosswalk": [],
        "review": {"level": "draft"},
        "retrieved": "2026-12-14",
        "sources": [{"title": "Fixture source", "url": "https://example.com/fixture", "retrieved": "2026-12-14",
                     "read": "Written for the tests. No outside document was read."}],
        "not_read": ["Every outside document, because the pack is a fixture"],
    },
}


def render(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def outputs() -> dict[Path, str]:
    pack_text = render(PACK)
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "example-commercial.trp.json").write_text(pack_text, encoding="utf-8")
        records = library.collect(Path(tmp))
    entries = [r["entry"] for r in records]
    conflicting = [dict(e, digest="sha256:" + "f" * 64) for e in entries]
    return {
        HERE / "vendor" / "example-commercial.trp.json": pack_text,
        HERE / "vendor" / "index.json": render(entries),
        HERE / "conflict" / "index.json": render(conflicting),
    }


def main() -> int:
    stale = []
    for path, text in outputs().items():
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            stale.append(path)
            if "--check" not in sys.argv:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")
    for path in stale:
        print(("stale  " if "--check" in sys.argv else "wrote  ") + str(path.relative_to(ROOT)))
    return 1 if stale and "--check" in sys.argv else 0


if __name__ == "__main__":
    sys.exit(main())
