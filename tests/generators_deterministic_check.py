#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Runs each seeded vector generator twice and fails when the second run changes a byte of its output folders.

    pip install cryptography && python tests/generators_deterministic_check.py

The check rewrites the generated vectors with identical bytes, so it leaves a clean tree when the committed vectors are current.
It fails when a generator draws a random key or a random signature nonce.
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GENERATORS = {
    "vtr/tools/make_robustness_vectors.py": ["vtr/vectors/invalid"],
    "tests/lineage/make_vectors.py": ["tests/lineage", "vtr/vectors/keys/lineage"],
    "tests/model_inspection/make_vectors.py": ["tests/model_inspection", "vtr/vectors/keys/model_inspection"],
    "tests/selfmod/make_selfmod_vectors.py": ["tests/selfmod"],
    "tests/action_bounds/make_action_bounds_vectors.py": ["tests/action_bounds"],
    "tests/multi_party/make_vectors.py": ["tests/multi_party"],
    "tests/multi_party/make_open_weight_vectors.py": ["tests/multi_party"],
}


def snapshot(folders):
    out = {}
    for folder in folders:
        for path in sorted((ROOT / folder).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                out[str(path.relative_to(ROOT))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def main() -> int:
    failures = 0
    for gen, folders in GENERATORS.items():
        run = lambda: subprocess.run([sys.executable, str(ROOT / gen)], cwd=ROOT, capture_output=True, text=True)  # noqa: E731
        first = run()
        if first.returncode:
            print(f"FAIL {gen} did not run: {first.stderr.strip()[-300:]}")
            failures += 1
            continue
        before = snapshot(folders)
        second = run()
        after = snapshot(folders)
        changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        if second.returncode or changed:
            print(f"FAIL {gen} changed {len(changed)} file(s) on a second run: {changed[:3]}")
            failures += 1
        else:
            print(f"ok   {gen} wrote identical bytes on a second run ({len(after)} files)")
    print(f"Generator determinism: {len(GENERATORS) - failures} passed, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
