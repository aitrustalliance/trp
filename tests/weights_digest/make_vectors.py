#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes vectors.json, the test vectors of `trp weights-digest` (TRP Section 3.10, Runtime Weight Digest).

Each vector lists the files of a model folder and the digests that the OpenSSF model-signing package, version 1.1.1,
computes for it. This script builds each folder in a temporary location, asks model-signing for its manifest with the
default ignored paths and its serialization by files, and derives the root digest the way model-signing does when it
writes the subject of a signature, the SHA-256 of the file digests in manifest order. The expected values therefore come
from model-signing, and tests/cli_check.py checks that the command reproduces them without that package.

    pip install model-signing==1.1.1 certifi pyOpenSSL && python tests/weights_digest/make_vectors.py

Rerunning writes the same bytes.
"""
from __future__ import annotations

import base64
import hashlib
import json
import tempfile
from pathlib import Path

from model_signing import hashing

HERE = Path(__file__).resolve().parent

CASES = [
    ("single-file", "One file named on its own. model-signing names the one resource with a dot.", {"solo.bin": b"solo"},
     [], "single"),
    ("flat-two-files", "Two files in one folder.", {"config.json": b"one", "weights.bin": b"two"}, [], "dir"),
    ("path-order-by-component", "The folder a sorts before the file a-b, because paths compare component by component. A plain "
     "string sort of the names would put a-b first.", {"a/b": b"w3", "a-b": b"w2", "config.json": b"one"}, [], "dir"),
    ("git-paths-ignored", "The default ignored paths .git, .gitattributes, .github and .gitignore at the root are left out. A "
     ".gitignore below the root is hashed.", {".git/HEAD": b"ref", ".gitattributes": b"x", ".github/w.yml": b"y",
                                              ".gitignore": b"z", "sub/.gitignore": b"kept", "m.bin": b"m"}, [], "dir"),
    ("code-point-order", "Names compare as strings of Unicode code points. U+FFFF sorts before U+1F600, and UTF-16 order would "
     "reverse them. Upper case sorts before lower case and 10 sorts before 9.",
     {"B": b"1", "a": b"2", "10": b"3", "9": b"4", "￿": b"5", "\U0001F600": b"6"}, [], "dir"),
    ("no-normalization", "A precomposed letter and the same letter written with a combining mark are two names, and the "
     "precomposed one sorts first.", {"é": b"1", "é": b"2"}, [], "dir"),
    ("empty-file", "An empty file counts. The digest of its empty content is the SHA-256 of nothing.", {"empty.bin": b"", "z": b"z"},
     [], "dir"),
    ("empty-folder", "A folder with no file adds nothing.", {"w.bin": b"w"}, ["empty"], "dir"),
    ("file-list-with-root", "Two files named one by one and a root. The names are relative to the root, and the third file in "
     "the folder is left out because the command is not told about it.", {"x/one.bin": b"1", "x/two.bin": b"2", "x/three.bin": b"3"},
     [], "list:x/one.bin,x/two.bin"),
    ("ignore-extra-path", "One extra ignored path, a file outside the model, such as the signature file kept beside the weights.",
     {"w.bin": b"w", "model.sig": b"sig"}, [], "dir"),
]


def build(folder: Path, files: dict, empty: list) -> None:
    for name, content in files.items():
        f = folder / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(content)
    for name in empty:
        (folder / name).mkdir(parents=True, exist_ok=True)


def reference(folder: Path, mode: str, extra_ignore: list) -> dict:
    cfg = hashing.Config().set_ignored_paths(paths=extra_ignore, ignore_git_paths=True)
    if mode == "single":
        manifest = cfg.hash(folder / "solo.bin")
    elif mode.startswith("list:"):
        manifest = cfg.hash(folder / "x", files_to_hash=[folder / n for n in mode[5:].split(",")])
    else:
        manifest = cfg.hash(folder)
    root = hashlib.sha256()
    files = []
    for r in manifest.resource_descriptors():
        root.update(r.digest.digest_value)
        files.append({"name": r.identifier, "sha256": r.digest.digest_hex})
    return {"root_digest_sha256": root.hexdigest(), "files": files}


def main() -> None:
    vectors = []
    for name, description, files, empty, mode in CASES:
        extra = ["model.sig"] if name == "ignore-extra-path" else []
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "model"
            folder.mkdir()
            build(folder, files, empty)
            expected = reference(folder, mode, extra)
        vector = {"name": name, "description": description,
                  "files": {n: base64.b64encode(c).decode() for n, c in files.items()}, "empty_folders": empty,
                  "files_encoding": "base64", "ignore": extra}
        if mode == "single":
            vector["arguments"] = ["solo.bin"]
        elif mode.startswith("list:"):
            vector["arguments"] = ["x/one.bin", "x/two.bin", "--root", "x"]
        else:
            vector["arguments"] = ["."]
        vector["expected"] = expected
        vectors.append(vector)
    out = {"description": "Test vectors for trp weights-digest. File names are relative to a working folder that the check "
           "builds. File contents are base64. The expected digests come from model-signing 1.1.1.",
           "model_signing_version": "1.1.1", "vectors": vectors}
    (HERE / "vectors.json").write_text(json.dumps(out, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
