#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the model-signing importer against the OpenSSF model-signing package.

The package signs a small model folder with a public key. The importer must accept the bundle with the matching key
set, refuse it with another key, and read the same root digest the package wrote. The package then verifies the folder
and refuses it after a file changes, while the signature stays valid, which shows that the importer proves the
signature and never the files on disk.

    pip install cryptography "model-signing==1.1.1" certifi pyOpenSSL
    python tests/model_signing_sdk_check.py

Version 1.1.1 of model-signing imports certifi and pyOpenSSL without listing them as requirements, so they are
installed here by name. The check skips with exit code 0 when the package is missing.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
try:
    import model_signing  # noqa: F401
except ImportError as exc:
    print(f"skipped, model-signing is not installed ({exc})")
    sys.exit(0)
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

passed, failed = 0, []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "model_signing", *args], capture_output=True, text=True)


def jwk_of(public) -> dict:
    n = public.public_numbers()
    b = lambda i: base64.urlsafe_b64encode(i.to_bytes(32, "big")).rstrip(b"=").decode()  # noqa: E731
    jwk = {"kty": "EC", "crv": "P-256", "x": b(n.x), "y": b(n.y)}
    return dict(jwk, alg="ES256", use="sig", kid=vtr.thumbprint(jwk))


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        model = tmp / "model"
        model.mkdir()
        (model / "weights.safetensors").write_bytes(b"test weights, not a model\n")
        (model / "config.json").write_text('{"architectures":["TestModel"]}\n')
        priv = ec.generate_private_key(ec.SECP256R1())
        (tmp / "priv.pem").write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()))
        (tmp / "pub.pem").write_bytes(priv.public_key().public_bytes(serialization.Encoding.PEM,
                                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
        sig = tmp / "model.sig"
        done = cli("sign", "key", str(model), "--private_key", str(tmp / "priv.pem"), "--signature", str(sig))
        check("model-signing signs the folder", done.returncode == 0, done.stderr[-300:])
        jwk = jwk_of(priv.public_key())
        other = jwk_of(ec.generate_private_key(ec.SECP256R1()).public_key())
        entry = {"source": "p", "type": "model-signing", "issuer": "https://publisher.example", "keys": [jwk["kid"]], "fields": {}}
        bundle = json.loads(sig.read_text())
        view, _ = es.model_signing(bundle, entry, {entry["issuer"]: {"keys": [jwk]}}, 0, None)
        check("the importer accepts the bundle and reads the root digest",
              view["subject"][0]["digest"]["sha256"] == json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))["subject"][0]["digest"]["sha256"])
        try:
            es.model_signing(bundle, dict(entry, keys=[other["kid"]]), {entry["issuer"]: {"keys": [other]}}, 0, None)
            check("the importer refuses another key", False)
        except es.SourceError:
            check("the importer refuses another key", True)
        check("the package verifies the folder",
              cli("verify", "key", str(model), "--signature", str(sig), "--public_key", str(tmp / "pub.pem")).returncode == 0)
        (model / "config.json").write_text('{"architectures":["Changed"]}\n')
        check("the package refuses the folder after a file changes",
              cli("verify", "key", str(model), "--signature", str(sig), "--public_key", str(tmp / "pub.pem")).returncode != 0)
        view, _ = es.model_signing(bundle, entry, {entry["issuer"]: {"keys": [jwk]}}, 0, None)
        check("the signature stays valid after the change, so the importer alone never proves the files", view is not None)
    print(f"model-signing interoperability: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
