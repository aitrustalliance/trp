#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Draft. Checks the WAG binding test vectors in docs/drafts/wag/vectors against the reference check.

pip install jsonschema cryptography && python tests/wag_binding_check.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
DRAFT = ROOT / "docs" / "drafts" / "wag"
sys.path.insert(0, str(DRAFT))
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import wag_binding_ref as ref  # noqa: E402

import vtr  # noqa: E402

CLAIM_SCHEMA = json.loads((DRAFT / "trp_ref_claim.schema.json").read_text())
SCHEMA_ID = CLAIM_SCHEMA["$id"]
REGISTRY = Registry().with_resource(SCHEMA_ID, Resource.from_contents(CLAIM_SCHEMA))
CLAIM = Draft202012Validator(CLAIM_SCHEMA, registry=REGISTRY)
GRANT = Draft202012Validator({"$ref": SCHEMA_ID + "#/$defs/grant_claims_subset"}, registry=REGISTRY)
TRP = Draft202012Validator(json.loads((ROOT / "schema" / "trp.schema.json").read_text()))

failed: list[str] = []
passed = 0


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def load(path: Path) -> dict:
    return json.loads(path.read_text())


def main() -> int:
    Draft202012Validator.check_schema(CLAIM_SCHEMA)
    for path in sorted((DRAFT / "profiles").glob("*.json")):
        errors = list(TRP.iter_errors(load(path)))
        check(f"profile {path.name} validates against the TRP schema", not errors, errors[:1])

    for path in sorted((DRAFT / "vectors" / "claim").rglob("*.json")):
        v = load(path)
        ok = not list(CLAIM.iter_errors(v["claim"]))
        check(f"claim {path.relative_to(DRAFT / 'vectors')}", ok == v["valid"], f"schema said {ok}")

    subjects: dict[str, str] = {}
    for path in sorted((DRAFT / "vectors" / "grant").glob("*.json")):
        v = load(path)
        name = v["name"]
        check(f"{name}: draft label", v.get("draft") is True)
        if name != "deny-claim-malformed":
            errors = list(GRANT.iter_errors(v["grant"]))
            check(f"{name}: grant members validate", not errors, errors[:1])
        store = {}
        for rel in v["profiles"]:
            doc = load(DRAFT / rel)
            store[vtr.digest(doc)] = doc
        store.update(v.get("store_override", {}))
        for r in v["receipts"]:
            vtr.check_claims(r)
        got = ref.evaluate_grant(v["registry"], store, v["receipts"], v["grant"], v["now"])
        wrong = {k: (want, got.get(k)) for k, want in v["expect"].items() if got.get(k) != want}
        check(f"{name}: decision", not wrong, wrong)
        if "subject" in got:
            subjects[name] = got["subject"]

    check(
        "issuer scope: same sub under two issuers gives two subjects",
        subjects["subject-issuer-scope-a"] != subjects["subject-issuer-scope-b"],
    )
    check(
        "nickname does not move the subject", subjects["allow-nickname-not-identity"] == subjects["allow-local-binding"]
    )
    check(
        "digests are 43 characters",
        all(len(vtr.digest(p)) == 43 for p in (load(p) for p in (DRAFT / "profiles").glob("*.json"))),
    )
    print(f"WAG binding draft: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
