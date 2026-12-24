#!/usr/bin/env python3
"""Writes the invalid vectors in vtr/vectors/invalid whose names start with `type-`, `lone-surrogate-` or `written-as-`.

    python vtr/tools/make_robustness_vectors.py

Each one carries a member of another JSON type than the verifier reads, a lone surrogate, or an integer written with a
fraction. The script signs with the test key vtr/vectors/keys/issuer-es256.pem and the deterministic nonce of RFC 6979,
so a rerun writes identical bytes. vtr/tools/make_vectors.py runs it after it writes the other vectors.
"""
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtr  # noqa: E402
from make_vectors import IAT, ISS, KEYS, P1, load, write  # noqa: E402


def vectors():
    """(name, receipt, reason) for each case."""
    key = vtr.Key.load(KEYS / "issuer-es256.pem")
    key.deterministic = True
    claims = vtr.claims_for(load(P1), load("vtr/vectors/evidence/healthy.json"), iss=ISS, sub="urn:example:cell:01", iat=IAT)

    def signed(payload, typ=vtr.TYP, alg="ES256"):
        header = {"alg": alg, "kid": key.jwk()["kid"], "typ": typ}
        si = vtr.b64u(vtr.canonical(header).encode()) + "." + vtr.b64u(vtr.canonical(payload).encode())
        return si + "." + vtr.b64u(key.sign(si.encode("ascii")))

    def changed(change):
        c = copy.deepcopy(claims)
        change(c)
        return c

    batched = vtr.sign_batch([claims], key, ISS, iat=IAT)[0]

    def proof(**members):
        r = copy.deepcopy(batched)
        r["proof"].update(members)
        return r

    def whole(member, value):
        r = copy.deepcopy(batched)
        r[member] = value
        return r

    def without(name):
        r = copy.deepcopy(batched)
        del r["proof"][name]
        return r

    out = []
    for label, value in (("list", ["x"]), ("object", {})):
        for name in ("kind", "mode"):
            out.append((f"type-{name}-{label}", signed(changed(lambda c: c.update({name: value}))), f"{name} must be a string"))
        out.append((f"type-outcome-{label}", signed(changed(lambda c: c.update(outcome=value))), "outcome must be allow, stop or escalate"))
        out.append((f"type-result-outcome-{label}", signed(changed(lambda c: c["results"][0].update(outcome=value))),
                    "result outcome must be satisfied, warning, violated or inconclusive"))
    out.append(("type-alg-list", signed(claims, alg=["ES256"]), "alg must be a string"))
    for label, value in (("null", None), ("number", 1), ("string", "x"), ("list", [])):
        out.append((f"type-proof-{label}", whole("proof", value), "proof must be an object"))
    for label, value in (("null", None), ("list", ["iat", "iss", "root", "tree_size", "vtr_version"])):
        out.append((f"type-batch-statement-{label}", proof(batch=signed(value, vtr.BATCH_TYP)), "the batch statement is malformed"))
    out += [
        ("type-leaf-index-string", proof(leaf_index="0"), "leaf_index must be an integer"),
        ("type-leaf-index-boolean", proof(leaf_index=False), "leaf_index must be an integer"),
        ("type-leaf-index-missing", without("leaf_index"), "the inclusion proof does not lead to the signed root"),
        ("type-tree-size-string", proof(tree_size="1"), "tree_size must be an integer"),
        ("type-tree-size-boolean", proof(tree_size=True), "tree_size must be an integer"),
        ("type-tree-size-missing", without("tree_size"), "tree_size does not match the signed batch"),
        ("type-path-missing", without("path"), "path must be an array of strings"),
        ("type-path-null", proof(path=None), "path must be an array of strings"),
        ("type-path-string", proof(path=""), "path must be an array of strings"),
        ("type-path-entry-number", proof(path=[1]), "path must be an array of strings"),
        ("written-as-fraction-leaf-index", proof(leaf_index=0.0), "leaf_index must be an integer"),
        ("written-as-fraction-tree-size", proof(tree_size=1.0), "tree_size must be an integer"),
        ("written-as-fraction-iat", whole("claims", changed(lambda c: c.update(iat=float(IAT)))), "iat must be integer Unix seconds"),
        ("lone-surrogate-details-name", whole("claims", changed(lambda c: c.update(details={"\ud800": 1}))), "a lone surrogate has no UTF-8 form"),
        ("lone-surrogate-result-clause", whole("claims", changed(lambda c: c["results"][-1].update(clause="signal:\udfff"))), "a lone surrogate has no UTF-8 form"),
        ("lone-surrogate-claim-name", whole("claims", changed(lambda c: c.update({"\ud800": 1}))), "unknown claim \ufffd"),
    ]
    return out


def main():
    cases = vectors()
    for name, receipt, reason in cases:
        write("invalid", name, receipt, P1, "healthy", False, reason)
    print(f"{len(cases)} invalid vectors in vtr/vectors/invalid")
    return len(cases)


if __name__ == "__main__":
    vtr.require_deterministic_signing()
    main()
