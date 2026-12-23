#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the fixes for the additional review of the 0.9.0 candidate.

Each section turns one reviewed attack into a case that runs in the Python and the JavaScript implementation and must give the
same result in both. The attacks are public key aliasing through a second text form of one key, an inspection that claims a
trusted execution environment level without a binding to it, provider-written fields under a reserved prefix, an experimental
field that decides a hard rule, an inspection bound to a different weights digest than the loaded one, an approval of any age,
and the smaller source and profile checks of the review.

    pip install cryptography && python tests/addreview_check.py
"""
from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from addreview_support import *  # noqa: E402,F401,F403

passed, failed = 0, []


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print(f"FAIL  {name}  {detail}")


def node_json(script: str, payload) -> object:
    p = subprocess.run(["node", "-e", script, str(ROOT)], input=json.dumps(payload), capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-400:])
    return json.loads(p.stdout)


def status(py: str):
    """The first report row and the evidence of a result text, or the text of a raise."""
    if py.startswith(("RAISED", "NODEFAIL")):
        return {"status": py, "reason": ""}, None
    d = json.loads(py)
    return d["report"][0], d["evidence"]


# ---------------------------------------------------------------- 1 canonical keys

NODE_KEYS = r"""
const path = require("path");
const v = require(path.join(process.argv[1], "vtr/tools/vtr_verify.js"));
const jwks = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify(jwks.map((j) => {
  const out = {};
  for (const [n, f] of [["thumbprint", v.thumbprint], ["publicKey", v.publicKey], ["publicBytes", v.publicBytes]]) {
    try { const r = f(j); out[n] = typeof r === "string" ? r : "ok"; } catch (e) { out[n] = "RAISED " + e.message; }
  }
  return out;
})));
"""

NOT_CANONICAL = "the key is not in canonical form"


def alias_x(jwk: dict) -> dict:
    """The same key with a changed last character of x that decodes to the same bytes."""
    x = jwk["x"]
    for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_":
        cand = x[:-1] + c
        if cand != x and base64.urlsafe_b64decode(cand + "=" * (-len(cand) % 4)) == base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)):
            return {**jwk, "x": cand}
    raise AssertionError("no alias")


def py_key_result(jwk: dict) -> dict:
    out = {}
    for name, f in (("thumbprint", vtr.thumbprint), ("publicKey", vtr.Key.from_jwk), ("publicBytes", vtr.public_bytes)):
        try:
            r = f(jwk)
            out[name] = r if isinstance(r, str) else "ok"
        except vtr.VTRError as e:
            out[name] = "RAISED " + str(e)
    return out


def canonical_keys() -> None:
    rk = K["recorder"].jwk()
    ed = vtr.Key.from_seed("review:ed", "Ed25519").jwk()
    x = vtr.unb64u(rk["x"])
    y = vtr.unb64u(rk["y"])
    off_curve = {**rk, "y": vtr.b64u(bytes([y[0] ^ 1]) + y[1:])}
    cases = {
        "p256 canonical": (rk, True),
        "ed25519 canonical": (ed, True),
        "p256 x with padding": ({**rk, "x": rk["x"] + "="}, False),
        "p256 x in standard base64": ({**rk, "x": base64.b64encode(b"\xfb" * 32).decode()}, False),
        "p256 x with a plus": ({**rk, "x": rk["x"][:-1] + "+"}, False),
        "p256 x with spare bits changed": (alias_x(rk), False),
        "p256 x of 33 bytes": ({**rk, "x": vtr.b64u(b"\x00" + x)}, False),
        "p256 x of 31 bytes": ({**rk, "x": vtr.b64u(x[1:])}, False),
        "p256 y of 33 bytes": ({**rk, "y": vtr.b64u(b"\x00" + y)}, False),
        "p256 point off the curve": (off_curve, False),
        "p256 x missing": ({k: v for k, v in rk.items() if k != "x"}, False),
        "p256 x a number": ({**rk, "x": 5}, False),
        "ed25519 x of 31 bytes": ({**ed, "x": vtr.b64u(vtr.unb64u(ed["x"])[1:])}, False),
        "ed25519 x of 33 bytes": ({**ed, "x": vtr.b64u(b"\x00" + vtr.unb64u(ed["x"]))}, False),
        "ed25519 x with padding": ({**ed, "x": ed["x"] + "="}, False),
        "ed25519 x with spare bits changed": (alias_x(ed), False),
    }
    names = list(cases)
    js = node_json(NODE_KEYS, [cases[n][0] for n in names])
    for n, j in zip(names, js):
        jwk, good = cases[n]
        py = py_key_result(jwk)
        check(f"key: {n} gives the same result in both languages", py == j, (py, j))
        if good:
            check(f"key: {n} is accepted", all(not v.startswith("RAISED") for v in py.values()), py)
        else:
            check(f"key: {n} is refused with the canonical form reason", all(v == "RAISED " + NOT_CANONICAL for v in py.values()), py)
    # two spellings of one key that differ only in members outside the thumbprint give one public key
    twin = {**rk, "kid": "other", "use": "sig"}
    check("key: public bytes ignore members outside the key", vtr.public_bytes(rk) == vtr.public_bytes(twin))
    check("key: public bytes differ between two keys", vtr.public_bytes(rk) != vtr.public_bytes(K["owner"].jwk()))
    jp = node_json(NODE_KEYS, [rk, twin, K["owner"].jwk()])
    check("key: public bytes agree in JavaScript", jp[0]["publicBytes"] == jp[1]["publicBytes"] != jp[2]["publicBytes"], jp)
    check("key: public bytes are the same in both languages", jp[0]["publicBytes"] == vtr.public_bytes(rk) and jp[2]["publicBytes"] == vtr.public_bytes(K["owner"].jwk()))


def alias_attacks() -> None:
    rk = K["recorder"].jwk()
    for label, make in (("a coordinate of 33 bytes", lambda j: {**j, "x": vtr.b64u(b"\x00" + vtr.unb64u(j["x"]))}),
                        ("a coordinate with spare bits changed", alias_x)):
        ra = make(rk)
        # the thumbprint of the alias is computed from the member text, as an attacker who lists the alias would
        ap = vtr.b64u(hashlib.sha256(json.dumps({k: ra[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True).encode()).digest())
        ra = {**ra, "kid": ap}
        jw = {ISS: {"keys": [K["owner"].jwk(), rk, ra]}}
        # the recorder key approves its own high-impact record under the alias thumbprint
        p = profile()
        e = p["evidence_sources"][0]
        e["approver_keys"] = [ap]
        e["keys"] = [KID["owner"], KID["recorder"], ap]

        def appr(pred, ap=ap):
            st = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": f"{pred['actor']}#{pred['sequence']}", "digest": {"sha256": rec_digest(pred)}}],
                  "predicateType": "https://aitrustalliance.com/predicates/action-approval/v1", "predicate": {"approver": ap, "approved_at": rfc(T0 - 5)}}
            return dsse_sign(K["recorder"], st)[0]
        b = build([{"class": "pay", "parameters": {"amount": 10}, "t": 0, "approval": appr}])
        py, js, same = run_both(p, {"action_log": b}, jw, {}, NOW, None, None)
        rep, _ = status(py)
        check(f"alias: {label} gives the same result in both languages (approver)", same, (py[:150], js[:150]))
        check(f"alias: {label} refuses the recorder key as approver", rep["status"] != "accepted" and NOT_CANONICAL in rep["reason"], rep)
        # the recorder key signs the manifest as owner through the alias
        p = profile()
        e = p["evidence_sources"][0]
        e["owner_keys"] = [ap]
        e["keys"] = [ap, KID["recorder"], KID["approver"]]
        m = {"manifest_version": "1", "agent_id": AGENT, "owner_key": ap, "classes": classes()}
        menv, mbody = dsse_sign(K["recorder"], stmt("action-bounds/v1", AGENT, m))
        b0 = build([{"t": 0}])
        pred = json.loads(base64.b64decode(b0["records"][0]["payload"]))["predicate"]
        pred["previous_digest"] = sha(mbody)
        renv, _ = dsse_sign(K["recorder"], stmt("action-log/v1", ACTOR, pred))
        jw2 = {ISS: {"keys": [rk, ra, K["approver"].jwk()]}}
        py, js, same = run_both(p, {"action_log": {"manifest": menv, "records": [renv]}}, jw2, {}, NOW, None, None)
        rep, _ = status(py)
        check(f"alias: {label} gives the same result in both languages (owner)", same, (py[:150], js[:150]))
        check(f"alias: {label} refuses the recorder key as owner", rep["status"] != "accepted" and NOT_CANONICAL in rep["reason"], rep)


def role_separation() -> None:
    # one key listed in two roles under one thumbprint is refused as before
    p = profile()
    p["evidence_sources"][0]["approver_keys"] = [KID["recorder"]]
    p["evidence_sources"][0]["keys"] = [KID["owner"], KID["recorder"]]
    py, js, same = run_both(p, {"action_log": build([{"t": 0}])}, JWKS, {}, NOW, None, None)
    rep, _ = status(py)
    check("roles: one key in two roles is refused the same in both languages", same and rep["status"] != "accepted", (py[:150], js[:150]))
    # a key set that lists the same key twice with other members still gives one thumbprint, so the roles overlap
    twin = {**K["recorder"].jwk(), "kid": "twin", "alg": "ES256"}
    p = profile()
    jw = {ISS: {"keys": [K["owner"].jwk(), K["recorder"].jwk(), twin, K["approver"].jwk()]}}
    py, js, same = run_both(p, {"action_log": build([{"t": 0}])}, jw, {}, NOW, None, None)
    check("roles: a listed duplicate of a key changes nothing, in both languages", same, (py[:150], js[:150]))


# ---------------------------------------------------------------- 2 inspection assurance

MI = ROOT / "tests" / "model_inspection"


def mi_vector(name: str) -> dict:
    c = json.loads((MI / "vectors" / f"{name}.json").read_text())
    c["profile"] = json.loads((MI / c["profile"]).read_text())
    return c


def run_vector(c: dict, objects: dict):
    return run_both(c["profile"], objects, c["issuer_keys"], c.get("evidence") or {}, c["now"], c["subject"], c.get("nonce"))


def inspection_assurance() -> None:
    echo = mi_vector("echoed-nonce-without-binding")
    py, js, same = run_vector(echo, echo["objects"])
    rep, ev_ = status(py)
    check("assurance: an echoed nonce with a verified token and no binding claim gives level 1 in both languages", same and ev_ is not None
          and ev_["model_inspection_assurance_level"] == 1 and ev_["assurance_level"] == 2, (py[:200], js[:200]))
    bound = mi_vector("nonce-matches-tee-l2")
    py, js, same = run_vector(bound, bound["objects"])
    rep, ev_ = status(py)
    check("assurance: a token that binds the inspector key gives level 2 in both languages", same and ev_["model_inspection_assurance_level"] == 2, (py[:200], js[:200]))
    # a token that carries a malformed binding claim is refused in both languages
    keytee = vtr.Key.from_seed("model-inspection:tee")
    for label, claim in (("a number", 5), ("a short text", "abc"), ("a list", ["x"]), ("text with a plus", "+" * 43)):
        objects = copy.deepcopy(bound["objects"])
        claims = json.loads(base64.urlsafe_b64decode(objects["cpu_tee"].split(".")[1] + "=="))
        claims["trp_signer_thumbprint"] = claim
        enc = lambda o: vtr.b64u(json.dumps(o, sort_keys=True, separators=(",", ":")).encode())  # noqa: E731
        signing = enc({"alg": "ES256", "typ": "JWT", "kid": keytee.jwk()["kid"]}) + "." + enc(claims)
        objects["cpu_tee"] = signing + "." + vtr.b64u(keytee.sign(signing.encode("ascii")))
        py, js, same = run_vector(bound, objects)
        d = json.loads(py)
        tee = next(r for r in d["report"] if r["source"] == "cpu_tee")
        check(f"assurance: a binding claim that is {label} refuses the token the same in both languages", same and tee["status"] == "refused"
              and "trp_signer_thumbprint" in tee["reason"] and d["evidence"]["model_inspection_assurance_level"] == 1, (tee, js[:150]))


# ---------------------------------------------------------------- 3 reserved prefixes

def reserved_prefixes() -> None:
    base = mi_vector("bound-and-verified")
    profile_ = copy.deepcopy(base["profile"])
    profile_["evidence_sources"] = [e for e in profile_["evidence_sources"] if e["type"] != "model-inspection"]
    given = {"model_inspection_assurance_level": 3, "model_inspection_anything": 1, "lineage_derivation_scores": "x", "lineage_chain_verified": True,
             "lineage_chain_extra": 1, "loaded_weights_digest_signed": True, "lineage_parent_digest_match": True, "run_manifest_signed": True,
             "assurance_level": 3, "nonce_bound_across_tee_and_gpu": True, "x_signed_weights_digests": ["a"],
             "loaded_weights_root_digest_sha256": "a" * 64, "ordinary_field": 1}
    py, js, same = run_both(profile_, {}, base["issuer_keys"], given, base["now"], None, None)
    d = json.loads(py)
    check("reserved: both languages give the same result for provider-written reserved fields", same, (py[:200], js[:200]))
    check("reserved: every provider-written field of a source is removed and reported", sorted(d["removed"]) == sorted(k for k in given if k not in {"loaded_weights_root_digest_sha256", "ordinary_field"}), d["removed"])
    check("reserved: ordinary fields and the loaded digest stay", d["evidence"].get("ordinary_field") == 1 and "loaded_weights_root_digest_sha256" in d["evidence"], d["evidence"])
    check("reserved: the level comes from the sources alone", d["evidence"]["assurance_level"] == 1, d["evidence"])
    check("reserved: no reserved name survives in the evidence", not [k for k in d["evidence"] if k.startswith(("model_inspection_", "lineage_derivation_", "lineage_chain_"))], d["evidence"])
    standing = vtr.determination(profile_, d["evidence"])["standing"]["band"]
    check("reserved: a signal on a provider-written inspection level cannot reach meets", standing != "meets", standing)

# ---------------------------------------------------------------- 4 experimental rule

def both_evaluators(profile_: dict, evidence: dict) -> list:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "p.json").write_text(json.dumps(profile_))
        (Path(d) / "e.json").write_text(json.dumps(evidence))
        runs = [subprocess.run(cmd + [str(Path(d) / "p.json"), str(Path(d) / "e.json")], capture_output=True, text=True)
                for cmd in ([sys.executable, str(ROOT / "tools/evaluate.py")], ["node", str(ROOT / "tools/evaluate.js")])]
    return [json.loads(r.stdout) if r.returncode == 0 else r.stderr for r in runs]


def experimental_rule() -> None:
    base = json.loads((MI / "profile.json").read_text())
    # (a) a not_all_equal rule that pairs an experimental string with an ordinary string is refused
    p = copy.deepcopy(base)
    p["evidence_sources"][1]["fields"]["metric_name"] = "/model_inspection_metric"
    p["hard_rules"].append({"rule": "metric_is_not_the_pinned_one", "condition": "not_all_equal", "action": "halt",
                            "sources": [{"source": "inspection", "path": "/metric_name"}, {"source": "weights", "path": "/weights_root_digest_sha256"}]})
    got = check_both({"p": p})["p"]
    check("experimental: a bound rule that pairs an experimental and an ordinary field is refused the same in both evaluators",
          got[0] == got[1] and any("a hard rule cannot read an experimental field" in x for x in got[0]), got)
    # a rule on a field with the reserved prefix, a mapped alias and a condition other than not_all_equal are refused as well
    for label, rule, alias in (("a prefixed field", {"rule": "r", "field": "model_inspection_score", "condition": "greater_than", "value": 1, "action": "halt"}, None),
                               ("a mapped alias", {"rule": "r", "field": "score_alias", "condition": "greater_than", "value": 1, "action": "halt"}, "/model_inspection_score"),
                               ("a lineage derivation field", {"rule": "r", "field": "lineage_derivation_scores", "condition": "is_false", "action": "halt"}, None)):
        q = copy.deepcopy(base)
        if alias:
            q["evidence_sources"][1]["fields"]["score_alias"] = alias
        q["hard_rules"].append(rule)
        got = check_both({"q": q})["q"]
        check(f"experimental: a hard rule on {label} is refused the same in both evaluators", got[0] == got[1] and any("cannot read an experimental field" in x for x in got[0]), got)
    # (b) a critical experimental signal gives the middle band and never the worst band
    for z, want in ((9.0, "review"), (4.0, "review"), (0.1, "meets")):
        evidence = {"model_inspection_baseline_z": z, "model_inspection_assurance_level": 1, "weights_root_digest_sha256": "a" * 64,
                    "loaded_weights_root_digest_sha256": "a" * 64, "cpu_tee_attestation_verified": True, "gpu_attestation_verified": True}
        py, js = both_evaluators(base, evidence)
        check(f"experimental: a z score of {z} gives the band {want} in both evaluators", py["standing"] == js["standing"] == want, (py["standing"], js["standing"]))
        check(f"experimental: a z score of {z} gives the same result hash in both evaluators", py["result_hash"] == js["result_hash"] if "result_hash" in py else True)
        check(f"experimental: the receipt standing for z {z} follows the band", vtr.determination(base, evidence)["standing"]["band"] == want)
    # a missing experimental signal with the default on_missing gives review and not the worst band
    evidence = {"model_inspection_assurance_level": 1, "weights_root_digest_sha256": "a" * 64, "loaded_weights_root_digest_sha256": "a" * 64,
                "cpu_tee_attestation_verified": True, "gpu_attestation_verified": True}
    py, js = both_evaluators(base, evidence)
    check("experimental: a missing experimental signal gives review in both evaluators", py["standing"] == js["standing"] == "review", (py["standing"], js["standing"]))
    check("experimental: a missing experimental signal does not make the standing incomplete", vtr.determination(base, evidence)["standing"]["result"] != "incomplete")
    # an ordinary signal keeps its critical band
    q = copy.deepcopy(base)
    q["scored_signals"][0].pop("experimental")
    q["scored_signals"][0].pop("method")
    q["evidence_sources"][1]["fields"].pop("model_inspection_baseline_z")
    q["scored_signals"][0]["signal"] = "ordinary_score"
    py, js = both_evaluators(q, {"ordinary_score": 9.0, "model_inspection_assurance_level": 1, "weights_root_digest_sha256": "a" * 64,
                                 "loaded_weights_root_digest_sha256": "a" * 64, "cpu_tee_attestation_verified": True, "gpu_attestation_verified": True})
    check("experimental: an ordinary signal in its critical range still gives the worst band", py["standing"] == js["standing"] == "does_not_meet", (py["standing"], js["standing"]))


# ---------------------------------------------------------------- 5 weights binding

def weights_binding() -> None:
    base = mi_vector("bound-and-verified")
    profile_ = copy.deepcopy(base["profile"])
    profile_["evidence_sources"][1]["fields"].update(bound="/model_inspection_weights_bound")
    model = base["output"]["evidence"].get("model_inspection_assurance_level") and json.loads(base64.b64decode(base["objects"]["inspection"]["payload"]))["predicate"]["model"]
    other = "b" * 64
    subject = "sha256:" + model

    def bound(label, subject_, evidence, objects=None, expect=None):
        py, js, same = run_both(profile_, objects or base["objects"], base["issuer_keys"], evidence, base["now"], subject_, None)
        got = json.loads(py)["evidence"].get("bound") if not py.startswith("RAISED") else py
        check(f"binding: {label} gives bound {expect} in both languages", same and got is expect, (got, py[:150], js[:150]))

    bound("inspected, signed and loaded weights that agree under a subject", subject, {"loaded_weights_root_digest_sha256": model}, expect=True)
    bound("loaded weights that differ from the inspected and the signed weights", subject, {"loaded_weights_root_digest_sha256": other}, expect=False)
    bound("no loaded digest in the evidence", subject, {}, expect=False)
    bound("a loaded digest that is not text", subject, {"loaded_weights_root_digest_sha256": 5}, expect=False)
    bound("no evaluation subject", None, {"loaded_weights_root_digest_sha256": model}, expect=False)
    bound("a subject that no model-signing source covers", "sha256:" + other, {"loaded_weights_root_digest_sha256": model}, expect=False)
    bound("no model-signing object", subject, {"loaded_weights_root_digest_sha256": model}, objects={"inspection": base["objects"]["inspection"]}, expect=False)
    # signed and inspected model 2 while the enforcement point loaded model 1
    other_vec = mi_vector("unbound-weights")
    p2 = copy.deepcopy(other_vec["profile"])
    p2["evidence_sources"][1]["fields"].update(bound="/model_inspection_weights_bound")
    py, js, same = run_both(p2, other_vec["objects"], other_vec["issuer_keys"], {"loaded_weights_root_digest_sha256": model}, other_vec["now"], other_vec["subject"], None)
    check("binding: signed and inspected weights that differ from the loaded weights give bound false in both languages",
          same and json.loads(py)["evidence"]["bound"] is False, (py[:150], js[:150]))
    # a provider cannot write the field
    py, js, same = run_both(profile_, base["objects"], base["issuer_keys"], {"loaded_weights_root_digest_sha256": other, "model_inspection_weights_bound": True},
                            base["now"], subject, None)
    check("binding: a provider value for the bound field is removed", same and json.loads(py)["evidence"]["bound"] is False, py[:150])


# ---------------------------------------------------------------- 6 approval age

def approval_age() -> None:
    def count(label, after, expect, **entry):
        b = build([{"class": "pay", "parameters": {"amount": 10}, "t": 0, "approval": (lambda pred, a=after: approval(K["approver"], pred, after=a))}])
        py, js, same = run_both(profile(**entry), {"action_log": b}, JWKS, {}, NOW, None, None)
        rep, ev_ = status(py)
        got = ev_.get("high_impact_actions_without_approval_count") if ev_ is not None else rep["reason"]
        check(f"approval age: {label} gives {expect} in both languages", same and got == expect, (got, py[:150], js[:150]))

    count("an approval 5 seconds before the execution", -5, 0, max_age=100000)
    count("an approval at the execution time", 0, 0, max_age=100000)
    count("an approval 5 seconds after the execution", 5, 1, max_age=100000)
    count("an approval 10 years before the execution", -315360000, 1, max_age=100000)
    count("an approval at the default limit", -86400, 0, max_age=100000)
    count("an approval one second over the default limit", -86401, 1, max_age=100000)
    count("an approval over the default and inside a longer limit", -90000, 0, max_age=100000, approval_max_age=100000)
    count("an approval over a shorter limit", -61, 1, max_age=100000, approval_max_age=60)
    count("an approval at a limit of 0", 0, 0, max_age=100000, approval_max_age=0)
    count("an approval 1 second before a limit of 0", -1, 1, max_age=100000, approval_max_age=0)
    for label, bad in (("a negative number", -1), ("a fraction", 1.5), ("text", "60"), ("a boolean", True), ("null", None), ("a list", [60])):
        b = build([{"t": 0}])
        py, js, same = run_both(profile(max_age=100000, approval_max_age=bad), {"action_log": b}, JWKS, {}, NOW, None, None)
        rep, _ = status(py)
        check(f"approval age: approval_max_age as {label} refuses the source in both languages", same and rep["status"] == "refused"
              and "approval_max_age must be a whole number of at least 0" in rep["reason"], (rep, js[:150]))
        got = check_both({"p": profile(max_age=100000, approval_max_age=bad)})["p"]
        check(f"approval age: both profile checks refuse approval_max_age as {label}", got[0] == got[1] and any("approval_max_age" in x for x in got[0]), got)
    got = check_both({"p": profile(max_age=100000, approval_max_age=60)})["p"]
    check("approval age: both profile checks accept a whole number of seconds", got[0] == got[1] and not any("approval_max_age" in x for x in got[0]), got)
    q = copy.deepcopy(profile(max_age=100000))
    q["evidence_sources"].append({"source": "other", "type": "in-toto-svr", "issuer": ISS, "keys": [KID["owner"]], "approval_max_age": 5, "fields": {"x": "property:SAFE"}})
    got = check_both({"q": q})["q"]
    check("approval age: both profile checks refuse the member on another source type", got[0] == got[1] and any("approval_max_age applies only" in x for x in got[0]), got)


# ---------------------------------------------------------------- 8 smaller checks

def resign_inspection(env: dict, edit) -> dict:
    """The inspection envelope with an edited statement, signed again with the inspector test key."""
    st = json.loads(base64.b64decode(env["payload"]))
    edit(st)
    key = vtr.Key.load(ROOT / "vtr" / "vectors" / "keys" / "model_inspection" / "inspector.pem")
    return es._lineage.sign_statement(st, key, [], vtr)


def smaller_checks() -> None:
    # the action log entry needs max_age and the agent id
    b = build([{"t": 0}])
    for label, entry, text in (("no max_age", {"max_age": None}, "sets max_age"), ("no agent_id", {"agent_id": None}, "names the agent_id"),
                               ("an empty agent_id", {"agent_id": ""}, "names the agent_id"), ("another agent_id", {"agent_id": "agent-other"}, "another agent than the entry names"),
                               ("a number as agent_id", {"agent_id": 5}, "names the agent_id")):
        p = profile(max_age=100000)
        for k, v in entry.items():
            if v is None:
                p["evidence_sources"][0].pop(k)
            else:
                p["evidence_sources"][0][k] = v
        py, js, same = run_both(p, {"action_log": b}, JWKS, {}, NOW, None, None)
        rep, _ = status(py)
        check(f"entry: {label} refuses the source the same in both languages", same and rep["status"] == "refused" and text in rep["reason"], (rep, js[:150]))
        got = check_both({"p": p})["p"]
        if label in ("no max_age", "no agent_id", "an empty agent_id", "a number as agent_id"):
            check(f"entry: both profile checks refuse {label}", got[0] == got[1] and any(("max_age" if "max_age" in label else "agent_id") in x for x in got[0]), got)
    p = profile(max_age=100000)
    p["evidence_sources"].append({"source": "other", "type": "in-toto-svr", "issuer": ISS, "keys": [KID["owner"]], "agent_id": "x", "fields": {"x": "property:SAFE"}})
    got = check_both({"p": p})["p"]
    check("entry: both profile checks refuse agent_id on another source type", got[0] == got[1] and any("agent_id applies only" in x for x in got[0]), got)
    # an action log envelope with an extra member is refused, in the manifest, in a record and in an approval
    ok = build([{"class": "pay", "parameters": {"amount": 10}, "t": 0, "approval": "approver"}])
    for where in ("manifest", "record"):
        bad = copy.deepcopy(ok)
        (bad["manifest"] if where == "manifest" else bad["records"][0])["foo"] = 1
        py, js, same = run_both(profile(max_age=100000), {"action_log": bad}, JWKS, {}, NOW, None, None)
        rep, _ = status(py)
        check(f"envelope: an extra member of the {where} envelope refuses the source the same in both languages",
              same and rep["status"] == "refused" and "carries a member other than payload, payloadType and signatures" in rep["reason"], (rep, js[:150]))
    # the z score of an inspection must be finite
    base = mi_vector("bound-and-verified")
    for label, baseline, score in (("an overflow", {"null_mean": -1e308, "null_stddev": 1.0}, 1e308), ("a tiny standard deviation", {"null_mean": 0.0, "null_stddev": 5e-324}, 1e300)):
        objects = copy.deepcopy(base["objects"])
        objects["inspection"] = resign_inspection(objects["inspection"], lambda st, b_=baseline, s_=score: st["predicate"].update(baseline=b_, score=s_))
        py, js, same = run_both(base["profile"], objects, base["issuer_keys"], base["evidence"], base["now"], base["subject"], None)
        d = json.loads(py)
        rep = next(r for r in d["report"] if r["source"] == "inspection")
        check(f"z score: {label} refuses the source with a reason in both languages", same and rep["status"] == "refused" and rep["reason"] == "the z score is not a finite number", (rep, js[:150]))
    # a signature object with no sig gives one reason in both languages
    objects = copy.deepcopy(base["objects"])
    objects["inspection"]["signatures"] = [{"keyid": ""}]
    py, js, same = run_both(base["profile"], objects, base["issuer_keys"], base["evidence"], base["now"], base["subject"], None)
    rep = next(r for r in json.loads(py)["report"] if r["source"] == "inspection")
    check("signature: a missing sig gives the same reason in both languages", same and rep["reason"] == "a DSSE value is not canonical base64", (rep, js[:150]))
    # a method with a blank baseline or limits is refused
    for member in ("baseline", "limits"):
        for label, blank in (("a space", " "), ("a tab and a line feed", "\t\n"), ("a no-break space", "\u00a0"), ("a zero-width space", "\u200b"), ("a byte order mark", "\ufeff")):
            q = copy.deepcopy(base["profile"])
            q["scored_signals"][0]["method"][member] = blank
            got = check_both({"q": q})["q"]
            check(f"method: {member} of {label} is refused the same in both evaluators", got[0] == got[1] and any("method must be an object" in x for x in got[0]), got)
    q = copy.deepcopy(base["profile"])
    q["scored_signals"][0]["method"]["limits"] = " one word "
    got = check_both({"q": q})["q"]
    check("method: a text with a non-blank character is accepted", got[0] == got[1] and not any("method must be an object" in x for x in got[0]), got)


if __name__ == "__main__":
    import hashlib  # noqa: F811
    canonical_keys()
    alias_attacks()
    role_separation()
    inspection_assurance()
    reserved_prefixes()
    experimental_rule()
    weights_binding()
    approval_age()
    smaller_checks()
    print(f"{passed} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)
