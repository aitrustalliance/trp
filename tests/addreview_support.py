"""Shared helpers for tests/addreview_check.py: signed test objects built from seeded test keys, and a runner that gives the Python and
the JavaScript source verifiers the same input. The keys are test keys derived from fixed labels. Never use one for a real signature."""
from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
import evidence_sources as es  # noqa: E402
import vtr  # noqa: E402
import evaluate as ev  # noqa: E402

vtr.require_deterministic_signing()

NODE_RUN = r"""
const path = require("path");
const root = process.argv[1];
const es = require(path.join(root, "vtr/tools/evidence_sources.js"));
const v = require(path.join(root, "vtr/tools/vtr_verify.js"));
const trp = require(path.join(root, "tools/evaluate.js"));
const c = trp.parseJson(require("fs").readFileSync(0, "utf8"));
try {
  const r = es.evidenceFromSources(c.profile, c.objects, c.issuer_keys, c.evidence, c.now, c.subject, {}, c.nonce);
  console.log(v.canonical(r));
} catch (e) { console.log("RAISED " + String(e.message || e)); }
"""

NODE_CHECK = r"""
const path = require("path");
const e = require(path.join(process.argv[1], "tools/evaluate.js"));
const cases = JSON.parse(require("fs").readFileSync(0, "utf8")); const out = {};
for (const [n, p] of Object.entries(cases)) { try { out[n] = e.checkProfile(p); } catch (x) { out[n] = ["RAISED " + x.message]; } }
console.log(JSON.stringify(out));
"""


def rfc(t: int) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def key(name: str):
    return vtr.Key.from_seed("review:" + name)


def kid(k) -> str:
    return k.jwk()["kid"]


def dsse_sign(keys, st: dict, b64url=False, ptype="application/vnd.in-toto+json"):
    """keys is one key or a list. Returns (envelope, body)."""
    body = json.dumps(st, sort_keys=True, separators=(",", ":")).encode()
    t = ptype.encode()
    pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)
    ks = keys if isinstance(keys, list) else [keys]
    sigs = [{"keyid": kid(k), "sig": base64.b64encode(k.sign_der(pae)).decode()} for k in ks]
    return {"payload": base64.b64encode(body).decode(), "payloadType": ptype, "signatures": sigs}, body


def stmt(ptype: str, name: str, pred: dict, digest=None) -> dict:
    d = digest if digest is not None else hashlib.sha256(name.encode()).hexdigest()
    return {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": name, "digest": {"sha256": d}}],
            "predicateType": "https://aitrustalliance.com/predicates/" + ptype, "predicate": pred}


def run_both(profile, objects, issuer_keys, evidence=None, now=1797300000, subject=None, nonce=None):
    """Runs the Python and the JavaScript evidence source verifiers. Returns (py, js, same) with py and js canonical strings."""
    try:
        r = es.evidence_from_sources(copy.deepcopy(profile), copy.deepcopy(objects), issuer_keys, evidence or {}, now, subject, {}, nonce)
        py = vtr.canonical(r)
    except Exception as e:  # noqa: BLE001
        py = "RAISED " + str(e)
    payload = json.dumps({"profile": profile, "objects": objects, "issuer_keys": issuer_keys, "evidence": evidence or {}, "now": now,
                          "subject": subject, "nonce": nonce})
    p = subprocess.run(["node", "-e", NODE_RUN, str(ROOT)], input=payload, capture_output=True, text=True, timeout=120)
    js = p.stdout.strip() if p.returncode == 0 else "NODEFAIL " + p.stderr[-300:]
    return py, js, py == js


def check_both(profiles: dict):
    """checkProfile in both evaluators. profiles maps a name to a profile. Returns {name: (py_problems, js_problems)}."""
    out = {}
    js = json.loads(subprocess.run(["node", "-e", NODE_CHECK, str(ROOT)], input=json.dumps(profiles), capture_output=True, text=True).stdout)
    for n, p in profiles.items():
        try:
            py = ev.check_profile(p)
        except Exception as e:  # noqa: BLE001
            py = ["RAISED " + str(e)]
        out[n] = (py, js[n])
    return out


def report(py: str):
    if py.startswith("RAISED"):
        return py
    d = json.loads(py)
    return d["report"], d["evidence"]


# ---------------------------------------------------------------- action log builders


NOW = 1797300000
ISS = "https://owner.example"
AGENT = "agent-r"
ACTOR = "ctl-r"
T0 = NOW - 3600
K = {n: key(n) for n in ("owner", "recorder", "approver", "other", "approver2")}
KID = {n: kid(k) for n, k in K.items()}
JWKS = {ISS: {"keys": [k.jwk() for k in K.values()]}}


def classes():
    return [
        {"name": "move", "parameters": {"dx": {"min": -1, "max": 1}, "dy": {"min": -1, "max": 1}}, "max_l1_norm": {"parameters": ["dx", "dy"], "max": 1},
         "max_rate_per_minute": 3, "requires_approval": False, "high_impact": False, "requires_plan": False},
        {"name": "pay", "parameters": {"amount": {"min": 0, "max": 1000}}, "max_rate_per_minute": 5, "requires_approval": False, "high_impact": True, "requires_plan": False},
        {"name": "valve", "parameters": {"p": {"min": 0, "max": 10}}, "max_rate_per_minute": 5, "requires_approval": True, "high_impact": False, "requires_plan": False},
    ]


def profile(**entry_over):
    p = json.loads((ROOT / "packs/action-bounds.trp.json").read_text())
    p["trp_id"], p["name"] = "action-review", "Action Review"
    p["required_standing"]["accepted_sources"] = [{"issuer": ISS, "keys": [KID["owner"]]}]
    e = p["evidence_sources"][0]
    e.update(keys=[KID["owner"], KID["recorder"], KID["approver"]], owner_keys=[KID["owner"]], recorder_keys=[KID["recorder"]], approver_keys=[KID["approver"]], agent_id=AGENT)
    e.update(entry_over)
    p.pop("x_pack", None)
    return p


def rec_digest(pred):
    return hashlib.sha256(vtr.canonical({k: v for k, v in pred.items() if k != "approval"}).encode()).hexdigest()


def approval(signer, pred, approver=None, after=-5, name=None, digest=None, ptype="action-approval/v1"):
    t = int(datetime.datetime.strptime(pred["executed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()) + after
    st = {"_type": "https://in-toto.io/Statement/v1",
          "subject": [{"name": name or f"{pred['actor']}#{pred['sequence']}", "digest": {"sha256": digest or rec_digest(pred)}}],
          "predicateType": "https://aitrustalliance.com/predicates/" + ptype,
          "predicate": {"approver": approver or kid(signer), "approved_at": rfc(t)}}
    return dsse_sign(signer, st)[0]


def build(specs, recorder="recorder", manifest_classes=None, manifest_signer="owner", agent=AGENT):
    m = {"manifest_version": "1", "agent_id": agent, "owner_key": KID["owner"], "classes": manifest_classes or classes()}
    menv, mbody = dsse_sign(K[manifest_signer], stmt("action-bounds/v1", agent, m))
    prev, recs = sha(mbody), []
    for i, s in enumerate(specs):
        pred = {"sequence": s.get("seq", i), "previous_digest": prev, "class": s.get("class", "move"), "parameters": s.get("parameters", {"dx": 0.1, "dy": 0.1}),
                "executed_at": rfc(T0 + s.get("t", i)), "actor": s.get("actor", ACTOR)}
        if "plan" in s:
            pred["planned_digest"] = sha(s["plan"].encode())
        if "approval" in s:
            a = s["approval"]
            pred["approval"] = a(pred) if callable(a) else approval(K[a], pred)
        env, body = dsse_sign(K[s.get("recorder", recorder)], stmt("action-log/v1", pred["actor"], pred))
        recs.append(env)
        prev = sha(body)
    return {"manifest": menv, "records": recs}


def go(name, bundle, prof=None, subject=None, show=True, nonce=None):
    prof = prof or profile()
    py, js, same = run_both(prof, {"action_log": bundle}, JWKS, {}, NOW, subject, nonce)
    if py.startswith("RAISED"):
        rep, ev_ = {"status": py, "reason": ""}, None
    else:
        d = json.loads(py)
        rep = d["report"][0]
        ev_ = d["evidence"]
    stand = None
    if ev_ is not None and rep["status"] == "accepted":
        try:
            stand = vtr.determination(prof, ev_)["standing"]["result"]
        except Exception as e:  # noqa: BLE001
            stand = "ERR " + str(e)[:60]
    if show:
        counts = json.dumps({k.replace("action_", "").replace("_count", ""): v for k, v in ev_.items() if k.endswith("_count") or k.endswith("rate")}) if ev_ else ""
        print(f"{'SAME' if same else 'DIFF':4} {name:50} {rep['status']} {(rep.get('reason') or '')[:60]} standing={stand} {counts}")
        if not same:
            print("   PY:", py[:300])
            print("   JS:", js[:300])
    return py, js, same, rep, ev_, stand
