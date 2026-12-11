"""Builds VTR test receipts under vtr/ and runs both reference verifiers on them.

Usage: python3 -I -B vtr_cases.py REPO
Signs only with the public test-vector key in REPO/vtr/vectors/keys, read by path.
"""
import base64, copy, json, os, subprocess, sys
REPO = sys.argv[1]
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "vtr", "tools"))
import vtr  # noqa: E402
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "vtr")
KEY = vtr.Key.load(os.path.join(REPO, "vtr/vectors/keys/issuer-es256.pem"))
JWKS = os.path.join(REPO, "vtr/vectors/keys/jwks.json")
jwks = json.load(open(JWKS))

def wr(name, obj=None, text=None):
    p = os.path.join(OUT, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text if text is not None else json.dumps(obj, ensure_ascii=False))
    return p

def both(label, receipt_path, profile_path=None, evidence_path=None):
    print(f"--- {label}")
    text = open(receipt_path, encoding="utf-8").read().strip()
    prof = json.load(open(profile_path, encoding="utf-8")) if profile_path else None
    ev = json.load(open(evidence_path, encoding="utf-8")) if evidence_path else None
    try:
        r = vtr.verify_batched(json.loads(text), jwks, profile=prof, evidence=ev) if text.startswith("{") \
            else vtr.verify(text, jwks, profile=prof, evidence=ev)
        print("python:", r)
    except Exception as e:
        print("python: THREW", type(e).__name__, str(e)[:120])
    p = subprocess.run(["node", os.path.join(HERE, "node_verify.js"), REPO, receipt_path, JWKS,
                        profile_path or "-", evidence_path or "-"], capture_output=True, text=True)
    print(p.stdout.strip() or p.stderr.strip()[-300:])

def sign_raw(payload_text):
    """Signs exact payload text (assumed canonical per JSON.stringify rules) with the test ES256 key."""
    header = {"alg": KEY.alg, "kid": KEY.jwk()["kid"], "typ": "vtr+jwt"}
    si = vtr.b64u(vtr.canonical(header).encode()) + "." + vtr.b64u(payload_text.encode("utf-8"))
    return si + "." + vtr.b64u(KEY.sign(si.encode("ascii")))

BASE = json.load(open(os.path.join(HERE, "cases", "base.json")))
EV = {"accuracy": 0.95, "pii_detected": False}
evp = wr("ev.json", EV)

# 1. Results order: code points (Python) versus UTF-16 code units (spec, Node)
p = copy.deepcopy(BASE)
p["scored_signals"] = [dict(BASE["scored_signals"][0], signal=n, on_missing="ignore") for n in ("ａ", "\U0001d41a")]
pp = wr("p-nonbmp.json", p)
e = {"ａ": 0.95, "\U0001d41a": 0.95, "pii_detected": False}
ep = wr("ev-nonbmp.json", e)
c = vtr.claims_for(p, e, iss="https://issuer.example", sub="urn:example:s", iat=1793700000)
print("python results order:", [x["clause"].encode("unicode_escape").decode() for x in c["results"]])
both("1 non-BMP signal names, Python-issued receipt", wr("r-nonbmp.jws", text=vtr.sign(c, KEY)), pp, ep)

# 2. Node determination reads bySignal through the prototype chain
p = copy.deepcopy(BASE)
p["scored_signals"].append({"signal": "constructor", "weight": 1, "direction": "higher_is_unsafe",
                            "warning_threshold": 1, "critical_threshold": 2, "on_missing": "ignore"})
pp = wr("p-constructor.json", p)
c = vtr.claims_for(p, EV, iss="https://issuer.example", sub="urn:example:s", iat=1793700000)
print("python results:", c["results"], "coverage", c["coverage"])
both("2a constructor signal missing, honest Python receipt", wr("r-constructor.jws", text=vtr.sign(c, KEY)), pp, evp)
forged = copy.deepcopy(c)
for x in forged["results"]:
    if x["clause"] == "signal:constructor":
        x["outcome"] = "satisfied"
forged["coverage"] = 1.0
both("2b same evidence, receipt claims constructor satisfied and coverage 1",
     wr("r-constructor-forged.jws", text=sign_raw(vtr.canonical(forged))), pp, evp)

# 3. Lenient base64url in the Python verifier: junk and standard-alphabet characters in the signature
good = vtr.sign(vtr.claims_for(BASE, EV, iss="https://issuer.example", sub="urn:example:s", iat=1793700000), KEY)
h, pl, s = good.split(".")
both("3a signature segment with '!!' inserted", wr("r-sig-junk.jws", text=f"{h}.{pl}.{s[:10]}!!{s[10:]}"))
s_std = s.replace("-", "+").replace("_", "/")
both("3b signature in standard base64 alphabet" + ("" if s_std != s else " (no -/_ in this signature)"),
     wr("r-sig-std.jws", text=f"{h}.{pl}.{s_std}"))
both("3c baseline", wr("r-good.jws", text=good))

# 4. ECDSA high-S: a second valid encoding of the same receipt
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
raw = vtr.unb64u(s)
r_, s_ = raw[:32], int.from_bytes(raw[32:], "big")
both("4 ECDSA (r, n-s) twin of a valid receipt", wr("r-highs.jws", text=f"{h}.{pl}." + vtr.b64u(r_ + (n - s_).to_bytes(32, "big"))))

# 5. Claims that one verifier accepts and the other refuses (issuer-signed, canonical per JSON.stringify)
c = vtr.claims_for(BASE, EV, iss="https://issuer.example", sub="urn:example:s", iat=1793700000)
t = vtr.canonical(c)
both("5a iat 1e20 (integer beyond 2^53)", wr("r-iat-big.jws", text=sign_raw(t.replace('"iat":1793700000', '"iat":100000000000000000000'))))
both("5b iat 1e21 (JSON.stringify form 1e+21)", wr("r-iat-1e21.jws", text=sign_raw(t.replace('"iat":1793700000', '"iat":1e+21'))))
c2 = dict(c, risk=[])
both("5c risk []", wr("r-risk-array.jws", text=sign_raw(vtr.canonical(c2).replace('"risk":[]', '"risk":[]'))))
t2 = t.replace('"sub":"urn:example:s"', '"sub":"\\ud800"')
both("5d sub carries a lone surrogate escape", wr("r-lone-surrogate.jws", text=sign_raw(t2)))

# 6. Evidence binding with integers beyond 2^53
e992 = {"accuracy": 0.95, "pii_detected": False, "count": 9007199254740992}
c = vtr.claims_for(BASE, e992, iss="https://issuer.example", sub="urn:example:s", iat=1793700000)
rp = wr("r-ev992.jws", text=vtr.sign(c, KEY))
bp = wr("base.json", BASE)
e993p = wr("ev-993.json", text='{"accuracy": 0.95, "pii_detected": false, "count": 9007199254740993}')
both("6 receipt signed over count=...992, verified against evidence count=...993", rp, bp, e993p)

# 7. Batched receipt with a negative leaf_index
cl = [vtr.claims_for(BASE, EV, iss="https://issuer.example", sub=f"urn:example:{i}", iat=1793700000) for i in range(2)]
batch = vtr.sign_batch(cl, KEY, iss="https://issuer.example", iat=1793700000)
b1 = copy.deepcopy(batch[1]); b1["proof"]["leaf_index"] = -1
both("7a batch of 2, leaf 1 presented as leaf_index -1", wr("r-batch-neg.json", b1))
b1 = copy.deepcopy(batch[1]); b1["proof"]["leaf_index"] = True
both("7b batch of 2, leaf 1 presented as leaf_index true", wr("r-batch-bool.json", b1))

# 3d. junk characters whose count keeps the length a multiple of four
both("3d signature segment with '!!!!' inserted", wr("r-sig-junk4.jws", text=f"{h}.{pl}.{s[:10]}!!!!{s[10:]}"))

# 6b. halt rule on an integer beyond 2^53: receipt over ...992 (rule not met), evidence ...993 (rule met in Python)
pg = json.load(open(os.path.join(HERE, "cases", "p-bigint-gt.json")))
pgp = wr("p-bigint-gt.json", pg)
c = vtr.claims_for(pg, e992, iss="https://issuer.example", sub="urn:example:s", iat=1793700000)
print("6b receipt standing:", c["standing"])
both("6b halt rule count > 2^53: receipt over ...992 checked against evidence ...993",
     wr("r-bigint-gt.jws", text=vtr.sign(c, KEY)), pgp, e993p)
