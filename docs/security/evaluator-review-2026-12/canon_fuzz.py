"""Compares canonical_json (tools/evaluate.py) with canonicalJson (tools/evaluate.js) on random values.
Usage: python3 -I -B canon_fuzz.py REPO"""
import json, random, struct, subprocess, sys
REPO = sys.argv[1]
sys.dont_write_bytecode = True
sys.path.insert(0, REPO + "/tools")
import evaluate
random.seed(7)
vals = []
for _ in range(20000):
    bits = random.getrandbits(64)
    x = struct.unpack("<d", struct.pack("<Q", bits))[0]
    if x == x and abs(x) != float("inf"):
        vals.append(x)
vals += [1e21, 1e-7, 1e-6, 123456789012345680000.0, 5e-324, 0.1 + 0.2, 2**53 * 1.0, -0.0]
strs = ["".join(chr(random.choice(list(range(0, 0x80)) + [0x7f, 0x2028, 0x2029, 0xfeff, 0xe9, 0x1f600]))
                for _ in range(8)) for _ in range(3000)]
keys = [{random.choice(strs[:50]): 1 for _ in range(5)} for _ in range(500)]
keys += [{"ａ": 1, "\U0001d41a": 2, "a": 3}]
doc = {"n": vals, "s": strs, "k": keys}
py = [evaluate.canonical_json(v) for v in vals] + [evaluate.canonical_json(s) for s in strs] + [evaluate.canonical_json(k) for k in keys]
node = subprocess.run(["node", "-e", """
const t = require(process.argv[1]); let d = ''; process.stdin.on('data', c => d += c).on('end', () => {
const o = JSON.parse(d); const out = [...o.n, ...o.s, ...o.k].map(t.canonicalJson); console.log(JSON.stringify(out)); });
""", REPO + "/tools/evaluate.js"], input=json.dumps(doc), capture_output=True, text=True, check=True)
js = json.loads(node.stdout)
bad = [(i, a, b) for i, (a, b) in enumerate(zip(py, js)) if a != b]
print(f"compared {len(py)} values, {len(bad)} differ")
for i, a, b in bad[:5]:
    print(" ", i, repr(a)[:80], repr(b)[:80])
