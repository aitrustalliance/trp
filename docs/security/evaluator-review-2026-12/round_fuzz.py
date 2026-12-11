"""Compares Python round(x, 4) with roundHalfEven(x, 4) from tools/evaluate.js. Usage: python3 -I -B round_fuzz.py REPO"""
import json, random, struct, subprocess, sys
REPO = sys.argv[1]
random.seed(11)
xs = [random.random() for _ in range(20000)] + [random.uniform(0, 1e6) for _ in range(5000)]
xs += [k / 20000 for k in range(20001)] + [0.00005, 0.00015, 2.5e-5, 1e-300, 5e-324]
xs += [struct.unpack("<d", struct.pack("<Q", random.getrandbits(63)))[0] for _ in range(5000)]
xs = [x for x in xs if x == x and x != float("inf")]
node = subprocess.run(["node", "-e", """const t=require(process.argv[1]);let d='';process.stdin.on('data',c=>d+=c).on('end',()=>{
console.log(JSON.stringify(JSON.parse(d).map(x=>t.roundHalfEven(x,4))));});""", REPO + "/tools/evaluate.js"],
    input=json.dumps(xs), capture_output=True, text=True, check=True)
js = json.loads(node.stdout)
bad = [(x, round(x, 4), y) for x, y in zip(xs, js) if round(x, 4) != float(y)]
print(f"compared {len(xs)}, {len(bad)} differ", bad[:3])
