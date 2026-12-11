"""Run both reference evaluators on one profile and one evidence file and compare.

Usage: python3 -I run_pair.py REPO PROFILE EVIDENCE
Prints schema validity, each evaluator's exit code, standing, response,
hard_override, and whether the outputs (minus evaluated_at, evaluator) agree.
"""
import json, subprocess, sys
repo, prof, ev = sys.argv[1:4]
def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    out = None
    if p.returncode == 0:
        try: out = json.loads(p.stdout)
        except Exception as e: out = f"unparseable: {e}"
    return p.returncode, out, p.stderr.strip().splitlines()[-1:] if p.stderr.strip() else []
def strip(d):
    if isinstance(d, dict): return {k: strip(v) for k, v in d.items() if k not in ("evaluated_at", "evaluator")}
    if isinstance(d, list): return [strip(x) for x in d]
    return d
try:
    import jsonschema
    schema = json.load(open(f"{repo}/schema/trp.schema.json"))
    with open(prof, encoding="utf-8") as f: data = json.load(f)
    errs = [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(data)]
    print("schema:", "valid" if not errs else f"INVALID ({errs[0][:100]})")
except Exception as e:
    print("schema: could not check:", type(e).__name__, str(e)[:100])
py = run(["python3", "-I", f"{repo}/tools/evaluate.py", prof, ev])
js = run(["node", f"{repo}/tools/evaluate.js", prof, ev])
for name, (rc, out, err) in (("python", py), ("node", js)):
    if isinstance(out, dict):
        print(f"{name}: rc={rc} standing={out.get('standing')!r} response={out.get('response')!r} "
              f"hard_override={out.get('hard_override')} hash={out['evaluation']['result_hash'][:12]}")
    else:
        print(f"{name}: rc={rc} out={out!r} err={err}")
if isinstance(py[1], dict) and isinstance(js[1], dict):
    a, b = strip(py[1]), strip(js[1])
    print("outputs agree" if a == b else "OUTPUTS DIFFER")
    if a != b:
        for k in sorted(set(a) | set(b)):
            if a.get(k) != b.get(k):
                print(f"  {k}: python={json.dumps(a.get(k))[:200]} node={json.dumps(b.get(k))[:200]}")
elif py[0] != js[0]:
    print("EXIT CODES DIFFER")
