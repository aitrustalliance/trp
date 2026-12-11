"""Checks that the adapters import from a source checkout when a parent folder is on sys.path.

With adapters on sys.path, the gate imports as gate.trp_gate and the framework helpers as frameworks._common.
Their __package__ is then gate or frameworks, a package that is not trust_requirements_profile, so each module
must take the source tree branch and not the relative import branch of the installed package.

Usage: python tests/import_guard_check.py
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNIPPET = """
import sys
sys.path.insert(0, sys.argv[1])
import gate.trp_gate as g
import frameworks._common as c
assert g.__package__ == "gate" and c.__package__ == "frameworks"
assert g.trp.__name__ == "evaluate", g.trp.__name__
assert c.Gate is g.Gate or c.Gate.__name__ == "Gate"
print("ok")
"""


def main():
    out = subprocess.run([sys.executable, "-c", SNIPPET, str(ROOT / "adapters")], capture_output=True, text=True, cwd=ROOT)
    ok = out.returncode == 0 and out.stdout.strip() == "ok"
    print("Import guard: " + ("2 checks passed" if ok else "FAILED\n" + out.stderr[-600:]))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
