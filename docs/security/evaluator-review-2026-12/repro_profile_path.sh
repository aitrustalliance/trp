#!/bin/sh
# Reproduces SR-16. Copies the repository (without .git) to a temporary directory, adds two
# evidence samples whose _profile points outside the copy, runs the conformance suite, then deletes the copy.
set -e
REPO=${1:?usage: repro_profile_path.sh REPO_ROOT}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "$HERE/tmp-repro.XXXXXX")
mkdir "$TMP/repo" "$TMP/outside"
(cd "$REPO" && tar --exclude=.git -cf - .) | (cd "$TMP/repo" && tar -xf -)
python3 -I - "$HERE/cases/base.json" "$TMP" <<'PY'
import json, sys
base, tmp = sys.argv[1], sys.argv[2]
p = json.load(open(base)); p["trp_id"] = "outside-the-repository"
json.dump(p, open(f"{tmp}/outside/profile.json", "w"))
for name, ref in (("zz-abs", f"{tmp}/outside/profile.json"), ("zz-rel", "../outside/profile.json")):
    json.dump({"_expected_standing": "never-matches", "_profile": ref, "accuracy": 0.95, "pii_detected": False},
              open(f"{tmp}/repo/tests/evidence/{name}.json", "w"))
PY
python3 -I -B "$TMP/repo/tests/run_conformance.py" -v 2>&1 | grep -E "zz-|^Results" | sort -u || true
rm -rf "$TMP"
