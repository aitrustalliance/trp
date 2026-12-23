#!/bin/sh
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
#
# EXAMPLE ONLY. This script is not an independent implementation. It maps the command line
# contract of conformance/CONTRACT.md onto the Python reference tools of this repository, so
# the harness in conformance/run.py can be checked against them and so a newcomer can see how a
# wrapper looks. An independent implementation contains its own evaluation and verification code.
#
#     python3 conformance/run.py --impl conformance/example-shell/trp-python.sh

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
command="$1"
[ $# -gt 0 ] && shift

case "$command" in
  evaluate)        exec python3 "$ROOT/tools/evaluate.py" "$@" ;;
  resolve)         exec python3 "$ROOT/tools/evaluate.py" --resolve-only "$@" ;;
  import-evidence) exec python3 "$ROOT/vtr/tools/evidence_sources.py" "$@" ;;
  verify)          exec python3 "$ROOT/vtr/tools/vtr_verify.py" "$@" ;;
  verify-set)      exec python3 "$ROOT/vtr/tools/vtr_verify.py" set "$@" ;;
  *)
    echo "unsupported command: $command" >&2
    exit 3
    ;;
esac
