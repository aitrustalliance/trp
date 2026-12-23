#!/bin/sh
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
#
# EXAMPLE ONLY. This script is not an independent implementation. It maps the command line
# contract of conformance/CONTRACT.md onto the Node.js reference tools of this repository, so
# the harness in conformance/run.py can be checked against them and so a newcomer can see how a
# wrapper looks. An independent implementation contains its own evaluation and verification code.
#
#     python3 conformance/run.py --impl conformance/example-shell/trp-node.sh

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
command="$1"
[ $# -gt 0 ] && shift

case "$command" in
  evaluate)        exec node "$ROOT/tools/evaluate.js" "$@" ;;
  resolve)         exec node "$ROOT/tools/evaluate.js" --resolve-only "$@" ;;
  import-evidence) exec node "$ROOT/vtr/tools/evidence_sources.js" "$@" ;;
  verify)          exec node "$ROOT/vtr/tools/vtr_verify.js" "$@" ;;
  verify-set)      exec node "$ROOT/vtr/tools/vtr_verify.js" set "$@" ;;
  *)
    echo "unsupported command: $command" >&2
    exit 3
    ;;
esac
