<!-- Copyright 2026 The TRP Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Example Shell Wrappers

These two scripts are examples. They are not independent implementations. Each one maps the command line contract of `conformance/CONTRACT.md` onto the reference tools of this repository, `trp-python.sh` onto the Python tools and `trp-node.sh` onto the Node.js tools. The continuous integration (CI) workflow runs the harness through them, and a newcomer can read them to see the shape of a command.

```shell
python3 conformance/run.py --impl conformance/example-shell/trp-python.sh
python3 conformance/run.py --impl conformance/example-shell/trp-node.sh
```

The first argument of each script names the subcommand, and the remaining arguments pass through unchanged. A subcommand the program does not provide exits with code 3, which the harness records as a skip, and a refusal exits with code 2. An independent implementation contains its own evaluation and verification code, so a report never lists these scripts.
