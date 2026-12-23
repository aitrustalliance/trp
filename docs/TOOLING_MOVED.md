<!--
Copyright 2026 The TRP Authors
SPDX-License-Identifier: Apache-2.0
-->
# Tooling Moved

The Trust Requirements Profile (TRP) standard and the tooling built on top of it have separate release cycles. Standard 0.8.0 ships the specification, the schemas, the receipt format, the reference evaluators and verifiers, the conformance kit and the integrations that shipped in 0.7.0. The repository scanner and its features moved to the tooling line, which keeps all of that code and takes its own version later. The `trp scan` command never shipped in a release before this one, so no released user loses a feature.

This file records every scanner entry that the 0.8.0 changelog carried before the move, so the record stays whole. The tooling line holds the code and the full changelog text.

## Scanner Entries Moved From The 0.8.0 Added Section

- The `trp scan` command reads a repository on disk with no network access, writes a starter profile from the template `agent-repo-starter` and the evidence it computed, and runs the reference evaluator. The command is part of `tools/trp_cli.py` and its checks were in `tests/cli_check.py`.
- Scan depth adds a tool definition lockfile named `trp.lock` with a canonical SHA-256 digest of every tool name, description and input schema. `trp scan --live` writes it through the official Model Context Protocol (MCP) Python software development kit in a sandbox with no network on Linux, and later scans compare against it.
- Scan depth also adds nine tool description rules, two cross-server flow rules, three launch rules and one folder grant rule. It adds a Static Analysis Results Interchange Format (SARIF) 2.1.0 file with `--sarif`, a shareable SVG result card with `--card`, the options `--fix`, `--fix --apply`, `--no-write` and `--fail-on`, a pre-commit hook in `.pre-commit-hooks.yaml` and a GitHub Actions workflow that uploads SARIF and updates the badge. The Organization for the Advancement of Structured Information Standards (OASIS) SARIF schema sat in `fixtures/sarif`.
- The cryptography inventory in `tools/scan/crypto.py` has eight rules that read source, configuration and key files. The rule `TS-CRY-001` lists classical signing algorithms at low severity, and `TS-CRY-002` to `TS-CRY-005` report the unsigned token algorithm, short literal HMAC secrets, RSA keys under 2048 bits and MD5 or SHA-1 signatures. The rule `TS-CRY-006` reports explicit Transport Layer Security (TLS) group lists with no ML-KEM hybrid group, `TS-CRY-007` reports PEM private keys and JSON Web Keys with a private member at high severity, and `TS-CRY-008` records references to ML-DSA, ML-KEM, SLH-DSA and hybrid groups.
- The cryptography inventory writes six evidence fields in every run, lists its rules in the SARIF file and adds one line of classical, post-quantum and weak counts to the result card when any exist.
- The rule `TS-LOCK-008`, low severity, reports that a repository with stdio servers has no tool definition lockfile. It gives one repository finding that names the number of servers and the command that creates the lockfile, and it replaces the per-server `TS-LOCK-004` finding. The rule stays out of `mcp_unlocked_server_count`, so a first scan is not penalized for not having adopted locking. The rule `TS-LOCK-004` stays at medium for a server that an existing lockfile does not name, and unreadable or integrity-failed lockfiles keep `TS-LOCK-006`.
- Supply chain checks `TS-SUP-001` to `TS-SUP-007` compare every package of the MCP configuration files, `package.json`, `package-lock.json`, `requirements*.txt`, `pyproject.toml`, `uv.lock` and `poetry.lock` with a reference list of popular npm and Python Package Index packages in `tools/scan/data/reference_packages.json`, which `tools/scan/data/build_reference.py` regenerates. The offline look-alike check reports confusable characters, scope impersonation, names one edit away and separator or case variants, each with the package it resembles.
- The option `--osv` looks up known vulnerabilities of pinned packages through the OSV.dev API, and `--osv-db PATH` reads a downloaded OSV export offline. Without either option the scan stays offline. Evidence gains `lookalike_package_count` and, after a lookup, `vulnerable_package_count`, which the starter profile does not read.
- A scan mode in the TRP Verify action (`scan: "true"`) runs `trp scan` on the checkout and posts one comment per pull request, updated in place on each push and found by a hidden marker. The comment shows the standing, the response, the score, issue counts by severity, the cryptography summary, the issues new in the pull request compared with the base branch, the issues it fixed and a fix for each new issue.
- The scan mode writes the same text to the job summary, and a pull request from a fork or a token that cannot write gets the job summary only. Optional inputs upload SARIF to code scanning and set exclude patterns and a failing severity. The script was `tools/pr_comment.py` and the checks were in `tests/pr_comment_check.py`.
- The `profile` and `evidence` inputs of `action.yml` were marked not required so that scan mode could run without them, and the default mode failed with an error message when either was empty. The action keeps that error message.
- Excluded paths for `trp scan` use a `.trpscanignore` file at the scanned root and repeated `--exclude GLOB` options. The report lists every pattern with the number of paths it left out, and the cryptography summary appears in the JSON report under `crypto`, in the text report and on the result card.
- A workflow step that uses the TRP Verify action through a local path, as this repository's own workflows do with `uses: ./`, counted as a TRP workflow for the scan when the `action.yml` at that path was named TRP Verify.
- Version 1.1.0 of `packs/agent-repo-starter.trp.json` added five signals for the new rules, and the scan then scored 12 requirements and wrote `result.json` next to the profile and the evidence.
- The scan documentation was `docs/SCANNING.md`, and the checks were `tests/scan_check.py`, `tests/scan_ignore_check.py`, `tests/supply_check.py` and `tests/pr_comment_check.py` with fixtures in `tests/fixtures/scan` and `tests/fixtures/cli`.

## Scanner Entries Moved From The 0.8.0 Changed Section

- The `trp scan` precision work was measured on 56 public repositories shaped like customer projects and checked on 36 large ones. The rule `TS-REPO-001` stopped counting the MCP software development kit as an agent framework, and `TS-CFG-001` skips an npm package that a `package.json` declares and a `uvx` or `pipx` package given as a local path, a vendored archive or an unexpanded variable.
- The cryptography rules lower a finding in a test or fixture path by one step, mark it with the basis `test file` and leave it out of the readiness counts. The rule `TS-CRY-003` skips key identifier names, comments, placeholders and multiplied literals. The method and the aggregate precision were in the Measured Precision section of `docs/SCANNING.md`.
- The cryptography rules read the first 4000 characters of each line, which ended a scan time of over 10 minutes on a repository with recorded responses that have lines of a megabyte.
- `trp scan` stopped failing with an `IndexError` on a server whose package argument is an empty string and treats it as naming no package.

## Template Decisions

- The template `agent-repo-starter` read scan signals only and moved to the tooling line.
- The template `post-quantum-readiness` stays in the standard. Its two requirements about the cryptography inventory and the migration plan come from the owner, and a team can compute its five counts with any inventory method. Its scan wording was removed, and the rule identifiers of the scanner no longer appear in it.
- The default template of `trp init` is now `nist-ai-rmf`, because `agent-repo-starter` moved.
