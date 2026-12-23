# Security Policy

## Vulnerability Reports

If you discover a security vulnerability in the Trust Requirements Profile (TRP)
specification and schema or in the reference tooling, please report it
responsibly.

Use GitHub private vulnerability reporting. Open the Security tab of the repository at https://github.com/aitrustalliance/trp, choose Report a vulnerability and submit the form. Only the maintainers can read the report. If that form is unavailable, open a public issue titled "Security contact request" with no technical detail, and a maintainer will reply with a private channel.

Please include:

- A description of the vulnerability and its potential impact.
- Steps to reproduce or a proof of concept.
- The affected component (spec, schema, evaluator, command line tool, adapter, or test suite).

The maintainers acknowledge receipt within 48 hours and provide an initial assessment
within 5 business days.

## Test Keys

The private keys in `vtr/vectors/keys` and the folders under it are published test keys that MUST NOT sign real receipts. A secret scanner finding in that folder is expected and is not a vulnerability report. See `vtr/vectors/keys/README.md`.

## Scope

This policy covers the TRP specification, JSON Schema, reference evaluator,
conformance test suite, and CI configuration in this repository. It does not
cover third-party implementations or profiles authored by external
contributors.

## Disclosure

The project follows coordinated disclosure. Please do not publicly disclose a
vulnerability until we have released a fix or mitigation and have had
reasonable time to notify affected parties.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.8.x   | Yes       |
| < 0.8   | No        |

Until 1.0, the next draft revision addresses all reported issues. The support
window from 1.0 onward is set out in
[docs/VERSIONING.md](docs/VERSIONING.md).
