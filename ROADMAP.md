# Planned Work

This document describes the planned direction for the Trust Requirements Profile (TRP) specification and its reference tools. Priorities change with community feedback, and an issue is the place to suggest or question planned work.

## Current Release

Version 0.9.0 is the current release, published on GitHub, the Python Package Index (PyPI) as `trust-requirements-profile` and npm as `@aitrustalliance/trp`. It adds upstream controls (Section 17 of the specification), open weight deployments (Section 3.10), profile composition from several packs and a catalog of draft packs. [CHANGELOG.md](CHANGELOG.md) lists every change.

## Release Train

Patch releases carry fixes, tests and documentation, and minor releases add compatible features, as [docs/VERSIONING.md](docs/VERSIONING.md) describes.

| Release | Planned Work |
| --- | --- |
| 0.9.1 | Maintainers file, contributor patent disclosure duty, translation policy, related work page, OWASP agentic risk coverage table, receipt granularity guide, quickstart, a conformance test that runs with the network cut, a speed benchmark, strict Ed25519 verification |
| 0.10.0 | A profile of the Verifiable Trust Receipt (VTR) as a SCITT (Supply Chain Integrity, Transparency and Trust) signed statement under RFC 9943 with RFC 9942 receipts, typed subject identifiers for agent identity systems such as AAuth, WAG and SPIFFE (Secure Production Identity Framework for Everyone), a native verifier core with Python and Node.js packages, stable refusal reason codes, an exception record for results that need human review, a browser review station, a repository scanner that drafts a profile, one-line issuer middleware for the framework adapters |
| 0.11.0 | Crosswalks to the CSA AI Controls Matrix, ISO/IEC 42001, the NIST AI Risk Management Framework and other control sets, regulatory evidence fields, insurer event types, .NET and Java packages, a sidecar verifier, receipts at the MCP (Model Context Protocol) tool-call boundary, a discovery file at a well-known address, first translated refusal messages, a calibration record for scored signals, a baseline safety-floor pack, a registry for signature algorithms, a local staging kit |
| 0.12.0 | Go package, a Proxy-Wasm filter for Envoy and Istio, a build on a FIPS 140-3 validated cryptography module, rules for fully offline and sovereign operation, more jurisdiction and domain packs (financial operations, insurance, defense), a conformance test kit that an independent implementation passes |
| 1.0.0-rc.1 | Core frozen, public comment period, independent implementation report |
| 1.0.0 | Stable core under the 1.0 compatibility rules of [docs/VERSIONING.md](docs/VERSIONING.md) |

Post-quantum signatures (ML-DSA) already verify in both reference implementations, and classical signatures remain the required baseline for interoperability.

## Open Items Carried Forward

- [ ] Per-signal drift window configuration (see [Issue #2][issue-2])
- [ ] Validation of the OSCAL (Open Security Controls Assessment Language) export with the OSCAL command line tool
- [ ] Provenance module (`x_provenance`) for model and dataset bills of materials
- [ ] Evidence format specification for evaluation results
- [ ] Formal semantics for the requirement language
- [ ] Integration guidance for tool invocation protocols (MCP, Agent2Agent) and for credential systems (Decentralized Identifiers and W3C Verifiable Credentials)
- [ ] Domain working groups seeded through workshops

## Longer Term

- [ ] A home for TRP in an independent standards body, with multi-stakeholder governance
- [ ] Interoperability testing across independent evaluation sources
- [ ] Adoption in regulated industries such as healthcare, manufacturing and financial services

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose profiles or changes to the specification and tooling, and [MAINTAINERS.md](MAINTAINERS.md) for the open maintainer seats.

[issue-2]: https://github.com/aitrustalliance/trp/issues/2
