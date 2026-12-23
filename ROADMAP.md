# Planned Work

This document reflects the current planning direction for the Trust Requirements Profile (TRP) specification and ecosystem. Priorities will evolve based on community feedback and the outcomes of the scoping work with the National Science Foundation (NSF) and The Ohio State University (OSU).

## Current (v0.8.0 Draft)

- [x] Core specification published
- [x] JSON Schema for automated validation (Draft 2020-12)
- [x] Manufacturing safety reference profile
- [x] Healthcare data governance reference profile
- [x] Reference evaluator (tools/)
- [x] Apache 2.0 licensing
- [x] Contribution and governance guidelines

## Near-Term

- [x] Conformance test suite for cross-evaluator agreement
- [x] GitHub Actions CI pipeline (Python 3.10, 3.12)
- [x] Zenodo digital object identifier (DOI) for academic citation (concept DOI 10.5281/zenodo.22099403, which resolves to the latest release)
- [ ] Additional domain profiles (financial operations, insurance, defense)
- [ ] Per-signal drift window configuration (see [Issue #2][issue-2])
- [x] Extension namespacing and registry, with `x_` and URI-namespaced keys and `extensions/registry.json` (v0.5.2, see [Issue #3][issue-3])
- [x] Inconclusive handling for hard rules with missing fields or type mismatches in both evaluators (v0.5.2)
- [x] Subjects beyond agents, with an optional `scope.subject_type` for models, users, datasets, workflows, routes and services (v0.6.0)
- [x] OpenTelemetry export of evaluations and receipts as spans and log records, with registered generative AI (GenAI) names where they fit and a round trip to the receipt digest (v0.6.0)
- [x] Export of TRP profiles to Open Security Controls Assessment Language (OSCAL) 1.2.3 with control mappings, and an import that also starts skeletons from the National Institute of Standards and Technology (NIST) catalogs (v0.6.0)
- [ ] Validation of the OSCAL export with the OSCAL command line tool, which checks the metaschema constraints the JSON schemas leave out
- [x] Inheritance via `extends` in the reference evaluators, resolved locally with a `--base-dir` option (v0.8.0, Section 7.2)
- [x] Type handling for scored signal values that arrive as the wrong type, in the specification and both evaluators (v0.6.0)
- [ ] Provenance module (`x_provenance`) for model and dataset bills of materials
- [ ] Evidence format specification for evaluation results
- [ ] Test vectors for the Verifiable Trust Receipt (VTR) SCITT And COSE Profile, once an independent, widely used implementation of COSE Receipts can confirm them
- [ ] Community feedback on the v0.8.0 draft incorporated

## Medium-Term

- [ ] Spec v1.0 candidate with community input
- [ ] Formal semantics for the requirement language
- [ ] Composition and inheritance verification tooling
- [ ] Integration guidance for agent identity and authorization systems (Secure Production Identity Framework for Everyone (SPIFFE), AAuth, auth.md)
- [ ] Integration guidance for tool invocation protocols (Model Context Protocol (MCP), Agent2Agent (A2A))
- [ ] Integration guidance for credential systems (Decentralized Identifiers (DID) and World Wide Web Consortium (W3C) Verifiable Credentials (VC))
- [ ] Training pathway and profile-authoring guide
- [ ] Domain working groups seeded through workshops

## Long-Term

- [ ] Promotion to an independent standards body
- [ ] Multi-stakeholder governance fully operational
- [ ] Interoperability testing across independent evaluation sources
- [ ] Adoption in regulated industries (healthcare, manufacturing, financial services)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose profiles or changes to the spec and tooling. Open an issue to suggest planned work.

[issue-2]: https://github.com/aitrustalliance/trp/issues/2
[issue-3]: https://github.com/aitrustalliance/trp/issues/3
