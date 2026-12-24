# Contributing To TRP

Thank you for your interest in contributing to the Trust Requirements Profile (TRP) standard.

## Contribution Types

### Domain Profiles

The most valuable contribution is a new profile for your domain. A profile translates real requirements into the TRP format. See `examples/manufacturing-safety/` and `examples/healthcare-data-governance/` for working references.

To contribute a profile:

1. Fork this repository.
2. Create a folder under `examples/` named for your domain and use case (e.g., `examples/financial-operations/`).
3. Write your profile as a `trp.json` file that validates against `schema/trp.schema.json`.
4. Include a brief README in your folder describing the use case, the source of the requirements, and any assumptions.
5. Open a pull request.

Your profile carries its own author, version, license and taxonomy, so your work stays attributed to you.

### Packs

Starter packs live in `packs/`. `docs/PACK_LIBRARY.md` describes how to propose one, the sources and test files a pack needs, the review levels and the review rubric.

### Issues And Questions

Open a [GitHub Issue](../../issues) to report a problem with the spec or ask a question, including feature requests. Report a security vulnerability privately as [SECURITY.md](SECURITY.md) describes.

### Spec Changes

For changes to the specification itself (`spec/trp-spec.md`) or the schema (`schema/trp.schema.json`), open an issue first to discuss the change before submitting a pull request. Spec changes require review and approval by the steward under [GOVERNANCE.md](GOVERNANCE.md).

### Extension Keys

A module intended for wide use registers its top-level `x_` key by pull request to `extensions/registry.json`. Keys that use a URI namespace you control need no registration. See [extensions/README.md](extensions/README.md).

### Code

Reference tools live in `tools/`, adapters in `adapters/`, receipt code in `vtr/tools/` and starter profiles in `packs/`. Python code supports Python 3.10 and later, and CI runs the pure Python suites on 3.10, 3.11, 3.12 and 3.13. The cross-evaluator check and the Node.js receipt checks also need Node.js 18 or later. A new source file starts with the license header that the files beside it carry.

Run these before a pull request, and see [tests/README.md](tests/README.md) for every suite.

```bash
pip install jsonschema cryptography build
python tests/run_conformance.py
python tests/cli_check.py
python tests/vtr_check.py
python tests/release_hygiene_check.py
```

### Documentation

Submit documentation fixes and additional examples directly as a pull request.

## Validation

Before submitting a profile, validate it against the schema:

```bash
pip install jsonschema
python -c "import json,jsonschema; jsonschema.Draft202012Validator(json.load(open('schema/trp.schema.json'))).validate(json.load(open('your-profile.json')))"
```

No output means the profile is valid.

## Code Of Conduct

Be specific and respectful. Disagreement on technical choices is expected and welcome in a standards project, and personal attacks are not.

## Patent Disclosure

A contributor who knows of a patent or patent application that an implementation of their contribution would need discloses it as soon as reasonably possible. Open an issue, or tell the maintainers through GitHub private vulnerability reporting if the details are confidential. The disclosure names the patent or application where it is public, the contribution it touches and any licensing terms the holder offers. The duty covers patents held by the contributor, by the contributor's employer and by anyone else the contributor knows of. A contributor has no duty to search for patents they do not know of.

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0 unless your profile specifies a different license in its `license` field.
