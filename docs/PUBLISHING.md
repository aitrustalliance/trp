<!-- Copyright 2026 The TRP Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Publishing TRP Packages

This guide lists the steps that remain before the release workflow in `.github/workflows/publish.yml` can publish Trust Requirements Profile (TRP) 0.8.0 to the Python Package Index (PyPI) and to npm, the Node.js package registry. The workflow builds both packages on every published GitHub release. It stores no token. Each registry trusts the workflow through OpenID Connect (OIDC), which lets GitHub prove the workflow's identity to the registry for each run.

Steps marked **Unverified** come from memory or from inference and have no confirming passage in the official documentation read for this guide. Check them in the registry's current documentation before relying on them.

## Packages

| Registry | Package | Source | Workflow Job |
| --- | --- | --- | --- |
| PyPI | `trust-requirements-profile` | `pyproject.toml` | `publish-pypi` |
| npm | `@aitrustalliance/trp` | `package.json` | `publish-npm` |

The Python package builds and passes `twine check` locally and installs into a clean virtual environment. The npm package packs five files (`LICENSE`, `README.md`, `package.json`, `tools/evaluate.js` and `vtr/tools/vtr_verify.js`). It installs two commands, `trp-evaluate` and `trp-vtr-verify`.

## PyPI Setup

1. Create a PyPI account at https://pypi.org/account/register/ or sign in to an existing one, then turn on two-factor authentication.
2. Open **Your account**, then **Publishing** in the account sidebar. Use the account sidebar and not a project sidebar, because the project does not exist yet.
3. Under **Add a new pending publisher**, choose **GitHub Actions** and enter these values.

| Field | Value |
| --- | --- |
| PyPI project name | `trust-requirements-profile` |
| Owner | `aitrustalliance` |
| Repository name | `trp` |
| Workflow filename | `publish.yml` |
| Environment name | `pypi` |

4. Click **Add**. The pending publisher becomes a normal publisher on its first successful upload. It does not reserve the project name until then, and another user who registers the name first invalidates it.
5. In the GitHub repository `aitrustalliance/trp`, open **Settings**, then **Environments**, and create an environment named `pypi`. Add required reviewers to the environment if a manual approval before each upload is wanted.

The PyPI steps above match the official PyPI documentation page on creating a project through OIDC. The first-time **Add** flow and the field list were read there. The wording of the menu labels may differ in the current PyPI interface.

## npm Setup

1. Create an npm account at https://www.npmjs.com/signup or sign in, then turn on two-factor authentication. **Unverified**
2. Create the organization `aitrustalliance` at https://www.npmjs.com/org/create. Public scoped packages need no paid plan. **Unverified**
3. In the GitHub repository, create an environment named `npm` under **Settings**, then **Environments**.
4. Publish the first version of `@aitrustalliance/trp` by hand from a maintainer machine. Run `npm login`, then `npm publish --access public` in a clean checkout of the `v0.8.0` tag. The npm documentation for trusted publishing begins from a package's settings page, which implies the package must exist first. **Unverified**
5. Open the package page on npmjs.com, go to **Settings**, and add a trusted publisher of type GitHub Actions with these values.

| Field | Value |
| --- | --- |
| Organization or user | `aitrustalliance` |
| Repository | `trp` |
| Workflow filename | `publish.yml` |
| Environment name | `npm` |

The npm documentation says the fields are case sensitive and that the workflow filename carries its `.yml` extension. It also says a new trusted publisher configuration expires unless it completes a first successful publish within 2 days.

### How The npm Job Authenticates

The `publish-npm` job requests an OIDC token from GitHub through the `id-token: write` permission. npm accepts the token when the repository, workflow filename and environment match the trusted publisher entry, so the job needs no `NPM_TOKEN` secret. Trusted publishing needs npm 11.5.1 or later and Node.js 22.14.0 or later, so the job installs the latest npm after it sets up Node.js 22. Provenance, which is a signed statement that links the package to the source commit and workflow run, comes with trusted publishing when both the repository and the package are public. The job also passes `--provenance` and `--access public`.

If the trusted publisher cannot be configured in time, the fallback is a granular access token stored as the repository secret `NPM_TOKEN` and passed to the job as `NODE_AUTH_TOKEN`. This path adds a stored secret and is not wired into the workflow.

## Cutting A Release

1. Change the version in `pyproject.toml`, `package.json` and `CITATION.cff` to the new number. Add the release notes to `CHANGELOG.md`.
2. Run `python3 tests/release_hygiene_check.py` and `python3 tests/run_conformance.py`, then run `python3 -m build` and `twine check dist/*` locally.
3. Merge the change to `main`, then create and push the tag `vX.Y.Z` that matches the version.
4. In GitHub, open **Releases**, choose **Draft a new release**, select the tag, and click **Publish release**. The `Publish Release` workflow starts on the published release.
5. Approve the `pypi` and `npm` environment deployments if reviewers are required, then confirm the new version appears on https://pypi.org/project/trust-requirements-profile/ and https://www.npmjs.com/package/@aitrustalliance/trp.

A published version cannot be replaced on either registry. A mistake needs a new version number.

The release workflow does not publish to a test registry. Use TestPyPI and a separate trusted publisher entry if a dry run is wanted. **Unverified** for this repository, because no TestPyPI run was made.

## Verification Status

| Item | Status |
| --- | --- |
| Python build, `twine check`, clean install and imports | Run locally |
| npm pack contents and both commands from the packed tarball | Run locally |
| Workflow YAML syntax | Parsed locally, never run on GitHub |
| `pypa/gh-action-pypi-publish@release/v1` usage and `id-token: write` | Read from the action's README |
| npm trusted publishing requirements | Read from npm documentation |
| npm account and organization creation steps | Unverified |
| First manual npm publish before trusted publisher setup | Unverified |
