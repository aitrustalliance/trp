<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->
# Directory Listings

This file gives the steps to list the TRP (Trust Requirements Profile) tools server for MCP (Model Context Protocol) and the TRP Verify GitHub Action in the places developers browse. Every step names the account, the file and the command it needs. The files `server.json`, `smithery.yaml`, `Dockerfile` and `action.yml` are already in the repository, and `tests/listings_check.py` checks them.

## Status

The listing files were written from the documentation pages cited in each section on 2026-12-13. Nothing has been submitted. Items marked Unverified could not be confirmed from a readable documentation page and need a check at submission time.

## Descriptions

Each description is under 300 characters. The official MCP Registry limits its `description` field to 100 characters, so `server.json` carries the short form.

| Listing | Text |
|---|---|
| Official MCP Registry (91 characters) | Evaluate evidence against Trust Requirements Profiles and verify Verifiable Trust Receipts. |
| Smithery, Glama, PulseMCP, mcp.so | MCP server from the AI Trust Alliance that evaluates evidence against a Trust Requirements Profile, validates and explains profiles, and verifies Verifiable Trust Receipts. It runs over stdio and is licensed under Apache 2.0. |
| awesome-mcp-servers | Evaluates evidence against Trust Requirements Profiles, validates and explains profiles, and verifies Verifiable Trust Receipts. From the AI Trust Alliance. |
| GitHub Marketplace (95 characters) | Evaluates evidence against a Trust Requirements Profile and verifies Verifiable Trust Receipts. |

## Before Any Listing

1. The PyPI release must exist first. The registry publishes metadata only and checks that the package on PyPI carries the marker `mcp-name: io.github.aitrustalliance/trp`, which sits in `README.md` as an HTML comment. The release must be built from a commit that contains the `trp-mcp-server` console script and the `mcp-server` extra. Confirm with `uvx --from "trust-requirements-profile[mcp-server]" trp-mcp-server` on a clean machine.
2. If the release version is not 0.9.0, change `version` and `packages[0].version` in `server.json` and the version in `Dockerfile` to match `pyproject.toml`, then run `python3 tests/listings_check.py`.
3. The public repository `github.com/aitrustalliance/trp` must contain these files on its default branch. Listings read the public repository and ignore this staging copy.

## Official MCP Registry

Source: https://github.com/modelcontextprotocol/registry (quickstart, authentication and server.json reference pages).

Needs first: the PyPI release above and the file `server.json`. The registry grants an organization namespace `io.github.<organization>/*` only to organization owners, so the manual steps need a GitHub account with the Owner role in the `aitrustalliance` GitHub organization.

The workflow `.github/workflows/publish-mcp-registry.yml` publishes `server.json` after the Publish Release workflow succeeds for a release. It waits until the package appears on PyPI, downloads the pinned `mcp-publisher` release and verifies its Sigstore bundle, logs in with `mcp-publisher login github-oidc` and runs `mcp-publisher publish`. It stores no token. The registry authentication page states that publishing from GitHub Actions through OpenID Connect (OIDC) is unaffected by the limit that stops `mcp-publisher login github` from publishing to an organization namespace (tracking issue 1468 in the registry repository). Source for the workflow steps: https://raw.githubusercontent.com/modelcontextprotocol/registry/main/docs/modelcontextprotocol-io/github-actions.mdx

The only step left for a maintainer is to check the run.

1. After the release is published, open the Actions tab of `aitrustalliance/trp` and open the run named Publish To MCP Registry. It starts after Publish Release finishes.
2. Check the result at `https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.aitrustalliance/trp`.

If Publish Release fails in a job that does not concern PyPI, for example the npm job, the registry workflow does not start. Once the PyPI package exists, run Publish To MCP Registry by hand from the Actions tab with the Run workflow button.

Unverified. The registry pages do not say which OIDC claim the registry reads to grant the `io.github.aitrustalliance` namespace, so the first run is the proof. If the run fails with an authentication error for the namespace, use the manual steps below and report the error to the registry repository.

Manual steps, kept as the fallback.

1. Install the `mcp-publisher` command line tool with a prebuilt binary from the registry repository releases or with Homebrew. Check it with `mcp-publisher --help`. Unverified, the exact Homebrew formula name.
2. From the repository root, log in with a personal access token. The registry authentication page states that the device flow of `mcp-publisher login github` cannot publish to an organization namespace at the time of reading. The page gives the token form `mcp-publisher login github --token <TOKEN>`. A classic token needs the `read:org` scope. A fine-grained token needs the organization Members permission set to read-only. No repository scope is needed. Never commit the token.
3. Run `mcp-publisher publish`.
4. Check the result at the address in the check step above.

## Smithery

Source: https://smithery.ai/docs/config/smithery.yaml and https://smithery.ai/docs/deployment/llms.txt

Needs first: a Smithery account, the PyPI release, and the files `smithery.yaml` and `Dockerfile`. Smithery deployments host stdio servers over WebSocket connections and read the `startCommand` of type `stdio` in `smithery.yaml` with a Dockerfile in the repository root. The Dockerfile installs the PyPI package and starts `trp-mcp-server`.

1. Sign in at https://smithery.ai with GitHub and add the public repository `aitrustalliance/trp` through the new server flow at https://smithery.ai/new.
2. Paste the Smithery and Glama description from the table.
3. Start the deployment and read the build log.

Unverified, and likely to need a retry. The current Smithery publish page describes only URL-based servers over Streamable HTTP, so the stdio deployment pages may describe an older flow. The `commandFunction` string in `smithery.yaml` follows the field description (a function that receives the validated config and returns the command, arguments and environment variables), and no complete stdio example was readable. If Smithery rejects the file, delete `smithery.yaml` and the `Dockerfile`, since the other listings do not use them.

## Glama

Source: https://glama.ai/mcp/faq and https://glama.ai/blog/2025-07-08-what-is-glamajson

Needs first: a Glama account, a recognized open source license (the repository carries Apache-2.0), and the public repository.

1. Open https://glama.ai/mcp/servers, choose Add MCP Server, and enter the repository URL `https://github.com/aitrustalliance/trp`, the display name and the description from the table.
2. Glama runs license detection, a security scan and a health test during indexing.
3. To claim the listing, add a `glama.json` file to the repository root, because an organization owns the repository. The file holds `$schema` set to `https://glama.ai/mcp/schemas/server.json` and a `maintainers` list with the GitHub username of the person who claims it. This file is not in the repository because the username is not known to the author of this file. Then sign in to Glama, connect GitHub and open the listing `/admin` page.

Glama assigns the listing address after indexing. The awesome-mcp-servers entry below needs that address.

## PulseMCP

Source: https://pulsemcp.com/submit (the page could not be read by the fetch tool, so this section rests on search result titles only).

Needs first: nothing beyond the public repository. Unverified. The submission form fields and whether PulseMCP ingests the official MCP Registry were not readable.

1. Open https://pulsemcp.com/submit and submit the repository URL.
2. Complete any further form field using the table description.
3. After the registry publish, check whether the server already appears in the PulseMCP search.

## mcp.so

Source: https://mcp.so

Needs first: the public repository.

1. Open https://mcp.so/submit and enter the repository URL. The site fetches the details, and the page lets you review the name, description, configuration and tools before submitting.
2. Paste the description from the table and submit. Listings go live after review. Unverified, whether an account is required.

## awesome-mcp-servers

Source: https://github.com/punkpeye/awesome-mcp-servers (README and CONTRIBUTING.md).

Needs first: the Glama listing, because the contribution rules require a backlink to the Glama listing, either as a badge in the repository `README.md` or on a website, and the pull request description must say where it is. The server must be in a public GitHub repository and run locally.

1. Fork the repository and create a branch.
2. Edit `README.md` and add one line under the Security category, in alphabetical order. Unverified, the Security category listing was cut off in the page read, so check the category and the neighbouring entries. The entry format is the repository link, a Glama score badge, the icons and the description. The icons for this server are the Python icon, the local service icon and the macOS, Windows and Linux icons from the legend. Substitute the real Glama address in the badge.
3. Open a pull request with a clear title, state the Glama backlink in the description, and answer review requests.

Sample entry, with the Glama address as a placeholder.

```markdown
- [aitrustalliance/trp](https://github.com/aitrustalliance/trp) [![aitrustalliance/trp MCP server](https://glama.ai/mcp/servers/<GLAMA_ADDRESS>/badges/score.svg)](https://glama.ai/mcp/servers/<GLAMA_ADDRESS>) 🐍 🏠 🍎 🪟 🐧 - Evaluates evidence against Trust Requirements Profiles, validates and explains profiles, and verifies Verifiable Trust Receipts. From the AI Trust Alliance.
```

## GitHub Marketplace

Source: https://docs.github.com/en/actions/sharing-automations/creating-actions/publishing-actions-in-github-marketplace and https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax

Needs first: the public repository with `action.yml` at the root, an account with two-factor authentication, and acceptance of the GitHub Marketplace Developer Agreement by the owning account. The `action.yml` file now carries `branding` with the icon `shield` and the color `blue`, both in the allowed lists, and carries a `name` and `description`.

1. Open the repository releases page and choose to draft a new release.
2. Select the option to publish the action to the GitHub Marketplace and accept the agreement if prompted.
3. Fix any metadata errors the page lists, choose a primary category and an optional secondary category, enter a version tag and a release title, and choose Publish release.

Name check. The Marketplace requires a unique `name` that does not match an existing action, a Marketplace category, or a user or organization other than the publisher. A Marketplace search for "TRP Verify" returned no results, but the search page renders in the browser and the result could not be confirmed, so search https://github.com/marketplace?type=actions&query=TRP+Verify once more before publishing. If the name is taken, use "Trust Requirements Profile Verify" and change `name` in `action.yml`.

The `description` of `action.yml` has 95 characters. No limit for the Marketplace description is recorded here, so check the length on the draft release page.

The documentation page lists the requirement of a single metadata file at the repository root. Metadata files in subfolders are not listed in the Marketplace.

## Checks

Run `python3 tests/listings_check.py` after any edit to `server.json`, `action.yml`, `smithery.yaml` or the README marker. The test needs the `jsonschema` and `pyyaml` packages and validates `server.json` against the vendored schema in `tests/fixtures/listings/`, with the source URL and retrieval date in `SOURCE.txt`.
