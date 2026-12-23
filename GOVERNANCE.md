# Governance

## Stewardship

The AI Trust Alliance stewards and maintains the Trust Requirements Profile (TRP) specification. Jared Worley founded the Alliance and leads it, and he approves every change to the specification and the schema until the Alliance is incorporated with its own governance. The Alliance is not yet incorporated and has no formalized governance, and no date for incorporation is set. The Ohio State University is a founding participant of the Alliance. Copyright in TRP is intended to be assigned to the Alliance once it is incorporated.

Until then the steward makes decisions in the open on GitHub, through the process below, so every change to the core is visible and attributable before and after incorporation.

How to propose a change: open an issue in this repository that describes the change and the reason for it, join the discussion there, and submit a pull request that follows [CONTRIBUTING.md](CONTRIBUTING.md). The steward reviews the pull request, approves or declines it in writing on the issue or the pull request, and merges the approved changes.

Jared Worley is also the founder and CEO of Striv AI, Inc., which builds commercial products on TRP.

## Decision-Making

Decisions about the TRP specification follow a transparent process.

- **Profiles** Anyone can author and contribute a domain profile. Profiles carry their own author attribution, version, license, and taxonomy. Contributing a profile requires validation against the schema and no approval.
- **Spec changes** Changes to the core specification or schema are proposed and discussed openly as GitHub issues and require review and approval by the steward before merging.
- **Extension keys** A module's top-level `x_` key is registered by pull request to `extensions/registry.json` and reviewed by the steward. URI-namespaced keys need no registration. See [extensions/README.md](extensions/README.md).
- **Extension promotion** A proven extension may be promoted into the core specification through the promotion path described in the spec. The steward decides promotion based on demonstrated adoption and technical merit.

## Contribution Workflow

1. Open an issue describing the proposed change or new profile.
2. Discuss with the community.
3. Submit a pull request.
4. For profiles, validation against the schema is sufficient for merge.
5. For spec or schema changes, steward review is required.

## Planned Safeguards

The Alliance's governance is to be formalized before incorporation, and its design goal is that no single company controls the standard after incorporation, including its original author. Formalizing it will define membership tiers, decision rights, amendment processes, and long-term sustainability mechanisms, and the drafters are studying models such as the Cloud Security Alliance, the International Association of Privacy Professionals, and the Project Management Institute. None of these safeguards is in force yet.

## Status

The Alliance is not yet incorporated and its founder acts as steward. This document will be updated as the Alliance formalizes its structure. Feedback on governance design is welcome as a GitHub issue.
