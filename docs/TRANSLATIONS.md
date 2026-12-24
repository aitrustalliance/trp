<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->

# Translations

The Trust Requirements Profile (TRP) specification is written in English, and the English text is normative. Translations help people read the standard in their own language, and every translation is informative. When a translation and the English text disagree, the English text governs. This policy follows the model the World Wide Web Consortium (W3C) uses for authorized translations of its standards.

## What Never Changes

Machine-readable identifiers stay in English in every language, so a profile, a receipt and an evaluator behave the same way everywhere.

- Field and member names in profiles, evidence and receipts
- Enumeration values, such as standing bands, hard rule actions and evidence source types
- Rule and signal identifiers that a profile author chooses
- Refusal reason codes and error identifiers, as the specification and the reference tools define them

A translated message is keyed to the code it explains. Software shows the translated text and keeps the code beside it, so logs and receipts stay comparable across languages.

## What Can Be Translated

- The specification text, guides and other documentation
- Human-readable messages that explain a code
- The human-readable fields of a pack, such as names and descriptions, published as a separate translated copy that keeps the same identifiers and digest references

## Proposing A Translation

1. Open an issue that names the language, the documents and the translating organization. An individual may translate, and an organization named as responsible keeps the translation current.
2. Translate into a folder named for the language tag under `docs/translations/`, for example `docs/translations/ko/`, using IETF language tags (BCP 47).
3. Open a pull request. The translation stays open for public review for at least 30 days, and reviewers who read the language comment in the pull request.
4. After review, the maintainers merge the translation. Its header states the English version it follows and links to the English text.

## Keeping Translations Current

Each translation records the release it follows. When a release changes the English text, the changelog lists the changed sections, and a translation that has not caught up says so at the top of each affected page until it does.
