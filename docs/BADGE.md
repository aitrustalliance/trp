<!-- Copyright 2026 The TRP Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# TRP Standing Badge

A badge for the README of any repository that shows its current Trust Requirements Profile (TRP) standing. The repository's own GitHub Actions run writes the badge on each push, and no server run by anyone is involved. Every badge links to the TRP repository at https://github.com/aitrustalliance/trp.

Examples of the message text

| Message | Meaning |
|---------|---------|
| `meets · good · verified` | The band meets the required standing and a Verifiable Trust Receipt verified |
| `meets · review` | The band meets the required standing and no receipt was checked |
| `below · failing` | The band is more severe than the minimum acceptable band |
| `meets · good · receipt failed` | The standing meets the requirement and the receipt did not verify, so the badge turns red |

## How It Works

1. The workflow runs the TRP Verify action, which evaluates evidence against a profile and verifies a receipt when one is supplied.
2. `tools/trp_badge.py` reads the evaluator result and writes `trp-badge.json` and `trp-badge.svg`.
3. The workflow commits both files to a branch named `trp-badge` using the default `GITHUB_TOKEN`.
4. The README points shields.io at the raw JSON file, or points directly at the raw SVG file.

The `trp-badge` branch contains only the two badge files. A push made with `GITHUB_TOKEN` does not start another workflow run, so the branch cannot trigger a loop.

## Message And Color

The standing result is `meets` or `below` when a profile is supplied. It compares the band with `required_standing.minimum_acceptable_band`, so a band no more severe than the minimum meets the requirement. Without a profile, the response in the result decides. A `full` response reads `meets` and the other responses (`restricted`, `suspended` and `revoked`) read as themselves.

The color follows the response.

| Response | Color |
|----------|-------|
| full | brightgreen |
| restricted | yellow |
| suspended | orange |
| revoked | red |
| anything else | lightgrey |

A standing that falls below the requirement turns red. A profile that is not in force reads `not in force` in lightgrey. A receipt that fails verification adds `receipt failed` and turns the badge red. The word `verified` appears only when the receipt verification step succeeded, and a run with no receipt never shows it.

## Workflow

Copy this file to `.github/workflows/trp-badge.yml` in the adopting repository and change the four paths in the `env` block.

The workflow pins the TRP repository to a release tag in two places, `ref` in the second checkout step and `uses` on the Verify action. The example uses `v0.8.0`, the first release that ships `tools/trp_badge.py`. Replace it with the newest release tag listed at https://github.com/aitrustalliance/trp/releases and keep both places on the same tag.

```yaml
name: TRP Badge

on:
  push:
    branches: [main]

permissions:
  contents: write

concurrency:
  group: trp-badge
  cancel-in-progress: false

env:
  TRP_PROFILE: trp/profile.json
  TRP_EVIDENCE: trp/evidence.json
  TRP_RECEIPT: trp/receipt.jwt
  TRP_JWKS: trp/jwks.json

jobs:
  badge:
    name: Publish the TRP badge
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Check out the TRP tools
        uses: actions/checkout@v4
        with:
          repository: aitrustalliance/trp
          ref: v0.9.2
          path: trp-tools
          persist-credentials: false

      - name: Run TRP Verify
        id: verify
        continue-on-error: true
        uses: aitrustalliance/trp@v0.9.2
        with:
          profile: ${{ env.TRP_PROFILE }}
          evidence: ${{ env.TRP_EVIDENCE }}
          receipt: ${{ env.TRP_RECEIPT }}
          jwks: ${{ env.TRP_JWKS }}
          fail-on: ""

      - name: Evaluate the evidence
        run: python3 trp-tools/tools/evaluate.py "$TRP_PROFILE" "$TRP_EVIDENCE" > "$RUNNER_TEMP/badge-result.json"

      - name: Write the badge files
        env:
          RECEIPT_OUTCOME: ${{ steps.verify.outcome }}
        run: >
          python3 trp-tools/tools/trp_badge.py "$RUNNER_TEMP/badge-result.json"
          --profile "$TRP_PROFILE"
          --receipt-outcome "$RECEIPT_OUTCOME"
          --out-dir "$RUNNER_TEMP/badge"

      - name: Publish to the trp-badge branch
        env:
          BADGE_DIR: ${{ runner.temp }}/badge
          PUBLISH_DIR: ${{ runner.temp }}/publish
        run: |
          set -euo pipefail
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          if git ls-remote --exit-code --heads origin trp-badge > /dev/null; then
            git fetch --depth=1 origin trp-badge
            git worktree add -B trp-badge "$PUBLISH_DIR" FETCH_HEAD
          else
            git worktree add --detach "$PUBLISH_DIR"
            git -C "$PUBLISH_DIR" checkout --orphan trp-badge
            git -C "$PUBLISH_DIR" rm -rf --quiet --ignore-unmatch .
          fi
          cp "$BADGE_DIR/trp-badge.json" "$BADGE_DIR/trp-badge.svg" "$PUBLISH_DIR/"
          cd "$PUBLISH_DIR"
          git add trp-badge.json trp-badge.svg
          if git diff --cached --quiet; then
            echo "Badge unchanged"
          else
            git commit --quiet -m "Update TRP badge"
            git push origin trp-badge
          fi
```

### Without A Receipt

Delete the `TRP_RECEIPT` and `TRP_JWKS` lines in `env` and the `receipt` and `jwks` inputs in the Verify step. Then change the badge step to `--receipt-outcome none`. The Verify step succeeds whenever the evidence evaluates, so passing its outcome without a receipt would print `verified` for a receipt that never existed.

### Permissions

The workflow requests `contents: write` and nothing else. All other permissions drop to `none` when any permission is set. The commit identity is the `github-actions[bot]` account that the `actions/checkout` documentation recommends. The same workflow runs on GitHub Enterprise Server only after the commit email is changed, because that email is specific to github.com.

### Gating The Build

The Verify step above sets `fail-on: ""` so the badge still updates when the standing is bad. A separate job or workflow can call the action with the default `fail-on` to block merges.

## README Line

Replace `OWNER` and `REPO` with the repository's owner and name.

```markdown
[![TRP](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FOWNER%2FREPO%2Ftrp-badge%2Ftrp-badge.json)](https://github.com/aitrustalliance/trp)
```

The image comes from shields.io and the link target is the TRP repository. The `url` value is the percent-encoded form of `https://raw.githubusercontent.com/OWNER/REPO/trp-badge/trp-badge.json`.

### Static SVG Without shields.io

The Scalable Vector Graphics (SVG) file works without any outside service other than GitHub.

```markdown
[![TRP](https://raw.githubusercontent.com/OWNER/REPO/trp-badge/trp-badge.svg)](https://github.com/aitrustalliance/trp)
```

## Endpoint Format

`trp-badge.json` follows the shields.io endpoint badge schema at https://shields.io/badges/endpoint-badge.

| Field | Type | Written by trp_badge.py | Meaning |
|-------|------|-------------------------|---------|
| schemaVersion | number | always | Always `1` |
| label | string | always | `TRP` |
| message | string | always | The text described above, never empty |
| color | string | always | A shields.io named color |

The schema also defines the optional fields `labelColor`, `isError`, `namedLogo`, `logoSvg`, `logoColor`, `logoSize` and `style`. The tool writes none of them, so shields.io applies its defaults and the viewer can override them with query parameters. The `cacheSeconds` setting is a query parameter on the shields.io URL and is absent from the JSON.

## Limits

- The raw URL works for public repositories. A private repository needs another way to serve the file.
- GitHub serves raw files with `cache-control: max-age=300` (observed in December 2026), so a new badge can take about five minutes to show after a push. The shields.io page states only that cache values are subject to a Shields minimum and does not give the number, and the effect of shields.io caching on top of that is unverified.
- The badge shows the result of the evidence the workflow evaluates on the last push. It does not watch a live system.
- The width of the SVG is estimated from the character count, so very long band names may crop or leave extra space. The tool cuts band names to 32 characters.
