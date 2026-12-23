#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Writes a Trust Requirements Profile (TRP) standing badge.

The tool reads one result from tools/evaluate.py and writes two files.

    trp-badge.json  a shields.io endpoint badge (schemaVersion 1)
    trp-badge.svg   a static badge that needs no outside service

Usage:
    python3 tools/trp_badge.py result.json --out-dir badge/
    python3 tools/trp_badge.py result.json --profile trp.json --receipt-outcome success --out-dir badge/

The message reads "<standing result> · <band>", for example "meets · good". A receipt that
verified adds "· verified". A receipt that failed verification adds "· receipt failed" and
turns the badge red. A run with no receipt adds nothing.

Standing result values
    With --profile    "meets" when the band is no more severe than required_standing.minimum_acceptable_band,
                      "below" when it is more severe.
    Without --profile the response from the result decides. "full" reads "meets" and the other
                      responses (restricted, suspended, revoked) read as themselves.

The color follows the response in the result. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

SCHEMA_VERSION = 1
LABEL = "TRP"
SEPARATOR = " · "

# shields.io named colors mapped to the hex values the static badge uses.
COLORS = {
    "brightgreen": "#4c1",
    "yellow": "#dfb317",
    "orange": "#fe7d37",
    "red": "#e05d44",
    "lightgrey": "#9f9f9f",
}
DARK_TEXT = {"yellow", "lightgrey"}
LABEL_HEX = "#555"

RESPONSE_COLORS = {
    "full": "brightgreen",
    "restricted": "yellow",
    "suspended": "orange",
    "revoked": "red",
}

# GitHub Actions step outcomes and the words the tool also accepts.
VERIFIED_WORDS = {"success", "verified"}
FAILED_WORDS = {"failure", "failed"}
NONE_WORDS = {"none", "skipped", "cancelled", ""}

MAX_BAND_LENGTH = 32


class BadgeError(ValueError):
    """Raised when the result or profile cannot produce a badge."""


def clean_text(value: Any, limit: int = MAX_BAND_LENGTH) -> str:
    """Returns printable text without control characters, cut to limit characters."""
    text = re.sub(r"[\x00-\x1f\x7f]", "", str(value)).strip()
    return text[:limit]


def receipt_state(outcome: str) -> str:
    """Maps a step outcome or a plain word to verified, failed or none."""
    word = outcome.strip().lower()
    if word in VERIFIED_WORDS:
        return "verified"
    if word in FAILED_WORDS:
        return "failed"
    if word in NONE_WORDS:
        return "none"
    raise BadgeError(
        f"unknown receipt outcome {outcome!r}, use success, failure, skipped, cancelled, verified, failed or none"
    )


def meets_required(band: str, profile: dict[str, Any]) -> bool | None:
    """True when band is no more severe than the minimum acceptable band, None when the profile cannot say."""
    bands = profile.get("standing_bands")
    required = profile.get("required_standing")
    if not isinstance(bands, list) or not isinstance(required, dict):
        return None
    severity = {
        b["band"]: b["severity"]
        for b in bands
        if isinstance(b, dict) and isinstance(b.get("band"), str) and isinstance(b.get("severity"), (int, float))
    }
    minimum = required.get("minimum_acceptable_band")
    if band not in severity or minimum not in severity:
        return None
    return bool(severity[band] <= severity[minimum])


def build_badge(
    result: dict[str, Any],
    profile: dict[str, Any] | None = None,
    receipt_outcome: str = "none",
) -> dict[str, Any]:
    """Returns the shields.io endpoint document for one evaluator result."""
    if not isinstance(result, dict):
        raise BadgeError("the result must be a JSON object")
    band = result.get("standing")
    if not isinstance(band, str) or not clean_text(band):
        raise BadgeError("the result has no standing")
    band = clean_text(band)
    response = result.get("response")
    receipt = receipt_state(receipt_outcome)

    evaluation = result.get("evaluation")
    in_force = evaluation.get("in_force") if isinstance(evaluation, dict) else None

    color = RESPONSE_COLORS.get(response, "lightgrey") if isinstance(response, str) else "lightgrey"
    if in_force is False:
        word = "not in force"
        color = "lightgrey"
    elif profile is not None:
        meets = meets_required(band, profile)
        if meets is None:
            raise BadgeError("the profile cannot place the standing against required_standing")
        word = "meets" if meets else "below"
        if not meets:
            color = "red"
    elif response == "full":
        word = "meets"
    elif isinstance(response, str) and response in RESPONSE_COLORS:
        word = response
    else:
        word = "unknown"

    parts = [word, band]
    if receipt == "verified":
        parts.append("verified")
    elif receipt == "failed":
        parts.append("receipt failed")
        color = "red"
    return {
        "schemaVersion": SCHEMA_VERSION,
        "label": LABEL,
        "message": SEPARATOR.join(parts),
        "color": color,
    }


def text_width(text: str) -> int:
    """Estimates the pixel width of text set in 11 pixel Verdana, 7 pixels a character plus padding."""
    return int(len(text) * 6.6) + 10


def render_svg(badge: dict[str, Any]) -> str:
    """Returns a static flat badge as an SVG document."""
    label = badge["label"]
    message = badge["message"]
    color_name = badge.get("color", "lightgrey")
    fill = COLORS.get(color_name, COLORS["lightgrey"])
    text_fill = "#333" if color_name in DARK_TEXT else "#fff"
    left = text_width(label)
    right = text_width(message)
    total = left + right
    title = escape(f"{label}: {message}", {'"': "&quot;"})
    title_text = escape(f"{label}: {message}")
    label_x = left / 2
    message_x = left + right / 2
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{title}">\n'
        f"  <title>{title_text}</title>\n"
        f'  <rect width="{left}" height="20" fill="{LABEL_HEX}"/>\n'
        f'  <rect x="{left}" width="{right}" height="20" fill="{fill}"/>\n'
        f'  <g font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">\n'
        f'    <text x="{label_x:g}" y="14" fill="#fff">{escape(label)}</text>\n'
        f'    <text x="{message_x:g}" y="14" fill="{text_fill}">{escape(message)}</text>\n'
        f"  </g>\n"
        f"</svg>\n"
    )


def load_json(path: str, what: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BadgeError(f"cannot read {what} {path}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write a TRP standing badge from an evaluator result.")
    parser.add_argument("result", help="JSON written by tools/evaluate.py")
    parser.add_argument("--profile", help="the TRP profile, used to decide whether the band meets the required standing")
    parser.add_argument(
        "--receipt-outcome",
        default="none",
        help="success or verified, failure or failed, skipped, cancelled or none (default none)",
    )
    parser.add_argument("--out-dir", default=".", help="directory for the two files (default current directory)")
    parser.add_argument("--json-name", default="trp-badge.json")
    parser.add_argument("--svg-name", default="trp-badge.svg")
    args = parser.parse_args(argv)
    try:
        result = load_json(args.result, "result")
        profile = load_json(args.profile, "profile") if args.profile else None
        if profile is not None and not isinstance(profile, dict):
            raise BadgeError("the profile must be a JSON object")
        badge = build_badge(result, profile, args.receipt_outcome)
    except BadgeError as exc:
        print(f"trp_badge: {exc}", file=sys.stderr)
        return 2
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / args.json_name).write_text(json.dumps(badge, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out / args.svg_name).write_text(render_svg(badge), encoding="utf-8")
    print(f"{badge['label']}: {badge['message']} ({badge['color']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
