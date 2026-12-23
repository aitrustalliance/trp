#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks the files that directory listings read.

server.json must validate against the vendored schema of the official MCP (Model Context Protocol) Registry and carry the
version in pyproject.toml. action.yml must carry GitHub Marketplace branding from the allowed color and icon lists. The
README must carry the package ownership marker that matches the server name. smithery.yaml must parse and declare a
stdio start command.

    pip install jsonschema pyyaml && python tests/listings_check.py

The test prints a skip message and exits with code 0 when either package is missing.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 has no tomllib, and tomli offers the same interface
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "listings"

try:
    import jsonschema  # type: ignore[import-untyped]
    import yaml  # type: ignore[import-untyped]
except ImportError:
    print("SKIP: jsonschema or pyyaml is not installed (pip install jsonschema pyyaml)")
    sys.exit(0)

# Source: https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax#branding
COLORS = {"white", "black", "yellow", "blue", "green", "orange", "red", "purple", "gray-dark"}
OMITTED_ICONS = {
    "coffee", "columns", "divide-circle", "divide-square", "divide", "frown", "hexagon", "key", "meh",
    "mouse-pointer", "smile", "tool", "x-octagon",
}
# Feather v4.28.0 icons the Marketplace accepts. Checked by hand against the page above on 2026-12-13.
ICONS = set(
    """activity airplay alert-circle alert-octagon alert-triangle align-center align-justify align-left align-right anchor
    aperture archive arrow-down-circle arrow-down-left arrow-down-right arrow-down arrow-left-circle arrow-left
    arrow-right-circle arrow-right arrow-up-circle arrow-up-left arrow-up-right arrow-up at-sign award bar-chart-2
    bar-chart battery-charging battery bell-off bell bluetooth bold book-open book bookmark box briefcase calendar
    camera-off camera cast check-circle check-square check chevron-down chevron-left chevron-right chevron-up
    chevrons-down chevrons-left chevrons-right chevrons-up circle clipboard clock cloud-drizzle cloud-lightning
    cloud-off cloud-rain cloud-snow cloud code command compass copy corner-down-left corner-down-right
    corner-left-down corner-left-up corner-right-down corner-right-up corner-up-left corner-up-right cpu credit-card
    crop crosshair database delete disc dollar-sign download-cloud download droplet edit-2 edit-3 edit external-link
    eye-off eye fast-forward feather file-minus file-plus file-text file film filter flag folder-minus folder-plus
    folder gift git-branch git-commit git-merge git-pull-request globe grid hard-drive hash headphones heart
    help-circle home image inbox info italic layers layout life-buoy link-2 link list loader lock log-in log-out mail
    map-pin map maximize-2 maximize menu message-circle message-square mic-off mic minimize-2 minimize minus-circle
    minus-square minus monitor moon more-horizontal more-vertical move music navigation-2 navigation octagon package
    paperclip pause-circle pause percent phone-call phone-forwarded phone-incoming phone-missed phone-off
    phone-outgoing phone pie-chart play-circle play plus-circle plus-square plus pocket power printer radio
    refresh-ccw refresh-cw repeat rewind rotate-ccw rotate-cw rss save scissors search send server settings share-2
    share shield-off shield shopping-bag shopping-cart shuffle sidebar skip-back skip-forward slash sliders
    smartphone speaker square star stop-circle sun sunrise sunset table tablet tag target terminal thermometer
    thumbs-down thumbs-up toggle-left toggle-right trash-2 trash trending-down trending-up triangle truck tv type
    umbrella underline unlock upload-cloud upload user-check user-minus user-plus user-x user users video-off video
    voicemail volume-1 volume-2 volume-x volume watch wifi-off wifi wind x-circle x-square x zap-off zap zoom-in
    zoom-out""".split()
)


def check_server_json(problems: list[str]) -> str | None:
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    schema = json.loads((FIXTURES / "mcp-server.schema.json").read_text(encoding="utf-8"))
    validator_class = jsonschema.validators.validator_for(schema)
    for error in validator_class(schema).iter_errors(server):
        problems.append(f"server.json: {'/'.join(str(p) for p in error.path)}: {error.message}")
    if server.get("$schema") != schema.get("$id"):
        problems.append("server.json: $schema does not match the $id of the vendored schema")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    if server.get("version") != project["version"]:
        problems.append(f"server.json: version {server.get('version')} differs from pyproject.toml {project['version']}")
    packages = server.get("packages", [])
    if not packages:
        problems.append("server.json: no package entry")
    for package in packages:
        if package.get("registryType") == "pypi":
            if package.get("identifier") != project["name"]:
                problems.append(f"server.json: PyPI identifier {package.get('identifier')} differs from pyproject.toml name")
            if package.get("version") != project["version"]:
                problems.append("server.json: PyPI package version differs from pyproject.toml")
            if package.get("transport", {}).get("type") != "stdio":
                problems.append("server.json: PyPI package transport is not stdio")
    return server.get("name")


def check_readme_marker(name: str | None, problems: list[str]) -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    found = re.findall(r"mcp-name:\s*(\S+?)\s*(?:-->|$)", readme, flags=re.MULTILINE)
    if name is None or name not in found:
        problems.append(f"README.md: marker 'mcp-name: {name}' is missing")


def check_action(problems: list[str]) -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    for key in ("name", "description"):
        if not isinstance(action.get(key), str) or not action[key].strip():
            problems.append(f"action.yml: {key} is missing")
    branding = action.get("branding") or {}
    if branding.get("color") not in COLORS:
        problems.append(f"action.yml: branding color {branding.get('color')!r} is not in the allowed list")
    icon = branding.get("icon")
    if icon in OMITTED_ICONS or icon not in ICONS:
        problems.append(f"action.yml: branding icon {icon!r} is not in the allowed list")


def check_smithery(problems: list[str]) -> None:
    config = yaml.safe_load((ROOT / "smithery.yaml").read_text(encoding="utf-8"))
    start = config.get("startCommand") or {}
    if start.get("type") != "stdio" or not isinstance(start.get("commandFunction"), str):
        problems.append("smithery.yaml: startCommand needs type stdio and a commandFunction string")
    if not (ROOT / "Dockerfile").is_file():
        problems.append("Dockerfile: missing next to smithery.yaml")


def main() -> int:
    problems: list[str] = []
    name = check_server_json(problems)
    check_readme_marker(name, problems)
    check_action(problems)
    check_smithery(problems)
    for problem in problems:
        print(f"FAIL {problem}")
    print(f"listings check: {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
