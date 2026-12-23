<!-- Copyright 2026 The TRP Authors SPDX-License-Identifier: Apache-2.0 -->
# TRP Tools Server For MCP

This server lets any MCP (Model Context Protocol) client call the reference code of the TRP (Trust Requirements Profile) repository directly. The client starts the server over the stdio (standard input and output) transport and gets four tools plus the example profiles as resources. Each tool is a thin wrapper over `tools/evaluate.py` or `vtr/tools/vtr.py` and adds no evaluation logic of its own.

The checkpoint in `adapters/mcp/` is a different adapter. It sits between an agent and other MCP servers and judges their calls. This server exposes TRP itself as a set of tools.

Status: Built. The server and its test pass in this repository against MCP Python SDK 2.3.0. Proven would take a run of the test in continuous integration (CI) on the supported Python versions, a check in at least two independent MCP clients, and a review of the tool schemas by someone who did not write them, and a second review of the pinned dependency versions.

## Install

The server runs from a source checkout of this repository and from an installed package. A source checkout imports the evaluators by relative path, and the installed package starts the server with the `trp-mcp-server` command.

```shell
pip install "mcp==2.3.0" cryptography
python adapters/mcp_server/trp_mcp_server.py
```

The `mcp` package is the official MCP Python SDK, and version 2.3.0 is the one this server was built and tested against. The `cryptography` package is needed only by `verify_receipt`. The same two dependencies come from the `mcp-server` extra in `pyproject.toml`.

## Client Configuration

MCP clients that read a `mcpServers` object start a stdio server from a `command` and an `args` list. The shape below follows the Claude Desktop example in the [MCP guide to local servers](https://modelcontextprotocol.io/docs/develop/connect-local-servers), which also states that paths in the file must be absolute. Replace the path with the location of your checkout, and restart the client after saving.

```json
{
  "mcpServers": {
    "trp": {
      "command": "python3",
      "args": ["/absolute/path/to/trp/adapters/mcp_server/trp_mcp_server.py"]
    }
  }
}
```

The guide gives these locations for `claude_desktop_config.json`.

| System | Location |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

Claude Code adds a stdio server from the command line with the syntax documented in the [Claude Code MCP guide](https://code.claude.com/docs/en/mcp). The `--` separates the Claude Code options from the server command.

```shell
claude mcp add --transport stdio trp -- python3 /absolute/path/to/trp/adapters/mcp_server/trp_mcp_server.py
```

The same guide documents a `.mcp.json` file with a top level `mcpServers` object, where a stdio entry carries `command` and `args`. Other clients have their own formats, and this file does not describe them because they were not checked.

## Tools

Every JSON input is a JSON object passed as a structured argument. Each tool returns structured content.

| Tool | Inputs | Output |
|---|---|---|
| `evaluate_profile` | `profile`, `evidence` | The output of `evaluate` in `tools/evaluate.py`, with the drift detector the command line tool uses when the profile declares a drift window. The `evaluation` member carries the time of the run. |
| `validate_profile` | `profile` | `{"valid": bool, "problems": [text]}` where `problems` is the list `check_profile` reports, or the refusal message for a profile that uses `extends` or targets an unsupported specification version. The list is empty when the profile is valid. |
| `verify_receipt` | `receipt`, `jwks`, optional `profile`, `evidence` and `allow_eddsa` | `{"valid": bool, "reason": text}` from `verify` for a compact receipt (a string) or `verify_batched` for a batched receipt (an object with `claims` and `proof`). The reason is `valid` on success. The `jwks` input is a JWKS (JSON Web Key Set). |
| `explain_profile` | `profile` | An object with `members` (identifier, specification version, version and name), `hard_rules`, `scored_signals`, `standing_bands`, `minimum_acceptable_band` and `response_bands`, all read from the profile the evaluator parses. |

A document the reference code refuses, such as an invalid profile passed to `evaluate_profile`, returns a tool error that carries the evaluator's message. A failed receipt check is a normal result with `valid` set to false.

## Resources

The server lists each `examples/*/trp.json` profile as a resource named `trp://examples/<folder>`, with the media type `application/json`. The current resources are `trp://examples/healthcare-data-governance` and `trp://examples/manufacturing-safety`. The file `examples/trust.json` is a checkpoint configuration and not a profile, so it is not served.

## Test

```shell
python tests/mcp_server_check.py
```

The test starts the server as a subprocess with the SDK client, calls every tool against the files in `examples/` and `vtr/vectors/`, and compares each result with the direct call to the reference code. It prints a skip message and exits with code 0 when `mcp` or `cryptography` is missing.
