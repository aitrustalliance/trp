# TRP Gate For Agent Frameworks

Each adapter connects one agent framework's own tool interception point to the shared Trust Requirements Profile (TRP) gate in `adapters/gate/trp_gate.py`. The Model Context Protocol (MCP) checkpoint in `adapters/mcp` and the A2A (Agent2Agent protocol) adapter in `adapters/a2a` use the same gate. A rule means the same thing in every framework and every decision lands in the same SHA-256 chained log. One session file can be shared across frameworks and MCP servers, so content read through one cannot leave through another.

| Framework | Version Verified | Interception Point | Adapter |
|---|---|---|---|
| LangChain | langchain 1.4.8 | `AgentMiddleware.wrap_tool_call` in `create_agent(middleware=...)` | `trp_middleware(gate)` |
| LangGraph | langgraph 1.2.19 | `ToolNode(wrap_tool_call=...)` | `trp_wrap_tool_call(gate)` |
| OpenAI Agents SDK | openai-agents 0.24.0 | `function_tool(tool_input_guardrails=..., tool_output_guardrails=...)` | `trp_tool_guardrails(gate)` |
| Google ADK (Agent Development Kit) | google-adk 2.13.0 | `LlmAgent(before_tool_callback=..., after_tool_callback=...)` | `trp_callbacks(gate)` |
| CrewAI | crewai 1.15.34 | `register_before_tool_call_hook`, `register_after_tool_call_hook` | `register_trp_hooks(gate)` |
| AG2 | ag2 1.2.2 | `BaseMiddleware.on_tool_execution` in `Agent(middleware=...)` | `trp_middleware(gate)` |
| Temporal | temporalio 1.36.0 | `ActivityInboundInterceptor.execute_activity` in `Worker(interceptors=...)` | `trp_interceptor(gate)` |
| Any MCP client | MCP 2026-07-28 and earlier | stdio proxy in front of the server | `adapters/mcp/trp_mcp_checkpoint.py` |
| Any A2A agent | a2a-sdk 1.3.0, A2A protocol 1.0 | A delegate tool for the caller and an `AgentExecutor` wrapper for the remote agent | `adapters/a2a/trp_a2a.py` |

Each interception point was read in the framework's published source for the version listed, and a later version may move it.

## Use

```python
import sys
sys.path.insert(0, "adapters/frameworks")
from _common import make_gate

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="langchain")
```

The policy file has the same keys as the MCP checkpoint's policy, described in `adapters/mcp/README.md`. The default profile is `adapters/mcp/profiles/mcp-tool-checkpoint.trp.json`. Pass `profile=` to use another.

Then hand the gate to the adapter for the framework, as the table shows. A refused call never runs, and the model receives the reason as the tool's result in the form the framework uses for a tool error. A withheld result reaches the model as the reason in place of the content.

Temporal has no model, so its activities are the tools and the activity name is the tool name in the policy. See the Temporal section below.

CrewAI tells the agent "Tool execution blocked by hook" on a refusal, since its hook interface has no way to pass a message. The decision log keeps the TRP reason.

## Checks

Each check runs the real framework, with its own runner, and replaces the model with fixed turns, so it needs no API key and no network.

```bash
pip install "langchain==1.4.8" "langgraph==1.2.19" && PYTHONPATH=adapters/frameworks python tests/frameworks/langchain_check.py
pip install "openai-agents==0.24.0" && OPENAI_API_KEY=unused PYTHONPATH=adapters/frameworks python tests/frameworks/openai_agents_check.py
pip install "google-adk==2.13.0" && PYTHONPATH=adapters/frameworks python tests/frameworks/google_adk_check.py
pip install "crewai==1.15.34" && OTEL_SDK_DISABLED=true PYTHONPATH=adapters/frameworks python tests/frameworks/crewai_check.py
pip install "ag2==1.2.2" && PYTHONPATH=adapters/frameworks python tests/frameworks/ag2_check.py
pip install "temporalio==1.36.0" cryptography && PYTHONPATH=adapters/frameworks python tests/frameworks/temporal_check.py
```

The `agent-frameworks` job in `.github/workflows/ci.yml` runs all six on every push.

## Temporal

`temporal_trp.trp_interceptor(gate)` returns a Temporal worker interceptor. Pass it in `Worker(interceptors=[...])`. Before each activity runs, it asks the gate for a verdict on the activity's name and arguments, and after the activity returns, it asks the gate about the result.

```python
from temporalio.worker import Worker
from temporal_trp import make_gate, trp_interceptor

gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="temporal",
                 receipts="receipts.jws", receipt_key="receipt-key.pem")
worker = Worker(client, task_queue="orders", workflows=[...], activities=[...], interceptors=[trp_interceptor(gate)])
```

| Gate Verdict | What The Workflow Sees |
|---|---|
| Call allowed, result passes | The activity's result |
| Call refused | The activity never runs. An `ActivityError` whose cause is an `ApplicationError` of type `TRPRefused` with `non_retryable` set. Details carry the rule names |
| Result withheld | The activity has run and its side effects stand. An `ApplicationError` of type `TRPWithheld`, also non-retryable |
| Activity raises | The failure is recorded as a failed result and the error passes on for Temporal's retry policy. Each attempt reaches the gate, and the gate's error rate signal can refuse a later attempt |

Positional activity arguments take the names the function declares, so `path_args` and `url_args` in the policy work on them. A dataclass argument becomes a plain dictionary. With `receipts` and `receipt_key` on the gate, each decision also writes a signed Verifiable Trust Receipt, and each receipt verifies with `vtr/tools/vtr_verify.py`.

### Limits

The gate's check runs on the worker's event loop, takes a file lock and writes the decision log, the session file and the receipt file, so it blocks that loop for the length of each check. No throughput figure has been measured.

One gate has one session and one subject, so every activity on a worker is judged under the same subject.

### Temporal Check

`tests/frameworks/temporal_check.py` has two parts. The first starts the development server that the SDK's own `WorkflowEnvironment.start_local()` downloads and runs, then runs a real worker and a real workflow with four activities. One is allowed, one is refused, one returns text with a planted instruction so the gate withholds it, and one raises an error. The check confirms the refused activity never ran, the workflow saw the non-retryable failure, the gate saw the refused activity once, and every receipt verifies with the repository's verifier as a library call and through `vtr_verify.py`. The second part needs no server and calls the interceptor through the SDK's interceptor interface inside the SDK's `ActivityEnvironment` with the next interceptor stubbed, and each check name there says so. Set `TRP_TEMPORAL_NO_SERVER=1` to run only the second part where the server binary cannot be downloaded.

A production Temporal cluster and Temporal Cloud were not run, and no check used the sandboxed workflow runner.

## Packaging

`pyproject.toml` at the repository root builds the adapters into one Python package under the proposed distribution name `trust-requirements-profile`. The import name is `trust_requirements_profile`. The package is not published to any package index, so build it from a checkout.

```bash
pip install build
python -m build --wheel
pip install "dist/trust_requirements_profile-0.7.0-py3-none-any.whl[ag2]"
```

A plain install pulls in no other package, since the evaluator, the gate and the MCP checkpoint use the Python standard library only. Each extra adds the framework one adapter wraps. The version floor in each extra is the version this README lists as verified.

| Extra | Adds | Needed For |
|---|---|---|
| `receipts` | cryptography | Signing and verifying Verifiable Trust Receipts |
| `langchain` | langchain, langgraph | `langchain_trp` |
| `openai-agents` | openai-agents | `openai_agents_trp` |
| `google-adk` | google-adk | `google_adk_trp` |
| `crewai` | crewai | `crewai_trp` |
| `ag2` | ag2 | `ag2_trp` |
| `temporal` | temporalio | `temporal_trp` |
| `a2a` | a2a-sdk with its HTTP server extra, httpx, cryptography, typing-extensions, protobuf | `trust_requirements_profile.a2a` |

The repository folders install as these modules.

| Repository Folder | Installed Module |
|---|---|
| `tools/evaluate.py` | `trust_requirements_profile.tools.evaluate` |
| `vtr/tools/vtr.py` | `trust_requirements_profile.vtr.vtr` |
| `adapters/gate` | `trust_requirements_profile.gate` |
| `adapters/frameworks` | `trust_requirements_profile.frameworks` |
| `adapters/mcp` | `trust_requirements_profile.mcp` |
| `adapters/a2a` | `trust_requirements_profile.a2a` |

The default profiles ship inside the package, so `make_gate` finds `adapters/mcp/profiles/mcp-tool-checkpoint.trp.json` after an install. The package leaves out the OpenTelemetry export and the OSCAL (Open Security Controls Assessment Language) tool, which read folders of the source tree, and it leaves out the command line scripts under `vtr/tools`.

```python
from trust_requirements_profile.frameworks._common import make_gate
from trust_requirements_profile.frameworks.ag2_trp import trp_middleware
```

Each adapter module chooses its imports from `__package__`. Installed, it imports its neighbours as package members. Run from the source tree with `adapters/frameworks` on the path, it imports them as before, so the existing checks run unchanged.

### Package Checks

The framework checks read the adapter from the source tree by default. Set `TRP_INSTALLED_PACKAGE=1` and they read it from the installed package.

```bash
python -m venv /tmp/fresh && /tmp/fresh/bin/pip install "dist/trust_requirements_profile-0.7.0-py3-none-any.whl[ag2]"
cd /tmp && TRP_INSTALLED_PACKAGE=1 /tmp/fresh/bin/python <checkout>/tests/frameworks/ag2_check.py
```

The `package` job in `.github/workflows/ci.yml` does this on every push.

### Licenses Of Dependencies

The package itself is Apache License 2.0, read from `LICENSE`. The build backend and each extra's packages are listed with the license each package's own metadata states on the Python Package Index (PyPI) page for the version named. The `crewai` release states no license in its metadata, so its license was read from the `LICENSE` file in its GitHub repository.

| Package | Version Read | License | Where Read |
|---|---|---|---|
| setuptools (build backend) | 84.2.1 | MIT | PyPI metadata, license expression |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | PyPI metadata, license expression |
| langchain | 1.4.8 | MIT | PyPI metadata, license field |
| langgraph | 1.2.19 | MIT | PyPI metadata, license expression |
| openai-agents | 0.24.0 | MIT | PyPI metadata, license expression |
| google-adk | 2.13.0 | Apache-2.0 | PyPI metadata, license classifier |
| crewai | 1.15.34 | MIT | `LICENSE` file in github.com/crewAIInc/crewAI, main branch |
| ag2 | 1.2.2 | Apache-2.0 | PyPI metadata, license expression |
| temporalio | 1.36.0 | MIT | `LICENSE` file inside the installed 1.36.0 distribution and its metadata license expression |
| a2a-sdk | 1.3.0 | Apache-2.0 | PyPI metadata, license expression |
| httpx | 0.28.1 | BSD-3-Clause | PyPI metadata, license field |
| typing-extensions | 4.16.0 | PSF-2.0 | PyPI metadata, license expression |
| protobuf | 7.36.2 | BSD-3-Clause | PyPI metadata, license field |

Each of these licenses is permissive. The packages are installed by the person who chooses the extra and are not copied into this repository or into the wheel.
