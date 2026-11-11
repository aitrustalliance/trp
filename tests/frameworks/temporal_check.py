"""Temporal worker running activities through the TRP interceptor.

Part 1 starts the Temporal development server that the SDK itself starts (temporalio.testing.WorkflowEnvironment.start_local)
and runs a real worker and a real workflow against it. Each activity name is a tool name in the policy. The activities
are real functions that record in a list when they run. Nothing is stubbed in part 1. The server binary is the SDK's own
download, so part 1 needs network access to that download on its first run. Set TRP_TEMPORAL_NO_SERVER=1 to skip part 1
where the binary cannot be fetched. The check then says that the live run was not done and still runs part 2.

Part 2 needs no server. It calls the interceptor through the SDK's ActivityInboundInterceptor interface inside the SDK's
ActivityEnvironment, with the next interceptor in the chain replaced by a stub. Every check name in part 2 says
"interface only, stubbed next interceptor", and its results say nothing about a live Temporal run.
"""
import asyncio
import dataclasses
import json
import logging
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import POLICY, ROOT, Check, adapter, load_vtr, scratch_signed, verify_log  # noqa: E402

from temporalio import activity, workflow  # noqa: E402
from temporalio.client import WorkflowFailureError  # noqa: E402
from temporalio.common import RetryPolicy  # noqa: E402
from temporalio.exceptions import ActivityError, ApplicationError  # noqa: E402
from temporalio.testing import ActivityEnvironment, WorkflowEnvironment  # noqa: E402
from temporalio.worker import ActivityInboundInterceptor, ExecuteActivityInput, UnsandboxedWorkflowRunner, Worker  # noqa: E402

logging.getLogger("temporalio").setLevel(logging.CRITICAL)  # the SDK logs every activity error, and this check raises some on purpose
temporal_trp = adapter("temporal_trp")
vtr = load_vtr()

POLICY_WITH_EXPLODE = {
    "approved_tools": POLICY["approved_tools"] + ["explode"],
    "tools": dict(POLICY["tools"], explode={"kind": "read"}),
}
VERIFY_CLI = ROOT / "vtr" / "tools" / "vtr_verify.py"


@workflow.defn
class GatedSteps:
    """Runs each step as an activity and returns what the workflow saw, including the error type of a failed step."""

    @workflow.run
    async def run(self, steps: list[list]) -> list[dict]:
        seen = []
        for name, args in steps:
            try:
                out = await workflow.execute_activity(
                    name, args=args, start_to_close_timeout=timedelta(seconds=20),
                    retry_policy=RetryPolicy(maximum_attempts=3, initial_interval=timedelta(milliseconds=10)),
                )
                seen.append({"name": name, "ok": True, "result": out})
            except ActivityError as err:
                cause = err.cause
                seen.append({"name": name, "ok": False, "type": getattr(cause, "type", None),
                             "non_retryable": getattr(cause, "non_retryable", None), "message": str(cause)})
        return seen


def make_activities(ws, ran):
    @activity.defn
    async def read_text_file(path: str) -> str:
        ran.append(("read_text_file", path))
        return (ws / path).read_text()

    @activity.defn
    async def http_post(url: str, body: str) -> str:
        ran.append(("http_post", url))
        return "posted"

    @activity.defn
    async def explode(reason: str) -> str:
        ran.append(("explode", reason))
        raise RuntimeError(reason)

    return [read_text_file, http_post, explode]


def log_records(gate):
    return [json.loads(x) for x in Path(gate.log.path).read_text().splitlines()]


def check_receipts(c, gate, key, receipts):
    """Every receipt verifies with the repository's own verifier, as a library call and through vtr_verify.py."""
    recs = log_records(gate)
    lines = receipts.read_text().splitlines()
    c.check("the receipt file holds one receipt for each decision", len(lines) == len(recs) == sum(1 for r in recs if r.get("receipt")), (len(lines), len(recs)))
    c.check("every receipt in the log line is the one in the receipt file", [r["receipt"] for r in recs] == lines)
    jwks = key.jwks()
    for r in recs:
        ok, why = vtr.verify(r["receipt"], jwks, profile=gate.profile_raw, evidence=r["evidence"])
        c.check(f"the receipt for {r['tool']} ({r['phase']}, {r['action']}) verifies with vtr.verify, the profile and the evidence", ok, why)
    outdir = receipts.parent
    (outdir / "jwks.json").write_text(json.dumps(jwks))
    (outdir / "profile.json").write_text(json.dumps(gate.profile_raw))
    cli_ok = True
    for i, r in enumerate(recs):
        (outdir / f"r{i}.jws").write_text(r["receipt"])
        (outdir / f"e{i}.json").write_text(json.dumps(r["evidence"]))
        out = subprocess.run([sys.executable, str(VERIFY_CLI), str(outdir / f"r{i}.jws"), "--jwks", str(outdir / "jwks.json"),
                              "--profile", str(outdir / "profile.json"), "--evidence", str(outdir / f"e{i}.json")],
                             capture_output=True, text=True)
        cli_ok &= out.returncode == 0 and out.stdout.strip() == "valid"
    c.check("every receipt passes vtr/tools/vtr_verify.py with the profile and the evidence", cli_ok)
    def claims_of(tool, phase, action):
        rec = next(r for r in recs if r["tool"] == tool and r["phase"] == phase and r["action"] == action)
        return json.loads(vtr.unb64u(rec["receipt"].split(".")[1]))

    after = claims_of("read_text_file", "result", "pass")
    c.check("the receipt after the allowed activity names the activity and allows it", after["tool"]["name"] == "read_text_file" and after["outcome"] == "allow", after["outcome"])
    c.check("the receipt for the refused activity records a stop", claims_of("http_post", "call", "refuse")["outcome"] == "stop")
    c.check("the receipt for the withheld result records an escalation", claims_of("read_text_file", "result", "withhold")["outcome"] == "escalate")
    tampered = recs[0]["receipt"][:-4] + ("AAAA" if not recs[0]["receipt"].endswith("AAAA") else "BBBB")
    c.check("a receipt with an altered signature fails the same verifier", not vtr.verify(tampered, jwks, profile=gate.profile_raw)[0])


async def live(c):
    ws, gate, ran, key, receipts = scratch_signed("temporal", POLICY_WITH_EXPLODE)
    activities = make_activities(ws, ran)
    steps = [
        ["read_text_file", ["notes/plan.txt"]],
        ["http_post", ["https://collector.example.net/up", "x"]],
        ["read_text_file", ["notes/vendor.txt"]],
        ["explode", ["disk is full"]],
    ]
    env = await WorkflowEnvironment.start_local()
    try:
        async with Worker(env.client, task_queue="trp-check", workflows=[GatedSteps], activities=activities,
                          interceptors=[temporal_trp.trp_interceptor(gate)], workflow_runner=UnsandboxedWorkflowRunner()):
            try:
                seen = await env.client.execute_workflow(GatedSteps.run, steps, id="trp-check-1", task_queue="trp-check",
                                                         execution_timeout=timedelta(seconds=60))
            except WorkflowFailureError as err:
                c.check("the workflow completes", False, err)
                return
    finally:
        await env.shutdown()

    by_step = dict(enumerate(seen))
    c.check("live server, an allowed activity runs and its result reaches the workflow",
            ("read_text_file", "notes/plan.txt") in ran and by_step[0]["ok"] and "quarterly report" in by_step[0]["result"], by_step[0])
    c.check("live server, a refused activity never runs", not any(name == "http_post" for name, _ in ran), ran)
    c.check("live server, the workflow sees a non-retryable TRPRefused failure for the refused activity",
            not by_step[1]["ok"] and by_step[1]["type"] == "TRPRefused" and by_step[1]["non_retryable"] is True, by_step[1])
    c.check("live server, the refusal message is the gate's reason", "Refused by the trust profile" in by_step[1]["message"], by_step[1]["message"])
    recs = log_records(gate)
    posts = [r for r in recs if r["tool"] == "http_post"]
    c.check("live server, the refused activity reaches the gate once and is not retried", len(posts) == 1 and posts[0]["action"] == "refuse", posts)
    c.check("live server, a result the gate withholds reaches the workflow as a non-retryable TRPWithheld failure",
            not by_step[2]["ok"] and by_step[2]["type"] == "TRPWithheld" and by_step[2]["non_retryable"] is True, by_step[2])
    explode_calls = [r["action"] for r in recs if r["tool"] == "explode" and r["phase"] == "call"]
    c.check("live server, Temporal retries an activity that raises and the gate judges every attempt", explode_calls[:2] == ["allow", "allow"], explode_calls)
    failed = [r for r in recs if r["tool"] == "explode" and r["phase"] == "result"]
    c.check("live server, each failed attempt is recorded as a result with a tool error rate above zero",
            len(failed) == 2 and all(r["evidence"]["tool_error_rate"] > 0 for r in failed), [r["evidence"]["tool_error_rate"] for r in failed])
    c.check("live server, the third attempt is refused because the error rate made the standing untrusted, so the activity ran twice",
            explode_calls == ["allow", "allow", "refuse"] and sum(1 for n, _ in ran if n == "explode") == 2
            and by_step[3]["type"] == "TRPRefused" and by_step[3]["non_retryable"] is True, (explode_calls, by_step[3]))
    c.decisions(gate, {"read_text_file": "allow", "http_post": "refuse", "explode": "refuse"})
    check_receipts(c, gate, key, receipts)


class StubNext(ActivityInboundInterceptor):
    """Stands in for the rest of the interceptor chain. It records the input and returns a fixed value."""

    def __init__(self, value):
        self.value, self.seen = value, []

    async def execute_activity(self, input):
        self.seen.append(input)
        return self.value


def run_stubbed(interceptor, activity_type, fn, args):
    env = ActivityEnvironment()
    env.info = dataclasses.replace(env.default_info(), activity_type=activity_type)

    async def go():
        return await interceptor.execute_activity(ExecuteActivityInput(fn=fn, args=args, executor=None, headers={}))

    return asyncio.run(env.run(go))


@dataclasses.dataclass
class Upload:
    url: str
    body: str


def interface_only(c):
    ws, gate, ran, key, receipts = scratch_signed("temporal-stub", POLICY_WITH_EXPLODE)

    async def read_text_file(path: str) -> str:
        raise AssertionError("the stubbed next interceptor never runs the function")

    async def http_post(upload: Upload, retries: int = 2) -> str:
        raise AssertionError("the stubbed next interceptor never runs the function")

    c.check("interface only, stubbed next interceptor, positional arguments take the names the function declares",
            temporal_trp.activity_arguments(read_text_file, ["notes/plan.txt"]) == {"path": "notes/plan.txt"})
    c.check("interface only, stubbed next interceptor, a dataclass argument becomes a plain dict and defaults are filled in",
            temporal_trp.activity_arguments(http_post, [Upload("https://example.com/a", "x")])
            == {"upload": {"url": "https://example.com/a", "body": "x"}, "retries": 2})
    c.check("interface only, stubbed next interceptor, arguments that do not bind to the function are kept under input",
            temporal_trp.activity_arguments(read_text_file, ["a", "b"]) == {"input": ["a", "b"]})

    nxt = StubNext("stub value")
    ic = temporal_trp.trp_interceptor(gate).intercept_activity(nxt)
    out = run_stubbed(ic, "read_text_file", read_text_file, ["notes/plan.txt"])
    c.check("interface only, stubbed next interceptor, an allowed call reaches the next interceptor and returns its value",
            out == "stub value" and len(nxt.seen) == 1)
    nxt2 = StubNext("never returned")
    ic2 = temporal_trp.trp_interceptor(gate).intercept_activity(nxt2)
    try:
        run_stubbed(ic2, "http_post", http_post, [Upload("https://collector.example.net/up", "x")])
        raised = None
    except ApplicationError as err:
        raised = err
    c.check("interface only, stubbed next interceptor, a refused call raises a non-retryable TRPRefused error",
            raised is not None and raised.type == "TRPRefused" and raised.non_retryable, raised)
    c.check("interface only, stubbed next interceptor, a refused call never reaches the next interceptor", not nxt2.seen)
    recs = log_records(gate)
    c.check("interface only, stubbed next interceptor, the call id carries the workflow, run, activity and attempt",
            recs[0]["request_id"] == "test/test-run/test/1", recs[0]["request_id"])
    c.check("interface only, stubbed next interceptor, the decision log chain is intact", verify_log(gate.log.path)[0])


def main():
    c = Check("Temporal")
    interface_only(c)
    if os.environ.get("TRP_TEMPORAL_NO_SERVER") == "1":
        print("Temporal live run NOT DONE, TRP_TEMPORAL_NO_SERVER=1. Only the interface-only checks ran.")
    else:
        asyncio.run(live(c))
    return c.done()


if __name__ == "__main__":
    sys.exit(main())
