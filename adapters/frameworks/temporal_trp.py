"""TRP gate for Temporal's Python SDK.

A worker takes interceptors, and ActivityInboundInterceptor.execute_activity wraps every activity
execution (verified in temporalio 1.36.0, temporalio/worker/_interceptor.py). The interceptor reads
the activity's name from temporalio.activity.info() and its arguments from ExecuteActivityInput, which
carries the function, so positional arguments get the names the function declares.

    gate = make_gate("policy.json", session="session.json", log="decisions.jsonl", source="temporal",
                     receipts="receipts.jws", receipt_key="receipt-key.pem")
    worker = Worker(client, task_queue="q", workflows=[...], activities=[...], interceptors=[trp_interceptor(gate)])

The activity's name is the tool name in the policy. A refused activity never runs. The workflow sees an
ActivityError whose cause is an ApplicationError of type TRPRefused with non_retryable set, so Temporal's
retry policy does not call the gate again for the same refusal. A result the gate withholds reaches the
workflow as an ApplicationError of type TRPWithheld, also non_retryable. The activity has already run by
then, so its side effects stand and only its result is held back. An activity that raises is recorded as a
failed result and the error passes on, unless the error text itself is withheld.

With receipts and receipt_key on the gate, every decision (the call before the activity and the result after
it) also writes a signed Verifiable Trust Receipt. An activity cancelled while it runs leaves a call
decision and no result decision.
"""
from __future__ import annotations

import dataclasses
import inspect

if (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
    from ._common import make_gate, parse_args, texts_of  # noqa: F401  make_gate is part of this module's interface
else:  # run from the source tree
    from _common import make_gate, parse_args, texts_of  # noqa: F401  make_gate is part of this module's interface

REFUSED = "TRPRefused"
WITHHELD = "TRPWithheld"


def plain(value):
    """A JSON-ready copy of an activity argument. Dataclasses become dicts and any other object becomes its repr."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return plain(dataclasses.asdict(value))
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [plain(v) for v in value]
    return repr(value)


def activity_arguments(fn, args):
    """The call's arguments as a dict. Names come from the activity function's signature when it binds."""
    try:
        bound = inspect.signature(fn).bind(*args)
    except (TypeError, ValueError):
        return {"input": plain(list(args))}
    bound.apply_defaults()
    return {name: plain(value) for name, value in bound.arguments.items()}


def trp_interceptor(gate):
    import temporalio.activity
    import temporalio.exceptions
    from temporalio.worker import ActivityInboundInterceptor, Interceptor

    def stopped(kind, decision):
        return temporalio.exceptions.ApplicationError(
            decision.reason, {"rules": list(decision.rules), "phase": decision.record["phase"]}, type=kind, non_retryable=True
        )

    class TRPActivityInterceptor(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            info = temporalio.activity.info()
            call_id = f"{info.workflow_id}/{info.workflow_run_id}/{info.activity_id}/{info.attempt}"
            d = gate.check_call(info.activity_type, activity_arguments(input.fn, input.args), call_id=call_id)
            if not d.allowed:
                raise stopped(REFUSED, d)
            try:
                out = await self.next.execute_activity(input)
            except Exception as exc:
                r = gate.check_result(d, [str(exc)], failed=True)
                if r.withheld:
                    raise stopped(WITHHELD, r) from None
                raise
            r = gate.check_result(d, texts_of(out))
            if r.withheld:
                raise stopped(WITHHELD, r)
            return out

    class TRPInterceptor(Interceptor):
        """Judges every activity and its result against the TRP profile."""

        def intercept_activity(self, next):
            return TRPActivityInterceptor(next)

    return TRPInterceptor()
