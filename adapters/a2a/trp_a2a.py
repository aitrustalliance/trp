"""TRP gate for A2A (the Agent2Agent protocol), built on the official a2a-sdk Python package.

The caller side gives an agent a delegate tool. The shared TRP (Trust Requirements Profile) gate in
adapters/gate/trp_gate.py judges each delegation before the message leaves, and judges the task or message the
remote agent returns before the caller uses it. The remote side wraps any a2a-sdk AgentExecutor, so the same gate
judges each inbound task before the agent runs, with the caller's authenticated identity as evidence.

    gate = make_a2a_gate("policy.json", session="session.json", log="decisions.jsonl")
    async with Delegator(gate, agent_id="urn:example:orchestrator") as delegate:
        result = await delegate({"agent": "https://planner.example.com", "message": "Plan the release."}, call_id="c1")
        print(result.text)

    executor = TRPAgentExecutor(MyAgentExecutor(), gate)   # then serve it with DefaultRequestHandler as usual

Two behaviors are deployment choices, set in the policy.

- receipt_mode. When a remote agent's receipts fail verification, "enforce" (the default) withholds the result
  and "warn" passes it with a warning. Either way the decision log records the failure.
- anonymous_callers. When an inbound task carries no authenticated identity, "allow" (the default) runs it and
  records caller_authenticated false, and "refuse" rejects the task.

- The trp-ref extension. A caller that gives the Delegator a profile sends that profile's reference (id, version
  and digest) in the message metadata under TRP_REF_EXTENSION and activates the extension in the A2A-Extensions
  header. The remote gate looks the profile up in its own store, checks the digest, and judges the task against
  it and against its own profile, which is a floor the caller cannot lower. It refuses the task when the digest differs, or when the profile is missing and the caller marked the
  reference required. The remote gate's receipt names the caller in on_behalf_of.

Every a2a-sdk name used here was read in the source of a2a-sdk 1.3.0, which implements A2A protocol version 1.0.
adapters/a2a/README.md lists each one and the file it was read in.
"""
from __future__ import annotations

import contextvars
import copy
import hashlib
import json
import re
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, cast
from urllib.parse import urlsplit

import httpx
from google.protobuf.json_format import MessageToDict
from typing_extensions import Self

from a2a.client import (
    A2ACardResolver,
    ClientCallContext,
    ClientCallInterceptor,
    ClientConfig,
    ClientFactory,
)
from a2a.client.service_parameters import ServiceParametersFactory, with_a2a_extensions
from a2a.extensions.common import find_extension_by_uri
from a2a.helpers import (
    get_data_parts,
    get_raw_parts,
    get_text_parts,
    get_url_parts,
    new_task,
    new_text_part,
)
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.tasks import TaskUpdater
from a2a.types import (
    AgentCard,
    Message,
    Part,
    Role,
    SendMessageRequest,
    Task,
    TaskState,
)

if (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
    from ..gate.trp_gate import (
        Decision,
        DecisionLog,
        Gate,
        Policy,
        ReceiptIssuer,
        Session,
        canonical,
        listed,
        trp,
        verify_log,
    )
else:  # run from the source tree
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gate"))
    from trp_gate import (
        Decision,
        DecisionLog,
        Gate,
        Policy,
        ReceiptIssuer,
        Session,
        canonical,
        listed,
        trp,
        verify_log,
    )

__all__ = [
    "DEFAULT_PROFILE",
    "DELEGATE_SPEC",
    "EXTENSION",
    "TRP_REF_EXTENSION",
    "A2AGate",
    "A2APolicy",
    "CallerIdentity",
    "DelegationResult",
    "Delegator",
    "ReceiptCheck",
    "ReceiptContext",
    "ReceiptVerifier",
    "TRPAgentExecutor",
    "TrpRefOutcome",
    "answer_texts",
    "caller_identity",
    "carried_receipts",
    "check_receipts",
    "make_a2a_gate",
    "origin",
    "resolve_trp_ref",
    "trp_ref_of",
    "valid_trp_ref",
    "verify_log",
]

EXTENSION = "urn:trp:a2a:extension:receipts:0.1"
"""The A2A extension URI under which the adapter reads receipts in task metadata and writes the caller in message
metadata. It matches the extension the TRP Studio agents publish."""

TRP_REF_EXTENSION = "https://aitrustalliance.com/ext/a2a/trp-ref/v1"
"""The A2A extension URI that carries the caller's TRP profile reference. A caller lists it in the A2A-Extensions
header and puts {"trp_ref": {id, version, digest}, "required": bool} in the message metadata under this same URI,
with an optional "delegation" array of delegation grants and "delegation_required" bool (TRP Section 16.3.2).
An agent lists it in its card under capabilities.extensions."""

TRP_REF_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
TRP_REF_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
TRP_REF_DIGEST = re.compile(r"^[A-Za-z0-9_-]{43}$")

DEFAULT_PROFILE = Path(__file__).resolve().parent / "profiles" / "a2a-delegation.trp.json"
RECEIPT_MODES = ("enforce", "warn")
ANONYMOUS_CALLERS = ("allow", "refuse")
FAILED_STATES = frozenset({TaskState.TASK_STATE_FAILED, TaskState.TASK_STATE_REJECTED,
                           TaskState.TASK_STATE_CANCELED, TaskState.TASK_STATE_UNSPECIFIED})
MAX_IDENTITY = 512  # longest caller name or asserted caller the log keeps

DELEGATE_SPEC: dict[str, Any] = {"type": "function", "function": {
    "name": "delegate", "description": "Send a message to another agent over A2A and return its answer.",
    "parameters": {"type": "object", "properties": {
        "agent": {"type": "string", "description": "The address of the agent, for example https://planner.example.com"},
        "message": {"type": "string", "description": "What the agent should do"}}, "required": ["agent", "message"]}}}

_INBOUND: contextvars.ContextVar[CallerIdentity | None] = contextvars.ContextVar("trp_a2a_inbound", default=None)
_TRP_REF: contextvars.ContextVar[TrpRefOutcome | None] = contextvars.ContextVar("trp_a2a_trp_ref", default=None)
_RECEIPTS: contextvars.ContextVar[ReceiptCheck | None] = contextvars.ContextVar("trp_a2a_receipts", default=None)


def origin(url: object) -> str | None:
    """scheme://host:port of an http or https address, with the default port filled in, or None for anything else."""
    if not isinstance(url, str):
        return None
    try:
        s = urlsplit(url.strip())
        port = s.port or {"http": 80, "https": 443}.get(s.scheme)
    except ValueError:
        return None
    if s.scheme not in ("http", "https") or not s.hostname or not port:
        return None
    host = s.hostname.lower()
    return f"{s.scheme}://[{host}]:{port}" if ":" in host else f"{s.scheme}://{host}:{port}"


def _short(value: object) -> str | None:
    return value[:MAX_IDENTITY] if isinstance(value, str) and value else None


# ------------------------------------------------------------ identity of an inbound caller

@dataclass(frozen=True)
class CallerIdentity:
    """Who sent an inbound task.

    `principal` is the identity the server's own authentication established, which A2A carries at the transport
    layer (A2A specification v1.0.0, Section 7). `asserted` is the caller the message metadata names, which nothing
    verified. `authenticated` is true only when the server authenticated the request and the user has a name.
    """

    authenticated: bool
    principal: str | None = None
    asserted: str | None = None
    asserted_issuer: str | None = None  # the issuer the message metadata names for the asserted caller

    def evidence(self, policy: A2APolicy) -> dict[str, Any]:
        return {"caller_authenticated": self.authenticated, "caller_principal": self.principal,
                "caller_asserted": self.asserted,
                "anonymous_caller_refused": not self.authenticated and policy.anonymous_callers == "refuse"}


def asserted_party(message: Message | None) -> dict[str, Any] | None:
    """The caller a message names under EXTENSION in its metadata, as {"on_behalf_of": {"value": ...}}."""
    if message is None:
        return None
    carried = MessageToDict(message.metadata).get(EXTENSION)
    party = carried.get("on_behalf_of") if isinstance(carried, dict) else None
    return party if isinstance(party, dict) else None


def asserted_caller(message: Message | None) -> str | None:
    party = asserted_party(message)
    return _short(party.get("value")) if party else None


def caller_identity(context: RequestContext) -> CallerIdentity:
    """The caller of one inbound request, from the user the a2a-sdk server put in the call context.

    The a2a-sdk Starlette routes build that user from the request's `user` scope entry, which Starlette's
    AuthenticationMiddleware sets. With no authentication configured it is an UnauthenticatedUser.
    """
    user = context.call_context.user
    name = _short(user.user_name) if user.is_authenticated else None
    party = asserted_party(context.message)
    return CallerIdentity(authenticated=name is not None, principal=name, asserted=asserted_caller(context.message),
                          asserted_issuer=_short(party.get("issuer")) if party else None)


# ------------------------------------------------------------ the caller's profile reference

def _vtr() -> Any:
    """The VTR reference library, loaded when the first digest is needed."""
    if (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
        from ..vtr import vtr
        return vtr
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "vtr" / "tools"))
    import vtr
    return vtr


def trp_ref_of(profile: Mapping[str, Any]) -> dict[str, str]:
    """The reference {id, version, digest} of a profile document, with the digest function of vtr/spec.md."""
    ref: dict[str, str] = _vtr().trp_ref(dict(profile))
    return ref


def valid_trp_ref(ref: object) -> bool:
    """True when `ref` is exactly {id, version, digest} in the shapes of docs/drafts/wag/trp_ref_claim.schema.json."""
    return (isinstance(ref, dict) and set(ref) == {"id", "version", "digest"}
            and all(isinstance(v, str) for v in ref.values())
            and bool(TRP_REF_ID.match(ref["id"])) and bool(TRP_REF_VERSION.match(ref["version"]))
            and bool(TRP_REF_DIGEST.match(ref["digest"])))


@dataclass(frozen=True)
class TrpRefOutcome:
    """What the remote side made of the profile reference an inbound task carried.

    status  absent         the message carried no reference
            not_activated  the message carried a reference and the caller did not activate the extension
            applied        the profile was found by id and version and its digest matched
            mismatch       the profile was found and its digest differs from the reference
            missing        the remote has no profile with that id and version
            malformed      the metadata under the extension is not a valid reference
    """

    status: str = "absent"
    ref: Mapping[str, Any] | None = None
    required: bool = False
    profile: Mapping[str, Any] | None = None  # the stored profile, set only when status is applied
    problem: str | None = None
    policy_requires: bool = False  # the remote's own policy requires every task to carry a reference
    delegation: tuple[str, ...] = ()  # the delegation grants the message carried, root first
    delegation_status: str = "absent"  # absent, verified or invalid
    delegation_problem: str | None = None  # the exact reason when delegation_status is invalid
    delegation_required: bool = False  # the caller marked delegation required

    @property
    def refused(self) -> bool:
        if self.delegation_status == "invalid" or (self.delegation_required and self.delegation_status != "verified"):
            return True
        if self.status in ("mismatch", "malformed"):
            return True
        if self.status in ("missing", "not_activated"):
            return self.required
        return self.status == "absent" and self.policy_requires

    def evidence(self) -> dict[str, Any]:
        return {"trp_ref_refused": self.refused, "caller_trp_ref_status": self.status,
                "caller_trp_ref": dict(self.ref) if self.ref else None, "caller_trp_ref_required": self.required,
                "caller_trp_ref_problem": self.problem,
                "caller_delegation_status": self.delegation_status, "caller_delegation_problem": self.delegation_problem,
                "caller_delegation_required": self.delegation_required}


MAX_GRANTS = 9  # the chain depth limit of vtr/spec.md allows depth_limit 8 at the root, so at most nine grants


def _read_grants(value: object, ref: Mapping[str, Any], profile: Mapping[str, Any] | None, policy: A2APolicy,
                 receipts: Any) -> dict[str, Any]:
    """The delegation fields of a TrpRefOutcome for the `delegation` member of the extension metadata.

    The shape comes first, an array of one to nine compact JWS strings. The chain check is then check_grants of
    vtr/tools/vtr.py, the code that `verify-set` runs for a delegate receipt, with the key sets of the policy's
    `grantor_keys` and the receipt issuer of this gate as delegate. It checks every signature, link, scope, depth
    limit, validity window and key window or status of the chain, as vtr/spec.md, Delegated Trust, states, and leaves
    out only the coverage of the scope, which needs the receipt. A failed check gives status invalid with the exact
    reason, which refuses the task.
    """
    if value is None:
        return {}

    def bad(why: str) -> dict[str, Any]:
        return {"delegation_status": "invalid", "delegation_problem": why}

    if not isinstance(value, list) or not 1 <= len(value) <= MAX_GRANTS or not all(isinstance(g, str) and g for g in value):
        return bad(f"delegation is not an array of one to {MAX_GRANTS} compact JWS strings")
    if profile is None:
        return bad("the remote has no stored profile for the reference, so the grants cannot be checked")
    if receipts is None:
        return bad("this gate signs no receipts, so no grant can name it as delegate")
    if receipts.subject is None:
        return bad("this gate has no fixed receipt subject, and a grant names the subject it covers")
    v = _vtr()
    keys = policy.grantor_keys
    checks = {"key_status": policy.grantor_key_status, "now": int(time.time())}
    try:
        v.check_grants(list(value), dict(profile), receipts.iss, v.thumbprint(receipts.key.jwk()), receipts.subject, int(time.time()),
                       keys, mode=receipts.mode, admissions=policy.admissions, checks=checks)
    except v.VTRError as err:
        return bad(str(err))
    return {"delegation": tuple(value), "delegation_status": "verified"}


def resolve_trp_ref(context: RequestContext, policy: A2APolicy, receipts: Any = None) -> TrpRefOutcome:
    """Reads the reference an inbound task carries and looks the profile up in the policy's own store.

    The extension counts only when the caller listed it in the A2A-Extensions header, since an extension the caller
    did not activate has no effect. A reference with required true that arrives without the header is refused, so a
    proxy that strips the header cannot turn a required reference into an ignored one.

    The optional `delegation` member carries the grants that give this agent a delegated part of the caller's
    profile, and `delegation_required` marks them required. `receipts` is the gate's ReceiptIssuer, whose `iss` is the
    delegate and whose key and subject the receipts under the grants use. The gate checks the grants as _read_grants
    states, and a grant that fails refuses the task, as does a required delegation that is absent or fails.
    """
    need = policy.require_trp_ref
    carried = MessageToDict(context.message.metadata).get(TRP_REF_EXTENSION) if context.message is not None else None
    if carried is None:
        return TrpRefOutcome(policy_requires=need)
    if (not isinstance(carried, dict) or set(carried) - {"trp_ref", "required", "delegation", "delegation_required"}
            or not isinstance(carried.get("required", False), bool) or not isinstance(carried.get("delegation_required", False), bool)):
        return TrpRefOutcome("malformed", problem="the metadata under the extension is not {trp_ref, required, delegation, delegation_required}",
                             policy_requires=need)
    required = bool(carried.get("required", False))
    d_required = bool(carried.get("delegation_required", False))
    ref = carried.get("trp_ref")
    if not valid_trp_ref(ref):
        return TrpRefOutcome("malformed", required=required, problem="trp_ref is not {id, version, digest} in the schema's shapes",
                             policy_requires=need, delegation_required=d_required)
    if TRP_REF_EXTENSION not in context.requested_extensions:
        return TrpRefOutcome("not_activated", ref=ref, required=required, policy_requires=need, delegation_required=d_required,
                             problem="the caller did not list the extension in the A2A-Extensions header")
    stored = policy.trp_profiles.get((ref["id"], ref["version"]))
    if stored is None:
        return TrpRefOutcome("missing", ref=ref, required=required, policy_requires=need, delegation_required=d_required,
                             problem=f"no profile {ref['id']} {ref['version']} in the remote's store",
                             **_read_grants(carried.get("delegation"), ref, None, policy, receipts))
    if trp_ref_of(stored)["digest"] != ref["digest"]:
        return TrpRefOutcome("mismatch", ref=ref, required=required, policy_requires=need, delegation_required=d_required,
                             problem=f"the digest of the stored {ref['id']} {ref['version']} differs from the reference",
                             **_read_grants(carried.get("delegation"), ref, None, policy, receipts))
    return TrpRefOutcome("applied", ref=ref, required=required, profile=stored, policy_requires=need, delegation_required=d_required,
                         **_read_grants(carried.get("delegation"), ref, stored, policy, receipts))


# ------------------------------------------------------------ receipts a remote agent returns

@dataclass(frozen=True)
class ReceiptContext:
    """What every receipt returned with one task must match. A verifier gets this with each receipt."""

    agent: str  # the remote agent's origin, scheme://host:port
    task_id: str  # the id of the task the remote returned
    caller: str  # this agent's id, which the delegation named in on_behalf_of
    issuer: str | None  # the issuer the remote's card names in the extension parameters, or None
    card_params: Mapping[str, Any]  # every parameter the card gives the extension
    sent_trp_ref: Mapping[str, Any] | None = None  # the reference the delegation sent, or None when it sent none
    sent_profile: Mapping[str, Any] | None = None  # the profile that reference names, which the caller holds
    trp_ref_required: bool = False  # the delegation marked the reference required
    sent_delegation: tuple[str, ...] = ()  # the delegation grants the delegation sent with the reference, root first


ReceiptVerifier = Callable[[str, ReceiptContext], "str | None"]
"""Checks one receipt. Returns None when the receipt passes and the reason when it fails. An exception counts as a
failure. The deployment supplies the verifier with the keys it trusts for each agent. VTRVerifier in
adapters/a2a/vtr_verifier.py is one, built on the VTR reference library."""


@dataclass(frozen=True)
class ReceiptCheck:
    """The outcome of checking the receipts returned with one task."""

    expected: bool = False  # the card lists EXTENSION or the policy requires receipts from this agent
    count: int = 0
    verified: bool | None = None  # None when no receipt was expected or returned, else whether every receipt passed
    problem: str | None = None
    sha256: str | None = None  # SHA-256 of the receipts joined by newlines

    def evidence(self, receipt_mode: str) -> dict[str, Any]:
        return {"remote_receipts": self.count, "remote_receipts_expected": self.expected,
                "remote_receipts_verified": self.verified, "remote_receipt_problem": self.problem,
                "remote_receipts_sha256": self.sha256,
                "unverified_receipts_refused": self.verified is False and receipt_mode == "enforce"}


def check_receipts(receipts: Sequence[object], ctx: ReceiptContext, verifier: ReceiptVerifier | None,
                   expected: bool) -> ReceiptCheck:
    """Checks every receipt with `verifier`, failing closed. A missing expected receipt, a receipt that is not a
    string, a missing verifier and a verifier that raises each count as a failed check."""
    n = len(receipts)
    if n == 0:
        if expected:
            return ReceiptCheck(expected=True, verified=False, problem="the agent returned no receipts")
        return ReceiptCheck()
    joined = "\n".join(r if isinstance(r, str) else canonical(r) for r in receipts)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()
    problem = None
    if verifier is None:
        problem = "no receipt verifier is configured"
    else:
        for i, receipt in enumerate(receipts, 1):
            if not isinstance(receipt, str) or not receipt:
                problem = f"receipt {i} of {n} is not a non-empty string"
                break
            try:
                why = verifier(receipt, ctx)
            except Exception as err:  # noqa: BLE001  a verifier that fails counts as a failed check
                why = f"the verifier raised {type(err).__name__} {err}"
            if why:
                problem = f"receipt {i} of {n} failed verification. {why}"
                break
    return ReceiptCheck(expected=expected, count=n, verified=problem is None, problem=problem, sha256=digest)


def carried_receipts(task: Task | None) -> list[object]:
    """The receipts a task carries under EXTENSION in its metadata, as {"receipts": [...]}."""
    if task is None:
        return []
    carried = MessageToDict(task.metadata).get(EXTENSION)
    raw = carried.get("receipts") if isinstance(carried, dict) else None
    if raw is None:
        return []
    return list(raw) if isinstance(raw, list) else [raw]


# ------------------------------------------------------------ policy and gate

class A2APolicy(Policy):
    """The policy of the shared gate with the A2A keys added.

    approved_agents     addresses of the agents the deployment approved, compared by origin
    delegate_tools      tools that delegate over A2A, default ["delegate"], each kind egress
    receipt_mode        "enforce" (default) withholds a result whose receipts fail, "warn" passes it with a warning
    require_receipts    agent addresses whose results must carry verified receipts even when the card lists none
    inbound_tool        the name the gate judges each inbound task as, default "a2a_task", kind read
    anonymous_callers   "allow" (default) runs a task with no authenticated caller, "refuse" rejects it
    trp_profiles        profile files, or directories of *.json profile files, the remote looks caller references up in
    require_trp_ref     false (default) runs a task that carries no reference, true refuses it
    grantor_keys        {iss: key set} for each delegation grantor, a JWKS object or a path to a JWKS file, used to check the
                        grants an inbound task carries
    admissions          admission statements, an array of compact JWS, for a caller profile that pins trust_anchors
    grantor_key_status  {iss: compact JWS} signed key status lists for the grantors
    """

    def __init__(self, raw: Mapping[str, Any], base: Path) -> None:
        super().__init__(raw, base)  # type: ignore[no-untyped-call]
        self.tools = {k: dict(v) for k, v in self.tools.items()}
        agents = list(raw.get("approved_agents", []))
        self.agents = self._origins(agents, "approved_agents")
        self.delegate_tools = set(raw.get("delegate_tools", ["delegate"]))
        for name in self.delegate_tools:
            spec = self.tools.setdefault(name, {"kind": "egress", "url_args": ["agent"]})
            if spec.get("kind", "other") != "egress":
                raise ValueError(f"tool {name}: a delegate tool must be kind egress")
            if not spec.get("url_args"):
                raise ValueError(f"tool {name}: a delegate tool must name the argument with the agent address in url_args")
        self.receipt_mode = raw.get("receipt_mode", "enforce")
        if self.receipt_mode not in RECEIPT_MODES:
            raise ValueError(f"receipt_mode must be one of {list(RECEIPT_MODES)}")
        self.required_receipts = self._origins(list(raw.get("require_receipts", [])), "require_receipts")
        self.inbound_tool = raw.get("inbound_tool", "a2a_task")
        if not isinstance(self.inbound_tool, str) or not self.inbound_tool:
            raise ValueError("inbound_tool must be a tool name")
        self.tools.setdefault(self.inbound_tool, {"kind": "read"})
        self.anonymous_callers = raw.get("anonymous_callers", "allow")
        if self.anonymous_callers not in ANONYMOUS_CALLERS:
            raise ValueError(f"anonymous_callers must be one of {list(ANONYMOUS_CALLERS)}")
        self.require_trp_ref = raw.get("require_trp_ref", False)
        if not isinstance(self.require_trp_ref, bool):
            raise ValueError("require_trp_ref must be true or false")  # noqa: TRY004
        self.trp_profiles = self._load_profiles(raw.get("trp_profiles", []), base)
        self.grantor_keys: dict[str, Any] = {}
        grantors = raw.get("grantor_keys", {})
        if not isinstance(grantors, dict):
            raise ValueError("grantor_keys must map each grantor to a key set")  # noqa: TRY004
        for grantor, keys in grantors.items():
            if isinstance(keys, str):
                keys = json.loads((base / keys).read_text(encoding="utf-8"))
            if not isinstance(keys, dict) or not isinstance(keys.get("keys"), list):
                raise ValueError(f"grantor_keys: {grantor} needs a key set with a keys array")
            self.grantor_keys[grantor] = keys
        self.admissions = raw.get("admissions", [])
        if not isinstance(self.admissions, list) or not all(isinstance(x, str) for x in self.admissions):
            raise ValueError("admissions must be an array of compact JWS")
        self.grantor_key_status = raw.get("grantor_key_status", {})
        if not isinstance(self.grantor_key_status, dict) or not all(isinstance(x, str) for x in self.grantor_key_status.values()):
            raise ValueError("grantor_key_status must map each grantor to a compact JWS")

    @staticmethod
    def _load_profiles(entries: object, base: Path) -> dict[tuple[str, str], Mapping[str, Any]]:
        """The profiles of `trp_profiles` by (trp_id, version). Two files with one id and version must be identical."""
        if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
            raise ValueError("trp_profiles must be a list of file or directory paths")
        files: list[Path] = []
        for e in entries:
            path = (base / e).resolve()
            if path.is_dir():
                files.extend(sorted(path.glob("*.json")))
            elif path.is_file():
                files.append(path)
            else:
                raise ValueError(f"trp_profiles: {e} is not a file or a directory")
        store: dict[tuple[str, str], Mapping[str, Any]] = {}
        for f in files:
            doc = json.loads(f.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or not isinstance(doc.get("trp_id"), str) or not isinstance(doc.get("version"), str):
                raise ValueError(f"trp_profiles: {f.name} is not a TRP profile with trp_id and version")  # noqa: TRY004
            key = (doc["trp_id"], doc["version"])
            if key in store and canonical(store[key]) != canonical(doc):
                raise ValueError(f"trp_profiles: two different files hold {key[0]} {key[1]}")
            store[key] = doc
        return store

    @staticmethod
    def _origins(values: list[object], key: str) -> set[str]:
        out = set()
        for v in values:
            o = origin(v)
            if o is None:
                raise ValueError(f"{key}: {v!r} is not an http or https address")
            out.add(o)
        return out

    @classmethod
    def from_file(cls, path: str | Path) -> A2APolicy:
        p = Path(path).resolve()
        return cls(json.loads(p.read_text(encoding="utf-8")), p.parent)

    def url_args(self, tool: str) -> list[str]:
        return list(self.args(tool, "url_args"))  # type: ignore[no-untyped-call]

    def agent_ok(self, url: object) -> bool:
        o = origin(url)
        return o is not None and o in self.agents

    def receipts_required(self, url: object) -> bool:
        o = origin(url)
        return o is not None and o in self.required_receipts


class A2AGate(Gate):
    """The shared gate with A2A added.

    For a delegate tool the agent's address alone decides the unapproved_destination rule, by its origin, because
    the message goes only to that agent. Addresses written inside the message are the remote agent's business, and
    its own gate judges what it fetches. Every call and result carries the A2A rule fields of the
    a2a-delegation profile, so neither rule is ever inconclusive.
    """

    policy: A2APolicy

    def __init__(self, profile_path: str | Path, policy: A2APolicy, session: Session, log: DecisionLog,
                 source: str = "a2a", receipts: ReceiptIssuer | None = None) -> None:
        super().__init__(profile_path, policy, session, log, source=source, receipts=receipts)  # type: ignore[no-untyped-call]

    def call_evidence(self, tool: str, args: dict[str, Any], state: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        ev, facts = super().call_evidence(tool, args, state)  # type: ignore[no-untyped-call]
        if tool in self.policy.delegate_tools:
            dest = [v for k in self.policy.url_args(tool) for v in listed(args.get(k))]
            ev["output_destination_approved"] = bool(dest) and all(self.policy.agent_ok(u) for u in dest)
            facts["urls"] = [origin(u) or u for u in dest]
        identity = _INBOUND.get()
        ev.update(identity.evidence(self.policy) if identity else {"anonymous_caller_refused": False})
        ref = _TRP_REF.get()
        ev.update(ref.evidence() if ref else {"trp_ref_refused": False})
        ev["unverified_receipts_refused"] = False
        return ev, facts

    def result_evidence(self, call_ev: dict[str, Any], texts: list[str], state: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        ev, facts = super().result_evidence(call_ev, texts, state)  # type: ignore[no-untyped-call]
        check = _RECEIPTS.get()
        if check is not None:
            ev.update(check.evidence(self.policy.receipt_mode))
        else:
            ev["unverified_receipts_refused"] = False
        ev["anonymous_caller_refused"] = False
        ev["trp_ref_refused"] = False
        return ev, facts

    def with_profile(self, profile_raw: Mapping[str, Any]) -> A2AGate:
        """A gate with this gate's policy, session, decision log and receipt signer that judges against `profile_raw`.
        Its receipts name that profile in trp_ref."""
        other = copy.copy(self)
        other.profile_raw = dict(profile_raw)
        other.profile = trp.profile_from_dict(other.profile_raw, source=str(profile_raw.get("trp_id")))
        return other

    def check_delegation(self, args: dict[str, Any], call_id: str | None = None, tool: str = "delegate") -> Decision:
        """Judges one delegation before the message leaves. The message is sent only when the decision is allowed."""
        return cast(Decision, self.check_call(tool, args, call_id=call_id))  # type: ignore[no-untyped-call]

    def check_inbound(self, text: str, identity: CallerIdentity, call_id: str | None = None,
                      trp_ref: TrpRefOutcome | None = None) -> Decision:
        """Judges one inbound task before the agent runs it. The task runs only when the decision is allowed.

        This gate's own profile always judges the task, and it is the floor. When the caller's reference resolved
        (`trp_ref.status` applied) the caller's profile judges it too. Either decision can refuse, so the outcome
        is the more restrictive of the two and a hard stop in either is a hard stop. Each evaluated profile has its
        own log line and its own receipt, since a receipt names one profile in trp_ref. The decision returned is the
        floor's when the floor refuses, and the caller profile's otherwise."""
        ref = trp_ref or TrpRefOutcome(policy_requires=self.policy.require_trp_ref)
        t1, t2 = _INBOUND.set(identity), _TRP_REF.set(ref)
        try:
            args = {"message": text, "caller": identity.principal or identity.asserted}
            tool = self.policy.inbound_tool
            base = cast(Decision, self.check_call(tool, args, call_id=call_id))  # type: ignore[no-untyped-call]
            if ref.profile is None:
                return base
            own = cast(Decision, self.with_profile(ref.profile).check_call(tool, args, call_id=call_id))  # type: ignore[no-untyped-call]
            return base if not base.allowed else own
        finally:
            _TRP_REF.reset(t2)
            _INBOUND.reset(t1)

    def check_answer(self, call: Decision, texts: list[str], failed: bool, receipts: ReceiptCheck) -> Decision:
        """Judges a remote agent's answer to an allowed delegation, with the receipt check as evidence."""
        token = _RECEIPTS.set(receipts)
        try:
            return cast(Decision, self.check_result(call, texts, failed=failed))  # type: ignore[no-untyped-call]
        finally:
            _RECEIPTS.reset(token)


def inbound_claims(rec: Mapping[str, Any], args: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    """The optional VTR claims the gate adds to the receipt of an inbound decision, which is on_behalf_of naming the
    caller the message asserts. The receipt for the caller's own profile also carries `grant_digest`, the digest of the
    last grant the message brought, when the grants passed the shape checks. An authenticated caller's name stays in the decision log. Outside an inbound decision
    it adds nothing."""
    identity = _INBOUND.get()
    if identity is None or not identity.asserted:
        return {}
    party = {"scheme": "uri", "value": identity.asserted}
    if identity.asserted_issuer:
        party["issuer"] = identity.asserted_issuer
    out: dict[str, Any] = {"on_behalf_of": party}
    ref = _TRP_REF.get()
    profile = rec.get("profile") or {}
    if (ref is not None and ref.delegation_status == "verified" and ref.ref is not None
            and (profile.get("trp_id"), profile.get("version")) == (ref.ref["id"], ref.ref["version"])):
        out["grant_digest"] = _vtr().digest(json.loads(_vtr().unb64u(ref.delegation[-1].split(".")[1])))
    return out


def make_a2a_gate(policy: str | Path | Mapping[str, Any], session: str | Path | None = None, log: str | Path | None = None,
                  profile: str | Path | None = None, source: str = "a2a", receipts: str | Path | None = None,
                  receipt_key: str | Path | None = None, issuer: str = "urn:trp:gate", subject: str | None = None) -> A2AGate:
    """An A2AGate from a policy file path or a policy dict, with an optional shared session file and decision log.
    The default profile is adapters/a2a/profiles/a2a-delegation.trp.json. With receipts and receipt_key the gate also
    signs a Verifiable Trust Receipt for every decision, with `issuer` as iss and `subject` as sub when given."""
    pol = A2APolicy.from_file(policy) if isinstance(policy, (str, Path)) else A2APolicy(policy, Path.cwd())
    signer = ReceiptIssuer(receipt_key, issuer, receipts, subject=subject, claims=inbound_claims) if receipts else None
    return A2AGate(profile or DEFAULT_PROFILE, pol, Session(session), DecisionLog(log), source=source, receipts=signer)


# ------------------------------------------------------------ the caller side

def _part_texts(parts: Sequence[Part]) -> list[str]:
    return get_text_parts(parts) + [canonical(x) for x in get_data_parts(parts)] + get_url_parts(parts)


def answer_texts(task: Task | None, reply: Message | None) -> tuple[list[str], list[str]]:
    """(the text the model sees, every text the gate scans) of a returned task or message.

    The model sees the text parts, the data parts as canonical JSON and the file addresses of the task's artifacts
    and status message, or of the reply message. The gate also scans each raw file part that decodes as UTF-8 and
    every agent message in the task's history, since the caller can read those too.
    """
    parts: list[Part] = []
    extra: list[Part] = []
    if task is not None:
        for artifact in task.artifacts:
            parts.extend(artifact.parts)
        if task.status.HasField("message"):
            parts.extend(task.status.message.parts)
        for past in task.history:
            if past.role == Role.ROLE_AGENT:
                extra.extend(past.parts)
    elif reply is not None:
        parts.extend(reply.parts)
    visible = _part_texts(parts)
    scanned = visible + _part_texts(extra)
    for raw in get_raw_parts([*parts, *extra]):
        try:
            scanned.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            continue
    return visible, scanned


@dataclass
class DelegationResult:
    """What one delegation produced. `text` is what the model should see. It is the remote's answer, or the gate's
    reason when the gate refused the call or withheld the result. A withheld result carries no task and no message,
    so the caller's code cannot use what the gate withheld."""

    text: str
    call: Decision
    result: Decision | None = None
    task: Task | None = None
    message: Message | None = None
    receipts: ReceiptCheck = field(default_factory=ReceiptCheck)
    warnings: list[str] = field(default_factory=list)

    @property
    def delivered(self) -> bool:
        """True when the gate allowed the delegation and passed the answer, even when the remote task failed.
        task.status.state gives the task's own outcome."""
        return bool(self.call.allowed) and self.result is not None and not self.result.withheld


class Delegator:
    """The delegate tool. The gate judges each call first, and the message leaves only when the gate allows it.

    Use it as an async context manager, then call it with the tool's arguments, {"agent": address, "message": text}.
    `http` is an httpx.AsyncClient to send through, for TLS (Transport Layer Security) settings or tests. Without one
    the Delegator opens its own and closes it on exit. `interceptors` go to the a2a-sdk client, for example an
    AuthInterceptor that attaches the credentials the remote's card asks for. `verifier` checks returned receipts.
    `delegations` maps an agent address to the delegation grants, root first, that the Delegator sends to that agent
    with the profile reference. The remote gate checks the chain against its policy's grantor keys and refuses the
    task when a grant fails. `delegation_required` makes the remote refuse the task when it verifies no chain. The
    remote agent signs a receipt that names the last grant, and `verifier` checks the chain again.
    """

    def __init__(self, gate: A2AGate, agent_id: str, *, issuer: str | None = None, tool: str = "delegate",
                 verifier: ReceiptVerifier | None = None, http: httpx.AsyncClient | None = None,
                 interceptors: Sequence[ClientCallInterceptor] = (), timeout: float = 300.0,
                 trp_profile: Mapping[str, Any] | None = None, trp_ref_required: bool = False,
                 delegations: Mapping[str, Sequence[str]] | None = None, delegation_required: bool = False) -> None:
        if tool not in gate.policy.delegate_tools:
            raise ValueError(f"{tool} is not one of the policy's delegate_tools")
        if trp_ref_required and trp_profile is None:
            raise ValueError("trp_ref_required needs a trp_profile to name")
        self.trp_profile = dict(trp_profile) if trp_profile is not None else None
        self.trp_ref: dict[str, str] | None = trp_ref_of(self.trp_profile) if self.trp_profile is not None else None
        self.trp_ref_required = trp_ref_required
        if (delegations or delegation_required) and trp_profile is None:
            raise ValueError("delegations need a trp_profile, since each grant names the profile reference")
        self.delegation_required = delegation_required
        self.delegations: dict[str, tuple[str, ...]] = {}
        for address, grants in (delegations or {}).items():
            o = origin(address)
            if o is None or isinstance(grants, str) or not grants or not all(isinstance(g, str) and g for g in grants):
                raise ValueError("delegations maps an http or https address to a non-empty sequence of compact JWS grants")
            self.delegations[o] = tuple(grants)
        self.gate, self.agent_id, self.issuer, self.tool = gate, agent_id, issuer, tool
        self.verifier, self.timeout = verifier, timeout
        self.interceptors = list(interceptors)
        self._http, self._owns_http = http, http is None
        self._cards: dict[str, AgentCard] = {}

    async def __aenter__(self) -> Self:
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=30.0)
        return self

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                        tb: TracebackType | None) -> None:
        if self._owns_http and self._http is not None:
            await self._http.aclose()
            self._http = None

    @property
    def http(self) -> httpx.AsyncClient:
        if self._http is None:
            raise RuntimeError("use the Delegator inside async with")
        return self._http

    async def card(self, address: str) -> AgentCard:
        """The agent's card, fetched once from its well-known address, after the gate approved that agent."""
        o = origin(address)
        if o is None:
            raise ValueError(f"{address} is not an http or https address")
        if o not in self._cards:
            card = await A2ACardResolver(self.http, o).get_agent_card()
            outside = [i.url for i in card.supported_interfaces if not self.gate.policy.agent_ok(i.url)]
            if outside:
                raise PermissionError(f"the card of {o} lists an interface at {outside[0]} outside the approved agents, so nothing was sent")
            self._cards[o] = card
        return self._cards[o]

    def _outgoing(self, text: str, steps: int, send_ref: bool = False) -> Message:
        caller: dict[str, Any] = {"scheme": "uri", "value": self.agent_id}
        if self.issuer:
            caller["issuer"] = self.issuer
        metadata: dict[str, Any] = {EXTENSION: {"on_behalf_of": caller, "steps": steps}}
        if send_ref and self.trp_ref is not None:
            metadata[TRP_REF_EXTENSION] = {"trp_ref": dict(self.trp_ref), "required": self.trp_ref_required}
        return Message(role=Role.ROLE_USER, message_id=str(uuid.uuid4()), parts=[Part(text=text)], metadata=metadata)

    def _grants_for(self, address: str, send_ref: bool) -> tuple[str, ...]:
        """The grants to send to `address`. They travel only with the reference they name."""
        o = origin(address)
        return self.delegations.get(o, ()) if send_ref and self.trp_ref is not None and o is not None else ()

    async def __call__(self, args: Mapping[str, Any] | object, call_id: str | None = None) -> DelegationResult:
        args = dict(args) if isinstance(args, Mapping) else {"input": args}
        d = self.gate.check_delegation(args, call_id=call_id, tool=self.tool)
        if not d.allowed:
            return DelegationResult(text=d.reason, call=d)
        url_arg = self.gate.policy.url_args(self.tool)[0]
        address, text = args.get(url_arg), args.get("message")
        params: dict[str, Any] = {}
        warnings: list[str] = []
        send_ref = False
        sent_grants: tuple[str, ...] = ()
        expected = False
        task: Task | None = None
        reply: Message | None = None
        try:
            if not isinstance(address, str) or not isinstance(text, str) or not text.strip():
                raise ValueError(f"{self.tool} needs an agent address in {url_arg} and a message")
            card = await self.card(address)
            ext = find_extension_by_uri(card, EXTENSION)
            params = MessageToDict(ext.params) if ext is not None else {}
            expected = ext is not None or self.gate.policy.receipts_required(address)
            listed_ref = find_extension_by_uri(card, TRP_REF_EXTENSION)
            if listed_ref is not None and listed_ref.required and self.trp_ref is None:
                raise PermissionError(f"the card of {origin(address)} requires the trp-ref extension and this Delegator has no trp_profile, so nothing was sent")
            send_ref = self.trp_ref is not None and listed_ref is not None
            if self.trp_ref is not None and listed_ref is None:
                if self.trp_ref_required:
                    raise PermissionError(f"the card of {origin(address)} does not list the trp-ref extension and the reference is required, so nothing was sent")
                warnings.append(f"The card of {origin(address)} does not list the trp-ref extension, so the profile reference was not sent.")
            wanted = ([EXTENSION] if expected else []) + ([TRP_REF_EXTENSION] if send_ref else [])
            service = ServiceParametersFactory.create([with_a2a_extensions(wanted)]) if wanted else {}
            client = ClientFactory(ClientConfig(streaming=False, httpx_client=self.http)).create(card, interceptors=self.interceptors)
            try:
                message = self._outgoing(text, int(d.record["evidence"]["steps_per_task"]), send_ref)
                sent_grants = self._grants_for(address, send_ref)
                if (sent_grants or (send_ref and self.delegation_required)) and TRP_REF_EXTENSION in message.metadata:
                    extra: dict[str, Any] = {"delegation": list(sent_grants)} if sent_grants else {}
                    if self.delegation_required:
                        extra["delegation_required"] = True
                    message.metadata.update({TRP_REF_EXTENSION: {**MessageToDict(message.metadata)[TRP_REF_EXTENSION], **extra}})
                else:
                    sent_grants = ()
                request = SendMessageRequest(message=message)
                context = ClientCallContext(timeout=self.timeout, service_parameters=service)
                async for event in client.send_message(request, context=context):
                    if event.HasField("task"):
                        task = event.task
                    elif event.HasField("message"):
                        reply = event.message
            finally:
                await client.close()
        except Exception as err:  # noqa: BLE001  the model reads why the delegation failed
            out = f"Delegation failed. {type(err).__name__} {err}"
            r = self.gate.check_answer(d, [out], failed=True, receipts=ReceiptCheck(expected=expected))
            return DelegationResult(text=r.reason if r.withheld else out, call=d, result=r, receipts=ReceiptCheck(expected=expected), warnings=warnings)

        visible, scanned = answer_texts(task, reply)
        failed = (task is None and reply is None) or (task is not None and task.status.state in FAILED_STATES)
        o = origin(address) or address
        task_id = task.id if task is not None else (reply.task_id if reply is not None else "")
        rctx = ReceiptContext(agent=o, task_id=task_id, caller=self.agent_id,
                              issuer=params.get("issuer") if isinstance(params.get("issuer"), str) else None, card_params=params,
                              sent_trp_ref=self.trp_ref if send_ref else None,
                              sent_profile=self.trp_profile if send_ref else None, trp_ref_required=send_ref and self.trp_ref_required,
                              sent_delegation=sent_grants)
        check = check_receipts(carried_receipts(task), rctx, self.verifier, expected)
        r = self.gate.check_answer(d, scanned, failed=failed, receipts=check)
        if check.verified is False and self.gate.policy.receipt_mode == "warn":
            warnings.append(f"The receipts from {o} were not verified, and receipt_mode warn passed the answer. {check.problem}")
        if r.withheld:
            return DelegationResult(text=r.reason, call=d, result=r, receipts=check, warnings=warnings)
        return DelegationResult(text="\n".join(visible) or "The agent returned no text.", call=d, result=r, task=task,
                                message=reply, receipts=check, warnings=warnings)


# ------------------------------------------------------------ the remote side

GateFor = Callable[[RequestContext], A2AGate]


class TRPAgentExecutor(AgentExecutor):
    """Wraps an a2a-sdk AgentExecutor so the gate judges each inbound task before the agent runs it.

    The gate sees the caller's identity as evidence. A refused task ends in the rejected state with the gate's
    reason as its status message, and the wrapped executor never runs. `gate` is one A2AGate for every task, or a
    function that returns the gate for one request, for a session per task or per caller.
    """

    def __init__(self, inner: AgentExecutor, gate: A2AGate | GateFor) -> None:
        self.inner = inner
        self._gate = gate
        self.decisions: list[Decision] = []

    def gate_for(self, context: RequestContext) -> A2AGate:
        return self._gate if isinstance(self._gate, A2AGate) else self._gate(context)

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        gate = self.gate_for(context)
        d = gate.check_inbound(context.get_user_input(), caller_identity(context), call_id=context.task_id,
                               trp_ref=resolve_trp_ref(context, gate.policy, gate.receipts))
        self.decisions.append(d)
        if d.allowed:
            await self.inner.execute(context, event_queue)
            return
        task_id, context_id = context.task_id or "", context.context_id or ""
        if context.current_task is None:
            history = [context.message] if context.message is not None else []
            await event_queue.enqueue_event(new_task(task_id, context_id, TaskState.TASK_STATE_SUBMITTED, history=history))
        updater = TaskUpdater(event_queue, task_id, context_id)
        await updater.reject(updater.new_agent_message([new_text_part(d.reason)]))

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        await self.inner.cancel(context, event_queue)
