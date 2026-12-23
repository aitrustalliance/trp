"""A receipt verifier for the A2A adapter, built on the VTR reference library in vtr/tools/vtr.py.

A remote agent whose TRP gate signs a Verifiable Trust Receipt (VTR, vtr/spec.md) for each decision can return
those receipts with the task. VTRVerifier checks each one for the Delegator, with the keys and the profile the
deployment trusts for that agent and never with keys the agent hands over.

    verifier = VTRVerifier.from_file("adapters/a2a/receipt-trust.example.json")
    async with Delegator(gate, agent_id="urn:example:orchestrator", verifier=verifier) as delegate:
        ...

For each receipt vtr.verify runs the checks of the Verification section of vtr/spec.md. It parses the compact JWS
(JSON Web Signature), selects the key by kid from the trusted key set, confirms the kid is the RFC 7638 thumbprint
of that key, verifies the signature, checks the claims and confirms trp_ref against the trusted profile. It
refuses an Ed25519 receipt unless the deployment allows Ed25519 for that agent. The verifier then binds the receipt to
the exchange. Its iss must be the issuer the deployment names for the agent, or the one the card names when the
deployment names none. Its sub must be the subject prefix followed by the returned task's id, so a receipt from
another task cannot be replayed. Its mode must be one the deployment accepts, by default only enforced. Its
on_behalf_of must name this caller.

When the delegation sent a trp_ref (the trp-ref extension in trp_a2a.py), the receipt must name that profile in its own
trp_ref and is checked against the profile the caller sent. A receipt that names the agent's
own trusted profile also passes, since the remote's gate always judges against its own profile as a floor and signs
one receipt for each profile it evaluates. The verifier checks each receipt alone, so it does not notice a set that
lacks the receipt for the caller's profile. A relying party that needs that assurance verifies the returned receipts
as a receipt set with vtr.verify_set (TRP Section 16.2), with the delegate named in the profile's required_parties.

When the delegation sent grants with the reference (the `delegation` member, TRP Section 16.3.2), the receipt for the
sent profile must carry a `grant_digest` claim that names the last grant sent. The verifier then runs the whole chain
check of vtr.verify, which needs the key set of each grantor. The deployment supplies those in `grantor_keys`, as
{iss: JWKS}. Without the keys the chain fails closed. A receipt that names a grant the caller did not send fails. A grant names the subject it covers, and the caller cannot
know a task id before it sends the task, so a delegation that sends grants accepts the grant's subject in place of the
task-bound subject.
"""
from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

if (__package__ or "").split(".")[0] == "trust_requirements_profile":  # installed
    from ..vtr import vtr
    from .trp_a2a import ReceiptContext, origin
else:  # run from the source tree
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "vtr" / "tools"))
    from trp_a2a import ReceiptContext, origin

    import vtr

__all__ = ["SUBJECT_PREFIX", "TrustFileError", "TrustedAgent", "VTRVerifier"]

SUBJECT_PREFIX = "urn:trp:a2a:task:"
"""The subject a remote agent's receipts carry, followed by the A2A task id. The TRP Studio agents use it."""


class TrustFileError(ValueError):
    """A trust file that does not have the shape VTRVerifier.from_file reads."""


@dataclass(frozen=True)
class TrustedAgent:
    """What the deployment trusts for one remote agent."""

    jwks: Mapping[str, Any]  # the JSON Web Key Set whose keys may sign this agent's receipts
    profile: Mapping[str, Any]  # the TRP profile this agent's receipts must name in trp_ref
    issuer: str | None = None  # the iss its receipts must carry, or None for the issuer its card names
    allow_eddsa: bool = False  # vtr/spec.md requires refusing Ed25519 receipts unless the operator allows them
    modes: frozenset[str] = field(default_factory=lambda: frozenset({"enforced"}))
    grantor_keys: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)  # {iss: JWKS} of each delegation grantor


class VTRVerifier:
    """A ReceiptVerifier for the Delegator. Returns None when a receipt passes and the reason when it fails.

    `agents` maps each agent address to what the deployment trusts for it. Addresses are compared by origin, as
    approved_agents is. With `require_caller` false a receipt may leave out on_behalf_of.
    """

    def __init__(self, agents: Mapping[str, TrustedAgent], subject_prefix: str = SUBJECT_PREFIX,
                 require_caller: bool = True) -> None:
        self.agents: dict[str, TrustedAgent] = {}
        for address, trusted in agents.items():
            o = origin(address)
            if o is None:
                raise ValueError(f"{address!r} is not an http or https address")
            self.agents[o] = trusted
        self.subject_prefix, self.require_caller = subject_prefix, require_caller

    @classmethod
    def from_file(cls, path: str | Path) -> VTRVerifier:
        """A verifier from a JSON trust file. Paths in it are relative to the file.

        {"subject_prefix": "urn:trp:a2a:task:", "require_caller": true,
         "agents": {"https://planner.example.com": {"jwks": "planner.jwks.json", "profile": "a2a-delegation.trp.json",
                                                    "issuer": "urn:example:planner", "allow_eddsa": false,
                                                    "modes": ["enforced"],
                                                    "grantor_keys": {"urn:example:owner": "owner.jwks.json"}}}}

        `jwks` and `profile` are each a file path or the JSON object itself.
        """
        p = Path(path).resolve()
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("agents"), dict):
            raise TrustFileError(f"{p}: a trust file needs an agents object")

        def load(value: object, what: str, address: str) -> dict[str, Any]:
            if isinstance(value, str):
                value = json.loads((p.parent / value).read_text(encoding="utf-8"))
            if not isinstance(value, dict):
                raise TrustFileError(f"{p}: {address} needs {what} as a file path or a JSON object")
            return value

        agents = {}
        for address, spec in raw["agents"].items():
            if not isinstance(spec, dict):
                raise TrustFileError(f"{p}: {address} must be a JSON object")
            modes = spec.get("modes", ["enforced"])
            if not isinstance(modes, list) or not all(isinstance(m, str) for m in modes):
                raise TrustFileError(f"{p}: {address} modes must be a list of mode names")
            grantors = {}
            for grantor, keys in (spec.get("grantor_keys") or {}).items():
                grantors[grantor] = load(keys, f"grantor_keys for {grantor}", address)
            issuer = spec.get("issuer")
            if issuer is not None and (not isinstance(issuer, str) or not issuer):
                raise TrustFileError(f"{p}: {address} issuer must be a non-empty string")
            agents[address] = TrustedAgent(jwks=load(spec.get("jwks"), "jwks", address), profile=load(spec.get("profile"), "profile", address),
                                           issuer=issuer, allow_eddsa=bool(spec.get("allow_eddsa", False)), modes=frozenset(modes),
                                           grantor_keys=grantors)
        return cls(agents, subject_prefix=str(raw.get("subject_prefix", SUBJECT_PREFIX)),
                   require_caller=bool(raw.get("require_caller", True)))

    def __call__(self, receipt: str, ctx: ReceiptContext) -> str | None:
        trusted = self.agents.get(ctx.agent)
        if trusted is None:
            return f"no receipt keys are trusted for {ctx.agent}"
        profiles = [trusted.profile] if ctx.sent_profile is None else [ctx.sent_profile, trusted.profile]
        grants = list(ctx.sent_delegation)
        reasons = []
        for profile in profiles:
            ok, why = vtr.verify(receipt, dict(trusted.jwks), profile=dict(profile), allow_eddsa=trusted.allow_eddsa,
                                 grants=grants, issuer_keys=dict(trusted.grantor_keys))
            if ok:
                break
            reasons.append((profile, str(why)))
        else:
            # report the reason from the profile the receipt names, so a failed chain shows its own cause
            try:
                named_ref = json.loads(vtr.unb64u(receipt.split(".")[1])).get("trp_ref")
            except Exception:  # noqa: BLE001  an unreadable receipt has no reference to match
                named_ref = None
            for profile, why in reasons:
                if named_ref is not None and named_ref == vtr.trp_ref(dict(profile)):
                    return why
            return reasons[-1][1]
        claims = json.loads(vtr.unb64u(receipt.split(".")[1]))
        named = claims.get("grant_digest")
        if named is not None and (not grants or named != vtr.statement_digest(grants[-1])):
            return "the receipt names a delegation grant the caller did not send"
        if grants and ctx.sent_trp_ref is not None and claims["trp_ref"] == ctx.sent_trp_ref and named is None:
            return "the caller sent delegation grants and the receipt for the sent profile names none"
        issuer = trusted.issuer or ctx.issuer
        if issuer is None:
            return "neither the deployment nor the agent's card names the issuer"
        if claims["iss"] != issuer:
            return f"the receipt names the issuer {claims['iss']}, and {issuer} was expected"
        granted_sub = json.loads(vtr.unb64u(grants[-1].split(".")[1])).get("sub") if grants else None
        if named is not None and claims["sub"] != granted_sub:
            return f"the receipt is about {claims['sub']}, and the last grant the caller sent names {granted_sub}"
        if claims["sub"] not in (self.subject_prefix + ctx.task_id, granted_sub):
            return f"the receipt is about {claims['sub']}, which is not the returned task"
        if claims["mode"] not in trusted.modes:
            return f"the receipt has mode {claims['mode']}, which the deployment does not accept"
        if self.require_caller:
            party = claims.get("on_behalf_of")
            served = party.get("value") if isinstance(party, dict) else None
            if served != ctx.caller:
                return f"the receipt serves {served}, and this caller is {ctx.caller}"
        return None
