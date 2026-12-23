#!/usr/bin/env python3
# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
"""Wraps any callable action with a TRP (Trust Requirements Profile) check and issues a receipt.

The wrapper evaluates the evidence before the action runs, halts on a triggered halt rule, runs the action
when the standing meets the profile and signs a Verifiable Trust Receipt (VTR) for the decision. Each receipt
chains to the one before it with `prev`.

    python docs/patterns/universal/minimal_integration.py examples/manufacturing-safety/trp.json evidence.json

It needs the `cryptography` package, which vtr/tools/vtr.py already requires.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "vtr" / "tools"))
import vtr  # noqa: E402  the VTR reference library, which also loads tools/evaluate.py


class Halted(Exception):
    """Raised when a hard rule with the action halt triggered. The receipt records the decision."""

    def __init__(self, rules, receipt):
        super().__init__("halted by " + ", ".join(rules))
        self.rules = rules
        self.receipt = receipt


class Governed:
    """One governed subject. `key` is a vtr.Key, `iss` names the issuer and `sub` the subject as a URI."""

    def __init__(self, profile, key, iss, sub, mode="enforced"):
        self.profile, self.key, self.iss, self.sub, self.mode = profile, key, iss, sub, mode
        self.prev = None  # digest of the claims of the last receipt for this subject
        self.receipts = []

    def _issue(self, evidence, name, args, outcome, clauses):
        opt = {"tool": {"name": name, "target": self.sub}, "outcome": outcome, "trp_clauses": clauses,
               "input_digest": vtr.digest({"tool": name, "arguments": args})}
        if self.prev:
            opt["prev"] = self.prev
        claims = vtr.claims_for(self.profile, evidence, iss=self.iss, sub=self.sub, mode=self.mode, **opt)
        self.prev = vtr.digest(claims)
        jws = vtr.sign(claims, self.key)
        self.receipts.append(jws)
        return jws

    def run(self, action, evidence, *args, **kwargs):
        """Evaluates `evidence`, then calls `action(*args, **kwargs)` only when the profile allows it."""
        name = getattr(action, "__name__", "action")
        result = vtr.trp.evaluate(vtr.trp.profile_from_dict(self.profile), evidence)
        halts = [r["rule"] for r in result["hard_rules_triggered"] if r["action"] == "halt"]
        clauses = [f"rule:{r['rule']}" for r in result["hard_rules_triggered"]]
        args_in = {"args": list(args), "kwargs": kwargs}
        if halts:
            raise Halted(halts, self._issue(evidence, name, args_in, "stop", clauses))
        standing = vtr.determination(self.profile, evidence)["standing"]
        if standing["result"] != "meets":
            return self._issue(evidence, name, args_in, "stop", clauses), None
        output = action(*args, **kwargs)
        return self._issue(evidence, name, args_in, "allow", clauses), output


def main(argv):
    profile, evidence = (vtr.trp.load_json(p) for p in argv[1:3])
    key = vtr.Key.generate("ES256")
    gov = Governed(profile, key, iss="urn:example:issuer", sub="urn:example:cell:01")
    try:
        jws, out = gov.run(lambda: "action ran", evidence)
        print("allowed" if out else "stopped", out or "")
    except Halted as halt:
        jws = halt.receipt
        print("halted by", ", ".join(halt.rules))
    ok, reason = vtr.verify(jws, key.jwks(), profile=profile, evidence=evidence)
    print("receipt", reason if ok else "invalid: " + reason)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
