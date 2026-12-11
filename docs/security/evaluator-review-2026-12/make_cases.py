"""Writes the test inputs for the security review under cases/."""
import json, copy, os
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases")
os.makedirs(D, exist_ok=True)
def w(name, obj=None, text=None, raw=None):
    p = os.path.join(D, name)
    if raw is not None:
        open(p, "wb").write(raw)
    elif text is not None:
        open(p, "w", encoding="utf-8").write(text)
    else:
        json.dump(obj, open(p, "w", encoding="utf-8"), indent=1, ensure_ascii=False)

BASE = {
  "trp_id": "secreview-base", "spec_version": "0.6", "version": "1.0.0",
  "authority": "example.org", "scope": {"intended_use": "security review"},
  "scored_signals": [
    {"signal": "accuracy", "weight": 1, "direction": "lower_is_unsafe",
     "warning_threshold": 0.9, "critical_threshold": 0.7, "on_missing": "critical"}],
  "hard_rules": [
    {"rule": "pii", "field": "pii_detected", "condition": "is_true", "action": "halt"}],
  "standing_bands": [{"band": "good", "severity": 0}, {"band": "review", "severity": 5},
                     {"band": "failing", "severity": 10}],
  "required_standing": {"minimum_acceptable_band": "good", "response_bands": [
      {"band": "good", "response": "full"}, {"band": "review", "response": "restricted"},
      {"band": "failing", "response": "revoked"}]}}
def P(**changes):
    p = copy.deepcopy(BASE)
    p.update(changes)
    return p
w("base.json", BASE)
w("ev-healthy.json", {"accuracy": 0.95, "pii_detected": False})
w("ev-critical.json", {"accuracy": 0.5, "pii_detected": False})
w("ev-empty.json", {})

# F: profile with no scored_signals and no hard_rules is schema-valid
p = P(); del p["scored_signals"]; del p["hard_rules"]
w("p-no-requirements.json", p)

# F: duplicate signal name, second copy weight 0, disables the first
p = P(); p["scored_signals"].append(dict(p["scored_signals"][0], weight=0, on_missing="ignore"))
w("p-dup-signal-weight0.json", p)

# F: duplicate band names / duplicate severities
p = P(standing_bands=[{"band": "good", "severity": 0}, {"band": "review", "severity": 5}, {"band": "good", "severity": 10}])
w("p-dup-band-names.json", p)
# single band
p = P(standing_bands=[{"band": "good", "severity": 0}])
w("p-single-band.json", p)
w("ev-pii.json", {"accuracy": 0.95, "pii_detected": True})

# F: minimum band undeclared, response band undeclared (Section 4)
p = P(); p["required_standing"]["minimum_acceptable_band"] = "nonexistent"
w("p-undeclared-min-band.json", p)

# big integers in hard rules
p = P(hard_rules=[{"rule": "big", "field": "count", "condition": "equals", "value": 9007199254740993, "action": "halt"}])
w("p-bigint-equals.json", p)
w("ev-bigint.json", {"accuracy": 0.95, "count": 9007199254740992})
p = P(hard_rules=[{"rule": "big", "field": "count", "condition": "greater_than", "value": 9007199254740992, "action": "halt"}])
w("p-bigint-gt.json", p)
w("ev-bigint-gt.json", {"accuracy": 0.95, "count": 9007199254740993})

# NaN / Infinity literals (not JSON)
w("ev-nan.json", text='{"accuracy": NaN, "pii_detected": false}')
w("ev-infinity.json", text='{"accuracy": Infinity, "pii_detected": false}')
w("ev-1e309.json", text='{"accuracy": 1e309, "pii_detected": false}')
w("ev-neg-zero.json", text='{"accuracy": -0.0, "pii_detected": false}')
w("p-nan-critical.json", text=json.dumps(BASE).replace('"critical_threshold": 0.7', '"critical_threshold": NaN'))
w("p-inf-critical.json", text=json.dumps(BASE).replace('"critical_threshold": 0.7', '"critical_threshold": -1e309'))

# overflow to NaN inside severity with finite inputs
p = P(scored_signals=[{"signal": "x", "weight": 1, "direction": "higher_is_unsafe",
       "warning_threshold": -1e308, "critical_threshold": 1e308}], hard_rules=[])
w("p-huge-thresholds.json", p)
w("ev-huge-value.json", {"x": 1e308})
# weight 1e309 (infinite after parsing)
w("p-weight-1e309.json", text=json.dumps(BASE).replace('"weight": 1,', '"weight": 1e309,'))

# invalid-type profile fields that diverge
p = P(); p["scored_signals"][0]["weight"] = False
w("p-weight-false.json", p)
p = P(); p["scored_signals"][0]["on_missing"] = None
w("p-on-missing-null.json", p)
p = P(); p["scored_signals"][0]["on_missing"] = "critcal"
w("p-on-missing-typo.json", p)
p = P(); p["scored_signals"][0]["direction"] = "lower_is_unsafe "
w("p-direction-typo.json", p)
p = P(); p["scored_signals"][0]["unit"] = None
w("p-unit-null.json", p)
p = P(); del p["hard_rules"][0]["action"]
w("p-rule-no-action.json", p)
p = P(); p["scored_signals"][0]["weight"] = "1"
w("p-weight-string.json", p)
p = P(drift={"window": 2.5, "signals": ["accuracy"]})
w("p-drift-window-float.json", p)
p = P(drift={"window": 10**20, "signals": ["accuracy"]})
w("p-drift-window-huge.json", p)

# prototype keys
p = P(standing_bands=[{"band": "good", "severity": 0}, {"band": "constructor", "severity": 10}])
p["required_standing"] = {"minimum_acceptable_band": "good", "response_bands": [{"band": "good", "response": "full"}]}
w("p-band-constructor.json", p)
p = P(standing_bands=[{"band": "good", "severity": 0}, {"band": "__proto__", "severity": 10}])
p["required_standing"] = {"minimum_acceptable_band": "good", "response_bands": [{"band": "good", "response": "full"}]}
w("p-band-proto.json", p)
p = P(); p["required_standing"]["response_bands"] = [{"band": "__proto__", "response": {"failing": "full", "review": "full"}}, {"band": "good", "response": "full"}]
w("p-response-proto-object.json", p)
p = P(drift={"window": 2, "signals": ["__proto__"]}); p["scored_signals"].append(
    {"signal": "__proto__", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 2})
w("p-drift-proto.json", p)
w("ev-proto.json", text='{"accuracy": 0.95, "pii_detected": false, "__proto__": 0.5}')
p = P(); p["scored_signals"].append({"signal": "constructor", "weight": 1, "direction": "higher_is_unsafe",
       "warning_threshold": 1, "critical_threshold": 2})
w("p-signal-constructor.json", p)
w("ev-proto-pollute.json", text='{"accuracy": 0.95, "pii_detected": false, "__proto__": {"constructor": 0.1, "polluted": 1}}')
p = P(scored_signals=[{"signal": "length", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 2}], hard_rules=[])
w("p-signal-length.json", p)
w("ev-array.json", [])
w("ev-number.json", 5)
w("ev-string.json", "length")

# hard rule field named after inherited member
p = P(hard_rules=[{"rule": "c", "field": "toString", "condition": "is_true", "action": "halt"}])
w("p-rule-field-tostring.json", p)

# encoding
w("p-bom.json", raw=b"\xef\xbb\xbf" + json.dumps(BASE).encode())
p = P(); p["scored_signals"][0]["unit"] = "PLACEHOLDER"
w("p-latin1.json", raw=json.dumps(p).replace("PLACEHOLDER", "é").encode("latin-1"))
w("p-lone-surrogate.json", text=json.dumps(P()).replace('"on_missing": "critical"', '"on_missing": "critical", "unit": "\\ud800"'))
w("ev-dup-keys.json", text='{"accuracy": 0.95, "pii_detected": true, "pii_detected": false}')
w("p-dup-keys.json", text=json.dumps(BASE)[:-1] + ', "hard_rules": []}')

# deep nesting in an extension field and in evidence
depth = 200000
w("p-deep-ext.json", text=json.dumps(BASE)[:-1] + ', "x_deep": ' + "[" * depth + "]" * depth + "}")
w("ev-deep.json", text='{"accuracy": 0.95, "pii_detected": false, "x": ' + "[" * depth + "]" * depth + "}")

# quadratic drift/scored signal scan
n = 30000
p = P(scored_signals=[{"signal": f"s{i}", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 2} for i in range(n)],
      hard_rules=[], drift={"window": 2, "signals": [f"d{i}" for i in range(n)]})
w("p-many-drift.json", p)
w("ev-many.json", {f"s{i}": 0.5 for i in range(n)})

# version / spec_version unsupported
w("p-major-99.json", P(version="99.0.0", spec_version="99.0"))
# extends hiding attempts
w("p-extends-null.json", P(extends=None))

# added during the review
w("ev-no-accuracy.json", {"pii_detected": False})
p = P(hard_rules=[{"rule": "wrong-tenant", "field": "tenant_id", "condition": "not_equals",
                   "value": 1234567890123456789, "action": "halt"}])
w("p-tenant-allowlist.json", p)
w("ev-other-tenant.json", text='{"accuracy": 0.95, "tenant_id": 1234567890123456790}')
w("p-empty-object.json", {})
w("p-array.json", [])
for n in (15000,):
    p = P(scored_signals=[{"signal": f"s{i}", "weight": 1, "direction": "higher_is_unsafe", "warning_threshold": 1, "critical_threshold": 2} for i in range(n)],
          hard_rules=[], drift={"window": 2, "signals": [f"d{i}" for i in range(n)]})
    w(f"p-many-drift-{n}.json", p)
    w(f"ev-many-{n}.json", {f"s{i}": 0.5 for i in range(n)})
