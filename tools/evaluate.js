#!/usr/bin/env node
/**
 * TRP Reference Evaluator (Node.js)
 *
 * Independent implementation of the Trust Requirements Profile evaluator.
 * Produces identical output to tools/evaluate.py for the same profile and
 * evidence, proving that the specification is independently implementable
 * and that no single codebase controls evaluation.
 *
 * Usage:
 *   node tools/evaluate.js profiles/manufacturing-safety.json sample.json
 *   node tools/evaluate.js --generate-sample profiles/manufacturing-safety.json
 */

"use strict";

const fs = require("fs");
const crypto = require("crypto");
const path = require("path");

// --- Errors -----------------------------------------------------------------

// Raised when a profile uses a feature this evaluator does not support.
// Section 3.1 requires rejecting a specification version the consumer does
// not read, and Section 7.1 requires rejecting a profile that lists a
// critical extension the consumer does not implement.
class UnsupportedProfileError extends Error {}

// Raised when a profile breaks the rules a consumer MUST check. The
// Conformance section requires a consumer to reject an invalid document, so
// the evaluator checks every profile before it evaluates anything.
class InvalidProfileError extends Error {}

// Raised when the evidence is not a JSON object of named values.
class InvalidEvidenceError extends Error {}

// Raised when a file is not strict UTF-8 JSON.
class InvalidJsonError extends Error {}

// Raised when one JSON object repeats a member name. JSON parsers differ on
// which duplicate they keep, so neither evaluator reads such a file.
class DuplicateMemberError extends Error {
  constructor() { super("repeats a member name inside one object"); }
}

// --- Strict JSON --------------------------------------------------------------

// The largest integer magnitude a double holds exactly. JSON integers beyond it
// read differently in Python and in JavaScript, so neither evaluator scores them.
const SAFE_INTEGER = 2n ** 53n;

// Stands in for a JSON integer literal whose magnitude exceeds 2^53. JSON.parse
// would round it to the nearest double, so its exact text is kept here and the
// value is never compared or scored.
class UnsafeInteger {
  constructor(text) { this.text = text; }
}

// Parse JSON text, keeping integer literals beyond 2^53 as UnsafeInteger. The
// reviver reads the literal's own source text, which JSON.parse passes in its
// third argument on Node.js 21 and later.
// A repeated member name is reported only after the whole text parses, so
// text that is not JSON at all gets the same error in Python and in Node.js.
function parseJson(text) {
  const value = SOURCE_ACCESS ? parseJsonWithSourceAccess(text) : parseJsonWithoutSourceAccess(text);
  if (repeatsMember(text)) throw new DuplicateMemberError();
  return value;
}

// Whether any object in valid JSON text repeats a member name. Names compare
// after their escapes are read, so "a" and "\u0061" are the same name.
function repeatsMember(text) {
  if (!text.includes(":")) return false;
  const tokens = text.match(JSON_TOKENS) || [];
  const stack = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === "{") stack.push(new Set());
    else if (t === "[") stack.push(null);
    else if (t === "}" || t === "]") stack.pop();
    else if (t[0] === '"' && tokens[i + 1] === ":") {
      const names = stack[stack.length - 1];
      const name = JSON.parse(t);
      if (names.has(name)) return true;
      names.add(name);
    }
  }
  return false;
}

function parseJsonWithSourceAccess(text) {
  return JSON.parse(text, function reviver(key, value, context) {
    if (typeof value === "number" && context && typeof context.source === "string" &&
        /^-?[0-9]+$/.test(context.source)) {
      const n = BigInt(context.source);
      if (n > SAFE_INTEGER || n < -SAFE_INTEGER) return new UnsafeInteger(context.source);
    }
    return value;
  });
}

// Whether this runtime passes a literal's source text to a JSON.parse reviver.
const SOURCE_ACCESS = (() => {
  let seen = false;
  JSON.parse("1", (key, value, context) => { seen = Boolean(context && context.source === "1"); return value; });
  return seen;
})();

// The tokens of valid JSON text: strings, numbers, punctuation and literals.
const JSON_TOKENS = /"(?:[^"\\]|\\[\s\S])*"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|[{}\[\]:,]|true|false|null/g;

const isUnsafeLiteral = (token) => /^-?[0-9]+$/.test(token) && (BigInt(token) > SAFE_INTEGER || BigInt(token) < -SAFE_INTEGER);

// The same result on Node.js 18 and 20, which give a reviver no source text.
// JSON.parse checks the text first, so the walk below only ever reads valid JSON.
function parseJsonWithoutSourceAccess(text) {
  const plain = JSON.parse(text);
  const tokens = text.match(JSON_TOKENS);
  if (!tokens.some(isUnsafeLiteral)) return plain;
  let i = 0;
  const value = () => {
    const t = tokens[i++];
    if (t === "{") {
      const obj = {};
      if (tokens[i] === "}") { i++; return obj; }
      for (;;) {
        const key = JSON.parse(tokens[i]); i += 2;
        Object.defineProperty(obj, key, { value: value(), writable: true, enumerable: true, configurable: true });
        if (tokens[i++] === "}") return obj;
      }
    }
    if (t === "[") {
      const arr = [];
      if (tokens[i] === "]") { i++; return arr; }
      for (;;) {
        arr.push(value());
        if (tokens[i++] === "]") return arr;
      }
    }
    if (isUnsafeLiteral(t)) return new UnsafeInteger(t);
    return JSON.parse(t);
  };
  return value();
}

// Read a file as strict UTF-8 JSON. Invalid UTF-8 is an error, and a byte order
// mark stays in the text, so JSON.parse refuses it as Python does.
const MAX_DEPTH = 256;  // the deepest nesting of arrays and objects either evaluator reads

// The deepest nesting of arrays and objects in JSON text, counted outside strings.
function jsonDepth(text) {
  let depth = 0;
  let deepest = 0;
  for (const c of text.replace(/"(?:[^"\\]|\\[\s\S])*"/g, "").match(/[\[\]{}]/g) || []) {
    depth += c === "[" || c === "{" ? 1 : -1;
    deepest = Math.max(deepest, depth);
  }
  return deepest;
}

// Whether any string or member name in a JSON value holds a lone surrogate.
// A JSON escape such as \ud800 can name one, and it has no UTF-8 form, so
// Section 2 rules it out. With the u flag a valid surrogate pair matches as one
// code point outside the range, so only lone surrogates match.
const SURROGATE = /[\uD800-\uDFFF]/u;

function hasLoneSurrogate(value) {
  const stack = [value];
  while (stack.length) {
    const v = stack.pop();
    if (typeof v === "string") {
      if (SURROGATE.test(v)) return true;
    } else if (Array.isArray(v)) {
      for (const x of v) stack.push(x);
    } else if (v !== null && typeof v === "object" && !(v instanceof UnsafeInteger)) {
      for (const k of Object.keys(v)) {
        if (SURROGATE.test(k)) return true;
        stack.push(v[k]);
      }
    }
  }
  return false;
}

const PARSE_DEPTH = 64;  // the deepest nesting that parseJsonBounded reads, for objects that arrive from outside

function hasUnsafeInteger(value) {
  const stack = [value];
  while (stack.length) {
    const v = stack.pop();
    if (v instanceof UnsafeInteger) return true;
    if (Array.isArray(v)) for (const x of v) stack.push(x);
    else if (v !== null && typeof v === "object") for (const k of Object.keys(v)) stack.push(v[k]);
  }
  return false;
}

// parseJson that first refuses nesting deeper than maxDepth. A reader that checks the values itself, such as the receipt
// verifier, uses this one and keeps its own reasons for a large integer or a repeated member name.
function parseJsonNested(text, maxDepth = PARSE_DEPTH) {
  if (jsonDepth(text) > maxDepth) throw new InvalidJsonError(`the JSON is nested deeper than ${maxDepth} levels`);
  return parseJson(text);
}

// parseJson for an object that arrives from outside, such as a statement, a token payload or a halt feed. It refuses, with one
// InvalidJsonError, nesting deeper than maxDepth, an integer beyond 2^53 in magnitude (the limit the value type applies) and a lone
// surrogate. Both evaluators read the same limits, so an object that one refuses the other refuses.
function parseJsonBounded(text, maxDepth = PARSE_DEPTH) {
  if (jsonDepth(text) > maxDepth) throw new InvalidJsonError(`the JSON is nested deeper than ${maxDepth} levels`);
  let value;
  try {
    value = parseJson(text);
  } catch (e) {
    if (e instanceof InvalidJsonError) throw e;
    throw new InvalidJsonError("the JSON is not strict JSON within the limits");
  }
  if (hasUnsafeInteger(value)) throw new InvalidJsonError("the JSON is not strict JSON within the limits");
  if (hasLoneSurrogate(value)) throw new InvalidJsonError("the JSON is not strict JSON within the limits");
  return value;
}

function loadJson(filePath) {
  const bytes = fs.readFileSync(filePath);
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch (err) {
    if (err instanceof TypeError && err.code === "ERR_ENCODING_INVALID_ENCODED_DATA") {
      throw new InvalidJsonError(`${filePath}: not valid UTF-8 JSON`);
    }
    throw err;
  }
  if (jsonDepth(text) > MAX_DEPTH) throw new InvalidJsonError(`${filePath}: nested deeper than ${MAX_DEPTH} levels`);
  let value;
  try {
    value = parseJson(text);
  } catch (err) {
    if (err instanceof DuplicateMemberError) throw new InvalidJsonError(`${filePath}: ${err.message}`);
    if (err instanceof SyntaxError) throw new InvalidJsonError(`${filePath}: not valid UTF-8 JSON`);
    throw err;
  }
  if (hasLoneSurrogate(value)) throw new InvalidJsonError(`${filePath}: holds a lone surrogate, which UTF-8 cannot carry`);
  return value;
}

// Set an own member whatever its name. Plain assignment to a member named
// __proto__ would change the object's prototype and leave no member behind.
function setOwn(obj, key, value) {
  Object.defineProperty(obj, key, { value, writable: true, enumerable: true, configurable: true });
}

// --- Evidence pointers (Section 3.4) -------------------------------------------

// Resolve an RFC 6901 JSON Pointer through object members only. A token that
// meets an array, a scalar or an absent member finds nothing.
function evidencePointer(evidence, pointer) {
  let node = evidence;
  for (const token of pointer.split("/").slice(1)) {
    const name = token.replace(/~1/g, "/").replace(/~0/g, "~");
    if (!isPlainObject(node) || !Object.prototype.hasOwnProperty.call(node, name)) return [false, undefined];
    node = node[name];
  }
  return [true, node];
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof UnsafeInteger);
}

// The JSON Pointer to one top-level evidence member.
function pointerFor(name) {
  return "/" + name.replace(/~/g, "~0").replace(/\//g, "~1");
}

// --- Value types (Section 3.4) ----------------------------------------------

// Return the TRP scalar type of a value: boolean, number, string or other.
// A number is finite. NaN and infinity are "other", and so is an integer
// whose magnitude exceeds 2^53, which a double cannot carry exactly.
function valueType(value) {
  if (typeof value === "boolean") return "boolean";
  if (typeof value === "number") return Number.isFinite(value) ? "number" : "other";
  if (typeof value === "string") return "string";
  return "other";
}

// --- Profile loading --------------------------------------------------------

function loadProfile(filePath, baseDirs = []) {
  return profileFromObject(loadJson(filePath), filePath, baseDirs, path.dirname(path.resolve(filePath)));
}

// --- Profile checks (Conformance, Sections 3 and 4) --------------------------

const SIGNAL_DIRECTIONS = ["higher_is_unsafe", "lower_is_unsafe"];
const ON_MISSING = ["ignore", "critical", "incomplete"];
const CONDITIONS = ["is_true", "is_false", "equals", "not_equals", "less_than", "greater_than", "not_all_equal"];
const ACTIONS = ["halt", "block_startup", "require_review"];  // most restrictive first (Section 3.4)
// The specification versions this evaluator reads. Section 3.1 requires a
// consumer to reject a MAJOR version it does not support, and while the MAJOR
// version is 0 a MINOR version may break compatibility (Section 13), so the
// evaluator also refuses a MINOR version newer than it knows.
const SPEC_VERSION = /^0\.(5|6|7|8|9)(\.[0-9]+)?$/;
const SUPPORTED_SPEC_VERSIONS = "0.5, 0.6, 0.7, 0.8 and 0.9";
const RESPONSES = ["full", "restricted", "suspended", "revoked"];
const REQUIRED_MEMBERS = ["trp_id", "spec_version", "version", "authority", "scope", "standing_bands"];
// Members a profile that uses `extends` may leave to its base.
const INHERITABLE_MEMBERS = ["authority", "scope", "standing_bands"];
const TRP_ID = /^[a-z0-9][a-z0-9-]*$/;
const VERSION = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const RULE_ID = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
// ECMAScript whitespace, which is what \S excludes in the schema's patterns.
const NAMESPACED = /^(?:https:\/\/\S+|urn:[A-Za-z0-9][A-Za-z0-9-]{0,30}[A-Za-z0-9]:\S+)$/u;
const SUBJECT_TYPES = ["agent", "model", "user", "dataset", "workflow", "route", "service", "other"];
const CHECKED = "checked";  // a member whose rules checkProfile applies on its own
// The members each kind of object may carry besides extension keys, and the
// type each member must have.
const SHAPES = {
  profile: { $schema: "string", $id: "string", trp_id: CHECKED, spec_version: CHECKED,
    version: CHECKED, name: "text", description: "string", authority: CHECKED,
    author: "object", created_at: "date-time", valid_from: CHECKED,
    valid_to: CHECKED, license: "string", taxonomy: "object", scope: CHECKED,
    scored_signals: CHECKED, hard_rules: CHECKED, drift: CHECKED,
    standing_bands: CHECKED, required_standing: CHECKED,
    assurance_mapping: "array", notes: "strings", extends: CHECKED,
    critical_extensions: CHECKED, evidence_sources: CHECKED, halt: "object" },
  author: { name: "string", role: "string", credential: "string" },
  taxonomy: { industry: "string", use_case: "string" },
  scope: { subject_type: "subject type", intended_use: "string", boundary: "string",
    jurisdiction: "strings", out_of_scope: "strings" },
  signal: { signal: CHECKED, weight: CHECKED, direction: CHECKED,
    warning_threshold: CHECKED, critical_threshold: CHECKED, unit: CHECKED,
    reason: "string", on_missing: CHECKED, final: CHECKED, experimental: CHECKED, method: CHECKED },
  rule: { rule: CHECKED, field: CHECKED, condition: CHECKED, value: CHECKED, action: CHECKED, sources: CHECKED, final: CHECKED },
  bound_source: { source: CHECKED, path: CHECKED },
  drift: { window: CHECKED, signals: CHECKED },
  band: { band: CHECKED, severity: CHECKED, range: "string" },
  required_standing: { minimum_acceptable_band: CHECKED, source_requirement: "string",
    response_bands: CHECKED, accepted_sources: CHECKED, required_parties: CHECKED, max_receipt_age: CHECKED,
    trust_anchors: CHECKED },
  response_band: { band: CHECKED, response: CHECKED },
  accepted_source: { issuer: CHECKED, keys: CHECKED },
  required_party: { party: CHECKED, issuers: CHECKED, class: CHECKED },
  trust_anchor: { issuer: CHECKED, key: CHECKED },
  evidence_source: { source: CHECKED, type: CHECKED, issuer: CHECKED, keys: CHECKED, fields: CHECKED,
    max_age: CHECKED, transparency: CHECKED, key_status: CHECKED, lineage: CHECKED, owner_keys: CHECKED, recorder_keys: CHECKED,
    observer_keys: CHECKED, approver_keys: CHECKED, min_sequence: CHECKED, approval_max_age: CHECKED, agent_id: CHECKED, x_aud: CHECKED, x_typ: CHECKED },
  transparency: { issuer: CHECKED, keys: CHECKED },
  assurance: { framework: "string", reference: "string" },
  extends: { trp_id: "string", version: "string", digest: "pin digest" },
};
const PIN_DIGEST = /^sha256:[0-9a-f]{64}$/;  // the form of the digest member of an extends reference
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
// The conformance classes a required party may claim (Section 16.1), and the foreign receipt types an evidence source
// may name (Section 3.9).
const PARTY_CLASSES = ["urn:trp:class:receipt-issuer", "urn:trp:class:intermediary"];
const SELFMOD_ROLES = ["owner_keys", "recorder_keys", "observer_keys"];  // a selfmod-chain source lists the keys of each role apart
const EVIDENCE_SOURCE_TYPES = ["scitt-signed-statement", "in-toto-svr", "vaara-receipt", "acta-receipt", "gaip-act-receipt", "model-signing",
  "lineage-record", "selfmod-chain", "control-evaluation", "spawn-graph", "oauth-act-chain", "halt-state", "gpu-attestation", "tee-attestation", "model-inspection", "action-log"];
const ROLES_BY_TYPE = new Map([["selfmod-chain", SELFMOD_ROLES], ["action-log", ["owner_keys", "recorder_keys", "approver_keys"]]]);  // an action-log source lists three roles apart
const REQUIRED_ROLES = new Map([["selfmod-chain", SELFMOD_ROLES], ["action-log", ["owner_keys", "recorder_keys"]]]);  // approver_keys is optional for an action-log source
const ALL_ROLES = [...SELFMOD_ROLES, "approver_keys"];
const JSON_POINTER = /^(\/([^~/]|~[01])*)*$/;
const TYPE_WORDS = { string: "a string", text: "a non-empty string", "date-time": "an RFC 3339 date-time",
  object: "an object", array: "an array", strings: "an array of strings",
  "subject type": "a listed subject type or an https or urn name",
  "pin digest": "sha256: followed by 64 lowercase hexadecimal characters" };
const DATE_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})$/;

const has = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof UnsafeInteger);
const isNumber = (v) => valueType(v) === "number";
const isInteger = (v) => isNumber(v) && Number.isInteger(v) && Math.abs(v) <= 2 ** 53;
const member = (obj, key) => (has(obj, key) ? obj[key] : undefined);

// An RFC 3339 date-time as [seconds since the epoch, fraction digits].
// Date.UTC reads the years 0 to 99 as 1900 to 1999, so the year is set apart.
function utcOf(y, monthIndex, d) {
  const t = new Date(0);
  t.setUTCFullYear(y, monthIndex, d);
  return t.getTime();
}

function daysInMonth(y, mo) {
  return Math.round((utcOf(y, mo, 1) - utcOf(y, mo - 1, 1)) / 86400000);
}

function instant(text) {
  if (typeof text !== "string") return null;
  const m = DATE_TIME.exec(text);
  if (!m) return null;
  const [y, mo, d, h, mi, sec] = [1, 2, 3, 4, 5, 6].map((i) => Number(m[i]));
  if (!(y >= 1 && mo >= 1 && mo <= 12 && d >= 1 && d <= daysInMonth(y, mo) && h <= 23 && mi <= 59 && sec <= 60)) return null;
  const days = Math.round((utcOf(y, mo - 1, 1) - Date.UTC(1970, 0, 1)) / 86400000) + d - 1;
  let seconds = days * 86400 + h * 3600 + mi * 60 + sec;
  const zone = m[8];
  if (zone !== "Z" && zone !== "z") {
    const sign = zone[0] === "+" ? 1 : -1;
    seconds -= sign * (Number(zone.slice(1, 3)) * 3600 + Number(zone.slice(4, 6)) * 60);
  }
  return [seconds, (m[7] || ".").slice(1).replace(/0+$/, "")];
}

// -1, 0 or 1 as instant a is before, at or after instant b.
function compareInstants(a, b) {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  const width = Math.max(a[1].length, b[1].length);
  const fa = a[1].padEnd(width, "0");
  const fb = b[1].padEnd(width, "0");
  return fa < fb ? -1 : fa > fb ? 1 : 0;
}

function hasType(v, kind) {
  if (kind === "string") return typeof v === "string";
  if (kind === "text") return typeof v === "string" && v !== "";
  if (kind === "date-time") return instant(v) !== null;
  if (kind === "object") return isObject(v);
  if (kind === "array") return Array.isArray(v);
  if (kind === "strings") return Array.isArray(v) && v.every((x) => typeof x === "string");
  if (kind === "pin digest") return typeof v === "string" && PIN_DIGEST.test(v);
  return typeof v === "string" && (SUBJECT_TYPES.includes(v) || NAMESPACED.test(v));
}

// Missing, mistyped and undefined members of one object, in a fixed order.
function memberProblems(obj, where, kind, required = []) {
  const shape = SHAPES[kind];
  const prefix = where === "profile" ? "" : where + ".";
  const problems = required.filter((name) => !has(obj, name)).map((name) => `${where} is missing required member ${name}`);
  for (const [name, want] of Object.entries(shape)) {
    if (want !== CHECKED && has(obj, name) && !hasType(obj[name], want)) problems.push(`${prefix}${name} must be ${TYPE_WORDS[want]}`);
  }
  if (Object.keys(obj).some((k) => !has(shape, k) && !k.startsWith("x_") && !NAMESPACED.test(k))) {
    problems.push(`${where} has a member the schema does not define`);
  }
  return problems;
}

// The schema's member rules, object by object, in document order of kinds.
function shapeProblems(raw) {
  const problems = memberProblems(raw, "profile", "profile");
  for (const kind of ["author", "taxonomy"]) {
    if (isObject(member(raw, kind))) problems.push(...memberProblems(raw[kind], kind, kind));
  }
  if (isObject(member(raw, "scope"))) problems.push(...memberProblems(raw.scope, "scope", "scope", ["intended_use"]));
  for (const [key, kind] of [["scored_signals", "signal"], ["hard_rules", "rule"], ["standing_bands", "band"], ["assurance_mapping", "assurance"]]) {
    const items = member(raw, key);
    (Array.isArray(items) ? items : []).forEach((item, i) => {
      if (isObject(item)) problems.push(...memberProblems(item, `${key}[${i}]`, kind, kind === "assurance" ? ["framework"] : []));
      else if (kind === "assurance") problems.push(`${key}[${i}] must be an object`);
    });
  }
  if (isObject(member(raw, "drift"))) problems.push(...memberProblems(raw.drift, "drift", "drift"));
  if (has(raw, "extends")) {
    if (isObject(raw.extends)) problems.push(...memberProblems(raw.extends, "extends", "extends", ["trp_id", "version"]));
    else if (Array.isArray(raw.extends)) {
      if (raw.extends.length === 0 || raw.extends.length > MAX_EXTENDS_BASES) {
        problems.push(`extends must name from 1 to ${MAX_EXTENDS_BASES} bases`);
      }
      const seenRefs = new Set();
      raw.extends.forEach((ref, i) => {
        if (isObject(ref)) {
          problems.push(...memberProblems(ref, `extends[${i}]`, "extends", ["trp_id", "version"]));
          const a = member(ref, "trp_id");
          const b = member(ref, "version");
          if (typeof a === "string" && typeof b === "string") {
            const k = JSON.stringify([a, b]);
            if (seenRefs.has(k)) problems.push(`extends[${i}] repeats the base ${a}@${b}`);
            seenRefs.add(k);
          }
        } else problems.push(`extends[${i}] must be an object`);
      });
    } else problems.push("extends must be an object or an array of objects");
  }
  const req = member(raw, "required_standing");
  if (isObject(req)) {
    problems.push(...memberProblems(req, "required_standing", "required_standing"));
    const rbs = member(req, "response_bands");
    (Array.isArray(rbs) ? rbs : []).forEach((rb, i) => {
      if (isObject(rb)) problems.push(...memberProblems(rb, `required_standing.response_bands[${i}]`, "response_band"));
    });
    const srcs = member(req, "accepted_sources");
    (Array.isArray(srcs) ? srcs : []).forEach((src, i) => {
      if (isObject(src)) problems.push(...memberProblems(src, `required_standing.accepted_sources[${i}]`, "accepted_source"));
    });
    const parties = member(req, "required_parties");
    (Array.isArray(parties) ? parties : []).forEach((party, i) => {
      if (isObject(party)) problems.push(...memberProblems(party, `required_standing.required_parties[${i}]`, "required_party"));
    });
    const anchors = member(req, "trust_anchors");
    (Array.isArray(anchors) ? anchors : []).forEach((anchor, i) => {
      if (isObject(anchor)) problems.push(...memberProblems(anchor, `required_standing.trust_anchors[${i}]`, "trust_anchor"));
    });
  }
  (Array.isArray(member(raw, "hard_rules")) ? raw.hard_rules : []).forEach((item, i) => {
    const bound = isObject(item) ? member(item, "sources") : undefined;
    (Array.isArray(bound) ? bound : []).forEach((entry, j) => {
      if (isObject(entry)) problems.push(...memberProblems(entry, `hard_rules[${i}].sources[${j}]`, "bound_source"));
    });
  });
  const sources = member(raw, "evidence_sources");
  (Array.isArray(sources) ? sources : []).forEach((src, i) => {
    if (isObject(src)) {
      problems.push(...memberProblems(src, `evidence_sources[${i}]`, "evidence_source"));
      if (isObject(member(src, "transparency"))) {
        problems.push(...memberProblems(src.transparency, `evidence_sources[${i}].transparency`, "transparency"));
      }
    }
  });
  return problems;
}

// Whether a value is a non-empty array of RFC 7638 thumbprints.
const isThumbprints = (v) => Array.isArray(v) && v.length > 0 && v.every((k) => typeof k === "string" && THUMBPRINT.test(k));

// required_standing.required_parties and max_receipt_age (Section 3.7).
function partyProblems(req) {
  const problems = [];
  if (has(req, "required_parties")) {
    let parties = req.required_parties;
    if (!Array.isArray(parties) || parties.length === 0) {
      problems.push("required_standing.required_parties must be a non-empty array");
      parties = [];
    }
    const srcs = member(req, "accepted_sources");
    const accepted = Array.isArray(srcs) && srcs.length > 0 && !has(req, "trust_anchors") ? new Set(srcs.filter(isObject).map((x) => member(x, "issuer"))) : null;
    const labels = new Set();
    parties.forEach((party, i) => {
      const where = `required_standing.required_parties[${i}]`;
      if (!isObject(party)) {
        problems.push(`${where} must be an object`);
        return;
      }
      const label = member(party, "party");
      if (!(typeof label === "string" && RULE_ID.test(label))) problems.push(`${where}.party must match [A-Za-z0-9][A-Za-z0-9_-]*`);
      else if (labels.has(label)) problems.push(`${where}.party repeats the name ${label}`);
      else labels.add(label);
      const issuers = member(party, "issuers");
      if (!(Array.isArray(issuers) && issuers.length > 0 && issuers.every((x) => typeof x === "string" && x !== "") &&
            new Set(issuers).size === issuers.length)) {
        problems.push(`${where}.issuers must be a non-empty array of unique non-empty strings`);
      } else if (accepted !== null) {
        for (const x of issuers) if (!accepted.has(x)) problems.push(`${where}.issuers names ${x}, which accepted_sources does not list`);
      }
      if (has(party, "class") && !PARTY_CLASSES.includes(party.class)) {
        problems.push(`${where}.class must be ${PARTY_CLASSES[0]} or ${PARTY_CLASSES[1]}`);
      }
    });
  }
  if (has(req, "max_receipt_age")) {
    const age = req.max_receipt_age;
    if (!(isInteger(age) && age >= 1)) problems.push("required_standing.max_receipt_age must be an integer of at least 1");
  }
  return problems;
}

// evidence_sources (Section 3.9).
// The sources of a not_all_equal rule (Section 3.4).
function bindingProblems(rule, where, raw, references) {
  const srcs = member(rule, "sources");
  if (!(Array.isArray(srcs) && srcs.length >= 2)) {
    return [`${where}.sources must be an array of at least two objects`];
  }
  const problems = [];
  const seen = new Set();
  const mapped = new Map();
  if (references && Array.isArray(member(raw, "evidence_sources"))) {
    for (const src of raw.evidence_sources) {
      if (isObject(src) && typeof member(src, "source") === "string" && isObject(member(src, "fields"))) {
        mapped.set(src.source, new Set(Object.keys(src.fields).map(pointerFor)));
      }
    }
  }
  srcs.forEach((entry, j) => {
    const at = `${where}.sources[${j}]`;
    if (!isObject(entry)) {
      problems.push(`${at} must be an object`);
      return;
    }
    const label = member(entry, "source");
    const path = member(entry, "path");
    if (!(typeof label === "string" && RULE_ID.test(label))) {
      problems.push(`${at}.source must match [A-Za-z0-9][A-Za-z0-9_-]*`);
    }
    if (!(typeof path === "string" && path.startsWith("/") && JSON_POINTER.test(path))) {
      problems.push(`${at}.path must be a non-empty JSON Pointer`);
    }
    if (typeof label === "string" && typeof path === "string") {
      const key = JSON.stringify([label, path]);
      if (seen.has(key)) problems.push(`${at} repeats the source ${label} and the path ${path}`);
      seen.add(key);
      if (mapped.has(label) && !mapped.get(label).has(path)) {
        problems.push(`${at}.path ${path} is not a field that the evidence source ${label} maps`);
      }
    }
  });
  return problems;
}

// Experimental fields (Section 17.10): the fields a model-inspection source maps, the fields a lineage-record source maps from the
// derivation evidence, and the evidence names in this list. A signature check, the weights binding and the computed assurance level
// are cryptographic facts, so model_inspection_verified, model_inspection_weights_bound and model_inspection_assurance_level are not listed.
const EXPERIMENTAL_NAMES = new Set([
  "model_inspection_score", "model_inspection_baseline_z", "model_inspection_metric",
  "lineage_derivation_methods", "lineage_derivation_scores",
  "lineage_derivation_weight_fingerprint", "lineage_derivation_injected_fingerprint", "lineage_derivation_representation_similarity"]);
const LINEAGE_DERIVATION_POINTERS = ["/lineage_derivation_methods", "/lineage_derivation_scores"];

function experimentalFields(raw) {
  const out = new Set();
  const srcs = has(raw, "evidence_sources") ? raw.evidence_sources : undefined;
  for (const src of Array.isArray(srcs) ? srcs : []) {
    if (!(isObject(src) && isObject(member(src, "fields")))) continue;
    for (const [name, selector] of Object.entries(src.fields)) {
      if ((member(src, "type") === "model-inspection" && typeof selector === "string" && selector.startsWith("/") &&
          EXPERIMENTAL_NAMES.has(firstToken(selector))) || (member(src, "type") === "lineage-record" && typeof selector === "string" &&
          LINEAGE_DERIVATION_POINTERS.some((p) => selector === p || selector.startsWith(p + "/")))) out.add(name);
    }
  }
  return out;
}

const isExperimental = (name, mapped) => mapped.has(name) || EXPERIMENTAL_NAMES.has(name);
const firstToken = (path) => path.slice(1).split("/")[0].replace(/~1/g, "/").replace(/~0/g, "~");

// whitespace, controls and invisible marks, the same set that the self-modification source treats as blank
const BLANK = /^[\x00-\x20\x7f-\xa0\u1680\u180e\u2000-\u200f\u2028-\u202f\u205f-\u2064\u3000\ufeff]*$/;

function methodOk(m) {
  return isObject(m) && Object.keys(m).every((k) => k === "digest" || k === "baseline" || k === "limits" || k.startsWith("x_")) &&
    typeof member(m, "digest") === "string" && /^[0-9a-f]{64}$/.test(m.digest) &&
    ["baseline", "limits"].every((k) => typeof member(m, k) === "string" && !BLANK.test(m[k]));
}

// The experimental evidence rule (Sections 3.9 and 17.10). A hard rule cannot rest only on experimental fields, and a scored signal
// that reads one declares itself experimental and names its method.
function experimentalProblems(raw, signals, rules) {
  const mapped = experimentalFields(raw);
  const problems = [];
  signals.forEach((s, i) => {
    if (!isObject(s)) return;
    const where = `scored_signals[${i}]`;
    if (has(s, "experimental") && typeof s.experimental !== "boolean") problems.push(`${where}.experimental must be a boolean`);
    if (has(s, "method") && !methodOk(s.method)) {
      problems.push(`${where}.method must be an object with digest (64 lower-case hexadecimal characters), baseline and limits (non-empty strings)`);
    }
    const name = member(s, "signal");
    const reads = typeof name === "string" && isExperimental(name, mapped);
    if (reads && member(s, "experimental") !== true) problems.push(`${where} reads the experimental field ${name}, so it must set experimental to true`);
    if ((reads || member(s, "experimental") === true) && !has(s, "method")) {
      problems.push(`${where} is experimental and needs a method object with digest, baseline and limits`);
    }
  });
  rules.forEach((r, i) => {
    if (!isObject(r)) return;
    let names = [];
    if (member(r, "condition") === "not_all_equal") {
      const srcs = member(r, "sources");
      if (Array.isArray(srcs)) {
        names = srcs.filter((e) => isObject(e) && typeof member(e, "path") === "string" && e.path.startsWith("/")).map((e) => firstToken(e.path));
      }
    } else if (typeof member(r, "field") === "string") names = [r.field];
    if (names.some((n) => isExperimental(n, mapped))) {
      problems.push(`hard_rules[${i}]: a hard rule cannot read an experimental field`);
    }
  });
  return problems;
}

function evidenceSourceProblems(raw, references, signalNames, ruleFields) {
  const srcs = raw.evidence_sources;
  const problems = [];
  if (!Array.isArray(srcs) || srcs.length === 0) return ["evidence_sources must be a non-empty array"];
  const labels = new Set();
  const mapped = new Set();
  srcs.forEach((src, i) => {
    const where = `evidence_sources[${i}]`;
    if (!isObject(src)) {
      problems.push(`${where} must be an object`);
      return;
    }
    const label = member(src, "source");
    if (!(typeof label === "string" && RULE_ID.test(label))) problems.push(`${where}.source must match [A-Za-z0-9][A-Za-z0-9_-]*`);
    else if (labels.has(label)) problems.push(`${where}.source repeats the name ${label}`);
    else labels.add(label);
    const kind = member(src, "type");
    if (!EVIDENCE_SOURCE_TYPES.includes(kind)) {
      problems.push(`${where}.type must be ${EVIDENCE_SOURCE_TYPES.slice(0, -1).join(", ")} or ${EVIDENCE_SOURCE_TYPES[EVIDENCE_SOURCE_TYPES.length - 1]}`);
    }
    const issuer = member(src, "issuer");
    if (!(typeof issuer === "string" && issuer !== "")) problems.push(`${where}.issuer must be a non-empty string`);
    if (!isThumbprints(member(src, "keys"))) problems.push(`${where}.keys must be a non-empty array of RFC 7638 thumbprints`);
    let fields = member(src, "fields");
    if (!(isObject(fields) && Object.keys(fields).length > 0)) {
      problems.push(`${where}.fields must be an object with at least one member`);
      fields = {};
    }
    for (const name of Object.keys(fields).sort()) {
      const selector = fields[name];
      if (typeof selector !== "string" || !(JSON_POINTER.test(selector) ||
          (kind === "in-toto-svr" && selector.startsWith("property:") && selector.length > 9))) {
        problems.push(`${where}.fields.${name} must be a JSON Pointer, or property:NAME for in-toto-svr`);
      }
      if (mapped.has(name)) problems.push(`${where}.fields maps ${name}, which another evidence source maps`);
      mapped.add(name);
      if (references && !signalNames.has(name) && !ruleFields.has(name)) {
        problems.push(`${where}.fields maps ${name}, which no scored signal or hard rule reads`);
      }
    }
    if (has(src, "max_age") && !(isInteger(src.max_age) && src.max_age >= 1)) problems.push(`${where}.max_age must be an integer of at least 1`);
    if (has(src, "key_status")) {
      const ks = src.key_status;
      if (kind !== "gaip-act-receipt") problems.push(`${where}.key_status applies only to gaip-act-receipt`);
      else if (!(Array.isArray(ks) && ks.length > 0 && ks.every((x) => typeof x === "string" && x !== "") && new Set(ks).size === ks.length)) {
        problems.push(`${where}.key_status must be a non-empty array of unique non-empty strings`);
      }
    }
    if (has(src, "lineage")) {
      const lin = src.lineage;
      if (kind !== "lineage-record") problems.push(`${where}.lineage applies only to lineage-record`);
      else if (!isObject(lin)) problems.push(`${where}.lineage must be an object`);
      else {
        if (!(typeof lin.root_digest === "string" && /^[0-9a-f]{64}$/.test(lin.root_digest))) {
          problems.push(`${where}.lineage.root_digest must be 64 lower-case hexadecimal characters`);
        }
        const ap = lin.approvers;
        if (!(Array.isArray(ap) && ap.every((x) => typeof x === "string" && THUMBPRINT.test(x)) && new Set(ap).size === ap.length)) {
          problems.push(`${where}.lineage.approvers must be an array of unique RFC 7638 thumbprints`);
        }
        const hd = lin.harness_digests;
        if (!(Array.isArray(hd) && hd.length > 0 && hd.every((x) => typeof x === "string" && /^[0-9a-f]{64}$/.test(x)) && new Set(hd).size === hd.length)) {
          problems.push(`${where}.lineage.harness_digests must be a non-empty array of unique 64 character lower-case hexadecimal digests`);
        }
      }
    } else if (kind === "lineage-record") problems.push(`${where}.lineage is required for lineage-record`);
    if (has(src, "min_sequence")) {
      if (kind !== "selfmod-chain" && kind !== "spawn-graph" && kind !== "action-log") problems.push(`${where}.min_sequence applies only to a source type that carries a sequence number`);
      else if (!(isInteger(src.min_sequence) && src.min_sequence >= 0 && src.min_sequence <= 9007199254740991)) problems.push(`${where}.min_sequence must be a whole number of at least 0`);
    }
    if (kind === "action-log") {
      if (!has(src, "max_age")) problems.push(`${where}.max_age is required for action-log`);
      if (!(typeof member(src, "agent_id") === "string" && src.agent_id !== "")) problems.push(`${where}.agent_id is required for action-log and must be a non-empty string`);
    } else if (has(src, "agent_id")) problems.push(`${where}.agent_id applies only to the source type action-log`);
    if (has(src, "approval_max_age")) {
      if (kind !== "action-log") problems.push(`${where}.approval_max_age applies only to the source type action-log`);
      else if (!(isInteger(src.approval_max_age) && src.approval_max_age >= 0 && src.approval_max_age <= 9007199254740991)) problems.push(`${where}.approval_max_age must be a whole number of at least 0`);
    }
    for (const member of ["x_aud", "x_typ"]) {
      if (has(src, member)) {
        if (kind !== "oauth-act-chain") problems.push(`${where}.${member} applies only to oauth-act-chain`);
        else if (!(typeof src[member] === "string" && src[member] !== "")) problems.push(`${where}.${member} must be a non-empty string`);
      }
    }
    const roles = {};
    const wanted = typeof kind === "string" && ROLES_BY_TYPE.has(kind) ? ROLES_BY_TYPE.get(kind) : [];
    const required = typeof kind === "string" && REQUIRED_ROLES.has(kind) ? REQUIRED_ROLES.get(kind) : [];
    for (const role of ALL_ROLES) {
      if (has(src, role)) {
        if (!wanted.includes(role)) problems.push(`${where}.${role} applies only to ${[...ROLES_BY_TYPE].filter(([, r]) => r.includes(role)).map(([t]) => t).join(" and ")}`);
        else if (!isThumbprints(src[role])) problems.push(`${where}.${role} must be a non-empty array of RFC 7638 thumbprints`);
        else roles[role] = src[role];
      } else if (required.includes(role)) problems.push(`${where}.${role} is required for ${kind}`);
    }
    if (required.length > 0 && required.every((r) => has(roles, r)) && Object.keys(roles).length === wanted.filter((r) => has(src, r)).length && isThumbprints(member(src, "keys"))) {
      const union = new Set(Object.values(roles).flat());
      const have = new Set(src.keys);
      if (have.size !== union.size || ![...have].every((k) => union.has(k))) {
        const names = Object.keys(roles);
        problems.push(`${where}.keys must list exactly the keys of ${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`);
      }
    }
    if (has(src, "transparency")) {
      const t = src.transparency;
      if (kind !== "scitt-signed-statement") problems.push(`${where}.transparency applies only to scitt-signed-statement`);
      else if (!isObject(t)) problems.push(`${where}.transparency must be an object`);
      else {
        const tIssuer = member(t, "issuer");
        if (!(typeof tIssuer === "string" && tIssuer !== "")) problems.push(`${where}.transparency.issuer must be a non-empty string`);
        if (!isThumbprints(member(t, "keys"))) problems.push(`${where}.transparency.keys must be a non-empty array of RFC 7638 thumbprints`);
      }
    }
  });
  return problems;
}

// Every rule the profile breaks, in a fixed order, as short messages. The
// Python evaluator runs the same checks in the same order and writes the same
// messages, so both refuse the same profiles.
//
// A profile that uses `extends` inherits what it leaves out. `references` is
// false for such a profile before resolution, which checks only the members it
// declares and skips the required members it may inherit, the rule that a
// profile declares a signal or a rule, and the checks that follow a name to its
// declaration. The resolved profile is checked with `references` true.
function checkProfile(raw, references = true) {
  if (!isObject(raw)) return ["profile must be a JSON object"];
  if (hasLoneSurrogate(raw)) return ["profile holds a lone surrogate, which UTF-8 cannot carry"];
  const problems = [];
  for (const name of REQUIRED_MEMBERS) {
    if (!references && INHERITABLE_MEMBERS.includes(name)) continue;
    if (!has(raw, name)) problems.push(`missing required member ${name}`);
  }
  if (has(raw, "trp_id") && !(typeof raw.trp_id === "string" && TRP_ID.test(raw.trp_id))) {
    problems.push("trp_id must match [a-z0-9][a-z0-9-]*");
  }
  if (has(raw, "spec_version") && !(typeof raw.spec_version === "string" && raw.spec_version)) {
    problems.push("spec_version must be a non-empty string");
  }
  if (has(raw, "version") && !(typeof raw.version === "string" && VERSION.test(raw.version))) {
    problems.push("version must be MAJOR.MINOR.PATCH");
  }
  if (has(raw, "authority") && typeof raw.authority !== "string") problems.push("authority must be a string");
  if (has(raw, "scope") && !isObject(raw.scope)) problems.push("scope must be an object");

  const signalNames = new Set();
  let signals = has(raw, "scored_signals") ? raw.scored_signals : [];
  if (!Array.isArray(signals)) {
    problems.push("scored_signals must be an array");
    signals = [];
  }
  let rules = has(raw, "hard_rules") ? raw.hard_rules : [];
  if (!Array.isArray(rules)) {
    problems.push("hard_rules must be an array");
    rules = [];
  }
  if (signals.length === 0 && rules.length === 0) {
    if (references) problems.push("profile must declare at least one scored signal or hard rule");
  }
  signals.forEach((s, i) => {
    const where = `scored_signals[${i}]`;
    if (!isObject(s)) {
      problems.push(`${where} must be an object`);
      return;
    }
    const name = member(s, "signal");
    if (typeof name !== "string") problems.push(`${where}.signal must be a string`);
    else if (signalNames.has(name)) problems.push(`${where}.signal repeats the name ${name}`);
    else signalNames.add(name);
    const weight = member(s, "weight");
    if (has(s, "weight") && !(isNumber(weight) && weight >= 0)) problems.push(`${where}.weight must be a finite number of at least 0`);
    const direction = member(s, "direction");
    if (!SIGNAL_DIRECTIONS.includes(direction)) {
      problems.push(`${where}.direction must be higher_is_unsafe or lower_is_unsafe`);
    }
    let thresholdsOk = true;
    for (const t of ["warning_threshold", "critical_threshold"]) {
      if (!isNumber(member(s, t))) {
        problems.push(`${where}.${t} must be a finite number`);
        thresholdsOk = false;
      }
    }
    if (thresholdsOk && SIGNAL_DIRECTIONS.includes(direction)) {
      const w = s.warning_threshold;
      const c = s.critical_threshold;
      if ((direction === "higher_is_unsafe" && c < w) || (direction === "lower_is_unsafe" && c > w)) {
        problems.push(`${where}.critical_threshold must be at least as far ` +
          "in the unsafe direction as warning_threshold");
      }
    }
    if (has(s, "on_missing") && !ON_MISSING.includes(s.on_missing)) {
      problems.push(`${where}.on_missing must be ignore, critical or incomplete`);
    }
    if (has(s, "unit") && typeof s.unit !== "string") problems.push(`${where}.unit must be a string`);
    if (has(s, "final") && typeof s.final !== "boolean") problems.push(`${where}.final must be a boolean`);
  });

  const ruleNames = new Set();
  rules.forEach((r, i) => {
    const where = `hard_rules[${i}]`;
    if (!isObject(r)) {
      problems.push(`${where} must be an object`);
      return;
    }
    const name = member(r, "rule");
    if (!(typeof name === "string" && RULE_ID.test(name))) {
      problems.push(`${where}.rule must match [A-Za-z0-9][A-Za-z0-9_-]*`);
    } else if (ruleNames.has(name)) {
      problems.push(`${where}.rule repeats the name ${name}`);
    } else {
      ruleNames.add(name);
    }
    if (member(r, "condition") === "not_all_equal") {
      if (has(r, "field") || has(r, "value")) {
        problems.push(`${where} uses not_all_equal, which takes sources and no field or value`);
      }
      problems.push(...bindingProblems(r, where, raw, references));
    } else {
      if (typeof member(r, "field") !== "string") problems.push(`${where}.field must be a string`);
      if (has(r, "sources")) problems.push(`${where}.sources applies only to the condition not_all_equal`);
    }
    if (!CONDITIONS.includes(member(r, "condition"))) problems.push(`${where}.condition is not a defined condition`);
    if (!ACTIONS.includes(member(r, "action"))) {
      problems.push(`${where}.action must be halt, block_startup or require_review`);
    }
    if (has(r, "final") && typeof r.final !== "boolean") problems.push(`${where}.final must be a boolean`);
    if (has(r, "value") && !["string", "number", "boolean"].includes(valueType(r.value))) {
      problems.push(`${where}.value must be a string, a finite number within 2^53 or a boolean`);
    }
  });

  const bands = has(raw, "standing_bands") ? raw.standing_bands : undefined;
  const bandNames = new Set();
  const severities = new Set();
  if (has(raw, "standing_bands") && !(Array.isArray(bands) && bands.length > 0)) {
    problems.push("standing_bands must be an array with at least one band");
  }
  (Array.isArray(bands) ? bands : []).forEach((b, i) => {
    const where = `standing_bands[${i}]`;
    if (!isObject(b)) {
      problems.push(`${where} must be an object`);
      return;
    }
    const name = member(b, "band");
    if (typeof name !== "string") problems.push(`${where}.band must be a string`);
    else if (bandNames.has(name)) problems.push(`${where}.band repeats the name ${name}`);
    else bandNames.add(name);
    const sev = member(b, "severity");
    if (!(isInteger(sev) && sev >= 0 && sev <= 10)) problems.push(`${where}.severity must be an integer from 0 to 10`);
    else if (severities.has(sev)) problems.push(`${where}.severity repeats the severity ${sev}`);
    else severities.add(sev);
  });

  if (has(raw, "required_standing")) {
    const req = raw.required_standing;
    if (!isObject(req)) {
      problems.push("required_standing must be an object");
    } else {
      const floor = member(req, "minimum_acceptable_band");
      if (typeof floor !== "string") {
        problems.push("required_standing.minimum_acceptable_band must be a string");
      } else if (references && !bandNames.has(floor)) {
        problems.push(`required_standing.minimum_acceptable_band names the undeclared band ${floor}`);
      }
      let rbs = has(req, "response_bands") ? req.response_bands : [];
      if (!Array.isArray(rbs)) {
        problems.push("required_standing.response_bands must be an array");
        rbs = [];
      }
      rbs.forEach((rb, i) => {
        const where = `required_standing.response_bands[${i}]`;
        if (!isObject(rb)) {
          problems.push(`${where} must be an object`);
          return;
        }
        const band = member(rb, "band");
        if (typeof band !== "string") problems.push(`${where}.band must be a string`);
        else if (references && !bandNames.has(band)) problems.push(`${where}.band names the undeclared band ${band}`);
        if (!RESPONSES.includes(member(rb, "response"))) {
          problems.push(`${where}.response must be full, restricted, suspended or revoked`);
        }
      });
      if (has(req, "accepted_sources")) {
        let srcs = req.accepted_sources;
        if (!Array.isArray(srcs) || srcs.length === 0) {
          problems.push("required_standing.accepted_sources must be a non-empty array");
          srcs = [];
        }
        srcs.forEach((src, i) => {
          const where = `required_standing.accepted_sources[${i}]`;
          if (!isObject(src)) {
            problems.push(`${where} must be an object`);
            return;
          }
          const issuer = member(src, "issuer");
          if (typeof issuer !== "string" || issuer === "") problems.push(`${where}.issuer must be a non-empty string`);
          if (has(src, "keys")) {
            const keys = src.keys;
            if (!Array.isArray(keys) || keys.length === 0 || !keys.every((k) => typeof k === "string" && THUMBPRINT.test(k))) {
              problems.push(`${where}.keys must be a non-empty array of RFC 7638 thumbprints`);
            }
          } else if (typeof issuer === "string" && !issuer.startsWith("https://")) {
            problems.push(`${where}.keys is required when the issuer is not an https URI`);
          }
        });
      }
      if (has(req, "trust_anchors")) {
        let anchors = req.trust_anchors;
        if (!Array.isArray(anchors) || anchors.length === 0) {
          problems.push("required_standing.trust_anchors must be a non-empty array");
          anchors = [];
        }
        anchors.forEach((anchor, i) => {
          const where = `required_standing.trust_anchors[${i}]`;
          if (!isObject(anchor)) {
            problems.push(`${where} must be an object`);
            return;
          }
          const issuer = member(anchor, "issuer");
          if (typeof issuer !== "string" || issuer === "") problems.push(`${where}.issuer must be a non-empty string`);
          const key = member(anchor, "key");
          if (!(typeof key === "string" && THUMBPRINT.test(key))) problems.push(`${where}.key must be an RFC 7638 thumbprint`);
        });
      }
      problems.push(...partyProblems(req));
    }
  }

  if (has(raw, "drift")) {
    const drift = raw.drift;
    if (!isObject(drift)) {
      problems.push("drift must be an object");
    } else {
      const window = member(drift, "window");
      if (!(isInteger(window) && window >= 2)) problems.push("drift.window must be an integer of at least 2");
      let names = member(drift, "signals");
      if (!Array.isArray(names)) {
        problems.push("drift.signals must be an array");
        names = [];
      }
      names.forEach((n, i) => {
        if (typeof n !== "string") problems.push(`drift.signals[${i}] must be a string`);
        else if (references && !signalNames.has(n)) problems.push(`drift.signals[${i}] names the undeclared signal ${n}`);
      });
    }
  }

  const start = instant(member(raw, "valid_from"));
  const end = instant(member(raw, "valid_to"));
  for (const [name, value] of [["valid_from", start], ["valid_to", end]]) {
    if (has(raw, name) && value === null) problems.push(`${name} must be an RFC 3339 date-time`);
  }
  if (start !== null && end !== null && compareInstants(end, start) < 0) problems.push("valid_to must be at or after valid_from");
  if (has(raw, "critical_extensions")) {
    const crit = raw.critical_extensions;
    const BAD_LIST = "critical_extensions must be a non-empty array of unique strings";
    if (!Array.isArray(crit) || crit.length === 0 || !crit.every((c) => typeof c === "string") ||
        new Set(crit).size !== crit.length) {
      problems.push(BAD_LIST);
    } else {
      crit.forEach((name, i) => {
        if (!(name.startsWith("x_") || NAMESPACED.test(name))) {
          problems.push(`critical_extensions[${i}] must name an extension member (x_ or a URI key)`);
        } else if (references && !has(raw, name)) {
          problems.push(`critical_extensions[${i}] names ${name}, which is not present in the profile`);
        }
      });
    }
  }
  if (has(raw, "evidence_sources")) {
    const ruleFields = new Set(rules.filter((r) => isObject(r) && typeof member(r, "field") === "string").map((r) => r.field));
    for (const r of rules) {
      if (isObject(r) && member(r, "condition") === "not_all_equal" && Array.isArray(member(r, "sources"))) {
        for (const entry of r.sources) {
          const path = isObject(entry) ? member(entry, "path") : undefined;
          if (typeof path === "string" && path.startsWith("/") && path.split("/").length === 2) {
            ruleFields.add(path.slice(1).replace(/~1/g, "/").replace(/~0/g, "~"));
          }
        }
      }
    }
    problems.push(...evidenceSourceProblems(raw, references, signalNames, ruleFields));
  }
  if (references) problems.push(...experimentalProblems(raw, signals, rules));
  problems.push(...shapeProblems(raw));
  return problems;
}

// --- Inheritance (Section 7) ------------------------------------------------

const MAX_EXTENDS_DEPTH = 16;  // the most bases one chain of `extends` may name
const MAX_PROFILE_FILE_BYTES = 4 * 1024 * 1024;  // a larger file is never read as a base
const SKIPPED_FOLDERS = [".git", "node_modules"];  // the lookup never descends into these

// The packs folder beside this file's folder, in a source checkout and in an installed package.
function packagedPacksDir() {
  return path.resolve(__dirname, "..", "packs");
}

// Every *.json file under a folder, in a fixed order. The walk skips links,
// hidden version control folders and node_modules, and reads no file above
// MAX_PROFILE_FILE_BYTES.
function jsonFiles(folder, found = []) {
  let entries;
  try {
    entries = fs.readdirSync(folder, { withFileTypes: true });
  } catch (err) {
    return found;
  }
  const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  entries.sort(byName);
  for (const e of entries) {
    if (e.isFile() && !e.isSymbolicLink() && e.name.endsWith(".json")) {
      const full = path.join(folder, e.name);
      try {
        if (fs.statSync(full).size <= MAX_PROFILE_FILE_BYTES) found.push(full);
      } catch (err) {
        // an unreadable file is not a base
      }
    }
  }
  for (const e of entries) {
    if (e.isDirectory() && !e.isSymbolicLink() && !SKIPPED_FOLDERS.includes(e.name)) {
      jsonFiles(path.join(folder, e.name), found);
    }
  }
  return found;
}

// The profiles found in the lookup folders, read once and in a fixed order.
class BaseIndex {
  constructor(folders) {
    this.entries = [];
    const seen = new Set();
    for (const folder of folders) {
      let isDir = false;
      try { isDir = fs.statSync(folder).isDirectory(); } catch (err) { isDir = false; }
      if (!isDir) continue;
      for (const file of jsonFiles(folder)) {
        let real;
        try { real = fs.realpathSync(file); } catch (err) { continue; }
        if (seen.has(real)) continue;
        seen.add(real);
        let doc;
        try {
          doc = loadJson(file);
        } catch (err) {
          if (err instanceof InvalidJsonError || err.code) continue;
          throw err;
        }
        if (isObject(doc) && typeof member(doc, "trp_id") === "string" && typeof member(doc, "version") === "string") {
          this.entries.push([doc.trp_id, doc.version, doc]);
        }
      }
    }
  }

  // The first profile with this trp_id and version, and the sorted versions found for the trp_id.
  find(trpId, version) {
    const versions = new Set();
    for (const [id, v, doc] of this.entries) {
      if (id === trpId) {
        if (v === version) return [doc, []];
        versions.add(v);
      }
    }
    return [null, [...versions].sort()];
  }
}

function containsUnsafeInteger(value) {
  if (value instanceof UnsafeInteger) return true;
  if (Array.isArray(value)) return value.some(containsUnsafeInteger);
  if (value !== null && typeof value === "object") return Object.keys(value).some((k) => containsUnsafeInteger(value[k]));
  return false;
}

// The digest of a profile as vtr/spec.md defines it: SHA-256 of the RFC 8785
// canonical form, written as base64url without padding. A profile that holds
// a number with no canonical form has no digest, and this returns null.
function profileDigest(raw) {
  try {
    if (containsUnsafeInteger(raw)) return null;
    return crypto.createHash("sha256").update(canonicalJson(raw), "utf8").digest("base64url");
  } catch (err) {
    return null;
  }
}

// The digest of a pack, the one a review signs: the profile digest of the profile without x_pack.review and
// x_pack.status, because both members record the review state that follows from signed reviews.
function packDigest(profile) {
  const copied = cloneJson(profile);
  const meta = member(copied, "x_pack");
  if (isObject(meta)) {
    delete meta.review;
    delete meta.status;
  }
  return profileDigest(copied);
}

// The pack digest in the form of the digest member of an extends reference and of a catalog entry, the word
// sha256, a colon and the same SHA-256 bytes as packDigest in 64 lowercase hexadecimal characters.
function packDigestPin(profile) {
  const text = packDigest(profile);
  return text === null ? null : "sha256:" + Buffer.from(text, "base64url").toString("hex");
}

// --- Strictness (Section 7.3) -----------------------------------------------

const ACTION_RANK = { require_review: 1, block_startup: 2, halt: 3 };
const RESPONSE_RANK = { full: 0, restricted: 1, suspended: 2, revoked: 3 };
const ON_MISSING_RANK = { ignore: 0, incomplete: 1, critical: 2 };
const MAX_COMPOSED_BASES = 64;  // the most distinct bases one resolution may read
const MAX_EXTENDS_BASES = 16;  // the most bases one extends array may name
const KINDS = [
  ["scored_signals", "signal", "scored signal"],
  ["hard_rules", "rule", "hard rule"],
];

// A copy of a JSON value that shares nothing with the original.
function cloneJson(value) {
  if (Array.isArray(value)) return value.map(cloneJson);
  if (isObject(value)) {
    const out = {};
    for (const k of Object.keys(value)) setOwn(out, k, cloneJson(value[k]));
    return out;
  }
  return value;
}

// The canonical form of an entry without final, reason and extension members.
function definitionOf(entry) {
  const out = {};
  for (const k of Object.keys(entry)) {
    if (k === "final" || k === "reason" || k.startsWith("x_") || NAMESPACED.test(k)) continue;
    setOwn(out, k, entry[k]);
  }
  return canonicalJson(out);
}

// The values a rule treats as a violation, as [kind, type, value].
function violationSet(rule) {
  const cond = rule.condition;
  if (cond === "is_true") return ["eq", "boolean", true];
  if (cond === "is_false") return ["eq", "boolean", false];
  const value = member(rule, "value");
  const kind = { equals: "eq", not_equals: "ne", less_than: "lt", greater_than: "gt" }[cond];
  const vtype = valueType(value);
  if (kind === undefined || vtype === "other") return ["none", "other", null];
  if (vtype === "boolean" && kind === "ne") return ["eq", "boolean", !value];
  return [kind, vtype, value];
}

// Whether the violation set a includes every value of the violation set b.
function containsSet(a, b) {
  const [ka, ta, va] = a;
  const [kb, tb, vb] = b;
  if (ka === "none" || kb === "none" || ta !== tb) return false;
  if (ta === "boolean") return ka === "eq" && kb === "eq" && va === vb;
  if (ka === "eq") return kb === "eq" && va === vb;
  if (ka === "ne") {
    if (kb === "eq") return va !== vb;
    if (kb === "ne") return va === vb;
    if (ta !== "number") return false;
    return kb === "lt" ? va >= vb : va <= vb;
  }
  if (ta !== "number") return false;
  if (ka === "lt") return (kb === "lt" && va >= vb) || (kb === "eq" && vb < va);
  return (kb === "gt" && va <= vb) || (kb === "eq" && vb > va);
}

function sourceKeys(rule) {
  return new Set((member(rule, "sources") || []).map((e) => JSON.stringify([e.source, e.path])));
}

function isSubset(a, b) {
  for (const x of a) if (!b.has(x)) return false;
  return true;
}

// The members in which child is strictly less strict than base, where the two compare.
function weakerMembers(kind, child, base) {
  const out = [];
  if (kind === "hard_rules") {
    if (ACTION_RANK[child.action] < ACTION_RANK[base.action]) out.push("action");
    if (child.condition === "not_all_equal" && base.condition === "not_all_equal") {
      const cs = sourceKeys(child);
      const bs = sourceKeys(base);
      if (cs.size < bs.size && isSubset(cs, bs)) out.push("sources");
    } else if (child.condition !== "not_all_equal" && base.condition !== "not_all_equal" &&
               member(child, "field") === member(base, "field")) {
      const cset = violationSet(child);
      const bset = violationSet(base);
      if (containsSet(bset, cset) && !containsSet(cset, bset)) out.push(child.condition !== base.condition ? "condition" : "value");
    }
    return out;
  }
  if (ON_MISSING_RANK[member(child, "on_missing") || "incomplete"] < ON_MISSING_RANK[member(base, "on_missing") || "incomplete"]) out.push("on_missing");
  if (member(child, "weight") === 0 && (has(base, "weight") ? base.weight : 1) !== 0) out.push("weight");
  if (child.direction === base.direction && (member(child, "unit") || "") === (member(base, "unit") || "")) {
    const sign = child.direction === "lower_is_unsafe" ? 1 : -1;
    for (const name of ["warning_threshold", "critical_threshold"]) {
      if (sign * child[name] < sign * base[name]) out.push(name);
    }
  }
  return out;
}

// Whether entry a is at least as strict as entry b (Section 7.3).
function atLeastAsStrict(kind, a, b) {
  if (weakerMembers(kind, a, b).length > 0) return false;
  if (kind === "hard_rules") {
    if (a.condition === "not_all_equal" || b.condition === "not_all_equal") {
      return a.condition === b.condition && isSubset(sourceKeys(b), sourceKeys(a));
    }
    return member(a, "field") === member(b, "field") && containsSet(violationSet(a), violationSet(b));
  }
  return a.direction === b.direction && (member(a, "unit") || "") === (member(b, "unit") || "");
}

function bandSeverity(bands, name) {
  for (const b of Array.isArray(bands) ? bands : []) {
    if (isObject(b) && member(b, "band") === name) return member(b, "severity");
  }
  return undefined;
}

// The required_standing members in which child is less strict than base.
function standingWeaker(child, base, bands) {
  const out = [];
  const cs = bandSeverity(bands, member(child, "minimum_acceptable_band"));
  const bs = bandSeverity(bands, member(base, "minimum_acceptable_band"));
  if (cs !== undefined && bs !== undefined && cs > bs) out.push("required_standing.minimum_acceptable_band");
  const childResp = new Map((member(child, "response_bands") || []).map((rb) => [rb.band, rb.response]));
  for (const rb of member(base, "response_bands") || []) {
    const got = childResp.get(rb.band);
    if (got === undefined || RESPONSE_RANK[got] < RESPONSE_RANK[rb.response]) {
      out.push(`required_standing.response_bands[${rb.band}]`);
    }
  }
  return out;
}

// The merge of required_standing from two bases. The later base replaces members whole,
// except that the minimum band and each response take the stricter value.
function stricterStanding(early, late, bands) {
  const merged = cloneJson(early);
  for (const name of Object.keys(late)) {
    if (name !== "minimum_acceptable_band" && name !== "response_bands") setOwn(merged, name, cloneJson(late[name]));
  }
  if (has(late, "minimum_acceptable_band")) {
    const e = member(early, "minimum_acceptable_band");
    const l = late.minimum_acceptable_band;
    const es = bandSeverity(bands, e);
    const ls = bandSeverity(bands, l);
    setOwn(merged, "minimum_acceptable_band", (es !== undefined && ls !== undefined && es < ls) ? e : l);
  }
  if (has(late, "response_bands")) {
    const out = has(merged, "response_bands") ? merged.response_bands.slice() : [];
    const pos = new Map(out.map((rb, i) => [rb.band, i]));
    for (const rb of late.response_bands) {
      if (pos.has(rb.band)) {
        if (RESPONSE_RANK[rb.response] > RESPONSE_RANK[out[pos.get(rb.band)].response]) out[pos.get(rb.band)] = cloneJson(rb);
      } else {
        pos.set(rb.band, out.length);
        out.push(cloneJson(rb));
      }
    }
    setOwn(merged, "response_bands", out);
  }
  return merged;
}

// --- Provenance and coverage (Section 7.4) ----------------------------------

const docName = (doc) => `${doc.trp_id}@${doc.version}`;

function unionBy(a, b, keyOf = (x) => x) {
  const seen = new Set(a.map(keyOf));
  const out = a.slice();
  for (const x of b) {
    if (!seen.has(keyOf(x))) {
      seen.add(keyOf(x));
      out.push(x);
    }
  }
  return out;
}
const coverKey = (c) => JSON.stringify(c);

// The [framework, version, identifier] clauses the x_pack crosswalk of a profile gives a requirement.
function docCovers(doc, requirement) {
  const out = [];
  const meta = member(doc, "x_pack");
  const cross = isObject(meta) ? member(meta, "crosswalk") : undefined;
  for (const fw of Array.isArray(cross) ? cross : []) {
    if (!(isObject(fw) && typeof member(fw, "framework") === "string" && typeof member(fw, "version") === "string" &&
          Array.isArray(member(fw, "mappings")))) continue;
    for (const m of fw.mappings) {
      if (isObject(m) && member(m, "requirement") === requirement && Array.isArray(member(m, "identifiers"))) {
        for (const ident of m.identifiers) {
          if (typeof ident === "string" && !out.some((c) => coverKey(c) === coverKey([fw.framework, fw.version, ident]))) {
            out.push([fw.framework, fw.version, ident]);
          }
        }
      }
    }
  }
  return out;
}

function newProv(doc, idkey, entry) {
  const name = docName(doc);
  return { origin: name, contrib: [name], covers: docCovers(doc, entry[idkey]) };
}

function cloneProv(p) {
  return { origin: p.origin, contrib: p.contrib.slice(), covers: p.covers.map((c) => c.slice()) };
}

function addProv(into, from) {
  into.contrib = unionBy(into.contrib, from.contrib);
  into.covers = unionBy(into.covers, from.covers, coverKey);
}

// A resolution holds the profile, the provenance by list member and identifier, and the bases read.
function makeResolution(profile, prov, bases) {
  return { profile, prov, bases };
}

function refsOf(raw) {
  return Array.isArray(raw.extends) ? raw.extends : [raw.extends];
}

function finalError(filePath, label, ident, finalOrigin, otherOrigin) {
  return new InvalidProfileError(
    `${filePath}: ${label} ${ident} from base ${finalOrigin} is final and base ${otherOrigin} gives it a different definition`);
}

// Merge the entries of one list member across bases in array order (Section 7.3).
function mergeEntries(key, idkey, label, states, filePath) {
  const order = [];
  const variants = new Map();
  let present = false;
  for (const st of states) {
    if (!has(st.profile, key)) continue;
    present = true;
    for (const entry of st.profile[key]) {
      const ident = entry[idkey];
      const neu = { entry: cloneJson(entry), prov: cloneProv(st.prov.get(key).get(ident)) };
      if (!variants.has(ident)) {
        order.push(ident);
        variants.set(ident, [neu]);
        continue;
      }
      const current = variants.get(ident);
      const same = current.find((v) => definitionOf(v.entry) === definitionOf(neu.entry));
      if (same !== undefined) {
        addProv(same.prov, neu.prov);
        if (member(neu.entry, "final") === true) setOwn(same.entry, "final", true);
        continue;
      }
      const newFinal = member(neu.entry, "final") === true;
      const dominating = current.find((v) => atLeastAsStrict(key, v.entry, neu.entry) &&
        !(newFinal && member(v.entry, "final") !== true && atLeastAsStrict(key, neu.entry, v.entry)));
      if (dominating !== undefined) {
        if (member(neu.entry, "final") === true) throw finalError(filePath, label, ident, neu.prov.origin, dominating.prov.origin);
        addProv(dominating.prov, neu.prov);
        continue;
      }
      const keep = [];
      for (const v of current) {
        if (atLeastAsStrict(key, neu.entry, v.entry)) {
          if (member(v.entry, "final") === true) throw finalError(filePath, label, ident, v.prov.origin, neu.prov.origin);
          addProv(neu.prov, v.prov);
        } else keep.push(v);
      }
      if (member(neu.entry, "final") === true && keep.length > 0) {
        throw finalError(filePath, label, ident, neu.prov.origin, keep[0].prov.origin);
      }
      for (const v of keep) {
        if (member(v.entry, "final") === true) throw finalError(filePath, label, ident, v.prov.origin, neu.prov.origin);
      }
      variants.set(ident, keep.concat([neu]));
    }
  }
  if (!present) return [null, new Map(), new Map()];
  const merged = [];
  const prov = new Map();
  const conflicts = new Map();
  for (const ident of order) {
    const vs = variants.get(ident);
    merged.push(vs[0].entry);
    prov.set(ident, vs[0].prov);
    if (vs.length > 1) conflicts.set(ident, vs);
  }
  return [merged, prov, conflicts];
}

// Merge resolved bases in array order. A later base replaces a single-valued member, except
// that required_standing takes the stricter minimum band and responses.
function mergeBases(states, filePath) {
  const profile = {};
  for (const st of states) {
    for (const name of Object.keys(st.profile)) {
      const value = st.profile[name];
      if (KINDS.some((k) => k[0] === name)) continue;
      if (name === "critical_extensions") {
        const have = has(profile, name) ? profile[name] : [];
        setOwn(profile, name, have.concat(value.filter((c) => !have.includes(c))));
      } else if (name === "required_standing" && has(profile, name) && isObject(profile[name])) {
        const bands = has(st.profile, "standing_bands") ? st.profile.standing_bands : member(profile, "standing_bands");
        setOwn(profile, name, stricterStanding(profile[name], value, bands));
      } else setOwn(profile, name, cloneJson(value));
    }
  }
  const prov = new Map();
  const conflicts = new Map();
  for (const [key, idkey, label] of KINDS) {
    const [merged, p, c] = mergeEntries(key, idkey, label, states, filePath);
    if (merged !== null) {
      setOwn(profile, key, merged);
      prov.set(key, p);
      if (c.size > 0) conflicts.set(key, c);
    }
  }
  let bases = [];
  for (const st of states) bases = unionBy(bases, st.bases);
  return [makeResolution(profile, prov, bases), conflicts];
}

// Apply a profile over its merged bases (Section 7.3).
function applyChild(raw, name, base, conflicts, filePath) {
  const profile = cloneJson(base.profile);
  const prov = new Map();
  for (const [k, m] of base.prov) prov.set(k, new Map([...m].map(([id, p]) => [id, cloneProv(p)])));
  const bands = has(raw, "standing_bands") ? raw.standing_bands : member(profile, "standing_bands");
  for (const memberName of Object.keys(raw)) {
    const value = raw[memberName];
    if (memberName === "extends") continue;
    const kind = KINDS.find((k) => k[0] === memberName);
    if (kind !== undefined) {
      const [, idkey, label] = kind;
      const entries = member(profile, memberName);
      const existing = new Map((entries || []).map((e, i) => [e[idkey], i]));
      const merged = entries !== undefined ? entries.slice() : [];
      if (!prov.has(memberName)) prov.set(memberName, new Map());
      const mprov = prov.get(memberName);
      for (const entry of value) {
        const ident = entry[idkey];
        const newProvenance = newProv(raw, idkey, entry);
        if (!existing.has(ident)) {
          existing.set(ident, merged.length);
          merged.push(cloneJson(entry));
          mprov.set(ident, newProvenance);
          continue;
        }
        const at = existing.get(ident);
        const found = conflicts.has(memberName) ? conflicts.get(memberName).get(ident) : undefined;
        if (found !== undefined) {
          for (const v of found) {
            if (member(v.entry, "final") === true) {
              throw new InvalidProfileError(`${filePath}: ${name} replaces ${label} ${ident}, which base ${v.prov.origin} marks final`);
            }
          }
          for (const v of found) {
            const weak = weakerMembers(memberName, entry, v.entry);
            if (weak.length > 0) {
              throw new InvalidProfileError(`${filePath}: ${name} weakens ${label} ${ident} of base ${v.prov.origin} in ${weak.join(", ")}`);
            }
            if (!atLeastAsStrict(memberName, entry, v.entry)) {
              throw new InvalidProfileError(
                `${filePath}: ${name} declares ${label} ${ident}, which is not at least as strict as the definition in base ${v.prov.origin}`);
            }
          }
          for (const v of found) addProv(newProvenance, v.prov);
          conflicts.get(memberName).delete(ident);
          merged[at] = cloneJson(entry);
          mprov.set(ident, newProvenance);
          continue;
        }
        const old = merged[at];
        const oldProv = mprov.get(ident);
        if (definitionOf(old) === definitionOf(entry)) {
          let next = entry;
          if (member(old, "final") === true && member(entry, "final") !== true) {
            next = cloneJson(entry);
            setOwn(next, "final", true);
          }
          merged[at] = cloneJson(next);
          const combined = { origin: oldProv.origin, contrib: newProvenance.contrib, covers: newProvenance.covers };
          addProv(combined, oldProv);
          mprov.set(ident, combined);
          continue;
        }
        if (member(old, "final") === true) {
          throw new InvalidProfileError(`${filePath}: ${name} replaces ${label} ${ident}, which base ${oldProv.origin} marks final`);
        }
        const weak = weakerMembers(memberName, entry, old);
        if (weak.length > 0) {
          throw new InvalidProfileError(`${filePath}: ${name} weakens ${label} ${ident} of base ${oldProv.origin} in ${weak.join(", ")}`);
        }
        if (atLeastAsStrict(memberName, entry, old)) addProv(newProvenance, oldProv);
        merged[at] = cloneJson(entry);
        mprov.set(ident, newProvenance);
      }
      setOwn(profile, memberName, merged);
    } else if (memberName === "critical_extensions") {
      const have = has(profile, memberName) ? profile[memberName] : [];
      setOwn(profile, memberName, have.concat(value.filter((c) => !have.includes(c))));
    } else if (memberName === "required_standing" && has(profile, memberName) && isObject(profile[memberName])) {
      const weak = standingWeaker(value, profile[memberName], bands);
      if (weak.length > 0) throw new InvalidProfileError(`${filePath}: ${name} weakens a base in ${weak.join(", ")}`);
      setOwn(profile, memberName, cloneJson(value));
    } else {
      setOwn(profile, memberName, cloneJson(value));
    }
  }
  for (const [key, , label] of KINDS) {
    const left = conflicts.get(key);
    if (left === undefined) continue;
    for (const [ident, vs] of left) {
      throw new InvalidProfileError(
        `${filePath}: bases ${vs.map((v) => v.prov.origin).join(" and ")} define ${label} ${ident} differently, and ${name} must declare it at least as strict as each`);
    }
  }
  return makeResolution(profile, prov, base.bases);
}

// Refuses a base whose digest differs from the digest the reference pins. A reference with no digest member pins nothing.
function checkPin(ref, baseName, actual, filePath) {
  const want = member(ref, "digest");
  if (want !== undefined && want !== actual) {
    throw new InvalidProfileError(`${filePath}: extends base digest mismatch: ${baseName} expected ${want} and found ${actual}`);
  }
}

function resolveDoc(doc, ancestry, ctx) {
  const name = docName(doc);
  const filePath = ctx.path;
  if (!has(doc, "extends")) {
    const profile = cloneJson(doc);
    const prov = new Map();
    for (const [key, idkey] of KINDS) {
      if (has(profile, key)) prov.set(key, new Map(profile[key].map((e) => [e[idkey], newProv(doc, idkey, e)])));
    }
    return makeResolution(profile, prov, []);
  }
  const states = [];
  for (const ref of refsOf(doc)) {
    const baseName = `${ref.trp_id}@${ref.version}`;
    if (ancestry.length - 1 >= MAX_EXTENDS_DEPTH) {
      throw new InvalidProfileError(`${filePath}: extends chain is deeper than ${MAX_EXTENDS_DEPTH} levels`);
    }
    if (ancestry.includes(baseName)) {
      throw new InvalidProfileError(`${filePath}: extends cycle: ` + ancestry.concat([baseName]).join(" -> "));
    }
    if (ctx.cache.has(baseName)) {
      checkPin(ref, baseName, ctx.pins.get(baseName), filePath);
      states.push(ctx.cache.get(baseName));
      continue;
    }
    if (ctx.index === null) ctx.index = new BaseIndex(ctx.folders);
    const [base, versions] = ctx.index.find(ref.trp_id, ref.version);
    if (base === null) {
      if (versions.length > 0) {
        throw new InvalidProfileError(
          `${filePath}: extends base version mismatch: ${baseName} was requested ` +
          `and only ${ref.trp_id} versions ${versions.join(", ")} were found`);
      }
      throw new InvalidProfileError(`${filePath}: extends base not found: ${baseName}`);
    }
    const actual = packDigestPin(base) ?? "no digest, because the base holds a number with no canonical form";
    ctx.pins.set(baseName, actual);
    checkPin(ref, baseName, actual, filePath);
    const problems = checkProfile(base, !has(base, "extends"));
    if (problems.length > 0) {
      throw new InvalidProfileError(`${filePath}: invalid base profile ${baseName}: ` + problems.join("; "));
    }
    ctx.count += 1;
    if (ctx.count > MAX_COMPOSED_BASES) {
      throw new InvalidProfileError(`${filePath}: extends reads more than ${MAX_COMPOSED_BASES} bases`);
    }
    const inner = resolveDoc(base, ancestry.concat([baseName]), ctx);
    const st = makeResolution(inner.profile, inner.prov, unionBy(inner.bases, [baseName]));
    ctx.cache.set(baseName, st);
    states.push(st);
  }
  const [merged, conflicts] = mergeBases(states, filePath);
  return applyChild(doc, name, merged, conflicts, filePath);
}

// The resolved profile, the provenance by list member and identifier, and the bases read.
function resolveWithProvenance(raw, filePath = "profile", baseDirs = [], profileDir = null) {
  if (!isObject(raw) || !has(raw, "extends")) {
    const problems = checkProfile(raw);
    if (problems.length > 0) throw new InvalidProfileError(`${filePath}: invalid profile: ` + problems.join("; "));
    const res = resolveDoc(raw, [docName(raw)], { path: filePath });
    return [res.profile, res.prov, []];
  }
  let problems = checkProfile(raw, false);
  if (problems.length > 0) throw new InvalidProfileError(`${filePath}: invalid profile: ` + problems.join("; "));
  const folders = baseDirs.slice();
  if (profileDir !== null) folders.push(profileDir);
  folders.push(packagedPacksDir());
  const ctx = { path: filePath, folders, index: null, cache: new Map(), pins: new Map(), count: 0 };
  const res = resolveDoc(raw, [docName(raw)], ctx);
  problems = checkProfile(res.profile);
  if (problems.length > 0) throw new InvalidProfileError(`${filePath}: invalid resolved profile: ` + problems.join("; "));
  return [res.profile, res.prov, res.bases];
}

// The profile that Section 7 inheritance produces from `raw`, with no
// `extends` member and every inherited field in place. A profile without
// `extends` is checked and returned as it is. Bases come from the folders in
// `baseDirs`, then `profileDir`, then the packs folder of this package,
// with no network lookup. Every failure throws InvalidProfileError with a
// message the Python evaluator repeats.
function resolveProfile(raw, filePath = "profile", baseDirs = [], profileDir = null) {
  if (!isObject(raw) || !has(raw, "extends")) {
    const problems = checkProfile(raw);
    if (problems.length > 0) throw new InvalidProfileError(`${filePath}: invalid profile: ` + problems.join("; "));
    return raw;
  }
  return resolveWithProvenance(raw, filePath, baseDirs, profileDir)[0];
}

function coverRecords(covers) {
  const out = [];
  for (const [fw, ver, ident] of covers) {
    let rec = out.find((r) => r.framework === fw && r.version === ver);
    if (rec === undefined) {
      rec = { framework: fw, version: ver, identifiers: [] };
      out.push(rec);
    }
    rec.identifiers.push(ident);
  }
  return out;
}

function splitName(n) {
  const at = n.lastIndexOf("@");
  return { trp_id: n.slice(0, at), version: n.slice(at + 1) };
}

// The resolved profile with the x_composition member (Section 7.4).
function composeProfile(raw, filePath = "profile", baseDirs = [], profileDir = null) {
  const [profile, prov, bases] = resolveWithProvenance(raw, filePath, baseDirs, profileDir);
  const record = {};
  setOwn(record, "version", 1);
  setOwn(record, "bases", bases.map(splitName));
  for (const [key, idkey] of KINDS) {
    if (!has(profile, key)) continue;
    const table = {};
    for (const entry of profile[key]) {
      const p = prov.get(key).get(entry[idkey]);
      setOwn(table, entry[idkey], { contributed_by: p.contrib.map(splitName), covers: coverRecords(p.covers) });
    }
    setOwn(record, key, table);
  }
  const out = cloneJson(profile);
  if (isObject(raw) && has(raw, "extends") && !has(raw, "x_pack")) delete out.x_pack;
  setOwn(out, "x_composition", record);
  return out;
}

// Clauses covered by at least one requirement, by framework, and the requirements with no clause.
function coverageTable(composed) {
  const record = composed.x_composition;
  const frameworks = [];
  const uncovered = [];
  for (const [key, idkey] of KINDS) {
    for (const entry of member(composed, key) || []) {
      const ident = entry[idkey];
      const covers = record[key][ident].covers;
      if (covers.length === 0) uncovered.push(ident);
      for (const rec of covers) {
        let fw = frameworks.find((f) => f.framework === rec.framework && f.version === rec.version);
        if (fw === undefined) {
          fw = { framework: rec.framework, version: rec.version, clauses: [] };
          frameworks.push(fw);
        }
        for (const clause of rec.identifiers) {
          let row = fw.clauses.find((c) => c.clause === clause);
          if (row === undefined) {
            row = { clause, requirements: [] };
            fw.clauses.push(row);
          }
          row.requirements.push(ident);
        }
      }
    }
  }
  return { frameworks, requirements_without_clause: uncovered };
}

// The resolved profile document in a file.
function loadResolved(filePath, baseDirs = []) {
  return resolveProfile(loadJson(filePath), filePath, baseDirs, path.dirname(path.resolve(filePath)));
}

// A profile from an already parsed profile document. Inheritance resolves first.
function profileFromObject(raw, filePath = "profile", baseDirs = [], profileDir = null) {
  raw = resolveProfile(raw, filePath, baseDirs, profileDir);
  if (!SPEC_VERSION.test(raw.spec_version)) {
    throw new UnsupportedProfileError(
      `${filePath}: profile targets specification version ${raw.spec_version}, ` +
      `and this reference evaluator reads versions ${SUPPORTED_SPEC_VERSIONS}. ` +
      "Section 3.1 requires rejecting a version the consumer does not support."
    );
  }
  if (has(raw, "critical_extensions")) {
    throw new UnsupportedProfileError(`${filePath}: critical extension not supported: ${raw.critical_extensions[0]}`);
  }

  const scoredSignals = (raw.scored_signals || []).map((s) => ({
    signal: s.signal,
    weight: has(s, "weight") ? s.weight : 1, // Section 3.3: an absent weight is 1
    direction: s.direction,
    warningThreshold: s.warning_threshold,
    criticalThreshold: s.critical_threshold,
    unit: s.unit || "",
    onMissing: s.on_missing || "incomplete",
    experimental: s.experimental === true, // Section 17.10: the signal contributes at most the middle band
  }));

  const hardRules = (raw.hard_rules || []).map((r) => ({
    rule: r.rule,
    fieldName: r.field,
    condition: r.condition,
    value: r.value !== undefined ? r.value : null,
    action: r.action,
    sources: (r.sources || []).map((e) => [e.source, e.path]),
  }));

  const standingBands = (raw.standing_bands || []).map((b) => ({
    band: b.band,
    severity: b.severity,
    rangeDesc: b.range || "",
  }));

  const drift = raw.drift || {};
  const req = raw.required_standing || {};
  // A Map, so a band named after an Object.prototype member such as
  // constructor or __proto__ is an ordinary key.
  const responseBands = new Map();
  for (const rb of req.response_bands || []) {
    responseBands.set(rb.band, rb.response);
  }

  return {
    trpId: raw.trp_id,
    specVersion: raw.spec_version || "",
    version: raw.version || "",
    name: raw.name || "",
    scoredSignals,
    hardRules,
    standingBands,
    minimumAcceptableBand: req.minimum_acceptable_band || "",
    driftWindow: drift.window || 0,
    driftSignals: drift.signals || [],
    responseBands,
    validFrom: instant(member(raw, "valid_from")),
    validTo: instant(member(raw, "valid_to")),
    digest: profileDigest(raw),
  };
}

// --- Signal severity --------------------------------------------------------

// Unsafe distance over the width of the warning range, from 0 at the warning
// threshold to 1 at the critical threshold. When thresholds or values lie so
// far apart that a difference overflows to infinity, the same ratio is taken
// over halves, which gives the same result wherever no difference overflows.
function signalSeverity(sig, value) {
  let w = sig.warningThreshold;
  let c = sig.criticalThreshold;
  let v = value;
  if (sig.direction === "lower_is_unsafe") {
    w = -w; c = -c; v = -v;
  }
  let denom = c - w;
  if (denom === 0) return v <= w ? 0.0 : 1.0;
  let num = v - w;
  if (!(Number.isFinite(num) && Number.isFinite(denom))) {
    num = v / 2 - w / 2;
    denom = c / 2 - w / 2;
  }
  const raw = num / denom;
  if (Number.isNaN(raw)) return 1.0;
  return Math.max(0.0, Math.min(1.0, raw));
}

// --- Hard rule evaluation ---------------------------------------------------

// The type the inspected field must have for this rule's condition.
function expectedType(rule) {
  if (rule.condition === "not_all_equal") return "string";
  if (rule.condition === "is_true" || rule.condition === "is_false") return "boolean";
  if (rule.condition === "less_than" || rule.condition === "greater_than") return "number";
  return valueType(rule.value);
}

// Three-valued check: triggered, not_triggered or inconclusive.
// The reason is "missing" or "type_mismatch" when inconclusive, else null.
function ruleCheck(rule, signals) {
  if (rule.condition === "not_all_equal") return boundCheck(rule, signals);
  if (!Object.prototype.hasOwnProperty.call(signals, rule.fieldName)) {
    return { outcome: "inconclusive", reason: "missing" };
  }
  const actual = signals[rule.fieldName];
  const expected = expectedType(rule);
  if (expected === "other" || valueType(actual) !== expected) {
    return { outcome: "inconclusive", reason: "type_mismatch" };
  }
  if ((rule.condition === "less_than" || rule.condition === "greater_than") &&
      valueType(rule.value) !== "number") {
    return { outcome: "inconclusive", reason: "type_mismatch" };
  }

  let met;
  switch (rule.condition) {
    case "is_true":
      met = actual === true;
      break;
    case "is_false":
      met = actual === false;
      break;
    case "equals":
      met = actual === rule.value;
      break;
    case "not_equals":
      met = actual !== rule.value;
      break;
    case "less_than":
      met = actual < rule.value;
      break;
    case "greater_than":
      met = actual > rule.value;
      break;
    default:
      return { outcome: "inconclusive", reason: "type_mismatch" };
  }
  return { outcome: met ? "triggered" : "not_triggered", reason: null };
}

// not_all_equal. Each named value is a string and all of them must be equal.
// The reason is followed by a colon, a space and the labels of the sources it
// names (Section 3.4).
function boundCheck(rule, evidence) {
  const values = [];
  const missing = [];
  const mistyped = [];
  for (const [label, path] of rule.sources) {
    const [found, value] = evidencePointer(evidence, path);
    if (!found) missing.push(label);
    else if (typeof value !== "string") mistyped.push(label);
    else values.push(value);
  }
  if (new Set(values).size > 1) return { outcome: "triggered", reason: null };
  if (missing.length) return { outcome: "inconclusive", reason: "missing: " + [...new Set(missing)].join(", ") };
  if (mistyped.length) return { outcome: "inconclusive", reason: "type_mismatch: " + [...new Set(mistyped)].join(", ") };
  return { outcome: "not_triggered", reason: null };
}

// What a rule inspects, as the result reports it.
function ruleTarget(rule) {
  if (rule.condition === "not_all_equal") {
    return { sources: rule.sources.map(([source, path]) => ({ source, path })) };
  }
  return { field: rule.fieldName };
}

// True only when the condition is met. Kept for backward compatibility.
function ruleTriggered(rule, signals) {
  return ruleCheck(rule, signals).outcome === "triggered";
}

// --- Evaluation -------------------------------------------------------------

// ---------------------------------------------------------------------------
// Drift detection
// Port of DriftDetector in tools/evaluate.py. Bounded per-signal history,
// moving average over the configured window.
// ---------------------------------------------------------------------------

class DriftDetector {
  constructor(window, signals) {
    this.window = window;
    this.signals = signals;
    this.history = new Map();
    for (const s of signals) {
      this.history.set(s, []);
    }
  }

  update(signal, value) {
    if (!this.history.has(signal)) {
      return null;
    }
    const h = this.history.get(signal);
    h.push(value);
    // bounded window, matches collections.deque(maxlen=window)
    while (h.length > this.window) {
      h.shift();
    }
    if (h.length < this.window) {
      return {
        signal: signal,
        samples: h.length,
        window: this.window,
        drift_detected: false,
        reason: "insufficient samples",
      };
    }
    const avg = h.reduce((a, b) => a + b, 0) / h.length;
    return {
      signal: signal,
      moving_average: round4(avg),
      window: this.window,
      drift_detected: false,
    };
  }
}

// Python's round(x, digits) for a float. It rounds the exact binary value of x
// to the nearest multiple of 10^-digits, takes the even neighbour on an exact
// tie, and returns the double nearest that decimal. toFixed takes the larger
// neighbour on a tie, and scaling by 10^digits first adds an error of its own,
// so both can differ from Python. This works on the exact value with BigInt.
function roundHalfEven(x, digits) {
  if (!Number.isFinite(x) || x === 0) return x;
  const view = new DataView(new ArrayBuffer(8));
  view.setFloat64(0, x);
  const hi = view.getUint32(0);
  const lo = view.getUint32(4);
  const biased = (hi >>> 20) & 0x7ff;
  let mantissa = (BigInt(hi & 0xfffff) << 32n) | BigInt(lo);
  let exponent = -1074;
  if (biased !== 0) {
    mantissa |= 1n << 52n;
    exponent = biased - 1075;
  }
  if (exponent >= 0) return x; // an integer has nothing to round
  // |x| = mantissa / 2^-exponent, so |x| * 10^digits = mantissa * 10^digits / 2^-exponent
  const divisor = 1n << BigInt(-exponent);
  const scaled = mantissa * 10n ** BigInt(digits);
  let q = scaled / divisor;
  const twice = 2n * (scaled % divisor);
  if (twice > divisor || (twice === divisor && (q & 1n) === 1n)) q += 1n;
  const magnitude = Number(`${q}e-${digits}`);
  return x < 0 ? -magnitude : magnitude;
}

function round4(x) {
  return roundHalfEven(x, 4);
}

// RFC 8785 JSON Canonicalization Scheme. JSON.stringify gives the ECMAScript
// number and string forms the scheme requires, and keys sort by UTF-16 code
// units, so the Python evaluator writes the same bytes for the same output.
// A member whose value is undefined is left out, as JSON.stringify leaves it.
function canonicalJson(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("NaN and infinity have no JSON form");
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (typeof value === "object") {
    return "{" + Object.keys(value).filter((k) => value[k] !== undefined).sort()
      .map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  throw new Error(`${typeof value} is not a JSON value`);
}

function evaluate(profile, signals, driftDetector) {
  if (!isObject(signals)) throw new InvalidEvidenceError("evidence must be a JSON object of named values");
  if (hasLoneSurrogate(signals)) throw new InvalidEvidenceError("evidence holds a lone surrogate, which UTF-8 cannot carry");
  const result = {
    trp_id: profile.trpId,
    trp_version: profile.version,
  };

  // 1. Hard rules
  const triggeredRules = [];
  const inconclusiveRules = [];
  for (const rule of profile.hardRules) {
    const { outcome, reason } = ruleCheck(rule, signals);
    if (outcome === "triggered") {
      triggeredRules.push({
        rule: rule.rule,
        action: rule.action,
        ...ruleTarget(rule),
        condition: rule.condition,
      });
    } else if (outcome === "inconclusive") {
      inconclusiveRules.push({
        rule: rule.rule,
        ...ruleTarget(rule),
        condition: rule.condition,
        reason: reason,
      });
    }
  }
  result.hard_rules_triggered = triggeredRules;
  result.hard_rules_inconclusive = inconclusiveRules;
  const hardOverride = triggeredRules.length > 0;

  // 2. Scored signals
  let weightedPenalty = 0.0;
  const signalResults = [];
  const missingSignals = [];

  for (const ss of profile.scoredSignals) {
    // Section 3.3: a scored signal value is a finite JSON number. A value of
    // any other type is never scored. The signal is handled like an absent
    // one, so its on_missing governs, and the entry carries the reason
    // type_mismatch. The lookup reads own members only, so a signal named
    // after an inherited member such as constructor is absent unless the
    // evidence carries it.
    const present = Object.prototype.hasOwnProperty.call(signals, ss.signal);
    if (!present || valueType(signals[ss.signal]) !== "number") {
      const entry = {
        signal: ss.signal,
        on_missing: ss.onMissing,
      };
      if (present) {
        entry.reason = "type_mismatch";
      }
      missingSignals.push(entry);
      if (ss.onMissing === "critical") {
        weightedPenalty += ss.weight;
      }
      continue;
    }

    const value = signals[ss.signal];
    const sev = signalSeverity(ss, value);
    const penalty = ss.weight * sev;
    weightedPenalty += penalty;

    const lowIsBad = ss.direction === "lower_is_unsafe";
    const inWarning = sev > 0;
    const inCritical = lowIsBad
      ? value <= ss.criticalThreshold
      : value >= ss.criticalThreshold;

    signalResults.push({
      signal: ss.signal,
      value: value,
      unit: ss.unit,
      severity: round4(sev),
      penalty: round4(penalty),
      in_warning: inWarning,
      in_critical: inCritical,
    });

    // Update drift detector
    if (driftDetector && driftDetector.history.has(ss.signal)) {
      driftDetector.update(ss.signal, value);
    }
  }

  result.signal_results = signalResults;
  result.missing_signals = missingSignals;

  // 4. Standing band assignment
  const sortedBands = [...profile.standingBands].sort(
    (a, b) => a.severity - b.severity
  );
  const worstBand = sortedBands.length > 0
    ? sortedBands[sortedBands.length - 1].band
    : "failing";

  // Section 3.3: a signal with weight 0 is informational. It is reported
  // above and never moves the band, whatever its value or on_missing.
  const informational = new Set(
    profile.scoredSignals.filter((s) => s.weight === 0).map((s) => s.signal)
  );
  const banded = signalResults.filter((s) => !informational.has(s.signal));
  const bandedMissing = missingSignals.filter((m) => !informational.has(m.signal));

  // Section 17.10: an experimental signal contributes at most the middle band. Its critical value, and its absence when on_missing
  // is critical or incomplete, count as a warning and never as a critical or incomplete condition.
  const experimental = new Set(profile.scoredSignals.filter((s) => s.experimental).map((s) => s.signal));
  const firm = banded.filter((s) => !experimental.has(s.signal));
  const firmMissing = bandedMissing.filter((m) => !experimental.has(m.signal));

  // A critical condition is a value in the critical range, or an absent or
  // mistyped signal whose on_missing is critical (Section 3.3).
  const anyCritical = firm.some((s) => s.in_critical) ||
    firmMissing.some((m) => m.on_missing === "critical");
  const anyWarning = banded.some((s) => s.in_warning) ||
    bandedMissing.some((m) => experimental.has(m.signal) && (m.on_missing === "critical" || m.on_missing === "incomplete"));
  const hasIncomplete = firmMissing.some(
    (m) => m.on_missing === "incomplete"
  ) || inconclusiveRules.length > 0;

  // Conditions in order of precedence. A triggered hard rule comes first,
  // and a critical condition comes next and sets the worst band whatever
  // other evidence is missing, so both rank ahead of an incomplete
  // assessment.
  let assignedBand;
  if (hardOverride) {
    assignedBand = worstBand;
  } else if (anyCritical) {
    assignedBand = worstBand;
  } else if (hasIncomplete) {
    assignedBand = worstBand;
  } else if (anyWarning) {
    const mid = Math.floor(sortedBands.length / 2);
    assignedBand = sortedBands.length > 0
      ? sortedBands[mid].band
      : "review";
  } else {
    assignedBand = sortedBands.length > 0
      ? sortedBands[0].band
      : "good";
  }

  result.standing = assignedBand;
  result.hard_override = hardOverride;
  result.response = profile.responseBands.has(assignedBand) ? profile.responseBands.get(assignedBand) : "unknown";
  // Section 3.4: the most restrictive action among the rules that fired
  // governs. It is reported apart from the response, which follows the band,
  // because a profile with one band gives a fired rule no worse band.
  const fired = new Set(triggeredRules.map((r) => r.action));
  result.governing_action = ACTIONS.find((a) => fired.has(a)) || null;

  // 5. Drift evidence
  if (driftDetector) {
    const drift = {};
    for (const sName of driftDetector.signals) {
      const h = driftDetector.history.get(sName);
      setOwn(drift, sName, {
        moving_average: h.length ? round4(h.reduce((a, b) => a + b, 0) / h.length) : null,
        samples: h.length,
        window: driftDetector.window,
      });
    }
    result.drift = drift;
  }

  // 6. Evaluation metadata (provenance and tamper detection). result_hash is
  // the SHA-256 of the RFC 8785 canonical form of everything above, the same
  // bytes the Python evaluator hashes.
  const resultPayload = canonicalJson(result);
  const now = Math.floor(Date.now() / 1000);
  result.evaluation = {
    profile_id: profile.trpId,
    profile_version: profile.version,
    profile_digest: profile.digest,
    spec_version: profile.specVersion,
    evaluator: "trp-reference-nodejs",
    evaluated_at: new Date(now * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    in_force: inForce(profile, now),
    result_hash: crypto.createHash("sha256").update(resultPayload, "utf8").digest("hex"),
  };

  return result;
}

// Whether the profile is in force at now, whole seconds since the epoch
// (Section 3.1). A profile with no window is always in force.
function inForce(profile, now) {
  if (profile.validFrom !== null && compareInstants([now, ""], profile.validFrom) < 0) return false;
  if (profile.validTo !== null && compareInstants([now, ""], profile.validTo) > 0) return false;
  return true;
}

// --- Sample generation ------------------------------------------------------

function generateSample(profile) {
  const sample = {};

  for (const ss of profile.scoredSignals) {
    const lowIsBad = ss.direction === "lower_is_unsafe";
    if (lowIsBad) {
      setOwn(sample, ss.signal, round4(ss.warningThreshold * 1.2));
    } else {
      setOwn(sample, ss.signal, round4(ss.warningThreshold * 0.8));
    }
  }

  // Give every hard rule field a safe value of the right type, so a
  // generated sample never leaves a rule inconclusive.
  // A field that is also a scored signal keeps its safe signal value when
  // that value already leaves the rule unmet.
  for (const rule of profile.hardRules) {
    if (rule.condition === "not_all_equal") {
      if (ruleCheck(rule, sample).outcome === "not_triggered") continue;
      let shared = "0".repeat(64);
      for (const [, path] of rule.sources) {
        const [found, v] = evidencePointer(sample, path);
        if (found && typeof v === "string") {
          shared = v;
          break;
        }
      }
      for (const [, path] of rule.sources) setPointer(sample, path, shared);
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(sample, rule.fieldName) &&
        ruleCheck(rule, sample).outcome === "not_triggered") {
      continue;
    }
    setOwn(sample, rule.fieldName, safeRuleValue(rule));
  }

  return sample;
}

// Set the member a pointer names, making an object of each missing or non-object step.
function setPointer(evidence, pointer, value) {
  const tokens = pointer.split("/").slice(1).map((t) => t.replace(/~1/g, "/").replace(/~0/g, "~"));
  let node = evidence;
  for (const token of tokens.slice(0, -1)) {
    if (!(Object.prototype.hasOwnProperty.call(node, token) && isPlainObject(node[token]))) setOwn(node, token, {});
    node = node[token];
  }
  setOwn(node, tokens[tokens.length - 1], value);
}

// A value of the expected type that does not meet the rule's condition.
function safeRuleValue(rule) {
  if (rule.condition === "is_true") return false;
  if (rule.condition === "is_false") return true;
  if (rule.condition === "less_than" || rule.condition === "greater_than" ||
      rule.condition === "not_equals") {
    // The boundary value itself never triggers these conditions.
    return rule.value;
  }
  if (rule.condition === "equals") {
    const kind = valueType(rule.value);
    if (kind === "boolean") return !rule.value;
    if (kind === "number") return rule.value + 1;
    if (kind === "string") return rule.value !== "__safe__" ? "__safe__" : "__safe_value__";
  }
  return null;
}

// --- CLI --------------------------------------------------------------------

function main() {
  const args = process.argv.slice(2);

  if (args.length === 0) {
    console.error(
      "Usage:\n" +
      "  node evaluate.js [--base-dir DIR] <profile.json> <evidence.json>\n" +
      "  node evaluate.js [--base-dir DIR] --generate-sample <profile.json>\n" +
      "  node evaluate.js [--base-dir DIR] --resolve-only <profile.json>"
    );
    process.exitCode = 1;  // lets a long message finish writing to a pipe
    return;
  }

  let generateMode = false;
  let resolveOnly = false;
  let withComposition = false;
  const baseDirs = [];
  const filePaths = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--generate-sample") generateMode = true;
    else if (a === "--resolve-only") resolveOnly = true;
    else if (a === "--composition") withComposition = true;
    else if (a === "--base-dir") {
      if (i + 1 >= args.length) {
        console.error("Error: --base-dir needs a folder.");
        process.exitCode = 1;  // lets a long message finish writing to a pipe
        return;
      }
      baseDirs.push(args[++i]);
    } else if (a.startsWith("--base-dir=")) baseDirs.push(a.slice("--base-dir=".length));
    else if (!a.startsWith("--")) filePaths.push(a);
  }

  if (filePaths.length === 0) {
    console.error("Error: provide a profile path.");
    process.exitCode = 1;  // lets a long message finish writing to a pipe
    return;
  }

  let profile;
  try {
    if (resolveOnly) {
      if (withComposition) {
        console.log(canonicalJson(composeProfile(loadJson(filePaths[0]), filePaths[0], baseDirs, path.dirname(path.resolve(filePaths[0])))));
      } else {
        console.log(canonicalJson(loadResolved(filePaths[0], baseDirs)));
      }
      return;
    }
    profile = loadProfile(filePaths[0], baseDirs);
  } catch (err) {
    if (err instanceof UnsupportedProfileError || err instanceof InvalidProfileError || err instanceof InvalidJsonError) {
      console.error(`error: ${err.message}`);
      process.exitCode = 2;  // lets a long message finish writing to a pipe
      return;
    }
    throw err;
  }

  if (generateMode) {
    console.log(JSON.stringify(generateSample(profile), null, 2));
    return;
  }

  if (filePaths.length < 2) {
    console.error("Error: provide a profile and an evidence file, or use --generate-sample.");
    process.exitCode = 1;  // lets a long message finish writing to a pipe
    return;
  }

  let signals;
  try {
    signals = loadJson(filePaths[1]);
  } catch (err) {
    if (err instanceof InvalidJsonError) {
      console.error(`error: ${err.message}`);
      process.exitCode = 2;  // lets a long message finish writing to a pipe
      return;
    }
    throw err;
  }
  let driftDetector = null;
  if (profile.driftWindow > 0) {
    driftDetector = new DriftDetector(profile.driftWindow, profile.driftSignals);
  }

  let result;
  try {
    result = evaluate(profile, signals, driftDetector);
  } catch (err) {
    if (err instanceof InvalidEvidenceError) {
      console.error(`error: ${err.message}`);
      process.exitCode = 2;  // lets a long message finish writing to a pipe
      return;
    }
    throw err;
  }
  console.log(JSON.stringify(result, null, 2));
}

if (require.main === module) main();

module.exports = {
  loadProfile, loadResolved, resolveProfile, composeProfile, coverageTable, profileDigest, packDigest, packDigestPin, profileFromObject, checkProfile, evaluate, generateSample, roundHalfEven, canonicalJson,
  parseJson, parseJsonBounded, parseJsonNested, loadJson, hasLoneSurrogate, UnsafeInteger, instant, compareInstants, DuplicateMemberError, UnsupportedProfileError, InvalidProfileError, InvalidEvidenceError, InvalidJsonError,
};
