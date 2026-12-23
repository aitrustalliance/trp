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

// parseJson for an object that arrives from outside, such as an evidence source. It refuses, with one InvalidJsonError, nesting
// deeper than maxDepth, an integer beyond 2^53 in magnitude and a lone surrogate, as parse_json_bounded does in Python.
function parseJsonBounded(text, maxDepth = PARSE_DEPTH) {
  if (jsonDepth(text) > maxDepth) throw new InvalidJsonError(`the JSON is nested deeper than ${maxDepth} levels`);
  let value;
  try {
    value = parseJson(text);
  } catch (e) {
    if (e instanceof InvalidJsonError) throw e;
    throw new InvalidJsonError("the JSON is not strict JSON within the limits");
  }
  if (hasUnsafeInteger(value) || hasLoneSurrogate(value)) throw new InvalidJsonError("the JSON is not strict JSON within the limits");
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
const CONDITIONS = ["is_true", "is_false", "equals", "not_equals", "less_than", "greater_than"];
const ACTIONS = ["halt", "block_startup", "require_review"];  // most restrictive first (Section 3.4)
// The specification versions this evaluator reads. Section 3.1 requires a
// consumer to reject a MAJOR version it does not support, and while the MAJOR
// version is 0 a MINOR version may break compatibility (Section 13), so the
// evaluator also refuses a MINOR version newer than it knows.
const SPEC_VERSION = /^0\.(5|6|7|8)(\.[0-9]+)?$/;
const SUPPORTED_SPEC_VERSIONS = "0.5, 0.6, 0.7 and 0.8";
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
    critical_extensions: CHECKED, evidence_sources: CHECKED },
  author: { name: "string", role: "string", credential: "string" },
  taxonomy: { industry: "string", use_case: "string" },
  scope: { subject_type: "subject type", intended_use: "string", boundary: "string",
    jurisdiction: "strings", out_of_scope: "strings" },
  signal: { signal: CHECKED, weight: CHECKED, direction: CHECKED,
    warning_threshold: CHECKED, critical_threshold: CHECKED, unit: CHECKED,
    reason: "string", on_missing: CHECKED },
  rule: { rule: CHECKED, field: CHECKED, condition: CHECKED, value: CHECKED, action: CHECKED },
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
    max_age: CHECKED, transparency: CHECKED, key_status: CHECKED },
  transparency: { issuer: CHECKED, keys: CHECKED },
  assurance: { framework: "string", reference: "string" },
  extends: { trp_id: "string", version: "string", digest: "pin digest" },
};
const PIN_DIGEST = /^sha256:[0-9a-f]{64}$/;  // the form of the digest member of an extends reference
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
// The conformance classes a required party may claim (Section 16.1), and the foreign receipt types an evidence source
// may name (Section 3.9).
const PARTY_CLASSES = ["urn:trp:class:receipt-issuer", "urn:trp:class:intermediary"];
const EVIDENCE_SOURCE_TYPES = ["scitt-signed-statement", "in-toto-svr", "vaara-receipt", "acta-receipt", "gaip-act-receipt"];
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
    else problems.push("extends must be an object");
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
    if (typeof member(r, "field") !== "string") problems.push(`${where}.field must be a string`);
    if (!CONDITIONS.includes(member(r, "condition"))) problems.push(`${where}.condition is not a defined condition`);
    if (!ACTIONS.includes(member(r, "action"))) {
      problems.push(`${where}.action must be halt, block_startup or require_review`);
    }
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
    problems.push(...evidenceSourceProblems(raw, references, signalNames, ruleFields));
  }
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

// Base entries in order, each replaced in place by the child entry with the
// same identifier, followed by the child entries with new identifiers.
function mergeBy(base, child, key) {
  const merged = base.slice();
  const position = new Map(merged.map((e, i) => [e[key], i]));
  for (const entry of child) {
    if (position.has(entry[key])) {
      merged[position.get(entry[key])] = entry;
    } else {
      position.set(entry[key], merged.length);
      merged.push(entry);
    }
  }
  return merged;
}

// One step of Section 7. `base` is already resolved. Nothing is mutated.
function mergeProfile(base, child) {
  const merged = {};
  for (const name of Object.keys(base)) setOwn(merged, name, base[name]);
  for (const name of Object.keys(child)) {
    const value = child[name];
    if (name === "extends") continue;
    if (name === "scored_signals") setOwn(merged, name, mergeBy(has(merged, name) ? merged[name] : [], value, "signal"));
    else if (name === "hard_rules") setOwn(merged, name, mergeBy(has(merged, name) ? merged[name] : [], value, "rule"));
    else if (name === "critical_extensions") {
      const have = has(merged, name) ? merged[name] : [];
      setOwn(merged, name, have.concat(value.filter((c) => !have.includes(c))));
    } else setOwn(merged, name, value);
  }
  return merged;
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

// The pack digest in the form of the digest member of an extends reference, the word
// sha256, a colon and the same SHA-256 bytes as packDigest in 64 lowercase hexadecimal characters.
function packDigestPin(profile) {
  const text = packDigest(profile);
  return text === null ? null : "sha256:" + Buffer.from(text, "base64url").toString("hex");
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
  let problems = checkProfile(raw, false);
  if (problems.length > 0) throw new InvalidProfileError(`${filePath}: invalid profile: ` + problems.join("; "));

  const folders = baseDirs.slice();
  if (profileDir !== null) folders.push(profileDir);
  folders.push(packagedPacksDir());
  let index = null;

  const chain = [raw];
  const names = [`${raw.trp_id}@${raw.version}`];
  let current = raw;
  while (has(current, "extends")) {
    if (chain.length - 1 >= MAX_EXTENDS_DEPTH) {
      throw new InvalidProfileError(`${filePath}: extends chain is deeper than ${MAX_EXTENDS_DEPTH} levels`);
    }
    const ref = current.extends;
    const name = `${ref.trp_id}@${ref.version}`;
    if (names.includes(name)) {
      throw new InvalidProfileError(`${filePath}: extends cycle: ` + names.concat([name]).join(" -> "));
    }
    if (index === null) index = new BaseIndex(folders);
    const [base, versions] = index.find(ref.trp_id, ref.version);
    if (base === null) {
      if (versions.length > 0) {
        throw new InvalidProfileError(
          `${filePath}: extends base version mismatch: ${name} was requested ` +
          `and only ${ref.trp_id} versions ${versions.join(", ")} were found`);
      }
      throw new InvalidProfileError(`${filePath}: extends base not found: ${name}`);
    }
    const actual = packDigestPin(base) ?? "no digest, because the base holds a number with no canonical form";
    const want = member(ref, "digest");
    if (want !== undefined && want !== actual) {
      throw new InvalidProfileError(`${filePath}: extends base digest mismatch: ${name} expected ${want} and found ${actual}`);
    }
    problems = checkProfile(base, !has(base, "extends"));
    if (problems.length > 0) {
      throw new InvalidProfileError(`${filePath}: invalid base profile ${name}: ` + problems.join("; "));
    }
    chain.push(base);
    names.push(name);
    current = base;
  }

  let resolved = chain[chain.length - 1];
  for (let i = chain.length - 2; i >= 0; i--) resolved = mergeProfile(resolved, chain[i]);
  problems = checkProfile(resolved);
  if (problems.length > 0) throw new InvalidProfileError(`${filePath}: invalid resolved profile: ` + problems.join("; "));
  return resolved;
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
  }));

  const hardRules = (raw.hard_rules || []).map((r) => ({
    rule: r.rule,
    fieldName: r.field,
    condition: r.condition,
    value: r.value !== undefined ? r.value : null,
    action: r.action,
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
  if (rule.condition === "is_true" || rule.condition === "is_false") return "boolean";
  if (rule.condition === "less_than" || rule.condition === "greater_than") return "number";
  return valueType(rule.value);
}

// Three-valued check: triggered, not_triggered or inconclusive.
// The reason is "missing" or "type_mismatch" when inconclusive, else null.
function ruleCheck(rule, signals) {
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
        field: rule.fieldName,
        condition: rule.condition,
      });
    } else if (outcome === "inconclusive") {
      inconclusiveRules.push({
        rule: rule.rule,
        field: rule.fieldName,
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

  // A critical condition is a value in the critical range, or an absent or
  // mistyped signal whose on_missing is critical (Section 3.3).
  const anyCritical = banded.some((s) => s.in_critical) ||
    bandedMissing.some((m) => m.on_missing === "critical");
  const anyWarning = banded.some((s) => s.in_warning);
  const hasIncomplete = bandedMissing.some(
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
    if (Object.prototype.hasOwnProperty.call(sample, rule.fieldName) &&
        ruleCheck(rule, sample).outcome === "not_triggered") {
      continue;
    }
    setOwn(sample, rule.fieldName, safeRuleValue(rule));
  }

  return sample;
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
  const baseDirs = [];
  const filePaths = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--generate-sample") generateMode = true;
    else if (a === "--resolve-only") resolveOnly = true;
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
      console.log(canonicalJson(loadResolved(filePaths[0], baseDirs)));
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
  loadProfile, loadResolved, resolveProfile, profileDigest, packDigest, packDigestPin, profileFromObject, checkProfile, evaluate, generateSample, roundHalfEven, canonicalJson,
  parseJson, parseJsonBounded, parseJsonNested, loadJson, hasLoneSurrogate, UnsafeInteger, instant, compareInstants, DuplicateMemberError, UnsupportedProfileError, InvalidProfileError, InvalidEvidenceError, InvalidJsonError,
};
