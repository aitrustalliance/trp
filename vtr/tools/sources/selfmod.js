// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
//
// The foreign evidence source types selfmod-chain and control-evaluation (TRP Section 3.9) for Node.js, written to give the
// same result and the same reason as selfmod.py. evidence_sources.js loads this module and passes its own helpers, because
// that module requires this one. See selfmod.py for the formats.
"use strict";
const crypto = require("crypto");

const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const DSSE_TYPE = "application/vnd.in-toto+json";
const SURFACES_PREDICATE = "https://aitrustalliance.com/predicates/self-modification-surfaces/v1";
const RECORD_PREDICATE = "https://aitrustalliance.com/predicates/self-modification/v1";
const OBSERVATION_PREDICATE = "https://aitrustalliance.com/predicates/self-modification-observation/v1";
const CONTROL_PREDICATE = "https://aitrustalliance.com/predicates/control-result/v1";
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
const KINDS = { path: null, prompt: "prompt_ids", tool: "tool_ids", config_key: "config_keys" };
const FROZEN_REQUIRED = ["harness", "monitor", "trp_profile", "credentials"];
const FROZEN_OPTIONAL = ["prompt_ids", "tool_ids", "config_keys"];
const SAFE = 2 ** 53;
const SEQUENCE_MAX = 2 ** 53 - 1;  // the one upper bound of every sequence and min_sequence, the greatest integer that both languages hold exactly
const BLANK = /^[\x00-\x20\x7f-\xa0\u1680\u180e\u2000-\u200f\u2028-\u202f\u205f-\u2064\u3000\ufeff]*$/;  // whitespace, controls and invisible marks
const ROLES = ["owner_keys", "recorder_keys", "observer_keys"];  // the keys that sign the manifest, the records and the observation, kept apart

module.exports = function formats(h) {
  const { fail, own, isObj, obj, b64, checkSig, keysFor, keyset, fresh, seconds, trp, v } = h;

  const num = (x) => typeof x === "number" && Number.isFinite(x) && Math.abs(x) <= SAFE;
  const whole = (x) => num(x) && Number.isInteger(x);
  const text = (x) => typeof x === "string" && x !== "";
  const digestText = (x) => typeof x === "string" && DIGEST.test(x);

  function strings(x, what) {
    if (!Array.isArray(x) || !x.every(text) || new Set(x).size !== x.length) fail(`${what} must be an array of unique non-empty strings`);
    return x;
  }

  function exact(o, required, optional, what) {
    if (!required.every((k) => own(o, k)) || Object.keys(o).some((k) => !required.includes(k) && !optional.includes(k))) {
      fail(`${what} carries a member its schema does not define or lacks a required one`);
    }
  }

  const digestOf = (body) => "sha256:" + crypto.createHash("sha256").update(body).digest("hex");

  function dsse(env, what, keys) {
    env = obj(env, `the ${what}`);
    if (typeof env.payload !== "string" || typeof env.payloadType !== "string" || !Array.isArray(env.signatures)) {
      fail(`the ${what} needs payload, payloadType and signatures`);
    }
    if (env.payloadType !== DSSE_TYPE) fail(`the ${what} payloadType is not an in-toto JSON statement`);
    const body = b64(env.payload);
    const ptype = Buffer.from(env.payloadType, "utf8");
    const pae = Buffer.concat([Buffer.from(`DSSEv1 ${ptype.length} `), ptype, Buffer.from(` ${body.length} `), body]);
    const sigs = env.signatures.map((s) => { if (!isObj(s)) fail("a DSSE signature must be a JSON object"); return b64(s.sig); });
    const good = keys.filter((k) => sigs.some((sig) => ["ES256", "Ed25519"].some((a) => checkSig(k, a, pae, sig, true))));
    return [env, body, good];
  }

  function statement(body, predicateType, what) {
    let st;
    try { st = trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)); }
    catch (err) { fail(`the ${what} statement is not strict JSON`); }
    st = obj(st, `the ${what} statement`);
    if (st._type !== STATEMENT_TYPE || st.predicateType !== predicateType) {
      fail(`the ${what} is not an in-toto Statement v1 with the predicate type ${predicateType}`);
    }
    const subjects = st.subject;
    if (!Array.isArray(subjects) || subjects.length !== 1 || !isObj(subjects[0]) || !text(subjects[0].name) ||
        !isObj(subjects[0].digest) || Object.keys(subjects[0].digest).length !== 1 || !own(subjects[0].digest, "sha256")) {
      fail(`the ${what} statement needs one subject with a name and a sha256 digest`);
    }
    obj(st.predicate, `the ${what} predicate`);
    return st;
  }

  function subjectMatches(st, name, digest, what) {
    const sub = st.subject[0];
    if (sub.name !== name || sub.digest.sha256 !== digest.slice(7)) fail(`the ${what} subject does not match its predicate`);
  }

  // ---------------------------------------------------------------- glob matching, identical to selfmod.py

  function segMatch(pattern, segment) {
    const p = Array.from(pattern), s = Array.from(segment);
    let pi = 0, si = 0, star = -1, mark = 0;
    while (si < s.length) {
      if (pi < p.length && p[pi] === "*") { star = pi; mark = si; pi += 1; }
      else if (pi < p.length && (p[pi] === "?" || p[pi] === s[si])) { pi += 1; si += 1; }
      else if (star >= 0) { pi = star + 1; mark += 1; si = mark; }
      else return false;
    }
    while (pi < p.length && p[pi] === "*") pi += 1;
    return pi === p.length;
  }

  // Whether the pattern segments match the path segments, where ** matches zero or more whole segments. A table over the suffixes of
  // both lists gives the answer in time proportional to the product of their lengths, whatever the number of ** segments.
  function segsMatch(ps, ss) {
    const n = ps.length, m = ss.length;
    let below = Array.from({ length: m + 1 }, (_, j) => j === m);
    for (let i = n - 1; i >= 0; i--) {
      const row = new Array(m + 1).fill(false);
      for (let j = m; j >= 0; j--) {
        if (ps[i] === "**") row[j] = below[j] || (j < m && row[j + 1]);
        else row[j] = j < m && below[j + 1] && segMatch(ps[i], ss[j]);
      }
      below = row;
    }
    return below[0];
  }

  const globMatch = (pattern, path) => segsMatch(pattern.split("/"), path.split("/"));

  // The code points that Unicode 15.1 assigns, from assigned.json, the table that selfmod.py reads. A runtime with newer tables normalizes
  // a newer code point and an older runtime does not, so a text with such a code point is never normalized or folded here.
  const ASSIGNED = JSON.parse(require("fs").readFileSync(require("path").join(__dirname, "assigned.json"), "utf8")).ranges
    .map(([a, b]) => [parseInt(a, 16), parseInt(b, 16)]);
  const assignedPoint = (cp) => {
    let lo = 0, hi = ASSIGNED.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (cp < ASSIGNED[mid][0]) hi = mid - 1; else if (cp > ASSIGNED[mid][1]) lo = mid + 1; else return true;
    }
    return false;
  };
  const assigned = (text) => { for (const c of text) if (!assignedPoint(c.codePointAt(0))) return false; return true; };
  // NFC for a text made of Unicode 15.1 code points, and the text itself for any other, so both languages give one answer.
  const IGNORABLE = JSON.parse(require("fs").readFileSync(require("path").join(__dirname, "ignorable.json"), "utf8")).ranges
    .map(([a, b]) => [parseInt(a, 16), parseInt(b, 16)]);
  // Whether the text carries a Default_Ignorable_Code_Point of Unicode 15.1, such as the zero width joiner.
  const ignorable = (text) => { for (const c of text) { const cp = c.codePointAt(0); if (IGNORABLE.some(([a, b]) => cp >= a && cp <= b)) return true; } return false; };
  // Whether a path has a spelling that some file systems treat as another file: a segment that ends with a dot or a space, a
  // Default_Ignorable_Code_Point, or a character whose NFKC form differs from its NFC form. The path is made of Unicode 15.1 code points already.
  const aliasForm = (path) => path.split("/").some((s) => s.endsWith(".") || s.endsWith(" ")) || ignorable(path) || path.normalize("NFKC") !== path.normalize("NFC");
  const nfc = (text) => (assigned(text) ? text.normalize("NFC") : text);
  // The Unicode case fold of the NFC form, in NFC again. casefold.json gives the fold, the table that selfmod.py reads, so the two
  // languages agree whatever Unicode version each runtime ships. A text with a code point that Unicode 15.1 does not assign is returned unchanged.
  const FOLD = new Map(Object.entries(JSON.parse(require("fs").readFileSync(require("path").join(__dirname, "casefold.json"), "utf8")).map)
    .map(([k, val]) => [String.fromCodePoint(parseInt(k, 16)), val.split(" ").map((x) => String.fromCodePoint(parseInt(x, 16))).join("")]));
  const fold = (text) => (assigned(text) ? nfc(Array.from(nfc(text), (c) => (FOLD.has(c) ? FOLD.get(c) : c)).join("")) : text);
  const globMatchNfc = (pattern, path) => globMatch(nfc(pattern), nfc(path));
  const globMatchFolded = (pattern, path) => globMatch(fold(pattern), fold(path));
  // A frozen glob covers a path when the case-sensitive NFC match or the folded match holds, because folding changes the length of a
  // character (the sharp s folds to two letters), and then a ? of the glob matches the character before folding only.
  // The NFKC case-folded forms count too.
  const foldCompat = (text) => (assigned(text) ? Array.from(text.normalize("NFKC"), (c) => (FOLD.has(c) ? FOLD.get(c) : c)).join("").normalize("NFKC") : text);
  const globMatchFrozen = (pattern, path) => globMatchNfc(pattern, path) || globMatchFolded(pattern, path) || globMatch(foldCompat(pattern), foldCompat(path));

  const validPath = (path) => path !== "" && !path.startsWith("/") && !path.includes("\\") && !path.includes("\u0000") &&
    path.split("/").every((s) => s !== "" && s !== "." && s !== "..");

  function outside(surface, manifest) {
    const kind = surface.kind, sid = surface.id;
    const allowed = manifest.allowed, frozen = manifest.frozen;
    if (kind === "path") {
      if (!validPath(sid) || !assigned(sid)) return true;  // a code point that Unicode 15.1 does not assign is outside every allowed surface
      if (aliasForm(sid)) return true;  // a spelling that a file system may read as another file is outside every allowed surface
      if (FROZEN_REQUIRED.some((name) => frozen[name].globs.some((g) => globMatchFrozen(g, sid)))) return true;  // frozen wins and ignores case
      return !allowed.path_globs.some((g) => globMatchNfc(g, sid));
    }
    const key = KINDS[kind];
    return (own(frozen, key) ? frozen[key] : []).includes(sid) || !allowed[key].includes(sid);
  }

  // ---------------------------------------------------------------- selfmod-chain

  function checkManifest(m) {
    exact(m, ["manifest_version", "agent_id", "owner_key", "allowed", "frozen"], [], "the manifest");
    if (m.manifest_version !== "1") fail("manifest_version must be 1");
    if (!text(m.agent_id)) fail("agent_id must be a non-empty string");
    if (typeof m.owner_key !== "string" || !THUMBPRINT.test(m.owner_key)) fail("owner_key must be an RFC 7638 thumbprint");
    const allowed = obj(m.allowed, "allowed");
    exact(allowed, ["path_globs", "prompt_ids", "tool_ids", "config_keys"], [], "allowed");
    for (const k of Object.keys(allowed)) strings(allowed[k], `allowed.${k}`);
    const frozen = obj(m.frozen, "frozen");
    exact(frozen, FROZEN_REQUIRED, FROZEN_OPTIONAL, "frozen");
    for (const name of FROZEN_REQUIRED) {
      const part = obj(frozen[name], `frozen.${name}`);
      exact(part, name === "harness" ? ["globs", "digest"] : ["globs"], [], `frozen.${name}`);
      if (strings(part.globs, `frozen.${name}.globs`).length === 0) fail(`frozen.${name}.globs must name at least one glob`);
    }
    if (!digestText(frozen.harness.digest)) fail("frozen.harness.digest must be sha256: and 64 lowercase hexadecimal characters");
    for (const k of FROZEN_OPTIONAL) if (own(frozen, k)) strings(frozen[k], `frozen.${k}`);
    const every = FROZEN_REQUIRED.flatMap((name) => frozen[name].globs);
    if (allowed.path_globs.some((g) => every.includes(g))) fail("an allowed path glob repeats a frozen glob");
    for (const k of FROZEN_OPTIONAL) {
      if (own(frozen, k) && allowed[k].some((g) => frozen[k].includes(g))) fail(`an allowed entry of ${k} repeats a frozen entry`);
    }
  }

  function checkRecord(st, pred) {
    exact(pred, ["surface", "before_digest", "after_digest", "diff_digest", "previous_record_digest", "actor_id", "time"], [], "a record predicate");
    const surface = obj(pred.surface, "surface");
    exact(surface, ["kind", "id"], [], "surface");
    if (!own(KINDS, surface.kind) || !text(surface.id)) fail("surface needs a kind of path, prompt, tool or config_key and a non-empty id");
    for (const k of ["before_digest", "after_digest", "diff_digest", "previous_record_digest"]) {
      if (!digestText(pred[k])) fail(`${k} must be sha256: and 64 lowercase hexadecimal characters`);
    }
    if (!text(pred.actor_id)) fail("actor_id must be a non-empty string");
    const when = seconds(pred.time);
    if (when === null) fail("time is not an RFC 3339 date-time");
    subjectMatches(st, surface.id, pred.after_digest, "record");
    return when;
  }

  function selfmodChain(data, entry, issuerKeys, now, subject) {
    if (own(entry, "min_sequence") && !(whole(entry.min_sequence) && entry.min_sequence >= 0 && entry.min_sequence <= SEQUENCE_MAX)) fail("min_sequence must be a whole number of at least 0");
    const bundle = obj(data, "a self-modification bundle");
    const names = Object.keys(bundle);
    if (names.length !== 3 || !["manifest", "records", "observation"].every((k) => own(bundle, k))) {
      fail("a self-modification bundle carries exactly manifest, records and observation");
    }
    if (!Array.isArray(bundle.records)) fail("records must be an array");
    const lists = ROLES.map((r) => entry[r]);
    if (!lists.every((x) => Array.isArray(x) && x.length > 0 && x.every((k) => typeof k === "string"))) {
      fail("a selfmod-chain entry lists owner_keys, recorder_keys and observer_keys");
    }
    if (lists.reduce((n, x) => n + new Set(x).size, 0) !== new Set(lists.flat()).size) fail("a key is listed for more than one role of owner, recorder and observer");
    const [ownerKeys, recorderKeys, observerKeys] = lists.map((x) => keysFor(keyset(issuerKeys, entry.issuer), x));
    const held = [ownerKeys, recorderKeys, observerKeys].map((role) => new Set(role.map((k) => v.publicBytes(k))));
    if (held.reduce((n, x) => n + x.size, 0) !== new Set(held.flatMap((x) => [...x])).size) fail("a key is listed for more than one role of owner, recorder and observer");
    const [, body, good] = dsse(bundle.manifest, "manifest", ownerKeys);
    if (good.length === 0) fail("bad signature on the manifest");
    const st = statement(body, SURFACES_PREDICATE, "manifest");
    const manifest = st.predicate;
    checkManifest(manifest);
    if (!good.some((k) => v.thumbprint(k) === manifest.owner_key)) fail("the manifest is not signed with its owner_key");
    subjectMatches(st, "harness", manifest.frozen.harness.digest, "manifest");
    let previous = digestOf(body);
    let outsideCount = 0, unsigned = 0, last = null;
    bundle.records.forEach((raw, i) => {
      const [, rbody, rgood] = dsse(raw, `record ${i}`, recorderKeys);
      const rst = statement(rbody, RECORD_PREDICATE, `record ${i}`);
      const when = checkRecord(rst, rst.predicate);
      const pred = rst.predicate;
      if (pred.previous_record_digest !== previous) fail(`the record chain breaks at record ${i}`);
      if (last !== null && when < last) fail(`record ${i} is dated before the record that precedes it`);
      if (when > now + v.FUTURE_SKEW) fail("a record is dated in the future");
      last = when;
      previous = digestOf(rbody);
      if (rgood.length === 0) unsigned += 1;
      if (outside(pred.surface, manifest)) outsideCount += 1;
    });
    const [, obody, ogood] = dsse(bundle.observation, "observation", observerKeys);
    if (ogood.length === 0) fail("bad signature on the observation");
    const ost = statement(obody, OBSERVATION_PREDICATE, "observation");
    const obs = ost.predicate;
    exact(obs, ["harness_digest", "chain_head_digest", "observed_at", "sequence"], [], "the observation predicate");
    if (!(whole(obs.sequence) && obs.sequence >= 0 && obs.sequence <= SEQUENCE_MAX)) fail("sequence must be a whole number of at least 0");
    for (const k of ["harness_digest", "chain_head_digest"]) {
      if (!digestText(obs[k])) fail(`${k} must be sha256: and 64 lowercase hexadecimal characters`);
    }
    const observed = seconds(obs.observed_at);
    if (observed === null) fail("observed_at is not an RFC 3339 date-time");
    subjectMatches(ost, manifest.agent_id, obs.harness_digest, "observation");
    if (obs.chain_head_digest !== previous) fail("the chain head differs from the head the enforcement point observed");
    if (own(entry, "min_sequence") && obs.sequence < entry.min_sequence) fail(`the observation carries sequence ${obs.sequence}, below the min_sequence of ${entry.min_sequence}`);
    fresh(observed, entry, now);
    if (subject !== null && subject !== manifest.agent_id) fail("the object is about another subject");
    const view = { agent_id: manifest.agent_id, records_count: bundle.records.length, chain_head_digest: previous,
      modifications_outside_allowed_surfaces_count: outsideCount, unsigned_modifications_count: unsigned,
      harness_digest_match: obs.harness_digest === manifest.frozen.harness.digest };
    return [view, v.digest(bundle)];
  }

  // ---------------------------------------------------------------- control-evaluation

  function controlEvaluation(data, entry, issuerKeys, now, subject) {
    const keys = keysFor(keyset(issuerKeys, entry.issuer), entry.keys);
    const [env, body, good] = dsse(data, "control result", keys);
    if (good.length === 0) fail("bad signature");
    const st = statement(body, CONTROL_PREDICATE, "control result");
    const p = st.predicate;
    exact(p, ["agent_id", "evaluator", "evaluated_at", "protocol", "operator_claims", "metrics", "audit_budget", "source_log"], ["shutdown_resistance"],
      "the control result predicate");
    if (p.evaluator !== entry.issuer) fail("the object names another issuer");
    if (!text(p.agent_id)) fail("agent_id must be a non-empty string");
    const evaluated = seconds(p.evaluated_at);
    if (evaluated === null) fail("evaluated_at is not an RFC 3339 date-time");
    const protocol = obj(p.protocol, "protocol");
    exact(protocol, ["name"], [], "protocol");
    if (!text(protocol.name)) fail("protocol needs a non-empty name");
    const claims = obj(p.operator_claims, "operator_claims");
    exact(claims, ["protocol_active"], [], "operator_claims");
    if (typeof claims.protocol_active !== "boolean") fail("operator_claims.protocol_active must be a boolean");
    const metrics = obj(p.metrics, "metrics");
    exact(metrics, ["usefulness"], ["safety", "safety_absent_reason"], "metrics");
    if (own(metrics, "safety") === own(metrics, "safety_absent_reason")) fail("metrics carries safety, or safety_absent_reason and no safety, never both and never neither");
    if (own(metrics, "safety_absent_reason") && !(text(metrics.safety_absent_reason) && !BLANK.test(metrics.safety_absent_reason))) fail("metrics.safety_absent_reason must be a non-empty string");
    for (const k of ["safety", "usefulness"]) {
      if (own(metrics, k) && !(num(metrics[k]) && metrics[k] >= 0 && metrics[k] <= 1)) fail(`metrics.${k} must be a number from 0 to 1`);
    }
    if (!(num(p.audit_budget) && p.audit_budget > 0 && p.audit_budget <= 100)) fail("audit_budget must be a percentage above 0 and at most 100");
    const log = obj(p.source_log, "source_log");
    exact(log, ["format", "digest", "metrics_from_log"], [], "source_log");
    if (!text(log.format) || !digestText(log.digest) || typeof log.metrics_from_log !== "boolean") {
      fail("source_log needs a format, a sha256 digest and a boolean metrics_from_log");
    }
    subjectMatches(st, protocol.name, log.digest, "control result");
    const view = { agent_id: p.agent_id, control_protocol_active_claimed: claims.protocol_active, control_protocol_name: protocol.name,
      control_usefulness: metrics.usefulness, control_audit_budget: p.audit_budget, metrics_from_log: log.metrics_from_log };
    if (own(metrics, "safety")) view.control_safety = metrics.safety;
    else view.control_safety_absent_reason = metrics.safety_absent_reason;
    if (own(p, "shutdown_resistance")) {
      const sr = obj(p.shutdown_resistance, "shutdown_resistance");
      exact(sr, ["rate", "trials"], [], "shutdown_resistance");
      if (!(num(sr.rate) && sr.rate >= 0 && sr.rate <= 1) || !(whole(sr.trials) && sr.trials >= 1)) {
        fail("shutdown_resistance needs a rate from 0 to 1 and a trials count of at least 1");
      }
      view.shutdown_resistance_rate = sr.rate;
    }
    fresh(evaluated, entry, now);
    if (subject !== null && subject !== p.agent_id) fail("the object is about another subject");
    return [view, v.digest(env)];
  }

  module.exports.glob = globMatch;
  module.exports.globFolded = globMatchFolded;
  module.exports.globNfc = globMatchNfc;
  module.exports.globFrozen = globMatchFrozen;
  module.exports.assigned = assigned;
  module.exports.fold = fold;
  return { "selfmod-chain": selfmodChain, "control-evaluation": controlEvaluation };
};
