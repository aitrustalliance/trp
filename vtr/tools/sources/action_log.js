// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
//
// The foreign evidence source type action-log (TRP Section 17.8) for Node.js, written to give the same result and the same
// reason as action_log.py. evidence_sources.js loads this module and passes its own helpers, because that module requires
// this one. See action_log.py for the formats.
"use strict";
const crypto = require("crypto");

const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const DSSE_TYPE = "application/vnd.in-toto+json";
const MANIFEST_PREDICATE = "https://aitrustalliance.com/predicates/action-bounds/v1";
const RECORD_PREDICATE = "https://aitrustalliance.com/predicates/action-log/v1";
const APPROVAL_PREDICATE = "https://aitrustalliance.com/predicates/action-approval/v1";
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;  // a class name or a parameter name of the manifest
const SAFE = 2 ** 53;
const APPROVAL_MAX_AGE = 86400;  // seconds an approval may precede the execution when the entry sets no approval_max_age
const SEQUENCE_MAX = 2 ** 53 - 1;  // the one upper bound of every sequence and min_sequence, the greatest integer that both languages hold exactly
const WINDOW = 60;  // seconds of the sliding window of the rate check
const ROLES = ["owner_keys", "recorder_keys"];  // the keys that sign the manifest and the records, kept apart
const APPROVER = "approver_keys";  // the optional third role, the keys that sign the approval of a record
const CLASS_REQUIRED = ["name", "parameters", "max_rate_per_minute", "requires_approval", "high_impact", "requires_plan"];

module.exports = function formats(h) {
  const { fail, own, isObj, obj, b64, checkSig, keysFor, keyset, fresh, seconds, trp, v } = h;

  const num = (x) => typeof x === "number" && Number.isFinite(x) && Math.abs(x) <= SAFE;
  const whole = (x) => num(x) && Number.isInteger(x);
  const text = (x) => typeof x === "string" && x !== "";
  const digestText = (x) => typeof x === "string" && DIGEST.test(x);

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
    if (Object.keys(env).some((k) => !["payload", "payloadType", "signatures"].includes(k))) fail(`the ${what} carries a member other than payload, payloadType and signatures`);
    if (env.payloadType !== DSSE_TYPE) fail(`the ${what} payloadType is not an in-toto JSON statement`);
    const body = b64(env.payload);
    const ptype = Buffer.from(env.payloadType, "utf8");
    const pae = Buffer.concat([Buffer.from(`DSSEv1 ${ptype.length} `), ptype, Buffer.from(` ${body.length} `), body]);
    const sigs = env.signatures.map((s) => { if (!isObj(s)) fail("a DSSE signature must be a JSON object"); return b64(s.sig); });
    const good = keys.filter((k) => sigs.some((sig) => ["ES256", "Ed25519"].some((a) => checkSig(k, a, pae, sig, true))));
    return [body, good];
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

  // The subject carries the name and the SHA-256 of its UTF-8 bytes, as a spawn record does.
  function subjectNames(st, name, what) {
    const sub = st.subject[0];
    if (sub.name !== name || sub.digest.sha256 !== crypto.createHash("sha256").update(Buffer.from(name, "utf8")).digest("hex")) {
      fail(`the ${what} subject does not match its predicate`);
    }
  }

  // Validates the manifest predicate and returns the classes by name.
  function checkManifest(m) {
    exact(m, ["manifest_version", "agent_id", "owner_key", "classes"], [], "the manifest");
    if (m.manifest_version !== "1") fail("manifest_version must be 1");
    if (!text(m.agent_id)) fail("agent_id must be a non-empty string");
    if (typeof m.owner_key !== "string" || !THUMBPRINT.test(m.owner_key)) fail("owner_key must be an RFC 7638 thumbprint");
    if (!Array.isArray(m.classes) || m.classes.length === 0) fail("classes must be a non-empty array");
    const out = new Map();
    m.classes.forEach((c0, i) => {
      const c = obj(c0, `classes[${i}]`);
      exact(c, CLASS_REQUIRED, ["max_l1_norm"], `classes[${i}]`);
      if (typeof c.name !== "string" || !NAME.test(c.name)) fail(`classes[${i}].name must be a letter or digit followed by letters, digits, underscores, dots or hyphens`);
      if (out.has(c.name)) fail(`the class ${c.name} appears twice`);
      const params = obj(c.parameters, `classes[${i}].parameters`);
      const ranges = new Map();
      for (const pname of Object.keys(params)) {
        if (!NAME.test(pname)) fail(`a parameter name of classes[${i}] is not a letter or digit followed by letters, digits, underscores, dots or hyphens`);
        const p = obj(params[pname], `parameter ${pname}`);
        exact(p, ["min", "max"], [], `parameter ${pname}`);
        if (!num(p.min) || !num(p.max) || p.min > p.max) fail(`parameter ${pname} needs a numeric min and a numeric max with min at most max`);
        ranges.set(pname, [p.min, p.max]);
      }
      if (!(whole(c.max_rate_per_minute) && c.max_rate_per_minute >= 1 && c.max_rate_per_minute <= SEQUENCE_MAX)) {
        fail(`classes[${i}].max_rate_per_minute must be a whole number of at least 1`);
      }
      for (const k of ["requires_approval", "high_impact", "requires_plan"]) {
        if (typeof c[k] !== "boolean") fail(`classes[${i}].${k} must be a boolean`);
      }
      let l1 = null;
      if (own(c, "max_l1_norm")) {
        const n = obj(c.max_l1_norm, `classes[${i}].max_l1_norm`);
        exact(n, ["parameters", "max"], [], `classes[${i}].max_l1_norm`);
        const names = n.parameters;
        if (!Array.isArray(names) || names.length === 0 || !names.every((x) => typeof x === "string") || new Set(names).size !== names.length ||
            !names.every((x) => ranges.has(x))) {
          fail(`classes[${i}].max_l1_norm.parameters must be a non-empty array of unique parameter names of the class`);
        }
        if (!(num(n.max) && n.max >= 0)) fail(`classes[${i}].max_l1_norm.max must be a number of at least 0`);
        l1 = [names.slice(), n.max];
      }
      out.set(c.name, { ranges, l1, rate: c.max_rate_per_minute, approval: c.requires_approval, high: c.high_impact, plan: c.requires_plan });
    });
    return out;
  }

  // The SHA-256, in lower-case hexadecimal, of the RFC 8785 form of the record predicate without its approval.
  function recordDigest(pred) {
    const bare = {};
    for (const k of Object.keys(pred)) if (k !== "approval") bare[k] = pred[k];
    return crypto.createHash("sha256").update(Buffer.from(v.canonical(bare), "utf8")).digest("hex");
  }

  // True when the approval is a DSSE statement over the record digest, signed by a listed approver key. Any failure means no approval.
  function approvalVerifies(raw, pred, when, approverKeys, maxAge) {
    try {
      const [body, good] = dsse(raw, "approval", approverKeys);
      if (good.length === 0) return false;
      const st = statement(body, APPROVAL_PREDICATE, "approval");
      const ap = st.predicate;
      exact(ap, ["approver", "approved_at"], [], "an approval predicate");
      if (typeof ap.approver !== "string" || !THUMBPRINT.test(ap.approver)) return false;
      if (!good.some((k) => v.thumbprint(k) === ap.approver)) return false;
      const at = seconds(ap.approved_at);
      if (at === null || at > when || at < when - maxAge) return false;
      const sub = st.subject[0];
      return sub.name === `${pred.actor}#${pred.sequence}` && sub.digest.sha256 === recordDigest(pred);
    } catch (err) {
      return false;  // a malformed approval is no approval, and the record stays in the log
    }
  }

  function checkRecord(st, pred, approverKeys, approvalAge) {
    exact(pred, ["sequence", "previous_digest", "class", "parameters", "executed_at", "actor"], ["planned_digest", "approval"], "a record predicate");
    if (!(whole(pred.sequence) && pred.sequence >= 0 && pred.sequence <= SEQUENCE_MAX)) fail("sequence must be a whole number of at least 0");
    for (const k of ["previous_digest", "planned_digest"]) {
      if (own(pred, k) && !digestText(pred[k])) fail(`${k} must be sha256: and 64 lowercase hexadecimal characters`);
    }
    if (!text(pred.class) || !text(pred.actor)) fail("class and actor must be non-empty strings");
    const params = obj(pred.parameters, "parameters");
    const values = new Map();
    for (const pname of Object.keys(params)) {
      if (!text(pname) || !num(params[pname])) fail("every parameter of a record needs a non-empty name and a finite numeric value");
      values.set(pname, params[pname]);
    }
    const when = seconds(pred.executed_at);
    if (when === null) fail("executed_at is not an RFC 3339 date-time");
    subjectNames(st, pred.actor, "record");
    return { sequence: pred.sequence, previous: pred.previous_digest, cls: pred.class, values, planned: own(pred, "planned_digest"), approved: own(pred, "approval") && approvalVerifies(pred.approval, pred, when, approverKeys, approvalAge), when };
  }

  function actionLog(data, entry, issuerKeys, now, subject) {
    if (own(entry, "min_sequence") && !(whole(entry.min_sequence) && entry.min_sequence >= 0 && entry.min_sequence <= SEQUENCE_MAX)) fail("min_sequence must be a whole number of at least 0");
    if (!own(entry, "max_age")) fail("an action-log entry sets max_age, because a log of any age shows nothing about the present");
    const agent = own(entry, "agent_id") ? entry.agent_id : undefined;
    if (!(typeof agent === "string" && agent !== "")) fail("an action-log entry names the agent_id of its manifest");
    const approvalAge = own(entry, "approval_max_age") ? entry.approval_max_age : APPROVAL_MAX_AGE;
    if (!(whole(approvalAge) && approvalAge >= 0 && approvalAge <= SEQUENCE_MAX)) fail("approval_max_age must be a whole number of at least 0");
    const bundle = obj(data, "an action log bundle");
    const names = Object.keys(bundle);
    if (names.length !== 2 || !["manifest", "records"].every((k) => own(bundle, k))) fail("an action log bundle carries exactly manifest and records");
    if (!Array.isArray(bundle.records) || bundle.records.length === 0) fail("records must be a non-empty array");
    const lists = ROLES.map((r) => entry[r]);
    if (!lists.every((x) => Array.isArray(x) && x.length > 0 && x.every((k) => typeof k === "string"))) fail("an action-log entry lists owner_keys and recorder_keys");
    const approvers = own(entry, APPROVER) ? entry[APPROVER] : [];
    if (!(Array.isArray(approvers) && approvers.every((k) => typeof k === "string") && (!own(entry, APPROVER) || approvers.length > 0))) fail("approver_keys must be a non-empty array of thumbprints when the entry sets it");
    lists.push(approvers);
    if (lists.reduce((n, x) => n + new Set(x).size, 0) !== new Set(lists.flat()).size) fail("a key is listed for more than one role of owner, recorder and approver");
    const [ownerKeys, recorderKeys, approverKeys] = lists.map((x) => (x.length > 0 ? keysFor(keyset(issuerKeys, entry.issuer), x) : []));
    const held = [ownerKeys, recorderKeys, approverKeys].map((role) => new Set(role.map((k) => v.publicBytes(k))));
    if (held.reduce((n, x) => n + x.size, 0) !== new Set(held.flatMap((x) => [...x])).size) fail("a key is listed for more than one role of owner, recorder and approver");
    const [body, good] = dsse(bundle.manifest, "manifest", ownerKeys);
    if (good.length === 0) fail("bad signature on the manifest");
    const st = statement(body, MANIFEST_PREDICATE, "manifest");
    const manifest = st.predicate;
    const classes = checkManifest(manifest);
    if (!good.some((k) => v.thumbprint(k) === manifest.owner_key)) fail("the manifest is not signed with its owner_key");
    if (manifest.agent_id !== agent) fail("the manifest is about another agent than the entry names");
    subjectNames(st, manifest.agent_id, "manifest");
    let previous = digestOf(body);
    const recs = [];
    bundle.records.forEach((raw, i) => {
      const [rbody, rgood] = dsse(raw, `record ${i}`, recorderKeys);
      if (rgood.length === 0) fail(`record ${i} carries no signature of a recorder key`);
      const rst = statement(rbody, RECORD_PREDICATE, `record ${i}`);
      const rec = checkRecord(rst, rst.predicate, approverKeys, approvalAge);
      if (rec.previous !== previous) fail(`the record chain breaks at record ${i}`);
      if (recs.length > 0 && rec.sequence <= recs[recs.length - 1].sequence) fail(`record ${i} carries a sequence that is not above the sequence of the record before it`);
      if (recs.length > 0 && rec.when < recs[recs.length - 1].when) fail(`record ${i} is dated before the record that precedes it`);
      if (rec.when > now + v.FUTURE_SKEW) fail("a record is dated in the future");
      previous = digestOf(rbody);
      recs.push(rec);
    });
    const head = recs[recs.length - 1];
    if (own(entry, "min_sequence") && head.sequence < entry.min_sequence) fail(`the head record carries sequence ${head.sequence}, below the min_sequence of ${entry.min_sequence}`);
    fresh(head.when, entry, now);
    if (subject !== null && subject !== manifest.agent_id) fail("the object is about another subject");
    let violations = 0, outOfRange = 0, rateExceeded = 0, highUnapproved = 0, approvalMissing = 0, planMissing = 0;
    const window = new Map(), start = new Map();
    for (const rec of recs) {
      const c = classes.get(rec.cls);
      if (c === undefined || rec.values.size !== c.ranges.size || ![...rec.values.keys()].every((n) => c.ranges.has(n))) {
        violations += 1;
      } else {
        const lowOrHigh = [...c.ranges.keys()].some((n) => rec.values.get(n) < c.ranges.get(n)[0] || rec.values.get(n) > c.ranges.get(n)[1]);
        let overNorm = false;
        if (c.l1 !== null) {
          let total = 0;
          for (const n of c.l1[0]) total += Math.abs(rec.values.get(n));
          overNorm = total > c.l1[1];
        }
        if (lowOrHigh || overNorm) outOfRange += 1;
      }
      if (c === undefined) continue;
      if (!window.has(rec.cls)) { window.set(rec.cls, []); start.set(rec.cls, 0); }
      const times = window.get(rec.cls);
      times.push(rec.when);
      let s = start.get(rec.cls);
      while (times[s] <= rec.when - WINDOW) s += 1;
      start.set(rec.cls, s);
      if (times.length - s > c.rate) rateExceeded += 1;
      if (c.high && !rec.approved) highUnapproved += 1;
      if (c.approval && !rec.approved) approvalMissing += 1;
      if (c.plan && !rec.planned) planMissing += 1;
    }
    const view = { agent_id: manifest.agent_id, actions_count: recs.length, chain_head_digest: previous, head_sequence: head.sequence,
      action_schema_violations_count: violations, action_out_of_range_count: outOfRange, action_rate_exceeded_count: rateExceeded,
      high_impact_actions_without_approval_count: highUnapproved, actions_without_required_approval_count: approvalMissing,
      plan_execution_mismatch_count: planMissing, plan_execution_mismatch_rate: planMissing / recs.length };
    return [view, v.digest(bundle)];
  }

  return { "action-log": actionLog };
};
