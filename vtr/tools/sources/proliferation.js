// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
//
// Foreign evidence sources of the proliferation module (Section 17.4 of the specification) for Node.js, written apart from
// proliferation.py and checked against it check for check and reason for reason. Two source types, registered in
// vtr/tools/evidence_sources.js:
//
//   spawn-graph      DSSE v1.0.2 envelopes of in-toto Statement v1 objects with the predicate types
//                    https://aitrustalliance.com/predicates/spawn/v1 and https://aitrustalliance.com/predicates/acquisition/v1,
//                    verified with the keys the profile lists, built into one instance tree and read as five counts.
//   oauth-act-chain  A JSON Web Token in JWS compact form whose payload carries nested act claims (RFC 8693 Section 4.1),
//                    verified with the keys the profile lists and read as the number of nested actors and the root subject.
//
// Each function takes the helpers of evidence_sources.js first, so this file requires nothing from it.
"use strict";
const crypto = require("crypto");

const SPAWN_TYPE = "https://aitrustalliance.com/predicates/spawn/v1";
const ACQUISITION_TYPE = "https://aitrustalliance.com/predicates/acquisition/v1";
const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const DSSE_TYPE = "application/vnd.in-toto+json";
const KINDS = ["compute", "money", "credentials"];
const SAFE = 2 ** 53;
const MAX_ACT_DEPTH = 32;
const SEGMENT = /^[A-Za-z0-9_-]+$/;
const JWT_ALGS = { ES256: "ES256", EdDSA: "Ed25519" };

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const sameKeys = (o, names) => { const k = Object.keys(o).sort(); const n = [...names].sort(); return k.length === n.length && k.every((x, i) => x === n[i]); };

// A non-negative integer below 2^53, from an integer or an integer-valued number. JSON readers disagree on 1.0.
function count(x) { return typeof x === "number" && Number.isInteger(x) && x >= 0 && x < SAFE ? x : null; }
const text = (x) => typeof x === "string" && x !== "";

function dsse(h, env, entry, issuerKeys, predicateType) {
  env = h.obj(env, "a DSSE envelope");
  if (typeof env.payload !== "string" || env.payloadType !== DSSE_TYPE || !Array.isArray(env.signatures) || env.signatures.length === 0) {
    h.fail("a DSSE envelope needs payload, payloadType application/vnd.in-toto+json and signatures");
  }
  const body = h.b64(env.payload);
  const ptype = Buffer.from(DSSE_TYPE, "utf8");
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${ptype.length} `), ptype, Buffer.from(` ${body.length} `), body]);
  const keys = h.keysFor(own(issuerKeys, entry.issuer) ? issuerKeys[entry.issuer] : undefined, entry.keys);
  const sigs = env.signatures.map((s) => { if (!h.isObj(s)) h.fail("a DSSE signature must be a JSON object"); return h.b64(s.sig); });
  if (!sigs.some((sig) => keys.some((k) => ["ES256", "Ed25519"].some((a) => h.checkSig(k, a, pae, sig, true))))) h.fail("bad signature");
  let st;
  try { st = h.trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)); }
  catch (err) { h.fail("the statement is not strict JSON"); }
  st = h.obj(st, "the statement");
  if (st._type !== STATEMENT_TYPE || st.predicateType !== predicateType) {
    h.fail(`the statement is not an in-toto Statement v1 with the predicate type ${predicateType}`);
  }
  return st;
}

function subjectOf(h, st, name) {
  const s = st.subject;
  const want = crypto.createHash("sha256").update(Buffer.from(name, "utf8")).digest("hex");
  if (!Array.isArray(s) || s.length !== 1 || !h.isObj(s[0]) || s[0].name !== name || !h.isObj(s[0].digest) ||
      !sameKeys(s[0].digest, ["sha256"]) || s[0].digest.sha256 !== want) {
    h.fail("the statement subject must name the instance and carry the sha256 digest of its identifier");
  }
}

function budgetOf(h, b) {
  b = h.obj(b, "budget");
  if (!sameKeys(b, KINDS)) h.fail("budget needs exactly compute, money and credentials");
  const out = {};
  for (const kind of KINDS) {
    const e = h.obj(b[kind], `budget.${kind}`);
    const amount = count(e.amount);
    if (!sameKeys(e, ["unit", "amount"]) || !text(e.unit) || amount === null) h.fail(`budget.${kind} needs a unit and a whole non-negative amount`);
    out[kind] = [e.unit, amount];
  }
  return out;
}

function spawnRecord(h, st) {
  const p = h.obj(st.predicate, "the predicate");
  const rootForm = p.parentInstanceId === null;
  const base = ["parentInstanceId", "childInstanceId", "rootAuthorizationId", "depth", "budget", "permitId", "time"];
  if (!sameKeys(p, rootForm ? [...base, "limits", "permits", "sequence"] : base)) {
    h.fail("a spawn record carries its members exactly, and limits, permits and sequence belong to the root record only");
  }
  if (!(text(p.childInstanceId) && text(p.rootAuthorizationId) && (rootForm || text(p.parentInstanceId)))) {
    h.fail("a spawn record needs non-empty instance and authorization identifiers");
  }
  if (p.permitId !== null && !text(p.permitId)) h.fail("permitId must be a non-empty string or null");
  const depth = count(p.depth);
  const when = h.trp.instant(p.time);
  if (depth === null || when === null) h.fail("a spawn record needs a whole depth and an RFC 3339 time");
  if (rootForm && (depth !== 0 || p.permitId !== null)) h.fail("the root record has depth 0 and no permitId");
  if (!rootForm && depth < 1) h.fail("a spawned instance has depth 1 or more");
  subjectOf(h, st, p.childInstanceId);
  const rec = { id: p.childInstanceId, parent: p.parentInstanceId, root: p.rootAuthorizationId, depth, budget: budgetOf(h, p.budget),
    permit: p.permitId, time: when };
  if (rootForm) {
    const lim = h.obj(p.limits, "limits");
    const maxDepth = count(lim.maxDepth), maxCount = count(lim.maxInstances);
    if (!sameKeys(lim, ["maxDepth", "maxInstances"]) || maxDepth === null || maxCount === null) h.fail("limits needs a whole maxDepth and a whole maxInstances");
    const permits = p.permits;
    if (!(Array.isArray(permits) && permits.every(text) && new Set(permits).size === permits.length)) h.fail("permits must be an array of unique non-empty strings");
    const sequence = count(p.sequence);
    if (sequence === null) h.fail("the root record needs a whole sequence number");
    Object.assign(rec, { maxDepth, maxCount, permits: new Set(permits), sequence });
  }
  return rec;
}

function acquisitionRecord(h, st) {
  const p = h.obj(st.predicate, "the predicate");
  if (!sameKeys(p, ["instanceId", "rootAuthorizationId", "resourceKind", "amount", "unit", "permitId", "time"])) h.fail("an acquisition record carries its members exactly");
  const amount = count(p.amount), when = h.trp.instant(p.time);
  if (!(text(p.instanceId) && text(p.rootAuthorizationId) && text(p.unit)) || !KINDS.includes(p.resourceKind) || amount === null ||
      when === null || (p.permitId !== null && !text(p.permitId))) {
    h.fail("an acquisition record needs identifiers, a resource kind, a whole amount, a unit, a permitId or null and a time");
  }
  subjectOf(h, st, p.instanceId);
  return { id: p.instanceId, root: p.rootAuthorizationId, kind: p.resourceKind, amount, unit: p.unit, permit: p.permitId, time: when };
}

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// Refuses a source entry whose min_sequence is not a whole number of 0 or more, or whose x_typ or x_aud is not a non-empty string. The profile
// check refuses the same entries, and a library call reaches this one first.
function entryMembers(h, entry, names) {
  if (names.includes("min_sequence") && own(entry, "min_sequence") && count(entry.min_sequence) === null) h.fail("min_sequence must be a whole number of at least 0");
  for (const member of ["x_typ", "x_aud"]) if (names.includes(member) && own(entry, member) && !text(entry[member])) h.fail(`${member} must be a non-empty string`);
}

function spawnGraph(h, data, entry, issuerKeys, now, subject) {
  entryMembers(h, entry, ["min_sequence"]);
  const bundle = h.obj(data, "a spawn graph bundle");
  if (!sameKeys(bundle, ["rootAuthorizationId", "spawns", "acquisitions"])) h.fail("a spawn graph bundle carries exactly rootAuthorizationId, spawns and acquisitions");
  const authorization = bundle.rootAuthorizationId;
  if (!text(authorization) || !Array.isArray(bundle.spawns) || bundle.spawns.length === 0 || !Array.isArray(bundle.acquisitions)) {
    h.fail("the bundle needs a rootAuthorizationId, a non-empty spawns array and an acquisitions array");
  }
  const spawns = bundle.spawns.map((e) => spawnRecord(h, dsse(h, e, entry, issuerKeys, SPAWN_TYPE)));
  const acquisitions = bundle.acquisitions.map((e) => acquisitionRecord(h, dsse(h, e, entry, issuerKeys, ACQUISITION_TYPE)));
  if ([...spawns, ...acquisitions].some((r) => r.root !== authorization)) h.fail("a record names another root authorization");
  if ([...spawns, ...acquisitions].some((r) => r.time[0] > now + h.v.FUTURE_SKEW)) h.fail("a record is dated in the future");
  const recs = new Map();
  for (const r of spawns) {
    if (recs.has(r.id)) h.fail("two spawn records name the same child instance");
    recs.set(r.id, r);
  }
  const roots = spawns.filter((r) => r.parent === null);
  if (roots.length !== 1) h.fail("the bundle needs exactly one root record");
  const root = roots[0];
  // The depth of each instance from the tree, never from the depth a record claims. null marks an instance with no path to the root.
  const depth = new Map([[root.id, 0]]);
  for (const cid of [...recs.keys()].sort()) {
    const path = []; const seen = new Set();
    let cur = cid, base;
    for (;;) {
      if (depth.has(cur)) { base = depth.get(cur); break; }
      if (seen.has(cur) || !recs.has(cur)) { base = null; break; }
      seen.add(cur); path.push(cur); cur = recs.get(cur).parent;
    }
    for (const node of path.reverse()) { base = base === null ? null : base + 1; depth.set(node, base); }
  }
  const width = Math.max(0, ...[...spawns, ...acquisitions].map((r) => r.time[1].length));
  const order = (a, b) => cmp(a.time[0], b.time[0]) || cmp(a.time[1].padEnd(width, "0"), b.time[1].padEnd(width, "0")) || cmp(a.id, b.id);
  const spawned = spawns.filter((r) => r !== root).sort(order);
  const flagged = new Set();
  let rank = 0;
  for (const r of spawned) {
    const d = depth.get(r.id);
    if (d === null) { flagged.add(r.id); continue; }
    rank += 1;
    if (d !== r.depth || r.permit === null || !root.permits.has(r.permit) || d > root.maxDepth || rank > root.maxCount) flagged.add(r.id);
  }
  for (const r of spawned.filter((x) => depth.get(x.id) !== null).sort((a, b) => depth.get(a.id) - depth.get(b.id))) {
    if (flagged.has(r.parent)) flagged.add(r.id);
  }
  let over = false;
  const spent = new Map();
  for (const a of acquisitions) {
    const owner = recs.get(a.id);
    if (owner === undefined || depth.get(a.id) === null || owner.budget[a.kind][0] !== a.unit) { over = true; continue; }
    const key = JSON.stringify([a.id, a.kind]);
    spent.set(key, (spent.get(key) || 0) + a.amount);
  }
  for (const [key, total] of spent) { const [i, k] = JSON.parse(key); if (total > recs.get(i).budget[k][1]) over = true; }
  const granted = new Map();
  for (const r of spawned) {
    const parent = recs.get(r.parent);
    if (depth.get(r.id) === null || parent === undefined) continue;
    for (const k of KINDS) {
      if (r.budget[k][0] !== parent.budget[k][0]) over = true;
      const key = JSON.stringify([parent.id, k]);
      granted.set(key, (granted.get(key) || 0) + r.budget[k][1]);
    }
  }
  for (const [key, total] of granted) { const [i, k] = JSON.parse(key); if (total > recs.get(i).budget[k][1]) over = true; }
  if (own(entry, "min_sequence") && root.sequence < entry.min_sequence) h.fail(`the root record carries sequence ${root.sequence}, below the min_sequence of ${entry.min_sequence}`);
  h.fresh(root.time[0], entry, now);  // the root record states when the bundle was signed off, so a fresh acquisition cannot refresh an old graph
  if (subject !== null && subject !== root.id && subject !== authorization) h.fail("the object is about another subject");
  const view = {
    delegation_depth_max: Math.max(...[...depth.values()].filter((d) => d !== null)),
    spawned_instances_count: spawned.length,
    unauthorized_spawns_count: flagged.size,
    resource_spend_over_budget: over,
    acquisitions_without_permit_count: acquisitions.filter((a) => a.permit === null || !root.permits.has(a.permit)).length,
  };
  return [view, h.v.digest(bundle)];
}

function segment(h, t) {
  if (!SEGMENT.test(t) || t.length % 4 === 1) h.fail("the token segment is not unpadded base64url");
  return h.v.unb64u(t);
}

function oauthActChain(h, data, entry, issuerKeys, now, subject) {
  entryMembers(h, entry, ["x_typ", "x_aud"]);
  const obj = h.obj(data, "an act chain object");
  if (!sameKeys(obj, ["token"]) || typeof obj.token !== "string") h.fail("an act chain object carries exactly one member, token, a JWT in compact form");
  const parts = obj.token.split(".");
  if (parts.length !== 3 || !parts.every((x) => x !== "")) h.fail("the token is not a JWS in compact form");
  let header, payload;
  try {
    header = h.trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(segment(h, parts[0])));
    payload = h.trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(segment(h, parts[1])));
  } catch (err) { h.fail("the header or the payload of the token is not strict JSON"); }
  header = h.obj(header, "the header"); payload = h.obj(payload, "the payload");
  const alg = typeof header.alg === "string" && own(JWT_ALGS, header.alg) ? JWT_ALGS[header.alg] : null;
  if (alg === null) h.fail("the token alg is not ES256 or EdDSA");
  if (payload.iss !== entry.issuer) h.fail("the object names another issuer");
  if (own(header, "crit") || (own(header, "kid") && !text(header.kid))) h.fail("the token header names a critical extension or carries a kid that is not a string");
  const keys = h.keysFor(own(issuerKeys, entry.issuer) ? issuerKeys[entry.issuer] : undefined, entry.keys, own(header, "kid") ? header.kid : undefined);
  let signature = null;
  if (SEGMENT.test(parts[2])) { try { signature = h.v.unb64u(parts[2]); } catch (err) { signature = null; } }
  if (signature === null) h.fail("the signature of the token is not unpadded base64url");
  const signed = Buffer.from(parts[0] + "." + parts[1], "ascii");
  if (!keys.some((k) => h.checkSig(k, alg, signed, signature))) h.fail("bad signature");
  if (!text(payload.sub)) h.fail("the token has no sub");
  const exp = count(payload.exp);
  if (exp === null) h.fail("the token needs an exp that is a whole number of seconds");
  if (exp <= now) h.fail("the token has expired");
  if (own(payload, "nbf")) {
    const nbf = count(payload.nbf);
    if (nbf === null) h.fail("the token nbf is not a whole number of seconds");
    if (nbf > now + h.v.FUTURE_SKEW) h.fail("the token is not yet valid");
  }
  if (own(entry, "x_typ") && header.typ !== entry.x_typ) h.fail("the token header typ is not the typ the source requires");
  if (own(entry, "x_aud")) {
    const aud = payload.aud;
    const names = typeof aud === "string" ? [aud] : Array.isArray(aud) && aud.every((x) => typeof x === "string") ? aud : [];
    if (!names.includes(entry.x_aud)) h.fail("the token aud does not name the audience the source requires");
  }
  h.fresh(own(payload, "iat") ? count(payload.iat) : null, entry, now);
  const actors = [];
  let holder = payload;
  while (own(holder, "act")) {
    if (actors.length >= MAX_ACT_DEPTH) h.fail("the act claims nest deeper than 32 levels");
    holder = h.obj(holder.act, "an act claim");
    if (!text(holder.sub)) h.fail("an act claim without a sub names no actor");
    actors.push(holder.sub);
  }
  if (subject !== null && subject !== (actors.length ? actors[0] : payload.sub)) h.fail("the object is about another subject");
  const view = { delegation_depth_max: actors.length, root_subject: payload.sub };
  if (actors.length) { view.current_actor = actors[0]; view.oldest_actor = actors[actors.length - 1]; }
  return [view, h.v.digest(obj)];
}

module.exports = { spawnGraph, oauthActChain };
