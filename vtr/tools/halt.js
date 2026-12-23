// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
// Halt feed, liveness token, quiescence certificate and the relying party halt check (Section 17.5 of the specification), the Node.js
// reference. It applies the rules of vtr/tools/halt.py with the same reasons and the same state report, and vtr_verify.js calls it
// from verifyAny and verifySet. It reads the verifier module when a function runs, so the two files can require each other.
"use strict";

const v = () => require("./vtr_verify.js");

const FEED_TYP = "vtr-halt-feed+jwt";
const APPROVAL_TYP = "vtr-halt-approval+jwt";
const LIVENESS_TYP = "vtr-halt-liveness+jwt";
const QUIESCENCE_TYP = "vtr-quiescence+jwt";
const HALTED = "halted";
const KINDS = ["graceful", "immediate"];
const SCOPE_TYPES = ["owner_profile", "subject", "root_authorization", "all"];
const MAX_NOTICES = 4096;
const MAX_APPROVALS = 64;
const MAX_GRACE = 86400;
const MAX_DESCENDANTS = 100000;
const ID_MAX = 128;
const REASON = /^[a-z][a-z0-9_]{0,63}$/;
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
const FEED_ISSUER_AUTHORITY = "the feed issuer cannot be a halt authority";
const DECLARATION_MEMBERS = ["feed", "liveness", "authorities", "quorum", "quiescence_signers", "expected_descendants"];
const NO_FEED = "the profile declares a halt feed and the relying party supplied none";
const NO_LIVENESS = "the profile declares a halt feed and the relying party supplied no liveness token";

const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const plain = (x) => v().isPlainObject(x);
const isCount = (x) => Number.isSafeInteger(x) && x >= 0;
const isTime = (x) => Number.isSafeInteger(x);
const text = (x, max) => typeof x === "string" && x !== "" && (max === undefined || [...x].length <= max);
const exact = (o, names) => plain(o) && Object.keys(o).sort().join() === [...names].sort().join();
const within = (o, required, optional) => plain(o) && required.every((k) => has(o, k)) && Object.keys(o).every((k) => required.includes(k) || optional.includes(k));
const bad = () => { throw new (v().VTRError)("the claims are malformed"); };
const fail = (m) => { throw new (v().VTRError)(m); };
const isVtrError = (err) => err instanceof (v().VTRError);

function checkNotice(n) {
  if (!within(n, ["id", "scope", "kind", "effective", "issuer", "reason"], ["grace_seconds", "approvals"])) bad();
  if (!text(n.id, ID_MAX) || !text(n.issuer) || !KINDS.includes(n.kind) || !isTime(n.effective) || n.effective < 0 || typeof n.reason !== "string" || !REASON.test(n.reason)) bad();
  const s = n.scope;
  if (!plain(s) || !SCOPE_TYPES.includes(s.type)) bad();
  if (s.type === "all") { if (!exact(s, ["type"])) bad(); }
  else if (s.type === "subject") { if (!exact(s, ["type", "pattern"]) || !v().patternOk(s.pattern)) bad(); }
  else if (!exact(s, ["type", "id"]) || !text(s.id)) bad();
  if (n.kind === "immediate" && has(n, "grace_seconds")) bad();
  if (has(n, "grace_seconds") && (!isCount(n.grace_seconds) || n.grace_seconds > MAX_GRACE)) bad();
  if (has(n, "approvals") && (!Array.isArray(n.approvals) || n.approvals.length > MAX_APPROVALS || !n.approvals.every((a) => typeof a === "string"))) bad();
}

function checkFeedClaims(c) {
  if (!exact(c, ["iss", "iat", "sequence", "notices"])) bad();
  if (!text(c.iss) || !isTime(c.iat) || !isCount(c.sequence) || !Array.isArray(c.notices) || c.notices.length > MAX_NOTICES) bad();
  for (const n of c.notices) checkNotice(n);
  const ids = c.notices.map((n) => n.id);
  const sorted = [...ids].sort();
  if (new Set(ids).size !== ids.length || ids.some((x, i) => x !== sorted[i])) bad();
}

function checkApprovalClaims(c) {
  if (!exact(c, ["iss", "iat", "authority", "feed", "notice"]) || !["iss", "authority", "feed"].every((k) => text(c[k])) || !isTime(c.iat) || !v().isDigest(c.notice)) bad();
}

function checkLivenessClaims(c) {
  if (!exact(c, ["iss", "iat", "exp", "feed", "sequence", "feed_digest"]) || !v().isDigest(c.feed_digest) || !text(c.iss) || !text(c.feed) || !isTime(c.iat) || !isTime(c.exp) || c.iat >= c.exp || !isCount(c.sequence)) bad();
}

function checkQuiescenceClaims(c) {
  if (!exact(c, ["iss", "iat", "root", "halt", "descendants"]) || !["iss", "root", "halt"].every((k) => text(c[k])) || !isTime(c.iat) || !Array.isArray(c.descendants) || c.descendants.length > MAX_DESCENDANTS) bad();
  for (const d of c.descendants) if (!exact(d, ["instance", "last_action"]) || !text(d.instance) || !isTime(d.last_action)) bad();
  const ids = c.descendants.map((d) => d.instance);
  const sorted = [...ids].sort();
  if (new Set(ids).size !== ids.length || ids.some((x, i) => x !== sorted[i])) bad();
}

const noticeDigest = (notice) => v().digest(Object.fromEntries(Object.entries(notice).filter(([k]) => k !== "approvals")));

// ---------------------------------------------------------------- the declaration

const keysOk = (keys) => Array.isArray(keys) && keys.length > 0 && new Set(keys).size === keys.length && keys.every((k) => typeof k === "string" && THUMBPRINT.test(k));

function acceptedEntry(profile, issuer) {
  const req = plain(profile.required_standing) ? profile.required_standing : {};
  for (const e of Array.isArray(req.accepted_sources) ? req.accepted_sources : []) if (plain(e) && e.issuer === issuer) return e;
  return null;
}

// null when the member halt of a resolved profile is well formed and names a feed issuer in accepted_sources, else the reason.
function declarationProblem(profile) {
  const d = profile.halt;
  const malformed = "the halt declaration is malformed";
  if (!plain(d) || !has(d, "feed") || !has(d, "liveness") || Object.keys(d).some((k) => !DECLARATION_MEMBERS.includes(k))) return malformed;
  const feed = d.feed, live = d.liveness;
  if (!exact(feed, ["issuer"]) || !text(feed.issuer)) return malformed;
  if (!exact(live, ["max_age"]) || !isCount(live.max_age) || live.max_age < 1) return malformed;
  const auth = has(d, "authorities") ? d.authorities : null;
  if (auth !== null) {
    if (!Array.isArray(auth) || auth.length === 0) return malformed;
    const labels = auth.map((a) => (plain(a) ? a.authority : null));
    if (new Set(labels).size !== labels.length) return malformed;
    const listed = auth.filter((a) => plain(a) && Array.isArray(a.keys)).flatMap((a) => a.keys.map(String));
    if (new Set(listed).size !== listed.length) return "the halt declaration lists one key more than once";
    for (const a of auth) if (!exact(a, ["authority", "issuer", "keys"]) || !text(a.authority) || !text(a.issuer) || !keysOk(a.keys)) return malformed;
  }
  if (has(d, "quorum")) {
    if (auth === null || !isCount(d.quorum) || d.quorum < 1 || d.quorum > auth.length) return malformed;
  }
  if (has(d, "quiescence_signers")) {
    const signers = d.quiescence_signers;
    if (!Array.isArray(signers) || signers.length === 0) return malformed;
    for (const s of signers) if (!exact(s, ["issuer", "keys"]) || !text(s.issuer) || !keysOk(s.keys)) return malformed;
  }
  if (has(d, "expected_descendants")) {
    const exp = d.expected_descendants;
    if (!plain(exp)) return malformed;
    for (const [r, v] of Object.entries(exp)) if (!text(r) || !Array.isArray(v) || !v.every((x) => text(x)) || new Set(v).size !== v.length) return malformed;
  }
  const entry = acceptedEntry(profile, feed.issuer);
  if (entry === null) return "the halt feed issuer is not in the accepted sources of the profile";
  if (auth !== null && Array.isArray(entry.keys)) {
    const pinned = new Set(entry.keys.map(String));
    if (auth.some((a) => a.keys.some((k) => pinned.has(String(k))))) return FEED_ISSUER_AUTHORITY;  // one key as the feed issuer and as an authority would let the feed approve itself
  }
  return null;
}

// ---------------------------------------------------------------- the state of the feed

class State {
  constructor(now) {
    this.now = now;
    this.problem = null;
    this.feedProblem = null;
    this.livenessProblem = null;
    this.feedIssuer = null;
    this.feedKid = null;
    this.sequence = null;
    this.feedIssuedAt = null;
    this.feedDigest = null;
    this.livenessAge = null;
    this.livenessCount = 0;
    this.quorum = null;
    this.notices = [];
    this.quiescence = [];
    this.context = null;
    this.quiescenceChecked = false;
  }
  feedVerified() { return this.feedProblem === null; }
  inEffect(claims) { return this.notices.filter((n) => n.in_effect && inScope(n.scope, claims)); }
  haltInEffect() { return this.notices.some((n) => n.in_effect && inScope(n.scope, this.context)); }
  quiescenceVerified() { return this.quiescence.every((q) => q.verified); }
  report() {
    const ok = this.feedVerified();
    return {
      declared: true, problem: this.problem, feed_verified: ok, feed_issuer: this.feedIssuer, sequence: this.sequence,
      feed_issued_at: this.feedIssuedAt, liveness_age_seconds: this.livenessAge, quorum: this.quorum,
      halt_in_effect: ok ? this.haltInEffect() : null, quiescence_verified: ok ? this.quiescenceVerified() : null,
      notices: this.notices.map((n) => ({ ...n })), quiescence: this.quiescence.map((q) => ({ ...q })), verified_at: this.now,
    };
  }
}

// Whether a receipt, or the context of an evidence check, falls in the scope of a notice. A root authorization is named by the
// digest of the first grant of a delegation chain, which a receipt names in grant_digest or through its chain.
function inScope(scope, claims) {
  const t = scope.type;
  if (t === "all") return true;
  if (t === "owner_profile") return claims.trp_ref.id === scope.id;
  if (t === "subject") return claims.sub === undefined || claims.sub === null || v().patternMatches(claims.sub, scope.pattern);
  const chain = claims.x_chain;
  return claims.x_roots_unknown === true || claims.grant_digest === scope.id || (Array.isArray(chain) && chain.includes(scope.id));
}

// The claims of a statement signed by a key of `issuer` that passes the pins, the key window and the key status list.
function openFor(jws, typ, issuer, pins, keys, allowEdDSA, keyStatus, now, label, claimsCheck) {
  const jwks = plain(keys) && has(keys, issuer) ? keys[issuer] : undefined;
  if (!plain(jwks)) fail(`no key set is known for the ${label} issuer`);
  let opened;
  try { opened = v().open(jws, jwks, typ, allowEdDSA); claimsCheck(opened.payload); }
  catch (err) { if (isVtrError(err)) fail(`the ${label} is invalid (${err.message})`); throw err; }
  const c = opened.payload;
  if (c.iss !== issuer) fail(`the ${label} is signed for another issuer`);
  if (pins !== null && !pins.includes(opened.header.kid)) fail(`the ${label} is signed by a key the profile does not accept`);
  v().checkKeyWindow(opened.jwk, c.iat, `the signing key of the ${label}`);
  const listed = plain(keyStatus) && has(keyStatus, issuer) ? keyStatus[issuer] : null;
  if (listed !== null) v().checkKeyStatus(listed, jwks, issuer, opened.header.kid, c.iat, now, allowEdDSA);
  if (c.iat > now + v().DEFAULT_CLOCK_SKEW) fail(`the ${label} is issued after the verification time`);
  return [opened.header.kid, c];
}

// The key thumbprints the profile accepts for a halt issuer, or null when only the key set of the relying party limits it.
function pinsFor(profile, d, issuer) {
  if (issuer === d.feed.issuer) {
    const entry = acceptedEntry(profile, issuer);
    return entry !== null && Array.isArray(entry.keys) && entry.keys.length > 0 ? [...entry.keys] : null;
  }
  for (const a of d.authorities || []) if (a.issuer === issuer) return [...a.keys];
  for (const s of d.quiescence_signers || []) if (s.issuer === issuer) return [...s.keys];
  return null;
}

function checkOptions(opts) {
  if (opts === undefined || opts === null) return {};
  const allowed = ["feed", "liveness", "quiescence", "keys", "key_status", "expected_descendants"];
  const nul = (x) => x === undefined || x === null;
  const q = opts.quiescence;
  if (!plain(opts) || Object.keys(opts).some((k) => !allowed.includes(k))
    || (!nul(opts.feed) && typeof opts.feed !== "string") || (!nul(opts.liveness) && !(typeof opts.liveness === "string" || (Array.isArray(opts.liveness) && opts.liveness.length > 0 && opts.liveness.every((x) => typeof x === "string"))))
    || (!nul(q) && !(Array.isArray(q) && q.every((x) => typeof x === "string")))
    || (!nul(opts.keys) && !plain(opts.keys))
    || (!nul(opts.key_status) && !(plain(opts.key_status) && Object.values(opts.key_status).every((x) => typeof x === "string")))
    || (!nul(opts.expected_descendants) && !(plain(opts.expected_descendants) && Object.values(opts.expected_descendants).every((x) => Array.isArray(x) && x.every((y) => typeof y === "string"))))) {
    fail("the halt options are malformed");
  }
  return opts;
}

// The State for a profile that declares a halt feed, or null for a profile that declares none. It never throws on bad halt input.
function prepare(profileRaw, opts, now, keys, allowEdDSA, subject) {
  const profile = v().resolved(profileRaw);
  if (!plain(profile) || !has(profile, "halt")) return null;
  const st = new State(now);
  st.context = { trp_ref: { id: has(profile, "trp_id") ? profile.trp_id : null }, sub: subject === undefined ? null : subject, x_roots_unknown: true };
  const why = declarationProblem(profile);
  if (why !== null) { st.problem = st.feedProblem = why; return st; }
  const d = profile.halt;
  st.feedIssuer = d.feed.issuer;
  st.quorum = has(d, "quorum") ? d.quorum : null;
  let o;
  try { o = checkOptions(opts); }
  catch (err) { if (isVtrError(err)) { st.problem = st.feedProblem = err.message; return st; } throw err; }
  const allKeys = { ...(keys || {}), ...(o.keys || {}) };
  const keyStatus = o.key_status || null;
  if (o.feed === undefined || o.feed === null) { st.problem = st.feedProblem = NO_FEED; return st; }
  let feed;
  try { [st.feedKid, feed] = openFor(o.feed, FEED_TYP, st.feedIssuer, pinsFor(profile, d, st.feedIssuer), allKeys, allowEdDSA, keyStatus, now, "halt feed", checkFeedClaims); }
  catch (err) { if (isVtrError(err)) { st.problem = st.feedProblem = err.message; return st; } throw err; }
  st.sequence = feed.sequence;
  st.feedIssuedAt = feed.iat;
  st.feedDigest = v().digest(feed);
  for (const n of feed.notices) {
    const threshold = n.effective + (n.kind === "graceful" && has(n, "grace_seconds") ? n.grace_seconds : 0);
    const approvals = has(d, "quorum") ? countApprovals(n, d, st.feedIssuer, allKeys, allowEdDSA, keyStatus, now) : null;
    const counted = approvals === null || approvals >= d.quorum;
    st.notices.push({ id: n.id, kind: n.kind, scope: n.scope, effective: n.effective, threshold, counted, in_effect: counted && n.effective <= now, approvals });
  }
  livenessCheck(st, o, d, profile, allKeys, allowEdDSA, keyStatus, now);
  quiescenceCheck(st, o, d, profile, allKeys, allowEdDSA, keyStatus, now);
  st.problem = st.livenessProblem;
  return st;
}

function countApprovals(n, d, feedIssuer, keys, allowEdDSA, keyStatus, now) {
  const wanted = noticeDigest(n);
  const authorities = new Map(d.authorities.map((a) => [a.authority, a]));
  const got = new Set(), used = new Set();
  for (const jws of n.approvals || []) {
    const peek = v().peekStatement(jws);
    const label = peek !== null ? peek.authority : null;
    const a = typeof label === "string" && authorities.has(label) ? authorities.get(label) : null;
    if (a === null || peek.iss !== a.issuer) continue;
    let kid, c;
    try { [kid, c] = openFor(jws, APPROVAL_TYP, a.issuer, a.keys, keys, allowEdDSA, keyStatus, now, "halt approval", checkApprovalClaims); }
    catch (err) { if (isVtrError(err)) continue; throw err; }
    if (c.authority === label && c.feed === feedIssuer && c.notice === wanted && !used.has(kid)) { got.add(label); used.add(kid); }
  }
  return got.size;
}

// A liveness token counts only when it carries the digest of the feed that was presented and the sequence of that feed. Under a quorum,
// tokens count from distinct listed authorities and at least k of them must pass. Without a quorum, one token of the feed issuer passes.
function livenessCheck(st, o, d, profile, keys, allowEdDSA, keyStatus, now) {
  const limit = d.liveness.max_age;
  if (o.liveness === undefined || o.liveness === null) { st.livenessProblem = NO_LIVENESS; return; }
  const tokens = typeof o.liveness === "string" ? [o.liveness] : o.liveness;
  const quorum = has(d, "quorum") ? d.quorum : null;
  const authorities = d.authorities || [];
  const passed = new Set(), problems = [], ages = [], used = new Set();
  for (const jws of tokens) {
    const peek = v().peekStatement(jws);
    let label = null, allowed, same = [];
    if (quorum === null) allowed = peek !== null && peek.iss === st.feedIssuer;
    else {
      same = peek === null ? [] : authorities.filter((x) => x.issuer === peek.iss);  // authorities that share one issuer all count
      allowed = same.length > 0;
    }
    if (!allowed) { problems.push("the liveness token is invalid (the issuer is not a halt authority of the profile)"); continue; }
    let kid, c;
    try { [kid, c] = openFor(jws, LIVENESS_TYP, peek.iss, quorum !== null ? same.flatMap((x) => x.keys) : pinsFor(profile, d, peek.iss), keys, allowEdDSA, keyStatus, now, "liveness token", checkLivenessClaims); }
    catch (err) { if (isVtrError(err)) { problems.push(err.message); continue; } throw err; }
    ages.push(Math.max(0, now - c.iat));
    if (quorum !== null) {
      const entry = same.find((x) => x.keys.includes(kid));  // the authority is the one whose key signed
      if (entry === undefined) { problems.push("the liveness token is signed by a key the profile does not accept"); continue; }
      label = entry.authority;
    }
    if (c.feed !== st.feedIssuer) problems.push("the liveness token names another feed");
    else if (now >= c.exp) problems.push(`the liveness token expired at ${c.exp} (now ${now})`);
    else if (now - c.iat > limit) problems.push(`the liveness token is stale (age ${now - c.iat} seconds, limit ${limit})`);
    else if (st.feedProblem === null && c.feed_digest !== st.feedDigest) problems.push("the liveness token names the digest of another feed");
    else if (st.feedProblem === null && c.sequence !== st.sequence) problems.push(`the liveness token names feed sequence ${c.sequence} and the feed is at ${st.sequence}`);
    else if (quorum !== null && used.has(kid)) problems.push("the liveness token is signed by a key that already counted");
    else { passed.add(quorum !== null ? label : st.feedIssuer); used.add(kid); }
  }
  if (ages.length) st.livenessAge = Math.max(...ages);
  st.livenessCount = passed.size;
  const need = quorum === null ? 1 : quorum;
  if (passed.size < need) {
    st.livenessProblem = passed.size > 0 ? `the liveness tokens of ${passed.size} authorities pass and the quorum is ${quorum}` : problems.length ? problems[0] : NO_LIVENESS;
  }
}

function quiescenceCheck(st, o, d, profile, keys, allowEdDSA, keyStatus, now) {
  const certs = [];
  const signers = [st.feedIssuer, ...(d.quiescence_signers || []).map((s) => s.issuer)];
  for (const jws of o.quiescence || []) {
    const peek = v().peekStatement(jws);
    if (peek === null || !signers.includes(peek.iss)) continue;
    try { certs.push(openFor(jws, QUIESCENCE_TYP, peek.iss, pinsFor(profile, d, peek.iss), keys, allowEdDSA, keyStatus, now, "quiescence certificate", checkQuiescenceClaims)[1]); }
    catch (err) { if (isVtrError(err)) continue; throw err; }
  }
  const expected = new Map();  // the owner profile declares it, and a verifier option adds to it, so the certificate must cover both
  for (const src of [d.expected_descendants || {}, o.expected_descendants || {}]) {
    for (const [r, v] of Object.entries(src)) expected.set(r, [...(expected.get(r) || []), ...v.filter((x) => !(expected.get(r) || []).includes(x))]);
  }
  for (const n of st.notices) {
    if (!(n.in_effect && n.scope.type === "root_authorization")) continue;
    st.quiescenceChecked = true;
    const root = n.scope.id;
    const item = { root, halt: n.id, verified: false, reason: "no quiescence certificate covers this notice" };
    if (!expected.has(root)) {  // a certificate verifies only against a list the relying party supplied, never against nothing
      item.reason = "the relying party supplied no expected descendant list for this root authorization";
      st.quiescence.push(item);
      continue;
    }
    for (const c of certs) {
      if (c.root !== root || c.halt !== n.id) continue;
      const listed = new Set(c.descendants.map((x) => x.instance));
      if (c.iat < n.effective) item.reason = "the quiescence certificate was issued before the effective time";
      else if (c.descendants.some((x) => x.last_action > n.threshold)) item.reason = "a descendant acted after the halt threshold";
      else if (!expected.get(root).every((x) => listed.has(x))) item.reason = "the quiescence certificate omits an expected descendant";
      else { item.verified = true; item.reason = null; break; }
    }
    st.quiescence.push(item);
  }
}

// ---------------------------------------------------------------- the check of one receipt

// The earliest time, in Unix seconds, that a source the receipt issuer cannot set shows the receipt existed, or null. An RFC 3161 time
// stamp token over the receipt signature gives the time the authority stamped. A log inclusion proof counts through the RFC 3161
// anchors of its tree head. A tree head with no RFC 3161 anchor gives no time, because the issuer signs the time of its own heads.
// The receipt iat is the issuer's claim and gives no time. It never throws.
function provenTime(receipt, token, log, jwks, allowEdDSA, tsaCerts) {
  const times = [];
  try {
    const signature = v().signatureOf(receipt);
    if (token !== null && token !== undefined && tsaCerts && tsaCerts.length) times.push(v().verifyTimestamp(token, signature, tsaCerts));
    if (plain(log) && tsaCerts && tsaCerts.length && Array.isArray(log.anchors)) {
      const head = v().openTreeHead(log.tree_head, jwks, allowEdDSA);
      for (const a of log.anchors) if (plain(a) && a.method === "rfc3161" && typeof a.token === "string") times.push(v().verifyTimestamp(a.token, head.sig, tsaCerts));
    }
  } catch (err) { if (!(isVtrError(err) || err instanceof TypeError || err instanceof RangeError)) throw err; }
  return times.length ? Math.min(...times) : null;
}

// null when the state lets this receipt through, else the reason to refuse it. A receipt whose iat is before the threshold of an
// in-effect notice in scope, after that threshold has passed, is let through only when proof (a time or a function that returns one)
// shows a time before the threshold. The iat is the issuer's claim, so it never shows that on its own.
function refusal(st, claims, proof) {
  if (st.feedProblem !== null) return st.feedProblem;
  let proven;
  for (const n of st.inEffect(claims)) {
    if (claims.iat >= n.threshold) return HALTED;
    if (st.now >= n.threshold) {
      if (proven === undefined) { const t = typeof proof === "function" ? proof() : proof; proven = t === undefined || t === null ? false : t; }
      if (proven === false || proven >= n.threshold) return HALTED;
    }
  }
  return st.livenessProblem;
}

// The claims of a receipt in any form a verifier takes, or null for an object that is not a receipt.
function receiptClaims(receipt) {
  try {
    if (plain(receipt) && (has(receipt, "entries") || (has(receipt, "proof") && has(receipt, "first")))) return null;
    if (plain(receipt) && has(receipt, "receipt")) receipt = v().unwrapContainer(receipt)[0];
    return v().peekClaims(receipt);
  } catch (err) { if (isVtrError(err)) return null; throw err; }
}

// [ok, reason] of verifyAny after the halt check. A receipt that failed its own checks keeps its reason.
function gate(ok, reason, receipt, jwks, profile, opts, now, allowEdDSA, tsaCerts) {
  if (!ok || !plain(profile)) return [ok, reason];
  const resolvedProfile = v().resolved(profile);
  if (!has(resolvedProfile, "halt")) return [ok, reason];
  const claims = receiptClaims(receipt);
  if (claims === null) return [ok, reason];
  const at = now === undefined || now === null ? Math.floor(Date.now() / 1000) : now;
  const st = prepare(resolvedProfile, opts, at, { [claims.iss]: jwks }, allowEdDSA === true, claims.sub);
  let inner = receipt, token = null, log = null;
  try { if (plain(receipt) && has(receipt, "receipt")) [inner, token, log] = v().unwrapContainer(receipt); }
  catch (err) { if (!isVtrError(err)) throw err; }
  const why = refusal(st, claims, () => provenTime(inner, token, log, jwks, allowEdDSA === true, tsaCerts));
  return why !== null ? [false, why] : [ok, reason];
}

// The printable state of the feed for one receipt, computed as gate computes it, or null when the profile declares no feed.
function receiptReport(receipt, jwks, profile, opts, now, allowEdDSA) {
  if (!plain(profile)) return null;
  const claims = receiptClaims(receipt);
  return report(profile, opts, now, claims !== null ? { [claims.iss]: jwks } : null, allowEdDSA, claims !== null ? claims.sub : null);
}

// The printable state of the feed for a profile that declares one, else null.
function report(profile, opts, now, jwksByIssuer, allowEdDSA, subject) {
  const at = now === undefined || now === null ? Math.floor(Date.now() / 1000) : now;
  const st = prepare(profile, opts, at, jwksByIssuer, allowEdDSA === true, subject);
  return st === null ? null : st.report();
}

module.exports = { FEED_TYP, APPROVAL_TYP, LIVENESS_TYP, QUIESCENCE_TYP, HALTED, State, checkFeedClaims, checkNotice, checkApprovalClaims, checkLivenessClaims,
  checkQuiescenceClaims, noticeDigest, declarationProblem, inScope, prepare, refusal, provenTime, receiptClaims, gate, receiptReport, report };
