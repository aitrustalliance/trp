// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
// The foreign evidence source type `halt-state` (Section 17.5.8 of the specification), the Node.js reference. It follows
// vtr/tools/sources/halt.py check for check and reason for reason.
"use strict";
const path = require("path");
const haltCore = require(path.join(__dirname, "..", "halt.js"));
const v = require(path.join(__dirname, "..", "vtr_verify.js"));

const MEMBERS = ["feed", "liveness", "quiescence", "receipts", "expected_descendants"];
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

function count(receipts, st, issuerKeys, subject, SourceError) {
  if (!Array.isArray(receipts) || !receipts.every((r) => typeof r === "string")) throw new SourceError("receipts must be an array of compact JWS");
  let n = 0;
  for (const r of receipts) {
    const peek = v.peekClaims(r);
    const jwks = peek !== null && has(issuerKeys, peek.iss) ? issuerKeys[peek.iss] : null;
    if (!v.isPlainObject(jwks)) continue;
    let claims;
    try { [claims] = v.verified(r, jwks, true); } catch (err) { if (err instanceof v.VTRError) continue; throw err; }
    if (subject !== null && claims.sub !== subject) continue;
    if (st.inEffect(claims).some((x) => claims.iat >= x.threshold)) n += 1;
  }
  return n;
}

// [view, digest] of a halt state object. SourceError is the exception class of the caller and fresh its max_age check.
function haltState(data, entry, issuerKeys, now, subject, profile, SourceError, fresh) {
  if (!v.isPlainObject(data) || Object.keys(data).some((k) => !MEMBERS.includes(k)) || !has(data, "feed")) {
    throw new SourceError("a halt state object carries a feed and may carry liveness, quiescence and receipts");
  }
  profile = v.resolved(profile);
  if (!has(profile, "halt")) throw new SourceError("the profile declares no halt feed");
  const declared = v.isPlainObject(profile.halt.feed) ? profile.halt.feed.issuer : undefined;
  if (entry.issuer !== declared) throw new SourceError("the object names another issuer");
  const opts = {};
  for (const k of ["feed", "liveness", "quiescence"]) if (has(data, k)) opts[k] = data[k];
  const st = haltCore.prepare(profile, opts, now, issuerKeys, true, subject);
  if (st.feedProblem !== null && (haltCore.declarationProblem(profile) !== null || st.feedProblem === "the halt options are malformed")) throw new SourceError(st.feedProblem);
  const digest = v.digest(data);
  if (!st.feedVerified() || st.livenessProblem !== null) return [{ halt_feed_verified: false }, digest];  // a liveness problem fails closed, like a feed problem
  if (!entry.keys.includes(st.feedKid)) throw new SourceError("the signing key is not listed for this source");
  fresh(st.feedIssuedAt, entry, now);
  const view = { halt_feed_verified: true, halt_in_effect: st.haltInEffect(), quiescence_verified: st.quiescenceVerified() };
  if (st.livenessAge !== null) view.liveness_token_age_seconds = st.livenessAge;
  if (has(data, "receipts")) view.receipts_after_halt_count = count(data.receipts, st, issuerKeys, subject, SourceError);
  return [view, digest];
}

module.exports = { haltState };
