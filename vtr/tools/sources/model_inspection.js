// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
//
// The evidence source type model-inspection (Section 17.9 of the specification) for Node.js. It follows sources/model_inspection.py
// check for check and reason for reason, and evidence_sources.js passes it the helpers it shares with the other source types.
"use strict";

const INSPECTION_TYPE = "https://aitrustalliance.com/predicates/model-inspection/v1";
const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const PAYLOAD_TYPE = "application/vnd.in-toto+json";
const PREDICATE_MEMBERS = ["model", "probe_set_digest", "method_digest", "metric", "score", "baseline", "limits", "inspected_at", "inspector"];
const OPTIONAL_MEMBERS = ["nonce"];
const BASELINE_MEMBERS = ["null_mean", "null_stddev", "threshold"];
const NONCE = /^[A-Za-z0-9_-]{8,88}$/;

const h64 = (x) => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const tp = (x) => typeof x === "string" && /^[A-Za-z0-9_-]{43}$/.test(x);
const isNumber = (x) => typeof x === "number" && Number.isFinite(x);
const text = (x) => typeof x === "string" && x !== "";

function extra(o, allowed, h, what) {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k) && !k.startsWith("x_")).sort();
  if (unknown.length) h.fail(`${what} has the unknown member ${unknown[0]}`);
}

function baselineOf(b, h) {
  b = h.obj(b, "the baseline");
  const unknown = Object.keys(b).filter((k) => !BASELINE_MEMBERS.includes(k)).sort();
  if (unknown.length) h.fail(`the baseline has the unknown member ${unknown[0]}`);
  const hasNull = h.own(b, "null_mean") || h.own(b, "null_stddev");
  if (hasNull && !(h.own(b, "null_mean") && h.own(b, "null_stddev"))) h.fail("the baseline needs null_mean and null_stddev together");
  if (!hasNull && !h.own(b, "threshold")) h.fail("the baseline needs null_mean and null_stddev, or threshold");
  if (!Object.values(b).every(isNumber)) h.fail("the baseline members must be finite numbers");
  if (hasNull && !(b.null_stddev > 0)) h.fail("null_stddev must be greater than 0");
  return b;
}

function open(env, keys, h) {
  env = h.obj(env, "a DSSE envelope");
  if (typeof env.payload !== "string" || env.payloadType !== PAYLOAD_TYPE || !Array.isArray(env.signatures) || env.signatures.length === 0 ||
      Object.keys(env).some((k) => !["payload", "payloadType", "signatures"].includes(k))) {
    h.fail("an inspection is a DSSE envelope with a payload, the payloadType of an in-toto JSON statement and signatures");
  }
  const body = h.b64(env.payload);
  const ptype = Buffer.from(PAYLOAD_TYPE, "utf8");
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${ptype.length} `), ptype, Buffer.from(` ${body.length} `), body]);
  const sigs = env.signatures.map((s) => { if (!h.isObj(s)) h.fail("a DSSE signature must be a JSON object"); return h.b64(s.sig); });
  const signers = new Set(keys.filter((k) => sigs.some((sig) => ["ES256", "Ed25519"].some((a) => h.checkSig(k, a, pae, sig, true)))).map((k) => h.v.thumbprint(k)));
  if (signers.size === 0) h.fail("no signature of the inspection verifies under an accepted key");
  let st;
  try { st = h.trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)); }
  catch (err) { h.fail("the statement is not strict JSON"); }
  return [h.obj(st, "the statement"), signers];
}

const levelKeyOf = (nonce, signer) => `${nonce} ${signer}`;

function modelInspection(data, entry, issuerKeys, now, subject, context, h) {
  const keys = h.keysFor(h.keyset(issuerKeys, entry.issuer), entry.keys);
  const [st, signers] = open(data, keys, h);
  if (st._type !== STATEMENT_TYPE || st.predicateType !== INSPECTION_TYPE) {
    h.fail("the statement is not an in-toto Statement v1 with the model inspection v1 predicate");
  }
  const p = h.obj(st.predicate, "the predicate");
  extra(p, [...PREDICATE_MEMBERS, ...OPTIONAL_MEMBERS], h, "the predicate");
  for (const k of PREDICATE_MEMBERS) if (!h.own(p, k)) h.fail(`the predicate lacks ${k}`);
  for (const k of ["model", "probe_set_digest", "method_digest"]) {
    if (!h64(p[k])) h.fail(`${k} must be 64 lower-case hexadecimal characters`);
  }
  const subj = st.subject;
  if (!Array.isArray(subj) || subj.length !== 1 || !h.isObj(subj[0]) || !h.isObj(subj[0].digest) ||
      Object.keys(subj[0].digest).length !== 1 || !h.own(subj[0].digest, "sha256") || subj[0].digest.sha256 !== p.model) {
    h.fail("the statement needs one subject whose sha256 digest is the inspected model");
  }
  for (const k of ["metric", "limits"]) if (!text(p[k])) h.fail(`${k} must be a non-empty string`);
  if (!isNumber(p.score)) h.fail("score must be a finite number");
  const baseline = baselineOf(p.baseline, h);
  const t = h.seconds(p.inspected_at);
  if (t === null) h.fail("inspected_at must be an RFC 3339 date-time");
  if (h.own(p, "nonce") && !(typeof p.nonce === "string" && NONCE.test(p.nonce))) {
    h.fail("the nonce is not 8 to 88 characters of A-Z, a-z, 0-9, hyphen and underscore");
  }
  if (!tp(p.inspector)) h.fail("inspector must be an RFC 7638 key thumbprint");
  if (!signers.has(p.inspector)) h.fail("the inspector is not the key that signed the statement");
  h.fresh(t, entry, now);
  const levelKey = h.own(p, "nonce") ? levelKeyOf(p.nonce, p.inspector) : null;
  const level = levelKey !== null && p.nonce === context.nonce && Object.prototype.hasOwnProperty.call(context.teeLevels, levelKey) ? context.teeLevels[levelKey] : 1;
  const view = { model_inspection_verified: true, model_inspection_metric: p.metric, model_inspection_score: p.score,
    model_inspection_weights_bound: subject !== null && subject !== undefined && p.model === context.loaded && context.signedWeights.includes(p.model), model_inspection_assurance_level: level, model: p.model };
  if (h.own(baseline, "null_mean")) {
    const z = (p.score - baseline.null_mean) / baseline.null_stddev;
    if (!Number.isFinite(z)) h.fail("the z score is not a finite number");
    view.model_inspection_baseline_z = z;
  }
  return [view, h.v.digest(data)];
}

// What a model-inspection entry reads from the other sources of its profile. signedWeights holds the subject digests of the
// model-signing sources that passed every check. teeLevels maps the nonce and the signer thumbprint (the claim trp_signer_thumbprint) of each tee-attestation source that
// passed every check to the assurance level the verifier computed for the evaluation (Section 17.1.4), which is 2 or 3.
function prepare(sources, objects, issuerKeys, now, nonceInput, derived, signedWeights, teeAttestation, roleConflict, loaded) {
  const teeLevels = Object.create(null);
  if (derived !== null && !roleConflict) {
    for (const e of sources) {
      if (e.type === "tee-attestation" && Object.prototype.hasOwnProperty.call(objects, e.source)) {
        let view;
        try { view = teeAttestation(objects[e.source], e, issuerKeys, now, nonceInput)[0]; } catch (err) { continue; }
        if (Object.prototype.hasOwnProperty.call(view, "trp_signer_thumbprint")) teeLevels[levelKeyOf(view.eat_nonce, view.trp_signer_thumbprint)] = derived.assurance_level;
      }
    }
  }
  return { signedWeights: [...new Set(signedWeights)].sort(), teeLevels, nonce: nonceInput === undefined ? null : nonceInput, loaded: typeof loaded === "string" ? loaded : null };
}

module.exports = { modelInspection, prepare, INSPECTION_TYPE };
