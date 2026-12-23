// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
//
// The evidence source type lineage-record (Section 17.2 of the specification) for Node.js. It follows sources/lineage.py check for
// check and reason for reason, and evidence_sources.js passes it the helpers it shares with the other source types.
"use strict";
const crypto = require("crypto");

const LINEAGE_TYPE = "https://aitrustalliance.com/predicates/lineage/v1";
const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const PAYLOAD_TYPE = "application/vnd.in-toto+json";
const MANIFEST_MEDIA = "application/vnd.trp.run-manifest.v1+json";
const RUN_KINDS = ["pretraining", "fine_tuning", "distillation", "merge", "agent_self_modification"];
const LEVELS = { L1: 1, L2: 2, L3: 3, L4: 4 };
const CAPABILITIES = ["capability_ai_rnd_score", "capability_replication_score", "capability_cyber_score"];
const LOADED_FIELD = "loaded_weights_root_digest_sha256";
const SIGNED_FIELD = "x_signed_weights_digests";  // set by evidence_sources.js from the verified model-signing sources, never read from a provider
const PREDICATE_MEMBERS = ["parent", "child", "run_manifest", "run_kind", "evaluations", "approvals", "assurance_level", "started_at", "finished_at"];
const OPTIONAL_PREDICATE_MEMBERS = ["derivation_evidence"];
const DERIVATION_METHODS = ["weight_fingerprint", "injected_fingerprint", "representation_similarity"];
const DERIVATION_MEMBERS = ["method", "tool_digest", "metric", "score", "baseline", "limits"];
const MANIFEST_MEMBERS = ["code_digest", "data_manifest_digest", "hyperparameter_digest", "hardware", "evaluation_harness_digest"];

const h64 = (x) => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const tp = (x) => typeof x === "string" && /^[A-Za-z0-9_-]{43}$/.test(x);
const sha256Hex = (text) => crypto.createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const nonEmpty = (x) => typeof x === "string" && x !== "";

function extra(o, allowed, h, what) {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k) && !k.startsWith("x_")).sort();
  if (unknown.length) h.fail(`${what} has the unknown member ${unknown[0]}`);
}

function configProblems(entry, h) {
  const cfg = entry.lineage;
  if (!h.isObj(cfg)) return ["lineage must be an object"];
  const out = [];
  if (!h64(cfg.root_digest)) out.push("lineage.root_digest must be 64 lower-case hexadecimal characters");
  for (const [name, least] of [["approvers", 0], ["harness_digests", 1]]) {
    const v = cfg[name];
    const ok = Array.isArray(v) && v.length >= least && v.every((x) => typeof x === "string") && new Set(v).size === v.length &&
      v.every((x) => (name === "approvers" ? tp(x) : h64(x)));
    if (!ok) {
      out.push(name === "approvers" ? "lineage.approvers must be an array of unique RFC 7638 thumbprints"
        : "lineage.harness_digests must be a non-empty array of unique 64 character lower-case hexadecimal digests");
    }
  }
  return out;
}

const manifestDigest = (doc, h) => sha256Hex(h.v.canonical(doc));

function manifest(doc, h) {
  const m = h.obj(doc, "a run manifest");
  extra(m, [...MANIFEST_MEMBERS, "attestation"], h, "a run manifest");
  for (const k of MANIFEST_MEMBERS) if (!h.own(m, k)) h.fail(`a run manifest lacks ${k}`);
  for (const k of ["code_digest", "data_manifest_digest", "hyperparameter_digest", "evaluation_harness_digest"]) {
    if (!h64(m[k])) h.fail(`the run manifest member ${k} is not 64 lower-case hexadecimal characters`);
  }
  if (!nonEmpty(m.hardware)) h.fail("the run manifest member hardware is not a non-empty string");
  if (h.own(m, "attestation")) {
    const a = h.obj(m.attestation, "the run manifest attestation");
    if (!nonEmpty(a.type) || (h.own(a, "digest") && !h64(a.digest)) || (h.own(a, "uri") && typeof a.uri !== "string") ||
        Object.keys(a).some((k) => !["type", "digest", "uri"].includes(k))) {
      h.fail("the run manifest attestation needs a type and may carry a digest and a uri");
    }
  }
  return m;
}

function open(env, issuerKeys, approvers, h) {
  env = h.obj(env, "a DSSE envelope");
  if (typeof env.payload !== "string" || env.payloadType !== PAYLOAD_TYPE || !Array.isArray(env.signatures) || env.signatures.length === 0 ||
      Object.keys(env).some((k) => !["payload", "payloadType", "signatures"].includes(k))) {
    h.fail("a record is a DSSE envelope with a payload, the payloadType of an in-toto JSON statement and signatures");
  }
  const body = h.b64(env.payload);
  const ptype = Buffer.from(PAYLOAD_TYPE, "utf8");
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${ptype.length} `), ptype, Buffer.from(` ${body.length} `), body]);
  const sigs = env.signatures.map((s) => { if (!h.isObj(s)) h.fail("a DSSE signature must be a JSON object"); return h.b64(s.sig); });
  const good = (k) => sigs.some((sig) => ["ES256", "Ed25519"].some((a) => h.checkSig(k, a, pae, sig, true)));
  if (!issuerKeys.some(good)) h.fail("no signature of a record verifies under an accepted issuer key");
  const verified = new Set(approvers.filter(([, k]) => good(k)).map(([t]) => t));
  let st;
  try { st = h.trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)); }
  catch (err) { h.fail("the statement is not strict JSON"); }
  return [h.obj(st, "the statement"), verified];
}

const isNumber = (x) => typeof x === "number" && Number.isFinite(x);

// The score of each derivation method a record states (Section 17.2). The items are the signer's measurements and never change the chain status.
function derivation(items, h) {
  if (!Array.isArray(items)) h.fail("derivation_evidence must be an array");
  const out = {};
  for (let item of items) {
    item = h.obj(item, "a derivation evidence item");
    extra(item, DERIVATION_MEMBERS, h, "a derivation evidence item");
    for (const k of DERIVATION_MEMBERS) if (!h.own(item, k)) h.fail(`a derivation evidence item lacks ${k}`);
    if (!DERIVATION_METHODS.includes(item.method)) h.fail("method is not one of " + DERIVATION_METHODS.join(", "));
    if (h.own(out, item.method)) h.fail(`derivation_evidence names the method ${item.method} twice`);
    if (!h64(item.tool_digest)) h.fail("tool_digest must be 64 lower-case hexadecimal characters");
    for (const k of ["metric", "limits"]) if (!nonEmpty(item[k])) h.fail(`derivation evidence ${k} must be a non-empty string`);
    if (!isNumber(item.score) || !isNumber(item.baseline)) h.fail("derivation evidence score and baseline must be finite numbers");
    out[item.method] = item.score;
  }
  return out;
}

function record(st, verified, h) {
  if (st._type !== STATEMENT_TYPE || st.predicateType !== LINEAGE_TYPE) {
    h.fail("the statement is not an in-toto Statement v1 with the lineage v1 predicate");
  }
  const p = h.obj(st.predicate, "the predicate");
  extra(p, [...PREDICATE_MEMBERS, ...OPTIONAL_PREDICATE_MEMBERS], h, "the predicate");
  for (const k of PREDICATE_MEMBERS) if (!h.own(p, k)) h.fail(`the predicate lacks ${k}`);
  if (!h64(p.parent) || !h64(p.child)) h.fail("parent and child must be 64 lower-case hexadecimal characters");
  const subj = st.subject;
  if (!Array.isArray(subj) || subj.length !== 1 || !h.isObj(subj[0]) || !h.isObj(subj[0].digest) ||
      Object.keys(subj[0].digest).length !== 1 || !h.own(subj[0].digest, "sha256") || subj[0].digest.sha256 !== p.child) {
    h.fail("the statement needs one subject whose sha256 digest is the child");
  }
  const rm = h.obj(p.run_manifest, "run_manifest");
  const dg = rm.digest;
  if (Object.keys(rm).length !== 2 || !h.own(rm, "digest") || !h.own(rm, "media_type") || !h.isObj(dg) || Object.keys(dg).length !== 1 ||
      !h64(dg.sha256) || rm.media_type !== MANIFEST_MEDIA) {
    h.fail("run_manifest needs a sha256 digest and the media type " + MANIFEST_MEDIA);
  }
  if (!RUN_KINDS.includes(p.run_kind)) h.fail("run_kind is not one of " + RUN_KINDS.join(", "));
  if (!Array.isArray(p.evaluations)) h.fail("evaluations must be an array");
  const scores = {};
  for (let e of p.evaluations) {
    e = h.obj(e, "an evaluation");
    extra(e, ["source", "result_digest", "scores"], h, "an evaluation");
    if (!nonEmpty(e.source) || !h64(e.result_digest) || !h.isObj(e.scores)) h.fail("an evaluation needs a source, a result_digest and scores");
    for (const [name, v] of Object.entries(e.scores)) {
      if (typeof v !== "number" || !(v >= 0 && v <= 1)) h.fail("a score is a number from 0 to 1");
      if (CAPABILITIES.includes(name)) scores[name] = !h.own(scores, name) || v > scores[name] ? v : scores[name];
    }
  }
  const ap = p.approvals;
  if (!Array.isArray(ap) || !ap.every(tp) || new Set(ap).size !== ap.length) h.fail("approvals must be an array of unique key ids");
  if (typeof p.assurance_level !== "string" || !h.own(LEVELS, p.assurance_level)) h.fail("assurance_level is not L1, L2, L3 or L4");
  const t0 = h.seconds(p.started_at), t1 = h.seconds(p.finished_at);
  if (t0 === null || t1 === null) h.fail("started_at and finished_at must be RFC 3339 date-times");
  if (t0 > t1) h.fail("started_at is after finished_at");
  return { parent: p.parent, child: p.child, manifest: dg.sha256, approvals: ap.filter((x) => verified.has(x)).length,
    level: LEVELS[p.assurance_level], start: t0, end: t1, scores,
    derivation: derivation(h.own(p, "derivation_evidence") ? p.derivation_evidence : [], h) };
}

function walk(records, root, loaded) {
  const byParent = new Map();
  for (const r of records) {
    if (r.parent === r.child || byParent.has(r.parent)) return [false, false, false];
    byParent.set(r.parent, r);
  }
  const order = []; const seen = new Set([root]);
  let cur = root;
  while (byParent.has(cur) && order.length < records.length) {
    const r = byParent.get(cur);
    order.push(r);
    cur = r.child;
    if (seen.has(cur)) return [false, false, false];
    seen.add(cur);
  }
  const linked = order.length === records.length;
  let timed = true;
  for (let i = 1; i < order.length; i++) if (order[i].start < order[i - 1].end) timed = false;
  return [linked, linked && cur === loaded, timed];
}

function lineageRecord(data, entry, issuerKeys, now, subject, evidence, h) {
  const problems = configProblems(entry, h);
  if (problems.length) h.fail(problems[0]);
  const cfg = entry.lineage;
  const bundle = h.obj(data, "a lineage bundle");
  if (Object.keys(bundle).some((k) => k !== "records" && k !== "run_manifests") || !Array.isArray(bundle.records) || bundle.records.length === 0 ||
      (h.own(bundle, "run_manifests") && !Array.isArray(bundle.run_manifests))) {
    h.fail("a lineage bundle is an object with a non-empty records array and an optional run_manifests array");
  }
  const loaded = h.own(evidence, LOADED_FIELD) ? evidence[LOADED_FIELD] : undefined;
  if (!h64(loaded)) h.fail(`the evidence has no ${LOADED_FIELD}, so the chain has no end to reach`);
  if (cfg.approvers.some((a) => entry.keys.includes(a))) h.fail("an approver key is also an issuer key");
  const jwks = h.keyset(issuerKeys, entry.issuer);
  const keys = h.keysFor(jwks, entry.keys);
  const approvers = [];
  for (const k of jwks.keys) {
    if (h.isObj(k) && (k.kty === "EC" || k.kty === "OKP")) {
      let t;
      try { t = h.v.thumbprint(k); } catch (err) { continue; }
      if (cfg.approvers.includes(t) && !approvers.some(([a]) => a === t)) approvers.push([t, k]);
    }
  }
  const manifests = new Map();
  for (const doc of (h.own(bundle, "run_manifests") ? bundle.run_manifests : [])) {
    const m = manifest(doc, h);
    manifests.set(manifestDigest(m, h), m);
  }
  const recs = [];
  for (const env of bundle.records) {
    const [st, verified] = open(env, keys, approvers, h);
    recs.push(record(st, verified, h));
  }
  h.fresh(Math.max(...recs.map((r) => r.end)), entry, now);
  const [linked, reached, timed] = walk(recs, cfg.root_digest, loaded);
  const have = recs.every((r) => manifests.has(r.manifest));
  const final = recs.find((r) => r.child === loaded);
  const signed = h.own(evidence, SIGNED_FIELD) ? evidence[SIGNED_FIELD] : undefined;
  const loadedSigned = Array.isArray(signed) && signed.includes(loaded);
  const view = { lineage_chain_verified: reached && timed && loadedSigned, lineage_parent_digest_match: linked, loaded_weights_digest_signed: loadedSigned, [LOADED_FIELD]: loaded,
    run_manifest_signed: have,
    human_approvals_count: Math.min(...recs.map((r) => r.approvals)),
    evaluation_harness_digest_match: have && recs.every((r) => cfg.harness_digests.includes(manifests.get(r.manifest).evaluation_harness_digest)),
    assurance_level_claimed: Math.min(...recs.map((r) => r.level)), assurance_level_reached: 1, records: recs.length };
  if (!loadedSigned) view.lineage_chain_reason = "the loaded weights digest comes from the provider's evidence and no model-signing source of the profile verifies a signature over it";
  view.lineage_derivation_methods = final !== undefined ? Object.keys(final.derivation).sort() : [];
  view.lineage_derivation_scores = final !== undefined ? { ...final.derivation } : {};
  if (final !== undefined) Object.assign(view, final.scores);
  return [view, h.v.digest(bundle)];
}

module.exports = { lineageRecord, configProblems, manifestDigest, LINEAGE_TYPE, MANIFEST_MEDIA, CAPABILITIES, LOADED_FIELD, SIGNED_FIELD };
