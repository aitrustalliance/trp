#!/usr/bin/env node
// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
//
// Foreign receipts as TRP evidence (TRP Section 3.9) for Node.js, written apart from evidence_sources.py so the two
// can be checked against each other. It follows the Python module check for check and reason for reason. Needs
// Node.js 18 or later and nothing else.
//
//   node vtr/tools/evidence_sources.js PROFILE --keys ISSUERS --source LABEL=FILE ... [--evidence E] [--subject S] [--nonce N]
//        [--now T] [--anchors A] [--base-dir DIR]
//
// prints {"evidence": ..., "report": ..., "removed": [...]} in RFC 8785 canonical form, and exits 2 when an input
// other than a foreign object is malformed.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const trp = require(path.join(__dirname, "..", "..", "tools", "evaluate.js"));
const v = require(path.join(__dirname, "vtr_verify.js"));
const lineage = require(path.join(__dirname, "sources", "lineage.js"));
const proliferation = require(path.join(__dirname, "sources", "proliferation.js"));
const haltSource = require(path.join(__dirname, "sources", "halt.js"));
const ac = require(path.join(__dirname, "sources", "attested_compute.js"));
const mi = require(path.join(__dirname, "sources", "model_inspection.js"));

const COSE_ALGS = new Map([[-7, "ES256"], [-9, "ES256"], [-8, "Ed25519"], [-19, "Ed25519"]]);
const SVR_TYPE = "https://in-toto.io/attestation/svr/v0.2";
const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const DSSE_TYPES = ["application/vnd.in-toto+json", "application/vnd.in-toto.svr+json"];
const VAARA_DECISION = ["version", "alg", "backLink", "decisionDerived", "issuerAsserted"];
const VAARA_MEMBERS = new Set([...VAARA_DECISION, "signature", "timestampAnchors"]);
const VAARA_ISSUER = ["iss", "sub", "iat", "nonce", "alg", "secretVersion"];
const ACTA_CARRIED_KEYS = ["public_key", "verification_key", "verification_jwk"];
const MODEL_SIGNING_TYPE = "https://model_signing/signature/v1.0";
const BUNDLE_MEDIA = "application/vnd.dev.sigstore.bundle";
const GAIP_SCHEMA = "gaip.act.v1";
const GAIP_PURPOSE = "gaip.act.entry_sha256.v1";
const GAIP_UNDIGESTED = new Set(["receipt_id", "observation_id", "entry_sha256", "signature", "signature_status", "cosigner",
  "handle_hash_retention", "content_retention", "erasure"]);  // draft-gaip-act-receipt-00 Section 5.1
const SAFE = 2 ** 53;

class SourceError extends Error {}
const fail = (m) => { throw new SourceError(m); };
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x) && !(x instanceof trp.UnsafeInteger)
  && !(x instanceof Map) && !(x instanceof Tag) && !Buffer.isBuffer(x);
const sortUtf16 = (xs) => [...xs].sort();

// ---------------------------------------------------------------- CBOR (RFC 8949), the subset COSE needs

class Tag { constructor(number, value) { this.number = number; this.value = value; } }

function cborDecode(data) {
  const [value, end] = item(data, 0, 0);
  if (end !== data.length) fail("the CBOR item has trailing bytes");
  return value;
}

function arg(data, pos) {
  if (pos >= data.length) fail("the CBOR item ends early");
  const ib = data[pos];
  const major = ib >> 5, ai = ib & 31;
  if (ai < 24) return [major, BigInt(ai), pos + 1];
  if (ai > 27) fail("indefinite lengths and reserved CBOR values are not accepted");
  if (major === 7) fail("floating point CBOR values are not accepted");
  const size = 1 << (ai - 24);
  if (pos + 1 + size > data.length) fail("the CBOR item ends early");
  let n = 0n;
  for (let i = 0; i < size; i++) n = (n << 8n) | BigInt(data[pos + 1 + i]);
  if (n < (size === 1 ? 24n : 1n << BigInt(4 * size))) fail("a CBOR argument is not in its shortest form");
  return [major, n, pos + 1 + size];
}

function item(data, pos, depth) {
  if (depth > 16) fail("the CBOR item nests too deeply");
  let major, big;
  [major, big, pos] = arg(data, pos);
  if (major === 0 || major === 1) {
    if (big >= BigInt(SAFE)) fail("a CBOR integer is beyond 2^53");
    const n = Number(big);
    return [major === 0 ? n : -1 - n, pos];
  }
  if (big > BigInt(data.length)) fail("the CBOR item ends early");
  const n = Number(big);
  if (major === 2 || major === 3) {
    if (pos + n > data.length) fail("the CBOR item ends early");
    const raw = data.subarray(pos, pos + n);
    if (major === 2) return [Buffer.from(raw), pos + n];
    try { return [new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw), pos + n]; }
    catch (err) { fail("a CBOR text string is not UTF-8"); }
  }
  if (major === 4) {
    const items = [];
    for (let i = 0; i < n; i++) { let x; [x, pos] = item(data, pos, depth + 1); items.push(x); }
    return [items, pos];
  }
  if (major === 5) {
    const out = new Map();
    for (let i = 0; i < n; i++) {
      let k, x;
      [k, pos] = item(data, pos, depth + 1);
      if (!(typeof k === "string" || Number.isInteger(k))) fail("a CBOR map key is not an integer or a text string");
      if (out.has(k)) fail("a CBOR map repeats a key");
      [x, pos] = item(data, pos, depth + 1);
      out.set(k, x);
    }
    return [out, pos];
  }
  if (major === 6) { let x; [x, pos] = item(data, pos, depth + 1); return [new Tag(Number(big), x), pos]; }
  if (n === 20) return [false, pos];
  if (n === 21) return [true, pos];
  if (n === 22) return [null, pos];
  fail("an undefined or unassigned CBOR simple value is not accepted");
}

function head(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  for (const [ai, size] of [[24, 1], [25, 2], [26, 4]]) {
    if (n < 2 ** (8 * size)) { const b = Buffer.alloc(1 + size); b[0] = (major << 5) | ai; b.writeUIntBE(n, 1, size); return b; }
  }
  fail("a CBOR argument is too large");
}

function cborEncode(x) {  // the preferred serialization of RFC 8949 Section 4.1, for the shapes this module writes
  if (x === null) return Buffer.from([0xf6]);
  if (Buffer.isBuffer(x)) return Buffer.concat([head(2, x.length), x]);
  if (typeof x === "string") { const raw = Buffer.from(x, "utf8"); return Buffer.concat([head(3, raw.length), raw]); }
  if (Array.isArray(x)) return Buffer.concat([head(4, x.length), ...x.map(cborEncode)]);
  if (x instanceof Map) return Buffer.concat([head(5, x.size), ...[...x].map(([k, y]) => Buffer.concat([cborEncode(k), cborEncode(y)]))]);
  if (Number.isInteger(x)) return x >= 0 ? head(0, x) : head(1, -1 - x);
  if (x instanceof Tag) return Buffer.concat([head(6, x.number), cborEncode(x.value)]);
  fail("this value has no CBOR form here");
}

// ---------------------------------------------------------------- keys and signatures

function keysFor(jwks, accepted, kid) {
  if (!isObj(jwks) || !Array.isArray(jwks.keys)) fail("no key set is known for this issuer");
  let keys = jwks.keys.filter((k) => isObj(k) && (k.kty === "EC" || k.kty === "OKP"));
  if (kid !== undefined) {
    keys = keys.filter((k) => k.kid === kid);
    if (keys.length === 0) fail("no key in the key set has this kid");
  }
  let bad = false;
  const out = keys.filter((k) => {
    try { return accepted.includes(v.thumbprint(k)); } catch (err) { bad = true; return false; }
  });
  if (out.length === 0) fail(bad ? v.NOT_CANONICAL : "the signing key is not listed for this source");
  return out;
}

function checkSig(jwk, alg, data, sig, derAllowed = false) {
  let pk;
  try { pk = v.publicKey(jwk); v.checkJwk(jwk, pk.alg); } catch (err) { return false; }
  if (pk.alg !== alg) return false;
  try {
    if (alg === "ES256") {
      if (sig.length === 64) return crypto.verify("sha256", data, { key: pk.key, dsaEncoding: "ieee-p1363" }, sig);
      return derAllowed && crypto.verify("sha256", data, { key: pk.key, dsaEncoding: "der" }, sig);
    }
    return crypto.verify(null, data, pk.key, sig);
  } catch (err) { return false; }
}

function hex(text) {
  if (typeof text !== "string" || !/^[0-9a-f]*$/.test(text) || text.length % 2) fail("the signature is not lowercase hexadecimal");
  return Buffer.from(text, "hex");
}

function b64(text) {  // standard or URL-safe base64, with or without padding (DSSE v1.0.2)
  if (typeof text !== "string" || !/^[A-Za-z0-9+/_-]*={0,2}$/.test(text) || text.replace(/=+$/, "").length % 4 === 1) fail("a DSSE value is not base64");
  return Buffer.from(text.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

function b64Strict(text) {  // unpadded base64url, or standard base64 with exact padding, and nothing else
  if (typeof text === "string") {
    if (/^[A-Za-z0-9_-]*$/.test(text) && text.length % 4 !== 1) {
      const raw = Buffer.from(text, "base64url");
      if (raw.toString("base64url") === text) return raw;
    } else if (/^[A-Za-z0-9+/]*={0,2}$/.test(text) && text.length % 4 === 0) {
      const raw = Buffer.from(text, "base64");
      if (raw.toString("base64") === text) return raw;
    }
  }
  return fail("a DSSE value is not canonical base64");
}

const seconds = (text) => { const t = trp.instant(text); return t === null ? null : t[0]; };

function fresh(secs, entry, now) {
  if (!own(entry, "max_age")) return;
  if (secs === null) fail("the object states no time, and the source sets max_age");
  if (secs > now + v.FUTURE_SKEW) fail("the object is dated after the verification time");
  if (now - secs > entry.max_age) fail(`the object is ${now - secs} seconds old, over the limit of ${entry.max_age}`);
}

const obj = (x, what) => (isObj(x) ? x : fail(`${what} must be a JSON object`));

// ---------------------------------------------------------------- the four formats

const sigStructure = (prot, payload) => cborEncode(["Signature1", prot, Buffer.alloc(0), payload]);

function coseSign1(value, what) {
  if (!(value instanceof Tag) || value.number !== 18) fail(`the ${what} is not a COSE_Sign1 tagged 18`);
  const p = value.value;
  if (!Array.isArray(p) || p.length !== 4 || !Buffer.isBuffer(p[0]) || !(p[1] instanceof Map) ||
      !(p[2] === null || Buffer.isBuffer(p[2])) || !Buffer.isBuffer(p[3])) fail(`the ${what} is not a COSE_Sign1`);
  const prot = p[0].length ? cborDecode(p[0]) : new Map();
  if (!(prot instanceof Map)) fail(`the ${what} protected header is not a map`);
  return [p[0], prot, p[1], p[2], p[3]];
}

function coseKey(prot, jwks, accepted, what) {
  const a = prot.get(1);
  const alg = Number.isInteger(a) && COSE_ALGS.has(a) ? COSE_ALGS.get(a) : null;
  if (alg === null) fail(`the ${what} alg is not ES256, ESP256, EdDSA or Ed25519`);
  const kid = prot.get(4);
  if (!Buffer.isBuffer(kid) || kid.length !== 32) fail(`the ${what} kid is not a 32-byte RFC 7638 thumbprint`);
  const kidText = v.b64u(kid);
  const keys = keysFor(jwks, accepted, kidText);
  if (keys.some((k) => v.thumbprint(k) !== kidText)) fail("kid is not the RFC 7638 thumbprint of its key");
  return [alg, keys];
}

function cwt(prot, what) {
  const c = prot.get(15);
  if (!(c instanceof Map) || typeof c.get(1) !== "string" || typeof c.get(2) !== "string") {
    fail(`the ${what} CWT Claims lack iss and sub, which RFC 9943 Section 6 requires`);
  }
  return c;
}

const keyset = (issuerKeys, iss) => (own(issuerKeys, iss) ? issuerKeys[iss] : undefined);

function scittSignedStatement(data, entry, issuerKeys, now, subject) {
  if (!Buffer.isBuffer(data)) fail("a SCITT signed statement is CBOR bytes");
  const [rawProt, prot, unprot, payload, signature] = coseSign1(cborDecode(data), "signed statement");
  const claims = cwt(prot, "signed statement");
  if (claims.get(1) !== entry.issuer) fail("the object names another issuer");
  const [alg, keys] = coseKey(prot, keyset(issuerKeys, entry.issuer), entry.keys, "signed statement");
  if (payload === null) fail("the payload is detached, so no field can be read");
  if (!keys.some((k) => checkSig(k, alg, sigStructure(rawProt, payload), signature))) fail("bad signature");
  const ctype = prot.get(3);
  if (typeof ctype !== "string" || !(ctype === "application/json" || ctype.endsWith("+json"))) fail("the content type is not JSON");
  if (own(entry, "transparency")) scittReceipts(rawProt, payload, signature, unprot, entry.transparency, issuerKeys);
  const iat = claims.get(6);
  fresh(Number.isInteger(iat) ? iat : null, entry, now);
  if (subject !== null && claims.get(2) !== subject) fail("the object is about another subject");
  let view;
  try { view = trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(payload)); }
  catch (err) { fail("the payload is not strict JSON"); }
  return [view, v.b64u(crypto.createHash("sha256").update(data).digest())];
}

// The entry is the signed statement with an empty unprotected header, in the preferred serialization. RFC 9943 and
// RFC 9942 leave the entry to each transparency service, so this construction is this module's choice.
function scittReceipts(rawProt, payload, signature, unprot, ts, issuerKeys) {
  const receipts = unprot.get(394);
  if (!Array.isArray(receipts) || receipts.length === 0) fail("the statement carries no COSE Receipt, and the source names a transparency service");
  const entryBytes = cborEncode(new Tag(18, [rawProt, new Map(), payload, signature]));
  const lf = v.leaf(entryBytes);
  let first = null;
  for (const raw of receipts) {
    try {
      if (!Buffer.isBuffer(raw)) fail("a COSE Receipt is not a byte string");
      const [rpRaw, rp, ru, rpayload, rsig] = coseSign1(cborDecode(raw), "COSE Receipt");
      if (rp.get(395) !== 1) fail("the COSE Receipt does not name RFC9162_SHA256");
      if (cwt(rp, "COSE Receipt").get(1) !== ts.issuer) fail("the COSE Receipt names another transparency service");
      const [alg, keys] = coseKey(rp, keyset(issuerKeys, ts.issuer), ts.keys, "COSE Receipt");
      const proofs = ru.get(396);
      const inclusion = proofs instanceof Map ? proofs.get(-1) : undefined;
      if (!Array.isArray(inclusion) || inclusion.length === 0) fail("the COSE Receipt carries no inclusion proof");
      let ok = false;
      for (const proofRaw of inclusion) {
        const proof = Buffer.isBuffer(proofRaw) ? cborDecode(proofRaw) : null;
        if (!(Array.isArray(proof) && proof.length === 3 && Array.isArray(proof[2]) && proof[2].every((h) => Buffer.isBuffer(h)))) fail("an inclusion proof is malformed");
        const root = v.rootFromPath(proof[1], proof[0], lf, proof[2]);
        if (!root || (rpayload !== null && !rpayload.equals(root))) continue;
        if (keys.some((k) => checkSig(k, alg, sigStructure(rpRaw, root), rsig))) { ok = true; break; }
      }
      if (!ok) fail("no inclusion proof in the COSE Receipt verifies");
      return;
    } catch (err) {
      if (!(err instanceof SourceError)) throw err;
      first = first || err.message;
    }
  }
  fail(first);
}

function inTotoSvr(data, entry, issuerKeys, now, subject) {
  const env = obj(data, "a DSSE envelope");
  if (typeof env.payload !== "string" || typeof env.payloadType !== "string" || !Array.isArray(env.signatures) || env.signatures.length === 0) {
    fail("a DSSE envelope needs payload, payloadType and signatures");
  }
  if (!DSSE_TYPES.includes(env.payloadType)) fail("the payloadType is not an in-toto JSON statement");
  const body = b64(env.payload);
  const ptype = Buffer.from(env.payloadType, "utf8");
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${ptype.length} `), ptype, Buffer.from(` ${body.length} `), body]);
  const keys = keysFor(keyset(issuerKeys, entry.issuer), entry.keys);
  const sigs = env.signatures.map((s) => { if (!isObj(s)) fail("a DSSE signature must be a JSON object"); return b64(s.sig); });
  if (!sigs.some((sig) => keys.some((k) => ["ES256", "Ed25519"].some((a) => checkSig(k, a, pae, sig, true))))) fail("bad signature");
  let st;
  try { st = trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)); }
  catch (err) { fail("the statement is not strict JSON"); }
  st = obj(st, "the statement");
  if (st._type !== STATEMENT_TYPE || st.predicateType !== SVR_TYPE) fail("the statement is not an in-toto Statement v1 with the SVR v0.2 predicate");
  const subjects = st.subject;
  if (!Array.isArray(subjects) || subjects.length === 0 || !subjects.every((x) => isObj(x) && isObj(x.digest))) fail("every statement subject needs a digest");
  const pred = obj(st.predicate, "the predicate");
  const verifier = obj(pred.verifier, "predicate.verifier");
  if (typeof verifier.id !== "string" || !Array.isArray(verifier.policies) || !Array.isArray(pred.properties) ||
      !pred.properties.every((p) => typeof p === "string")) fail("the predicate needs verifier.id, verifier.policies and properties");
  if (verifier.id !== entry.issuer) fail("the object names another issuer");
  const created = seconds(pred.timeCreated);
  if (created === null) fail("timeCreated is not an RFC 3339 date-time");
  fresh(created, entry, now);
  if (subject !== null && !subjects.some((x) => x.name === subject || x.uri === subject)) fail("the object is about another subject");
  return [st, v.digest(env)];
}

const sha256Text = (x) => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);

function modelSigning(data, entry, issuerKeys, now, subject) {
  const bundle = obj(data, "a Sigstore bundle");
  if (typeof bundle.mediaType !== "string" || !bundle.mediaType.startsWith(BUNDLE_MEDIA)) fail("the object is not a Sigstore bundle");
  const material = obj(bundle.verificationMaterial, "verificationMaterial");
  if (own(material, "certificate") || own(material, "x509CertificateChain")) {
    fail("certificate and keyless bundles need identity and trust root checks this importer does not make");
  }
  if (!own(material, "publicKey")) fail("the bundle names no public key");
  const env = obj(bundle.dsseEnvelope, "the DSSE envelope");
  if (typeof env.payload !== "string" || !Array.isArray(env.signatures) || env.signatures.length === 0) {
    fail("a DSSE envelope needs payload, payloadType and signatures");
  }
  if (env.payloadType !== "application/vnd.in-toto+json") fail("the payloadType is not an in-toto JSON statement");
  const body = b64(env.payload);
  const ptype = Buffer.from(env.payloadType, "utf8");
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${ptype.length} `), ptype, Buffer.from(` ${body.length} `), body]);
  const keys = keysFor(keyset(issuerKeys, entry.issuer), entry.keys);
  const sigs = env.signatures.map((s) => { if (!isObj(s)) fail("a DSSE signature must be a JSON object"); return b64(s.sig); });
  if (!sigs.some((sig) => keys.some((k) => ["ES256", "Ed25519"].some((a) => checkSig(k, a, pae, sig, true))))) fail("bad signature");
  let st;
  try { st = trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)); }
  catch (err) { fail("the statement is not strict JSON"); }
  st = obj(st, "the statement");
  if (st._type !== STATEMENT_TYPE || st.predicateType !== MODEL_SIGNING_TYPE) {
    fail("the statement is not an in-toto Statement v1 with the model signing v1.0 predicate");
  }
  const subjects = st.subject;
  if (!Array.isArray(subjects) || subjects.length !== 1 || !isObj(subjects[0]) || typeof subjects[0].name !== "string" ||
      !isObj(subjects[0].digest) || Object.keys(subjects[0].digest).length !== 1 || !sha256Text(subjects[0].digest.sha256)) {
    fail("the statement needs one subject with a name and a sha256 digest");
  }
  const pred = obj(st.predicate, "the predicate");
  const resources = pred.resources;
  if (!Array.isArray(resources) || resources.length === 0 || !isObj(pred.serialization)) fail("the predicate needs resources and serialization");
  const names = new Set();
  const root = crypto.createHash("sha256");
  for (const r of resources) {
    if (!isObj(r) || typeof r.name !== "string" || names.has(r.name) || r.algorithm !== "sha256" || !sha256Text(r.digest)) {
      fail("a resource needs a unique name, the algorithm sha256 and a sha256 digest");
    }
    names.add(r.name);
    root.update(Buffer.from(r.digest, "hex"));
  }
  if (root.digest("hex") !== subjects[0].digest.sha256) fail("the subject digest does not match the resource digests");
  fresh(null, entry, now);
  if (subject !== null && subject !== subjects[0].name && subject !== "sha256:" + subjects[0].digest.sha256) fail("the object is about another subject");
  return [st, v.digest(env)];
}

function vaaraReceipt(data, entry, issuerKeys, now, subject) {
  const r = obj(data, "a Vaara receipt");
  if (own(r, "outcomeDerived") || own(r, "receiptAsserted")) fail("only Vaara decision receipts are accepted");
  if (Object.keys(r).some((k) => !VAARA_MEMBERS.has(k)) || ![...VAARA_DECISION, "signature"].every((k) => own(r, k))) {
    fail("the receipt carries a member Vaara does not define or lacks a required one");
  }
  if (r.version !== 1) fail("version must be 1");
  if (r.alg === "HS256") fail("an HS256 receipt is verifiable only with the shared secret");
  if (r.alg !== "ES256") fail(`alg ${r.alg} is not supported here`);
  const ia = obj(r.issuerAsserted, "issuerAsserted");
  if (!VAARA_ISSUER.every((k) => typeof ia[k] === "string" && ia[k])) fail("issuerAsserted needs iss, sub, iat, nonce, alg and secretVersion");
  if (ia.alg !== r.alg) fail("the envelope alg and the issuer block alg differ");
  if (ia.iss !== entry.issuer) fail("the object names another issuer");
  const keys = keysFor(keyset(issuerKeys, entry.issuer), entry.keys, ia.secretVersion);
  const signed = Object.fromEntries(VAARA_DECISION.map((k) => [k, r[k]]));
  let bytes;
  try { bytes = Buffer.from(v.canonical(signed), "utf8"); } catch (err) { if (err instanceof v.VTRError) fail(err.message); throw err; }
  const sig = hex(r.signature);
  if (!keys.some((k) => checkSig(k, "ES256", bytes, sig))) fail("bad signature");
  const dd = obj(r.decisionDerived, "decisionDerived");
  if (!["allow", "block", "escalate"].includes(dd.decision) || typeof dd.decidedAt !== "string") fail("decisionDerived needs a decision of allow, block or escalate and decidedAt");
  fresh(seconds(ia.iat), entry, now);
  if (subject !== null && ia.sub !== subject) fail("the object is about another subject");
  return [signed, v.digest(r)];
}

function actaReceipt(data, entry, issuerKeys, now, subject) {
  const r = obj(data, "an Acta receipt");
  if (typeof r.signature === "string") fail("only the Acta envelope shape is accepted");
  if (Object.keys(r).sort().join() !== "payload,signature") fail("an Acta envelope carries exactly payload and signature");
  const payload = obj(r.payload, "payload");
  const sig = obj(r.signature, "signature");
  if (Object.keys(sig).sort().join() !== "alg,kid,sig" || !Object.values(sig).every((x) => typeof x === "string")) fail("the signature object needs alg, kid and sig");
  if (own(payload, "signature")) fail("the payload carries a signature member");
  if (ACTA_CARRIED_KEYS.some((k) => own(payload, k))) fail("the payload carries a key, which a verifier never uses");
  const alg = { EdDSA: "Ed25519", ES256: "ES256" }[sig.alg];
  if (!own({ EdDSA: 1, ES256: 1 }, sig.alg)) fail(`alg ${sig.alg} is not supported here`);
  if (typeof payload.type !== "string" || typeof payload.issued_at !== "string") fail("the payload needs type and issued_at");
  if (payload.issuer_id !== sig.kid) fail("issuer_id differs from signature.kid");
  if (sig.kid !== entry.issuer) fail("the object names another issuer");
  const keys = keysFor(keyset(issuerKeys, entry.issuer), entry.keys, sig.kid);
  let bytes;
  try { bytes = Buffer.from(v.canonical(payload), "utf8"); } catch (err) { if (err instanceof v.VTRError) fail(err.message); throw err; }
  const issued = trp.instant(payload.issued_at);
  if (issued === null) fail("issued_at is not an RFC 3339 date-time");
  const raw = hex(sig.sig);
  const good = keys.filter((k) => checkSig(k, alg, bytes, raw));
  if (good.length === 0) fail("bad signature");
  for (const k of good) {  // draft-farley-acta-signed-receipts-04 Section 5.6
    const start = own(k, "valid_from") ? trp.instant(k.valid_from) : null;
    const end = own(k, "valid_until") ? trp.instant(k.valid_until) : null;
    if ((own(k, "valid_from") && start === null) || (own(k, "valid_until") && end === null)) fail("the key's validity window cannot be applied");
    if ((start !== null && trp.compareInstants(issued, start) < 0) || (end !== null && trp.compareInstants(issued, end) >= 0)) {
      fail("the receipt was issued outside its key's validity window");
    }
  }
  fresh(issued[0], entry, now);
  if (subject !== null && payload.agent_id !== subject) fail("the object is about another subject");
  return [payload, v.digest(r)];
}

// SHA-256 in lower-case hexadecimal over the RFC 8785 form, which equals the sorted compact JSON of
// draft-gaip-act-receipt-00 Section 5.1 for ASCII keys and integer numbers.
function sha256Hex(value) {
  let text;
  try { text = v.canonical(value); } catch (err) { if (err instanceof v.VTRError) fail(err.message); throw err; }
  return crypto.createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
}
const undigested = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => !GAIP_UNDIGESTED.has(k)));

function gaipActReceipt(data, entry, issuerKeys, now, subject, anchors) {
  const bundle = obj(data, "an act receipt bundle");
  if (Object.keys(bundle).sort().join() !== "chain,entry") fail("an act receipt bundle carries exactly entry and chain");
  const act = obj(bundle.entry, "entry");
  if (act.schema_version !== GAIP_SCHEMA) fail(`schema_version must be ${GAIP_SCHEMA}`);
  const body = undigested(act);
  if (act.brand !== entry.issuer) fail("the object names another issuer");
  const digestHex = sha256Hex(body);
  if (act.entry_sha256 !== digestHex) fail("entry_sha256 does not match the entry");
  const sig = obj(act.signature, "signature");
  const message = `${GAIP_PURPOSE}:${digestHex}`;
  if (sig.alg !== "Ed25519" || sig.purpose !== GAIP_PURPOSE || sig.signed_message !== message || typeof sig.kid !== "string") {
    fail("the signature object must name Ed25519, the entry purpose, its kid and the signed message");
  }
  let keys = keysFor(keyset(issuerKeys, entry.issuer), entry.keys, sig.kid);
  const allowed = own(entry, "key_status") ? entry.key_status : ["active"];
  keys = keys.filter((k) => allowed.includes(k.status));
  if (keys.length === 0) fail("the key's status is not one the source accepts");
  let rawSig;
  try { rawSig = v.unb64u(sig.sig); } catch (err) { fail("the signature is not base64url"); }
  const good = keys.filter((k) => {
    let rawKey;
    try { rawKey = v.unb64u(k.x); } catch (err) { return false; }
    return crypto.createHash("sha256").update(rawKey).digest("hex").slice(0, 16) === sig.kid &&
      checkSig(k, "Ed25519", Buffer.from(message, "ascii"), rawSig);
  });
  if (good.length === 0) fail("bad signature");
  const chain = bundle.chain;
  if (!Array.isArray(chain) || chain.length === 0) fail("the bundle carries no hash chain record");
  let previous = null;
  chain.forEach((r, i) => {
    const record = obj(r, "a chain record");
    const ks = Object.keys(record);
    if (!own(record, "previous_record_sha256") || !own(record, "observation") ||
        ks.some((k) => !["previous_record_sha256", "observation", "record_sha256"].includes(k))) fail("a chain record carries previous_record_sha256 and observation");
    if (i === 0) {
      const o = obj(record.observation, "the first record's observation");
      if (sha256Hex(undigested(o)) !== digestHex) fail("the first chain record does not record this entry");
    } else if (record.previous_record_sha256 !== previous) fail("the chain records do not link");
    previous = sha256Hex({ previous_record_sha256: record.previous_record_sha256, observation: record.observation });
    if (own(record, "record_sha256") && record.record_sha256 !== previous) fail("record_sha256 does not match its record");
  });
  const heads = isObj(anchors) && own(anchors, entry.issuer) ? anchors[entry.issuer] : undefined;
  if (!Array.isArray(heads) || heads.length === 0) fail("no anchored chain head is known for this issuer");
  if (!heads.includes(previous)) fail("the chain does not reach an anchored chain head");
  fresh(seconds(act.recorded_at_utc), entry, now);
  if (subject !== null && act.subject_sha256 !== crypto.createHash("sha256").update(Buffer.from(subject, "utf8")).digest("hex")) {
    fail("the object is about another subject");
  }
  return [body, v.digest(bundle)];
}

const lineageHelpers = { SourceError, fail, own, isObj, obj, b64: b64Strict, keysFor, keyset, checkSig, seconds, fresh, v, trp };
const lineageRecord = (data, entry, issuerKeys, now, subject, anchors, evidence) =>
  lineage.lineageRecord(data, entry, issuerKeys, now, subject, evidence, lineageHelpers);
const modelInspection = (data, entry, issuerKeys, now, subject, anchors, context) =>
  mi.modelInspection(data, entry, issuerKeys, now, subject, context, lineageHelpers);
const FORMATS = { "lineage-record": lineageRecord, "scitt-signed-statement": scittSignedStatement, "in-toto-svr": inTotoSvr, "model-signing": modelSigning, "vaara-receipt": vaaraReceipt, "acta-receipt": actaReceipt, "gaip-act-receipt": gaipActReceipt };
Object.assign(FORMATS, require("./sources/selfmod.js")({ fail, own, isObj, obj, b64: b64Strict, checkSig, keysFor, keyset, fresh, seconds, trp, v }));  // selfmod-chain and control-evaluation
Object.assign(FORMATS, require("./sources/action_log.js")({ fail, own, isObj, obj, b64: b64Strict, checkSig, keysFor, keyset, fresh, seconds, trp, v }));  // action-log
const helpers = { fail, obj, isObj, b64: b64Strict, keysFor, checkSig, fresh, trp, v };  // for vtr/tools/sources/proliferation.js
const spawnGraph = (...a) => proliferation.spawnGraph(helpers, ...a);
const oauthActChain = (...a) => proliferation.oauthActChain(helpers, ...a);

Object.assign(FORMATS, { "spawn-graph": spawnGraph, "oauth-act-chain": oauthActChain });  // proliferation

const haltState = (data, entry, issuerKeys, now, subject, anchors, evidence, profile) => haltSource.haltState(data, entry, issuerKeys, now, subject, profile, SourceError, fresh);
FORMATS["halt-state"] = haltState;
FORMATS["model-inspection"] = modelInspection;
ac.register(FORMATS, { SourceError, keysFor, fresh, cborDecode, coseSign1, sigStructure, trp, v, isObj });  // gpu-attestation and tee-attestation, Section 17.6 of the specification

// ---------------------------------------------------------------- selectors and the evidence

function pointer(view, ptr) {  // RFC 6901 JSON Pointer evaluation
  if (ptr === "") return [true, view];
  let cur = view;
  for (let token of ptr.slice(1).split("/")) {
    token = token.replace(/~1/g, "/").replace(/~0/g, "~");
    if (isObj(cur) && own(cur, token)) cur = cur[token];
    else if (Array.isArray(cur) && /^(0|[1-9][0-9]*)$/.test(token) && Number(token) < cur.length) cur = cur[Number(token)];
    else return [false, null];
  }
  return [true, cur];
}

// The parser keeps an integer literal beyond 2^53 as trp.UnsafeInteger, so every plain number here is one Python reads too.
const scalar = (x) => typeof x === "boolean" || typeof x === "string" || (typeof x === "number" && Number.isFinite(x));

const RESERVED_PREFIXES = ["model_inspection_", "lineage_derivation_", "lineage_chain_"];
const RESERVED_NAMES = new Set([...ac.DERIVED, "loaded_weights_digest_signed", "lineage_parent_digest_match", "run_manifest_signed", lineage.SIGNED_FIELD]);

// Whether a source owns the evidence field, so that only a source sets it (Section 3.9). The verifier removes a provider's value.
const reserved = (name) => RESERVED_NAMES.has(name) || RESERVED_PREFIXES.some((p) => name.startsWith(p));

function evidenceFromSources(profile, objects, issuerKeys, evidence = null, now = null, subject = null, anchors = null, nonce = null) {
  profile = v.resolved(profile);
  const sources = isObj(profile) ? profile.evidence_sources : undefined;
  if (!Array.isArray(sources)) throw new v.VTRError("the profile names no evidence_sources");
  if (!isObj(objects) || !isObj(issuerKeys)) throw new v.VTRError("objects and issuer keys must be JSON objects");
  if (evidence !== null && !isObj(evidence)) throw new v.VTRError("the evidence must be a JSON object");
  if (anchors !== null && !isObj(anchors)) throw new v.VTRError("anchors must map each service to its anchored chain heads");
  now = now === null ? Math.floor(Date.now() / 1000) : now;
  if (!(Number.isSafeInteger(now) && now >= 0)) throw new v.VTRError("now must be integer Unix seconds");
  const labels = new Set(sources.map((s) => s.source));
  const unknown = sortUtf16(Object.keys(objects).filter((k) => !labels.has(k)));
  if (unknown.length) throw new v.VTRError(`the profile names no evidence source ${unknown[0]}`);
  const mapped = new Set(sources.flatMap((s) => Object.keys(s.fields)));
  const gone = (k) => mapped.has(k) || reserved(k);  // Section 17.1.4 and Section 3.9 remove a provider's derived fields always
  const given = evidence || {};
  const out = Object.fromEntries(Object.entries(given).filter(([k]) => !gone(k)));
  const removed = sortUtf16(Object.keys(given).filter((k) => gone(k)));
  const report = []; const used = [];
  const derived = ac.prepare(sources, objects, issuerKeys, now, nonce);
  const signedWeights = [];  // the weights digests that a model-signing source of this profile verifies, which a lineage chain may end at
  for (const e of sources) {
    if (e.type === "model-signing" && own(objects, e.source)) {
      try { signedWeights.push(modelSigning(objects[e.source], e, issuerKeys, now, subject)[0].subject[0].digest.sha256); } catch (err) { /* a source that does not verify signs nothing, and its own pass reports why */ }
    }
  }
  const lineageEvidence = { ...given, [lineage.SIGNED_FIELD]: [...new Set(signedWeights)].sort() };  // replaces any value the provider sent
  const inspectionContext = mi.prepare(sources, objects, issuerKeys, now, nonce, derived, signedWeights, FORMATS[ac.TEE], ac.roleConflict(sources, issuerKeys), own(given, lineage.LOADED_FIELD) ? given[lineage.LOADED_FIELD] : null);
  for (const entry of sources) {
    const names = sortUtf16(Object.keys(entry.fields));
    const it = { source: entry.source, type: entry.type, issuer: entry.issuer, status: "absent",
      reason: "no object was supplied for this source", digest: null, fields: [], unset: names };
    report.push(it);
    if (!own(objects, entry.source)) continue;
    if (ac.TYPES.includes(entry.type) && ac.roleConflict(sources, issuerKeys)) { it.status = "refused"; it.reason = ac.ROLE_CONFLICT; continue; }
    let view, d;
    try { [view, d] = FORMATS[entry.type](objects[entry.source], entry, issuerKeys, now, ac.TYPES.includes(entry.type) ? nonce : subject, anchors || {}, entry.type === "lineage-record" ? lineageEvidence : entry.type === "model-inspection" ? inspectionContext : given, profile); }
    catch (err) {
      if (err instanceof SourceError) { it.status = "refused"; it.reason = err.message; continue; }
      it.status = "refused"; it.reason = "the object is malformed"; continue;  // any other parser exception, such as a RangeError from deep nesting, refuses the source
    }
    view = ac.attach(view, entry, derived);
    Object.assign(it, { status: "accepted", reason: null, digest: d });
    const got = []; const unset = [];
    for (const name of names) {
      const sel = entry.fields[name];
      let found, value;
      if (sel.startsWith("property:")) {
        const props = (isObj(view.predicate) && Array.isArray(view.predicate.properties)) ? view.predicate.properties : [];
        [found, value] = props.includes(sel.slice(9)) ? [true, true] : [false, null];
      } else [found, value] = pointer(view, sel);
      if (found && scalar(value)) { out[name] = value; got.push(name); } else unset.push(name);
    }
    it.fields = got; it.unset = unset;
    used.push({ source: entry.source, type: entry.type, issuer: entry.issuer, digest: d });
  }
  if (!own(out, "assurance_level")) out.assurance_level = derived !== null ? derived.assurance_level : 1;  // Section 17.1.4, level 1 in every other case
  if (used.length) out.x_evidence_sources = used;
  return { evidence: out, report, removed };
}

function readObject(file, kind) {
  const data = fs.readFileSync(file);
  if (kind === "scitt-signed-statement" || ac.TYPES.includes(kind)) return data;
  return trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data));
}

module.exports = { evidenceFromSources, cborDecode, cborEncode, readObject, Tag, SourceError, b64Strict, seconds };

if (require.main === module) {
  const a = process.argv.slice(2);
  const VALUE = new Set(["--keys", "--source", "--evidence", "--subject", "--nonce", "--now", "--anchors", "--base-dir"]);
  const flags = { "--source": [], "--base-dir": [] }; const pos = [];
  for (let i = 0; i < a.length; i++) {
    if (VALUE.has(a[i]) && i + 1 < a.length) {
      if (a[i] === "--source" || a[i] === "--base-dir") flags[a[i]].push(a[++i]); else flags[a[i]] = a[++i];
    } else pos.push(a[i]);
  }
  try {
    if (pos.length !== 1 || !flags["--keys"]) throw new v.VTRError("usage: evidence_sources.js PROFILE --keys ISSUERS --source LABEL=FILE ... [--evidence E] [--subject S] [--nonce N] [--now T]");
    const profile = trp.loadResolved(pos[0], flags["--base-dir"]);
    const kinds = new Map((profile.evidence_sources || []).map((s) => [s.source, s.type]));
    const objects = {};
    for (const spec of flags["--source"]) {
      const i = spec.indexOf("=");
      const label = i < 0 ? spec : spec.slice(0, i);
      if (i < 0 || !kinds.has(label)) throw new v.VTRError(`--source ${spec} names no evidence source of the profile`);
      objects[label] = readObject(spec.slice(i + 1), kinds.get(label));
    }
    const now = flags["--now"] === undefined ? null : /^[0-9]+$/.test(flags["--now"]) ? Number(flags["--now"]) : NaN;
    const result = evidenceFromSources(profile, objects, trp.loadJson(flags["--keys"]),
      flags["--evidence"] ? trp.loadJson(flags["--evidence"]) : null, now, flags["--subject"] === undefined ? null : flags["--subject"],
      flags["--anchors"] ? trp.loadJson(flags["--anchors"]) : null, flags["--nonce"] === undefined ? null : flags["--nonce"]);
    console.log(v.canonical(result));
  } catch (err) {
    console.error(`error: ${err.message}`);
    process.exitCode = 2;
  }
}
