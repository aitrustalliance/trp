// Copyright 2026 The TRP Authors
// SPDX-License-Identifier: Apache-2.0
//
// Hardware attestation as TRP evidence (Section 17.6 of the specification) for Node.js, written apart from
// attested_compute.py so the two can be checked against each other. It follows the Python module check for check and
// reason for reason. The host module, evidence_sources.js, registers the two formats and passes its helpers.
"use strict";
const crypto = require("crypto");

const GPU = "gpu-attestation", TEE = "tee-attestation";
const TYPES = [GPU, TEE];
const NRAS_SUB = "NVIDIA-PLATFORM-ATTESTATION";
const NONCE = /^[A-Za-z0-9_-]{8,88}$/;
const HEX = /^(?:[0-9a-f]{2}){16,64}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const JWS_ALGS = new Map([["ES256", "ES256"], ["ES384", "ES384"], ["Ed25519", "Ed25519"], ["EdDSA", "Ed25519"]]);
const COSE_ALGS = new Map([[-7, "ES256"], [-35, "ES384"], [-8, "Ed25519"]]);  // RFC 9053 identifiers
const CURVES = { ES256: ["P-256", 32, "sha256"], ES384: ["P-384", 48, "sha384"] };
const DEBUG_NAMES = new Map([[0, "enabled"], [1, "disabled"], [2, "disabled-since-boot"], [3, "disabled-permanently"],
  [4, "disabled-fully-and-permanently"]]);  // RFC 9711 Section 4.2.9
const DEBUG_OFF = ["disabled", "disabled-since-boot", "disabled-permanently", "disabled-fully-and-permanently"];
const DEBUG_OFF_SINCE_BOOT = DEBUG_OFF.slice(1);
const CWT_LABELS = [["iss", 1], ["exp", 4], ["nbf", 5], ["iat", 6], ["eat_nonce", 10], ["dbgstat", 263]];
const MEASUREMENTS_CLAIM = "trp_measurements";
const SIGNER_CLAIM = "trp_signer_thumbprint";  // the RFC 7638 thumbprint of a key that the TEE binds to its session (Section 17.9)
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;

let H = null;  // the host helpers, set by register()

function register(formats, host) {
  H = host;
  formats[GPU] = gpuAttestation;
  formats[TEE] = teeAttestation;
}

const err = (m) => new H.SourceError(m);
const fail = (m) => { throw err(m); };
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

// ---------------------------------------------------------------- signatures

function unb64u(text) {
  if (!B64URL.test(text) || text.length % 4 === 1) fail("a token segment is not base64url");
  return H.v.unb64u(text);
}

function verifySig(jwk, alg, data, sig) {
  try {
    if (own(jwk, "alg") && JWS_ALGS.get(jwk.alg) !== alg) return false;
    if (alg === "ES256" || alg === "ES384") {
      const [crv, size, hash] = CURVES[alg];
      if (jwk.kty !== "EC" || jwk.crv !== crv || sig.length !== 2 * size) return false;
      if (H.v.unb64u(jwk.x).length !== size || H.v.unb64u(jwk.y).length !== size) return false;
      const key = crypto.createPublicKey({ key: { kty: "EC", crv, x: jwk.x, y: jwk.y }, format: "jwk" });
      return crypto.verify(hash, data, { key, dsaEncoding: "ieee-p1363" }, sig);
    }
    if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || sig.length !== 64) return false;
    H.v.checkKeyCanonical(jwk);
    const key = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
    return crypto.verify(null, data, key, sig);
  } catch (e) { return false; }
}

const keysOf = (entry, issuerKeys, kid) => H.keysFor(issuerKeys[entry.issuer], entry.keys, kid);

function jws(text, entry, issuerKeys, what) {
  if (typeof text !== "string") fail(`the ${what} is not a compact JWT`);
  const parts = text.split(".");
  if (parts.length !== 3 || !parts.every((p) => p.length)) fail(`the ${what} is not a compact JWT`);
  let header, claims, sig;
  try {
    header = H.trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(unb64u(parts[0])));
    claims = H.trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(unb64u(parts[1])));
    sig = unb64u(parts[2]);
  } catch (e) { fail(`the ${what} is malformed`); }
  if (!H.isObj(header) || !H.isObj(claims)) fail(`the ${what} is malformed`);
  const alg = typeof header.alg === "string" && JWS_ALGS.has(header.alg) ? JWS_ALGS.get(header.alg) : null;
  if (alg === null) fail(`the ${what} alg is not ES256, ES384 or Ed25519`);
  if (own(header, "crit")) fail(`the ${what} names a critical header, which no check here understands`);
  const keys = keysOf(entry, issuerKeys, typeof header.kid === "string" ? header.kid : undefined);
  const input = Buffer.from(parts[0] + "." + parts[1], "ascii");
  if (!keys.some((k) => verifySig(k, alg, input, sig))) fail(`bad signature on the ${what}`);
  return [header, claims];
}

// ---------------------------------------------------------------- shared checks

const isInt = (x) => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;

function times(claims, entry, now, what) {
  if (claims.iss !== entry.issuer) fail("the object names another issuer");
  const iat = claims.iat, exp = claims.exp;
  if (!isInt(iat) || !isInt(exp)) fail(`the ${what} needs integer iat and exp claims`);
  if (own(claims, "nbf") && !isInt(claims.nbf)) fail(`the ${what} nbf is not an integer`);
  if (exp <= now) fail(`the ${what} has expired`);
  if (own(claims, "nbf") && claims.nbf > now + H.v.FUTURE_SKEW) fail(`the ${what} is not yet valid`);
  H.fresh(iat, entry, now);
  return iat;
}

function requireNonce(entry, nonce) {
  if (!own(entry, "max_age")) fail("a source of this type must set max_age");
  if (nonce === null || nonce === undefined) fail("the evaluation supplied no nonce");
  if (!NONCE.test(nonce)) fail("the nonce is not 8 to 88 characters of A-Z, a-z, 0-9, hyphen and underscore");
  return nonce;
}

function jsonText(data) {
  if (Buffer.isBuffer(data)) {
    try { return H.trp.parseJsonBounded(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data)); }
    catch (e) { fail("the object is not strict JSON"); }
  }
  return data;
}

// ---------------------------------------------------------------- gpu-attestation

function gpuAttestation(data, entry, issuerKeys, now, nonceInput) {
  const nonce = requireNonce(entry, nonceInput);
  const obj = jsonText(data);
  if (!(Array.isArray(obj) && obj.length === 2 && Array.isArray(obj[0]) && obj[0].length === 2 && obj[0][0] === "JWT"
        && H.isObj(obj[1]) && Object.keys(obj[1]).length && Object.values(obj[1]).every((t) => typeof t === "string"))) {
    fail("the object is not an overall token and detached GPU tokens as the attestation service returns them");
  }
  const [, overall] = jws(obj[0][1], entry, issuerKeys, "overall token");
  const iat = times(overall, entry, now, "overall token");
  if (overall.sub !== NRAS_SUB) fail(`the overall token sub is not ${NRAS_SUB}`);
  if (overall["x-nvidia-overall-att-result"] !== true) fail("the overall attestation result is not true");
  if (overall.eat_nonce !== nonce) fail("the nonce of the overall token does not match");
  const labels = Object.keys(obj[1]).sort();
  const sub = overall.submods;
  if (!H.isObj(sub) || JSON.stringify(Object.keys(sub).sort()) !== JSON.stringify(labels)) {
    fail("the submodules of the overall token do not match the detached GPU tokens");
  }
  const claim = entry.x_cc_mode_claim;
  const modes = [];
  for (const label of labels) {
    const [, c] = jws(obj[1][label], entry, issuerKeys, `token of ${label}`);
    times(c, entry, now, `token of ${label}`);
    if (c.eat_nonce !== nonce) fail(`the nonce of ${label} does not match`);
    if (c.measres !== "success") fail(`the measurement result of ${label} is not success`);
    if (c["x-nvidia-gpu-attestation-report-nonce-match"] !== true) fail(`the attestation report nonce of ${label} did not match`);
    if (c["x-nvidia-gpu-attestation-report-signature-verified"] !== true) fail(`the attestation report signature of ${label} was not verified`);
    if (own(c, "dbgstat") && !DEBUG_OFF.includes(c.dbgstat)) fail(`debug is not disabled on ${label}`);
    modes.push(typeof claim === "string" && own(c, claim) ? c[claim] : null);
  }
  const view = { gpu_attestation_verified: true, eat_nonce: nonce, gpu_count: labels.length, iat };
  if (modes.length && modes.every((m) => typeof m === "boolean")) view.confidential_compute_mode_on = modes.every((m) => m);
  return [view, H.v.digest(obj)];
}

// ---------------------------------------------------------------- tee-attestation

function cwtClaims(raw, entry, issuerKeys) {
  const [protRaw, prot, , payload, signature] = H.coseSign1(H.cborDecode(raw), "EAT");
  const a = prot.get(1);
  const alg = Number.isInteger(a) && COSE_ALGS.has(a) ? COSE_ALGS.get(a) : null;
  if (alg === null) fail("the EAT alg is not ES256, ES384 or Ed25519");
  if (payload === null) fail("the payload is detached, so no claim can be read");
  let keys = keysOf(entry, issuerKeys);
  const kid = prot.get(4);
  if (kid !== undefined) {
    if (!Buffer.isBuffer(kid)) fail("the EAT kid is not a byte string");
    keys = keys.filter((k) => H.v.thumbprint(k) === H.v.b64u(kid));
    if (!keys.length) fail("the signing key is not listed for this source");
  }
  if (!keys.some((k) => verifySig(k, alg, H.sigStructure(protRaw, payload), signature))) fail("bad signature on the EAT");
  const c = H.cborDecode(payload);
  if (!(c instanceof Map)) fail("the EAT claims are not a map");
  const out = {};
  for (const [name, label] of CWT_LABELS) if (c.has(label)) out[name] = c.get(label);
  if (Buffer.isBuffer(out.eat_nonce)) {
    if (out.eat_nonce.length < 8 || out.eat_nonce.length > 64) fail("an EAT nonce must be 8 to 64 bytes");
    out.eat_nonce = out.eat_nonce.toString("hex");
  }
  if (own(out, "dbgstat")) out.dbgstat = Number.isInteger(out.dbgstat) && DEBUG_NAMES.has(out.dbgstat) ? DEBUG_NAMES.get(out.dbgstat) : null;
  if (c.has(SIGNER_CLAIM)) out[SIGNER_CLAIM] = c.get(SIGNER_CLAIM);
  if (c.has(MEASUREMENTS_CLAIM)) {
    const m = c.get(MEASUREMENTS_CLAIM);
    out[MEASUREMENTS_CLAIM] = m instanceof Map ? Object.fromEntries([...m].map(([k, x]) => [String(k), x])) : m;
  }
  return out;
}

function teeAttestation(data, entry, issuerKeys, now, nonceInput) {
  const nonce = requireNonce(entry, nonceInput);
  const reference = entry.x_reference_values;
  if (!(H.isObj(reference) && Object.keys(reference).length && Object.values(reference).every(
      (x) => Array.isArray(x) && x.length && x.every((y) => typeof y === "string" && HEX.test(y))))) {
    fail("the source lists no valid reference values");
  }
  let claims, digestSource;
  if (Buffer.isBuffer(data) && data.length && data[0] === 0xd2) {  // tag 18, a COSE_Sign1
    claims = cwtClaims(data, entry, issuerKeys); digestSource = data;
  } else {
    let text = data;
    if (Buffer.isBuffer(data)) {
      try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data).replace(/\n+$/, ""); }
      catch (e) { fail("the object is neither a COSE_Sign1 nor a compact JWT"); }
    }
    [, claims] = jws(text, entry, issuerKeys, "EAT");
    digestSource = Buffer.from(text, "utf8");
  }
  const iat = times(claims, entry, now, "EAT");
  const got = claims.eat_nonce;
  if (Array.isArray(got)) fail("an array of EAT nonces is not accepted");
  if (got !== nonce) fail("the nonce of the EAT does not match");
  if (!DEBUG_OFF_SINCE_BOOT.includes(claims.dbgstat)) fail("the EAT does not report debug disabled since boot");
  const measured = claims[MEASUREMENTS_CLAIM];
  if (!H.isObj(measured)) fail(`the EAT carries no ${MEASUREMENTS_CLAIM} claim`);
  for (const name of Object.keys(reference).sort()) {
    if (!own(measured, name)) fail(`the EAT carries no measurement ${name}`);
    if (!reference[name].includes(measured[name])) fail(`the measurement ${name} matches no reference value`);
  }
  const view = { cpu_tee_attestation_verified: true, eat_nonce: nonce, iat, measurements_matched: Object.keys(reference).length };
  if (own(claims, SIGNER_CLAIM)) {
    if (!(typeof claims[SIGNER_CLAIM] === "string" && THUMBPRINT.test(claims[SIGNER_CLAIM]))) fail(`the ${SIGNER_CLAIM} claim is not an RFC 7638 key thumbprint`);
    view[SIGNER_CLAIM] = claims[SIGNER_CLAIM];
  }
  return [view, H.v.b64u(crypto.createHash("sha256").update(digestSource).digest())];
}

// ---------------------------------------------------------------- derived fields

const OWN = { [GPU]: gpuAttestation, [TEE]: teeAttestation };

const ROLE_CONFLICT = "a signing key is listed for both the GPU role and the TEE role, so one signer could stand behind both tokens";

// True when one key thumbprint is listed for a gpu-attestation source and for a tee-attestation source. A token pair that one key
// signs shows one signer and no second party, so neither source is accepted and level 3 is never reached.
function roleConflict(sources, issuerKeys) {
  const listed = { [GPU]: new Set(), [TEE]: new Set() };
  for (const e of sources) if (TYPES.includes(e.type)) for (const k of e.keys) listed[e.type].add(k);
  return [...listed[GPU]].some((k) => listed[TEE].has(k)) || (issuerKeys !== undefined && keyConflict(sources, issuerKeys));
}

function keyConflict(sources, issuerKeys) {
  const held = { [GPU]: new Set(), [TEE]: new Set() };
  for (const e of sources) {
    if (!TYPES.includes(e.type)) continue;
    try { for (const k of keysOf(e, issuerKeys)) held[e.type].add(H.v.publicBytes(k)); } catch (err) { continue; }
  }
  return [...held[GPU]].some((k) => held[TEE].has(k));
}

function prepare(sources, objects, issuerKeys, now, nonce) {
  const mine = sources.filter((e) => TYPES.includes(e.type));
  if (!mine.length) return null;
  const seen = { [GPU]: 0, [TEE]: 0 };
  const accepted = { [GPU]: [], [TEE]: [] };
  const shared = roleConflict(sources, issuerKeys);
  for (const e of mine) {
    if (!own(objects, e.source)) continue;
    seen[e.type] += 1;
    if (shared) continue;
    try { accepted[e.type].push(OWN[e.type](objects[e.source], e, issuerKeys, now, nonce)[0]); }
    catch (x) { continue; }  // any parser exception means the source did not verify
  }
  const nonces = new Set([...accepted[GPU], ...accepted[TEE]].map((w) => w.eat_nonce));
  const bound = accepted[GPU].length > 0 && accepted[TEE].length > 0 && nonces.size === 1;
  const modeOff = accepted[GPU].some((w) => w.confidential_compute_mode_on === false);
  const out = { assurance_level: bound && !modeOff ? 3 : accepted[TEE].length ? 2 : 1 };
  if (seen[GPU] > 0 && seen[TEE] > 0) out.nonce_bound_across_tee_and_gpu = bound;
  return out;
}

const attach = (view, entry, derived) => (derived === null || !TYPES.includes(entry.type) ? view : { ...view, derived });

const DERIVED = ["assurance_level", "nonce_bound_across_tee_and_gpu"];  // an evidence provider never supplies these (Section 17.1.4)

module.exports = { register, prepare, attach, roleConflict, ROLE_CONFLICT, TYPES, GPU, TEE, DERIVED };
