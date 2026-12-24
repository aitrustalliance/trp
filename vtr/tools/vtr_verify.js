#!/usr/bin/env node
// Verifiable Trust Receipt (VTR) v0.6 verifier for Node.js, written apart from the Python reference so the two
// can be checked against each other on every test vector. Needs Node.js 18 or later and nothing else, except for ML-DSA.
// ML-DSA signatures (RFC 9964, VTR 0.7) need the optional npm package @noble/post-quantum, tested with version 0.8.0
// (MIT licence, Node.js 20.19 or later), because node:crypto of Node.js 22.23.4 has no ML-DSA. The verifier loads it
// only when an ML-DSA key or identifier appears, and it fails closed with a reason when the package is absent.
// It accepts VTR 0.7, VTR 0.6 and VTR 0.5 receipts. The deprecated JOSE identifier EdDSA is accepted only on VTR 0.5, and
// VTR 0.6 names Ed25519 signatures with the fully specified identifier Ed25519 of RFC 9864.
//
//   node vtr/tools/vtr_verify.js receipt.jws --jwks jwks.json [--profile trp.json --evidence evidence.json] [--allow-eddsa]
//   node vtr/tools/vtr_verify.js stamped.json --jwks jwks.json --tsa-cert tsa.pem    a receipt with its RFC 3161 time stamp token
//   Relying party options: --now --max-age --clock-skew --require-nonce --expect-nonce --key-status --tsa-cert --require-timestamp
//   node vtr/tools/vtr_verify.js batched.json --jwks jwks.json ...      a receipt from a signed batch
//   node vtr/tools/vtr_verify.js receipt.cose --jwks jwks.json          a receipt in the COSE_Sign1 serialization, as bytes or base64url text
//   node vtr/tools/vtr_verify.js logged.json --jwks jwks.json [--require-inclusion] [--transparency-keys FILE] [--tsa-cert FILE]
//       a receipt with its issuer log inclusion proof, tree head and optional anchors
//   node vtr/tools/vtr_verify.js hybrid.json --jwks jwks.json [--require-pq]
//       a hybrid receipt, one JWS in the General JSON Serialization with a classical and an ML-DSA signature
//   node vtr/tools/vtr_verify.js receipt.jws --jwks jwks.json --require-attested-mode --attesters attesters.json [--mode-attestations FILE]
//       counts an enforced receipt only when a valid mode attestation from an accepted attester covers it
//   node vtr/tools/vtr_verify.js receipt.jws --jwks jwks.json --max-age S --nonce-store PATH
//       refuses a receipt that this relying party already accepted, keeping the record in a file on this host
//   node vtr/tools/vtr_verify.js receipt.jws --jwks jwks.json --profile trp.json --halt halt.json
//        a profile that declares a halt feed (halt) refuses a receipt issued at or after an effective halt notice in scope with
//        the reason `halted`, and prints a second line, halt: and the feed state in RFC 8785 canonical form
//   node vtr/tools/vtr_verify.js consistency.json --jwks jwks.json      two signed tree heads and the proof between them
//   node vtr/tools/vtr_verify.js logcopy.json --jwks jwks.json          a published copy of an issuer log
//   node vtr/tools/vtr_verify.js set --profile trp.json --keys issuers.json --subject SUB [--policy policy.json]
//        [--now T] [--max-age S] [--clock-skew S] [--key-status FILE] [--tsa-cert FILE] [--require-timestamp]
//        [--require-inclusion] [--transparency-keys FILE] [--admissions FILE] [--grants FILE] [--allow-eddsa] [--require-pq]
//        [--require-attested-mode --attesters FILE [--mode-attestations FILE]] [--nonce-store PATH] RECEIPT...
//        a receipt set (TRP Section 16.2), with the admission statements of a trust anchor chain and the delegation
//        grants of a delegation chain (TRP Section 16.3), each a JSON array of compact JWS
//
// Prints "valid" or the first reason the receipt fails, and exits 0 or 1. The set command prints the result object of
// TRP Section 16.2 in RFC 8785 canonical form and exits 0 when the set meets the profile, 1 when it does not and 2 when
// an input is malformed.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const trp = require(path.join(__dirname, "..", "..", "tools", "evaluate.js"));
const halt = require("./halt.js");  // the halt feed check of Section 17.5 of the specification

const DELEGATION_VERSION = "0.7";  // a receipt with a delegation or mode_attestation claim, an admission statement, a delegation grant and a mode attestation
const VERSIONS = ["0.5", "0.6", DELEGATION_VERSION];
const VERSION_CLAIMS = { grant_digest: DELEGATION_VERSION, mode_attestation: DELEGATION_VERSION };  // each claim that only a later version allows, with that version
const LEGACY_EDDSA_VERSION = "0.5";
const ALGS = new Set(["ES256", "Ed25519", "EdDSA"]);
const PQ_ALGS = new Set(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);  // FIPS 204 under the identifiers of RFC 9964
const PQ_PUBLIC_SIZES = { "ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592 };
const PQ_VERSION = DELEGATION_VERSION;  // the only receipt version that carries an ML-DSA signature or a hybrid receipt
const PQ_UNAVAILABLE = "ML-DSA needs the npm package @noble/post-quantum (tested with 0.8.0)";
const PQ_REQUIRED = "the receipt carries no ML-DSA signature and the relying party requires one";
const HYBRID_REFUSED = "a hybrid receipt has no timestamped, logged or batched form";
const KINDS = new Set(["evaluation", "conformance", "drill", "variance"]);
const MODES = new Set(["enforced", "test", "shadow", "observed"]);
const OUTCOMES = new Set(["satisfied", "warning", "violated", "inconclusive"]);
const RESULTS = new Set(["meets", "does_not_meet", "incomplete"]);
const RESPONSES = new Set(["full", "restricted", "suspended", "revoked"]);
const VERDICTS = new Set(["allow", "stop", "escalate"]);
const REQUIRED = ["vtr_version", "iss", "iat", "sub", "kind", "mode", "trp_ref", "standing", "coverage", "results",
  "evidence_digest", "result_digest", "evaluator"];
const OPTIONAL = ["window", "nonce", "prev", "risk", "evaluators", "build", "fallback", "principal", "on_behalf_of", "agent",
  "model", "tool", "cost", "outcome", "trp_clauses", "policy_digest", "input_digest", "escalation", "details", "grant_digest", "mode_attestation"];

class VTRError extends Error {  // a refusal, with any lone surrogate that came from the receipt shown as U+FFFD
  constructor(reason) { super(String(reason).replace(/[\uD800-\uDFFF]/gu, "\uFFFD")); }
}
const fail = (m) => { throw new VTRError(m); };

// RFC 8785: JSON.stringify gives ECMAScript number and string forms, and keys sort by UTF-16 code units.
function canonical(v) {
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (v instanceof trp.UnsafeInteger) fail("integers beyond 2^53 cannot be canonicalized exactly");
  if (typeof v === "number") { if (!Number.isFinite(v)) fail("NaN and infinity have no JSON form"); return JSON.stringify(v); }
  if (typeof v === "string") { utf8(v); return JSON.stringify(v); }
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (typeof v === "object") return "{" + Object.keys(v).sort().map((k) => { utf8(k); return JSON.stringify(k) + ":" + canonical(v[k]); }).join(",") + "}";
  fail(`${typeof v} is not a JSON value`);
}
function utf8(text) {
  if (trp.hasLoneSurrogate(text)) fail("a lone surrogate has no UTF-8 form");
}
const b64u = (buf) => Buffer.from(buf).toString("base64url");
// Strict base64url without padding (RFC 4648 section 5), so each value has exactly one text form.
function unb64u(text) {
  if (typeof text !== "string" || text.includes("=")) fail("base64url text must not carry padding");
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) fail("base64url text is not canonical");
  const data = Buffer.from(text, "base64url");
  if (b64u(data) !== text) fail("base64url text is not canonical");
  return data;
}
const sha = (buf) => crypto.createHash("sha256").update(buf).digest();
const digest = (v) => b64u(sha(Buffer.from(canonical(v), "utf8")));

const NOT_CANONICAL = "the key is not in canonical form";
const WEAK_ED25519 = "the key is a small-order Ed25519 point";
const COORDINATE_SIZES = { "P-256": 32, "P-384": 48 };
const ED25519_P = (1n << 255n) - 19n;
// The encodings of the eight points of small order on edwards25519, with the sign bit cleared. A signature under such a key
// verifies for many messages at once, so a key that is one of them can never bind a receipt to its content. The list matches
// the small-order list libsodium refuses.
const ED25519_SMALL_ORDER = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
]);

// Refuses a 32-byte Ed25519 public key whose y coordinate is not below the field prime, or that is a point of small order.
function checkEd25519Bytes(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== 32) fail(NOT_CANONICAL);
  const masked = Buffer.from(raw);
  masked[31] &= 0x7f;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(masked[i]);
  if (y >= ED25519_P) fail(NOT_CANONICAL);
  if (ED25519_SMALL_ORDER.has(masked.toString("hex"))) fail(WEAK_ED25519);
}

// Refuses a public JWK that has a second text form, so one key has one thumbprint. Every coordinate is unpadded base64url that
// re-encodes to the same text. A P-256 or P-384 point has coordinates of the full size and lies on the curve, and an Ed25519 key is
// 32 bytes below the field prime that are not a point of small order. Every key load and every thumbprint calls it.
function checkKeyCanonical(jwk) {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) fail(NOT_CANONICAL);
  try {
    if (jwk.kty === "EC" && typeof jwk.crv === "string" && Object.prototype.hasOwnProperty.call(COORDINATE_SIZES, jwk.crv)) {
      const size = COORDINATE_SIZES[jwk.crv];
      if (unb64u(jwk.x).length !== size || unb64u(jwk.y).length !== size) fail(NOT_CANONICAL);
      crypto.createPublicKey({ key: { kty: "EC", crv: jwk.crv, x: jwk.x, y: jwk.y }, format: "jwk" });  // throws for a point off the curve
    } else if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
      if (unb64u(jwk.x).length !== 32) fail(NOT_CANONICAL);
    } else if (jwk.kty === "AKP" && typeof jwk.pub === "string") {
      unb64u(jwk.pub);
    }
  } catch (err) { fail(NOT_CANONICAL); }
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") checkEd25519Bytes(unb64u(jwk.x));
}

// The public key as a string, for a comparison that no member text can disguise.
function publicBytes(jwk) {
  checkKeyCanonical(jwk);
  if (jwk.kty === "EC") return `EC:${jwk.crv}:${unb64u(jwk.x).toString("hex")}:${unb64u(jwk.y).toString("hex")}`;
  if (jwk.kty === "AKP") return `AKP:${jwk.alg}:${unb64u(jwk.pub).toString("hex")}`;
  return `OKP:${jwk.crv}:${unb64u(jwk.x).toString("hex")}`;
}

function thumbprint(jwk) {
  checkKeyCanonical(jwk);
  const req = jwk.kty === "EC" ? ["crv", "kty", "x", "y"] : jwk.kty === "AKP" ? ["alg", "kty", "pub"] : ["crv", "kty", "x"];
  if (jwk.kty === "AKP" && !req.every((k) => typeof jwk[k] === "string")) fail("an AKP key must carry alg and pub as text");  // RFC 9964 Section 6
  return b64u(sha(Buffer.from(JSON.stringify(Object.fromEntries(req.map((k) => [k, jwk[k]]))), "utf8")));
}

const round4 = (x) => trp.roundHalfEven(x, 4);  // half to even at four places on the exact value, as Python rounds

// The Node.js evaluator's output with no drift history and without its `evaluation` member, which carries the
// evaluation time and the evaluator's name, and without `governing_action`, which came after VTR 0.6 fixed the
// members it digests. Every other member matches the Python evaluator's.
// A profile that uses `extends` resolves first, from the packaged packs only. A caller that needs other folders
// passes the result of trp.loadResolved(path, baseDirs).
const resolved = (profileRaw) => (profileRaw && typeof profileRaw === "object" && Object.prototype.hasOwnProperty.call(profileRaw, "extends")
  ? trp.resolveProfile(profileRaw) : profileRaw);

function evaluatorOutput(profileRaw, evidence) {
  profileRaw = resolved(profileRaw);
  const { evaluation, governing_action, ...out } = trp.evaluate(trp.profileFromObject(profileRaw), evidence);
  return out;
}

// A triggered hard rule is a known violation and gives does_not_meet even when other evidence is missing.
// A critical condition, a scored signal in its critical range or one missing with on_missing critical, sets the worst
// band whatever else is missing, so it gives does_not_meet even when other evidence is missing whenever that band does
// not meet the profile. Otherwise missing required evidence or an inconclusive hard rule gives incomplete, and then the
// band decides. A signal with weight 0 is informational under TRP Section 3.3 and never changes the standing.
function standingOf(profileRaw, out) {
  const severity = new Map((profileRaw.standing_bands || []).map((b) => [b.band, b.severity]));
  const band = severity.has(out.standing) ? out.standing : null;
  const response = RESPONSES.has(out.response) ? out.response : null;
  if (out.hard_rules_triggered.length > 0) return { result: "does_not_meet", band, response };
  const informational = new Set((profileRaw.scored_signals || []).filter((s) => s.weight === 0).map((s) => s.signal));
  const experimental = new Set((profileRaw.scored_signals || []).filter((s) => s.experimental === true).map((s) => s.signal));  // Section 17.10 caps these at the middle band
  const present = out.signal_results.filter((s) => !informational.has(s.signal) && !experimental.has(s.signal));
  const missing = out.missing_signals.filter((m) => !informational.has(m.signal) && !experimental.has(m.signal));
  const critical = present.some((s) => s.in_critical) || missing.some((m) => m.on_missing === "critical");
  const incomplete = missing.some((m) => m.on_missing === "incomplete") || (out.hard_rules_inconclusive || []).length > 0;
  const floor = (profileRaw.required_standing || {}).minimum_acceptable_band;
  const limit = severity.has(floor) ? severity.get(floor) : severity.size ? Math.min(...severity.values()) : null;
  const meets = band !== null && limit !== null && severity.get(band) <= limit;
  if (incomplete && (meets || !critical)) return { result: "incomplete", band: null, response: null };
  return { result: meets ? "meets" : "does_not_meet", band, response };
}

function determination(profileRaw, evidence) {
  profileRaw = resolved(profileRaw);
  const out = evaluatorOutput(profileRaw, evidence);
  const results = [];
  // A Map, so a signal named after an Object.prototype member such as constructor is found only when it was scored.
  const bySignal = new Map(out.signal_results.map((s) => [s.signal, s]));
  for (const s of profileRaw.scored_signals || []) {
    let outcome = "inconclusive";
    if (bySignal.has(s.signal)) { const x = bySignal.get(s.signal); outcome = x.in_critical ? "violated" : x.in_warning ? "warning" : "satisfied"; }
    results.push({ clause: `signal:${s.signal}`, outcome });
  }
  const triggered = new Set(out.hard_rules_triggered.map((x) => x.rule));
  const inconclusive = new Set((out.hard_rules_inconclusive || []).map((x) => x.rule));
  for (const h of profileRaw.hard_rules || []) {
    results.push({ clause: `rule:${h.rule}`, outcome: inconclusive.has(h.rule) ? "inconclusive" : triggered.has(h.rule) ? "violated" : "satisfied" });
  }
  results.sort((a, b) => (a.clause < b.clause ? -1 : a.clause > b.clause ? 1 : 0));
  const checked = results.filter((x) => x.outcome !== "inconclusive").length;  // a check is made only when it has an outcome
  const total = results.length;
  return { standing: standingOf(profileRaw, out), coverage: total === 0 ? 1 : round4(checked / total), results, result_digest: digest(out) };
}

const trpRef = (p) => { p = resolved(p); return { id: p.trp_id, version: p.version, digest: digest(p) }; };

function checkStanding(s) {
  if (!s || typeof s !== "object" || Array.isArray(s) || Object.keys(s).sort().join() !== "band,response,result") fail("standing must carry exactly result, band and response");
  if (!RESULTS.has(s.result)) fail("standing result must be meets, does_not_meet or incomplete");
  if (s.band !== null && (typeof s.band !== "string" || !s.band)) fail("standing band must be a band name or null");
  if (s.response !== null && !RESPONSES.has(s.response)) fail("standing response must be full, restricted, suspended, revoked or null");
  if (s.result === "incomplete" && (s.band !== null || s.response !== null)) fail("an incomplete standing carries a null band and a null response");
  if (s.result !== "incomplete" && s.band === null) fail("a standing of meets or does_not_meet names its band");
}

function checkClaims(c) {
  if (!c || typeof c !== "object" || Array.isArray(c)) fail("claims must be a JSON object");
  for (const k of REQUIRED) if (!(k in c)) fail(`missing required claim ${k}`);
  for (const k of Object.keys(c)) if (!REQUIRED.includes(k) && !OPTIONAL.includes(k)) fail(`unknown claim ${k}`);
  if (!VERSIONS.includes(c.vtr_version)) fail(`vtr_version must be ${VERSIONS.slice(0, -1).join(", ")} or ${VERSIONS[VERSIONS.length - 1]}`);
  for (const [k, v] of Object.entries(VERSION_CLAIMS)) if (has(c, k) && c.vtr_version !== v) fail(`the claim ${k} needs vtr_version ${v} and this receipt is version ${c.vtr_version}`);
  if (!Number.isSafeInteger(c.iat)) fail("iat must be integer Unix seconds");
  for (const k of ["iss", "sub", "evidence_digest", "result_digest"]) if (typeof c[k] !== "string" || !c[k]) fail(`${k} must be a non-empty string`);
  for (const k of ["kind", "mode"]) if (typeof c[k] !== "string") fail(`${k} must be a string`);
  if (!KINDS.has(c.kind)) fail(`unknown kind ${c.kind}`);
  if (!MODES.has(c.mode)) fail(`unknown mode ${c.mode}`);
  const ref = c.trp_ref;
  if (!ref || typeof ref !== "object" || Object.keys(ref).sort().join() !== "digest,id,version") fail("trp_ref must carry exactly id, version and digest");
  checkStanding(c.standing);
  if (typeof c.coverage !== "number" || c.coverage < 0 || c.coverage > 1) fail("coverage must be a number from 0 to 1");
  if (!Array.isArray(c.results) || c.results.some((x) => !x || typeof x !== "object" || Object.keys(x).sort().join() !== "clause,outcome")) fail("each result must carry exactly clause and outcome");
  if (c.results.some((x) => !OUTCOMES.has(x.outcome))) fail("result outcome must be satisfied, warning, violated or inconclusive");
  if (c.results.some((x) => typeof x.clause !== "string")) fail("each result clause must be a string");
  const clauses = c.results.map((x) => x.clause);
  if (clauses.join("\u0000") !== [...clauses].sort().join("\u0000")) fail("results must be sorted by clause");
  const ev = c.evaluator;
  if (!ev || typeof ev !== "object" || !["implementation", "version", "spec_version"].every((k) => k in ev)) fail("evaluator must carry implementation, version and spec_version");
  if ("outcome" in c && c.outcome !== null && !VERDICTS.has(c.outcome)) fail("outcome must be allow, stop or escalate");
  if ("risk" in c && c.risk !== null && !(typeof c.risk === "object" && !Array.isArray(c.risk) && Object.keys(c.risk).length === 0)) fail("risk must be empty");
  if (c.kind !== "evaluation" && !(c.details && typeof c.details === "object" && !Array.isArray(c.details))) fail(`kind ${c.kind} requires a details object`);
  if (c.grant_digest !== undefined && c.grant_digest !== null && !(typeof c.grant_digest === "string" && /^[A-Za-z0-9_-]{43}$/.test(c.grant_digest))) fail("grant_digest must be the digest of a delegation grant");
  if (c.mode_attestation !== undefined && c.mode_attestation !== null && !modeAttestationRefOk(c.mode_attestation)) fail(MODE_ATTESTATION_CLAIM);
}

// Refuses a key whose own alg, use or key_ops member rules out verifying an ES256 or Ed25519 signature.
function checkJwk(jwk, alg) {
  const allowed = alg === "ES256" ? ["ES256"] : PQ_ALGS.has(alg) ? [alg] : ["Ed25519", "EdDSA"];
  if (Object.prototype.hasOwnProperty.call(jwk, "alg") && !allowed.includes(jwk.alg)) fail("the key's alg does not match its key type");
  if (Object.prototype.hasOwnProperty.call(jwk, "use") && jwk.use !== "sig") fail("the key's use must be sig");
  if (Object.prototype.hasOwnProperty.call(jwk, "key_ops") && !(Array.isArray(jwk.key_ops) && jwk.key_ops.includes("verify"))) fail("the key's key_ops must include verify");
}

let nobleMlDsa;  // the module of @noble/post-quantum, loaded on first use, or null when it is not installed
function mlDsa(alg) {
  if (nobleMlDsa === undefined) {
    try { nobleMlDsa = require("@noble/post-quantum/ml-dsa.js"); } catch (err) { nobleMlDsa = null; }
  }
  if (nobleMlDsa === null) fail(PQ_UNAVAILABLE);
  return nobleMlDsa[`ml_dsa${alg.split("-")[2]}`];
}

function publicKey(jwk) {
  checkKeyCanonical(jwk);
  if (jwk.kty === "AKP") {  // the Algorithm Key Pair of RFC 9964, whose alg names the parameter set
    if (!PQ_ALGS.has(jwk.alg)) fail("an AKP key must carry an alg of ML-DSA-44, ML-DSA-65 or ML-DSA-87");
    if (has(jwk, "priv")) fail("a public key set must not carry a private key");
    const raw = typeof jwk.pub === "string" ? unb64u(jwk.pub) : null;
    if (raw === null || raw.length !== PQ_PUBLIC_SIZES[jwk.alg]) fail("the ML-DSA public key has the wrong size");
    return { alg: jwk.alg, key: new Uint8Array(raw), pq: mlDsa(jwk.alg) };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256") return { alg: "ES256", key: crypto.createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" }) };
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return { alg: "Ed25519", key: crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" }) };
  fail("the key set holds a key type VTR does not allow");
}

// Refuses an ML-DSA signature on a receipt or batch statement that is not VTR 0.7. Tree heads, key status lists,
// admission statements and delegation grants take an ML-DSA signature in every version of their own.
function pqVersion(typ, payload) {
  if ((typ === "vtr+jwt" || typ === "vtr-batch+jwt") && !(payload && typeof payload === "object" && payload.vtr_version === PQ_VERSION)) fail(`ML-DSA is allowed only on a VTR ${PQ_VERSION} receipt`);
}

// The key of a key set with this kid, or undefined. A key set or an entry of another JSON type holds no key.
const findKey = (jwks, kid) => (isPlainObject(jwks) && Array.isArray(jwks.keys) && typeof kid === "string" ? jwks.keys.find((k) => isPlainObject(k) && k.kid === kid) : undefined);

function open(jws, jwks, typ, allowEdDSA) {
  const parts = typeof jws === "string" ? jws.split(".") : [];
  if (parts.length !== 3) fail("not a compact JWS");
  let header, payload, sig;
  const text = (seg) => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(unb64u(seg));  // invalid UTF-8 is malformed, as in Python
  try { header = trp.parseJsonNested(text(parts[0])); payload = trp.parseJsonNested(text(parts[1])); sig = unb64u(parts[2]); }
  catch (err) { if (err instanceof VTRError) throw err; fail(`malformed JWS (${err.message})`); }
  if (!header || typeof header !== "object" || Object.keys(header).sort().join() !== "alg,kid,typ") fail("the protected header must carry exactly alg, kid and typ");
  if (header.typ !== typ) fail(`typ must be ${typ}`);
  if (typeof header.alg !== "string") fail("alg must be a string");
  if (!ALGS.has(header.alg) && !PQ_ALGS.has(header.alg)) fail(`alg ${header.alg} is not allowed`);
  // RFC 9864 deprecates the polymorphic EdDSA identifier, so only a VTR 0.5 receipt may carry it.
  if (header.alg === "EdDSA" && !(payload && typeof payload === "object" && payload.vtr_version === LEGACY_EDDSA_VERSION)) fail(`EdDSA is allowed only on a VTR ${LEGACY_EDDSA_VERSION} receipt`);
  if (PQ_ALGS.has(header.alg)) pqVersion(typ, payload);
  else if (header.alg !== "ES256" && !allowEdDSA) fail(`${header.alg} receipts are refused unless the verifier allows Ed25519`);
  const jwk = findKey(jwks, header.kid);
  if (!jwk) fail("no key in the key set has this kid");
  if (thumbprint(jwk) !== header.kid) fail("kid is not the RFC 7638 thumbprint of its key");
  const pk = publicKey(jwk);
  checkJwk(jwk, pk.alg);
  if (pk.alg !== (header.alg === "EdDSA" ? "Ed25519" : header.alg)) fail("alg does not match the key type");  // EdDSA on VTR 0.5 is an Ed25519 signature
  const data = Buffer.from(parts[0] + "." + parts[1], "ascii");
  if (!checkSignature(pk, data, sig)) fail("bad signature");
  if (parts[0] !== b64u(Buffer.from(canonical(header))) || parts[1] !== b64u(Buffer.from(canonical(payload)))) fail("header or payload is not in RFC 8785 canonical form");
  return { header, payload, sig, jwk };
}

function checkAgainst(c, profile, evidence) {
  if (profile && canonical(c.trp_ref) !== canonical(trpRef(profile))) fail("trp_ref does not match the supplied profile");
  if (evidence && c.evidence_digest !== digest(evidence)) fail("evidence_digest does not match the supplied evidence");
  if (profile && evidence) {
    const d = determination(profile, evidence);
    if (c.result_digest !== d.result_digest) fail("result_digest does not match a re-run of the evaluation");
    if (canonical(c.standing) !== canonical(d.standing)) fail("standing does not match a re-run of the evaluation");
    if (canonical(c.results) !== canonical(d.results)) fail("results do not match a re-run of the evaluation");
    if (c.coverage !== d.coverage) fail("coverage does not match a re-run of the evaluation");
  }
}

const leaf = (d) => sha(Buffer.concat([Buffer.from([0]), d]));
const node = (l, r) => sha(Buffer.concat([Buffer.from([1]), l, r]));

function rootFromPath(index, size, leafHash, pathHashes) {  // RFC 9162 section 2.1.3.2
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || index < 0 || index >= size) return null;
  const half = (x) => Math.floor(x / 2);  // not >>, which wraps at 32 bits
  let fn = index, sn = size - 1, r = leafHash;
  for (const p of pathHashes) {
    if (sn === 0) return null;
    if (fn % 2 === 1 || fn === sn) {
      r = node(p, r);
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn = half(fn); sn = half(sn); }
    } else r = node(r, p);
    fn = half(fn); sn = half(sn);
  }
  return sn === 0 ? r : null;
}

// ---- Optional checks for a relying party. Each is optional and a receipt that uses none verifies as before.
// vtr/spec.md, Relying Party Checks, is normative. This block applies the same rules as vtr/tools/vtr.py.

const KEY_STATUS_TYP = "vtr-key-status+jwt";
const TIMESTAMP_METHOD = "rfc3161";
const DEFAULT_CLOCK_SKEW = 60;  // seconds a relying party tolerates between its clock and an issuer or time-stamping authority
const TS_MALFORMED = "the time stamp token is malformed";
const TS_ALGORITHM = "the time stamp token uses an unsupported algorithm";
const isTime = (v) => Number.isSafeInteger(v);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

// Refuses a key used before its nbf or at or after its exp, the registered JWK members that RFC 7519 section 4.1 defines.
function checkKeyWindow(jwk, signedAt, what = "the signing key") {
  for (const name of ["nbf", "exp"]) if (has(jwk, name) && !isTime(jwk[name])) fail(`the key's ${name} must be an integer Unix time`);
  if (has(jwk, "nbf") && has(jwk, "exp") && jwk.nbf >= jwk.exp) fail("the key's nbf must be before its exp");
  if (has(jwk, "nbf") && signedAt < jwk.nbf) fail(`${what} was not yet valid at iat (nbf ${jwk.nbf}, iat ${signedAt})`);
  if (has(jwk, "exp") && signedAt >= jwk.exp) fail(`${what} had expired at iat (exp ${jwk.exp}, iat ${signedAt})`);
}

function checkStatusClaims(c) {
  const bad = () => fail("the claims are malformed");
  const plain = (x) => x && typeof x === "object" && !Array.isArray(x);
  if (!plain(c) || Object.keys(c).sort().join() !== "exp,iat,iss,revoked_keys") bad();
  if (typeof c.iss !== "string" || !c.iss || !isTime(c.iat) || !isTime(c.exp) || !Array.isArray(c.revoked_keys)) bad();
  const seen = new Set();
  for (const e of c.revoked_keys) {
    if (!plain(e) || Object.keys(e).sort().join() !== "kid,revoked" || typeof e.kid !== "string" || seen.has(e.kid)) bad();
    seen.add(e.kid);
    const r = e.revoked;
    if (!plain(r) || !has(r, "revoked_at") || !Object.keys(r).every((k) => k === "revoked_at" || k === "reason") || !isTime(r.revoked_at)) bad();
    if (has(r, "reason") && typeof r.reason !== "string") bad();
  }
}

// Returns the time the key kid was revoked, or null, after checking the signed key status list against the key set.
function checkKeyStatus(statusJws, jwks, iss, kid, signedAt, now, allowEdDSA) {
  let opened;
  try { opened = open(statusJws, jwks, KEY_STATUS_TYP, allowEdDSA); checkStatusClaims(opened.payload); }
  catch (err) { if (err instanceof VTRError) fail(`the key status list is invalid (${err.message})`); throw err; }
  const c = opened.payload;
  if (c.iss !== iss) fail("the key status list is for another issuer");
  if (now >= c.exp) fail(`the key status list expired at ${c.exp} (now ${now})`);
  checkKeyWindow(opened.jwk, c.iat, "the key status list signing key");
  const revoked = new Map(c.revoked_keys.map((e) => [e.kid, e.revoked.revoked_at]));
  if (revoked.has(opened.header.kid) && revoked.get(opened.header.kid) <= c.iat) fail("the key status list is signed by a key it lists as revoked");
  const at = revoked.has(kid) ? revoked.get(kid) : null;
  if (at !== null && at <= signedAt) fail(`the signing key was revoked at ${at} and iat ${signedAt} is not before that time`);
  return at;
}

// A small DER reader, so that this verifier and the Python one apply the same rules to a time stamp token.
class Der {
  constructor(buf, off = 0) {
    if (off + 2 > buf.length) fail(TS_MALFORMED);
    const tag = buf[off]; let n = buf[off + 1]; let pos = off + 2;
    if ((tag & 0x1f) === 0x1f) fail(TS_MALFORMED);
    if (n & 0x80) {
      const k = n & 0x7f;
      if (k === 0 || k > 4 || pos + k > buf.length) fail(TS_MALFORMED);
      n = 0; for (let i = 0; i < k; i++) n = n * 256 + buf[pos + i];
      pos += k;
    }
    if (pos + n > buf.length) fail(TS_MALFORMED);
    this.buf = buf; this.tag = tag; this.start = off; this.cs = pos; this.end = pos + n;
  }
  get raw() { return this.buf.subarray(this.start, this.end); }
  get content() { return this.buf.subarray(this.cs, this.end); }
  kids() {
    const out = []; let pos = this.cs;
    while (pos < this.end) { const k = new Der(this.buf, pos); if (k.end > this.end) fail(TS_MALFORMED); out.push(k); pos = k.end; }
    return out;
  }
}
function derRoot(buf) { const d = new Der(buf, 0); if (d.end !== buf.length) fail(TS_MALFORMED); return d; }
function oid(node) {
  if (node.tag !== 0x06 || node.content.length === 0) fail(TS_MALFORMED);
  const c = node.content; const arcs = []; let v = 0;
  for (const b of c) { v = v * 128 + (b & 0x7f); if (!(b & 0x80)) { arcs.push(v); v = 0; } }
  if (c[c.length - 1] & 0x80) fail(TS_MALFORMED);
  const first = arcs[0];
  const head = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80];
  return head.concat(arcs.slice(1)).join(".");
}
function derTime(node) {
  const text = Buffer.from(node.content).toString("latin1");
  let m, year;
  if (node.tag === 0x17) {
    m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text);
    if (m) year = Number(m[1]) + (Number(m[1]) >= 50 ? 1900 : 2000);
  } else if (node.tag === 0x18) {
    m = /^(\d\d\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z$/.exec(text);
    if (m) year = Number(m[1]);
  } else fail(TS_MALFORMED);
  if (!m) fail(TS_MALFORMED);
  const [mo, d, h, mi, s] = [2, 3, 4, 5, 6].map((i) => Number(m[i]));
  if (!(mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h < 24 && mi < 60 && s < 61)) fail(TS_MALFORMED);
  return Math.floor(Date.UTC(year, mo - 1, d, h, mi, s) / 1000);
}

const HASHES = { "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512" };
const SIG_ALGS = {  // signature algorithm OID to [key type, hash, or null for the SignerInfo digest algorithm]
  "1.2.840.113549.1.1.1": ["rsa", null], "1.2.840.113549.1.1.11": ["rsa", "sha256"], "1.2.840.113549.1.1.12": ["rsa", "sha384"],
  "1.2.840.113549.1.1.13": ["rsa", "sha512"], "1.2.840.10045.4.3.2": ["ec", "sha256"], "1.2.840.10045.4.3.3": ["ec", "sha384"],
  "1.2.840.10045.4.3.4": ["ec", "sha512"],
};
const OID_SIGNED_DATA = "1.2.840.113549.1.7.2", OID_TSTINFO = "1.2.840.113549.1.9.16.1.4", OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_EKU = "2.5.29.37", OID_TIME_STAMPING = "1.3.6.1.5.5.7.3.8", OID_SKI = "2.5.29.14";

function publicCheck(publicKey, sigOid, digestHash, data, sig) {
  const [kind, name] = SIG_ALGS[sigOid];
  if (publicKey.asymmetricKeyType !== kind) return false;
  try { return crypto.verify(name || digestHash, data, publicKey, sig); } catch (err) { return false; }
}

class Cert {  // the parts of an X.509 certificate that a time stamp check reads, taken from its DER
  constructor(der) {
    this.der = Buffer.from(der);
    const top = derRoot(this.der); const parts = top.kids();
    if (top.tag !== 0x30 || parts.length !== 3 || parts[0].tag !== 0x30 || parts[1].tag !== 0x30 || parts[2].tag !== 0x03) fail(TS_MALFORMED);
    this.tbs = parts[0]; this.sigOid = oid(parts[1].kids()[0]); this.signature = parts[2].content.subarray(1);
    const f = this.tbs.kids(); const i = f.length && f[0].tag === 0xa0 ? 1 : 0;
    if (f.length < i + 6) fail(TS_MALFORMED);
    this.serial = Buffer.from(f[i].content); this.issuer = Buffer.from(f[i + 2].raw); this.subject = Buffer.from(f[i + 4].raw);
    const validity = f[i + 3].kids();
    this.notBefore = derTime(validity[0]); this.notAfter = derTime(validity[1]);
    this.eku = null; this.ski = null;  // eku is [critical, oids] when the extension is present
    for (const k of f.slice(i + 6)) {
      if (k.tag !== 0xa3) continue;
      for (const ext of k.kids()[0].kids()) {
        const e = ext.kids(); const id = oid(e[0]);
        if (id === OID_EKU) this.eku = [e.length === 3 ? e[1].content.length === 1 && e[1].content[0] === 0xff : false, new Der(e[e.length - 1].content).kids().map(oid)];
        if (id === OID_SKI) this.ski = Buffer.from(new Der(e[e.length - 1].content).content);
      }
    }
    try { this.public = new crypto.X509Certificate(this.der).publicKey; } catch (err) { fail(TS_MALFORMED); }
  }
  issued(other) {
    return this.issuer.equals(other.subject) && has(SIG_ALGS, this.sigOid) && publicCheck(other.public, this.sigOid, null, this.tbs.raw, this.signature);
  }
}

// The DER certificates in a file that contains PEM text with one or more certificates, or one DER certificate.
function loadCertificates(data) {
  const text = Buffer.from(data).toString("latin1");
  if (text.includes("-----BEGIN CERTIFICATE-----")) {
    return [...text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)].map((m) => Buffer.from(m[1].replace(/\s+/g, ""), "base64"));
  }
  return [Buffer.from(data)];
}

// The time, in Unix seconds, that a time stamp token attests for the signature octets, or a VTRError.
function verifyTimestamp(token, signature, trusted) {
  if (!trusted || trusted.length === 0) fail("the verifier has no trusted time-stamping authority certificate to check the time stamp token against");
  try { return verifyTimestampInner(token, signature, trusted); }
  catch (err) { if (err instanceof VTRError) throw err; if (err instanceof TypeError || err instanceof RangeError) fail(TS_MALFORMED); throw err; }
}

function verifyTimestampInner(token, signature, trusted) {
  let der;
  try { der = unb64u(token); } catch (err) { if (err instanceof VTRError) fail(TS_MALFORMED); throw err; }
  const roots = trusted.map((c) => new Cert(c));
  const ci = derRoot(der).kids();
  if (ci.length !== 2 || oid(ci[0]) !== OID_SIGNED_DATA || ci[1].tag !== 0xa0 || ci[1].kids().length !== 1) fail(TS_MALFORMED);
  const sd = ci[1].kids()[0].kids();
  if (sd.length < 4 || sd[0].tag !== 0x02) fail(TS_MALFORMED);
  const encap = sd[2].kids();
  if (oid(encap[0]) !== OID_TSTINFO || encap.length !== 2 || encap[1].tag !== 0xa0) fail(TS_MALFORMED);
  const econtent = encap[1].kids()[0];
  if (econtent.tag !== 0x04) fail(TS_MALFORMED);
  const certNode = sd.slice(3, -1).find((x) => x.tag === 0xa0);
  const certs = (certNode ? certNode.kids() : []).map((c) => new Cert(c.raw));
  const signers = sd[sd.length - 1];
  if (signers.tag !== 0x31 || signers.kids().length !== 1) fail(TS_MALFORMED);
  const si = signers.kids()[0].kids();
  if (si.length < 5) fail(TS_MALFORMED);
  const sid = si[1]; const digestAlg = oid(si[2].kids()[0]);
  const attrs = si.slice(3).find((x) => x.tag === 0xa0);
  const rest = si.slice(3).filter((x) => x.tag !== 0xa0 && x.tag !== 0xa1);
  if (!attrs || rest.length !== 2 || rest[1].tag !== 0x04) fail(TS_MALFORMED);
  const sigOid = oid(rest[0].kids()[0]); const cmsSig = rest[1].content;
  const tst = derRoot(econtent.content).kids();
  if (tst.length < 5 || tst[0].tag !== 0x02 || tst[2].tag !== 0x30 || tst[4].tag !== 0x18) fail(TS_MALFORMED);
  const imprint = tst[2].kids();
  if (imprint.length !== 2 || imprint[1].tag !== 0x04) fail(TS_MALFORMED);
  const imprintAlg = HASHES[oid(imprint[0].kids()[0])];
  if (!imprintAlg || !has(HASHES, digestAlg) || !has(SIG_ALGS, sigOid)) fail(TS_ALGORITHM);
  const genTime = derTime(tst[4]);
  if (!Buffer.from(imprint[1].content).equals(crypto.createHash(imprintAlg).update(signature).digest())) fail("the time stamp message imprint does not match the receipt signature");
  let signer = null;
  for (const c of certs) {
    if (sid.tag === 0x30) { const p = sid.kids(); if (p.length === 2 && Buffer.from(p[0].raw).equals(c.issuer) && Buffer.from(p[1].content).equals(c.serial)) signer = c; }
    else if (sid.tag === 0x80) { if (!signer && c.ski && c.ski.equals(Buffer.from(sid.content))) signer = c; }
  }
  if (!signer) fail("the time stamp token carries no certificate for its signer");
  const trustedBy = roots.find((r) => r.der.equals(signer.der) || signer.issued(r));
  if (!trustedBy) fail("the time stamp signer is not a trusted time-stamping authority");
  if (!(signer.eku && signer.eku[0] === true && signer.eku[1].length === 1 && signer.eku[1][0] === OID_TIME_STAMPING)) {
    fail("the time stamp signer certificate lacks the critical time-stamping extended key usage");
  }
  const signedAttrs = Buffer.concat([Buffer.from([0x31]), attrs.raw.subarray(1)]);  // the signature covers the attributes as a SET
  const found = attrs.kids().find((a) => oid(a.kids()[0]) === OID_MESSAGE_DIGEST);
  const digest0 = found ? Buffer.from(found.kids()[1].kids()[0].content) : null;
  if (!digest0 || !digest0.equals(crypto.createHash(HASHES[digestAlg]).update(econtent.content).digest())
      || !publicCheck(signer.public, sigOid, HASHES[digestAlg], signedAttrs, Buffer.from(cmsSig))) fail("the time stamp token signature is invalid");
  for (const c of new Set([signer, trustedBy])) {
    if (!(c.notBefore <= genTime && genTime <= c.notAfter)) fail("the time stamp signer certificate was not valid at the time stamp time");
  }
  return genTime;
}

function unwrapTimestamped(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj) || Object.keys(obj).sort().join() !== "receipt,timestamp") fail("a timestamped receipt carries exactly receipt and timestamp");
  const t = obj.timestamp;
  if (!t || typeof t !== "object" || Array.isArray(t) || Object.keys(t).sort().join() !== "method,token" || typeof t.token !== "string") fail("the timestamp member must carry exactly method and token");
  if (t.method !== TIMESTAMP_METHOD) fail(`the timestamp method must be ${TIMESTAMP_METHOD}`);
  return [obj.receipt, t.token];
}

// The raw signature octets a time stamp covers, which for a batched receipt are the batch statement's.
function signatureOf(receipt) {
  if (receipt && typeof receipt === "object" && !(receipt instanceof Uint8Array)) receipt = receipt.proof.batch;
  if (isCose(receipt)) return coseParts(coseBytes(receipt)).sig;
  return unb64u(receipt.split(".")[2]);
}

// Steps 10 to 13 of Verification, in this order, each skipped when no member or option asks for it. signedAt is the
// iat of the signed object (a batch statement's, for a batched receipt) and signature its raw octets.
function relyingPartyChecks(claims, signer, signedAt, signature, jwks, opts) {
  const now = opts.now === undefined || opts.now === null ? Math.floor(Date.now() / 1000) : opts.now;
  const skew = opts.clockSkew === undefined || opts.clockSkew === null ? DEFAULT_CLOCK_SKEW : opts.clockSkew;
  if (opts.requirePq && signer.kty !== "AKP") fail(PQ_REQUIRED);
  checkKeyWindow(signer, signedAt);
  let revokedAt = null;
  if (opts.keyStatus !== undefined && opts.keyStatus !== null) revokedAt = checkKeyStatus(opts.keyStatus, jwks, claims.iss, signer.kid, signedAt, now, opts.allowEdDSA);
  const token = opts.timestamp === undefined ? null : opts.timestamp;
  if (token === null && opts.requireTimestamp) fail("the receipt carries no time stamp token and the relying party requires one");
  if (token !== null) {
    const stamped = verifyTimestamp(token, signature, opts.tsaCerts);
    if (signedAt > stamped + skew) fail(`iat ${signedAt} is later than the time stamp time ${stamped}`);
    if (revokedAt !== null && revokedAt <= stamped) fail(`the signing key was revoked at ${revokedAt} and the time stamp time ${stamped} is not before that time`);
  }
  if (opts.maxAge !== undefined && opts.maxAge !== null) {
    if (claims.iat > now + skew) fail(`the receipt iat ${claims.iat} is in the future (now ${now})`);
    if (now - claims.iat > opts.maxAge) fail(`the receipt is stale, its age of ${now - claims.iat} seconds exceeds the maximum of ${opts.maxAge} seconds`);
  }
  const expect = opts.expectNonce === undefined || opts.expectNonce === null ? null : opts.expectNonce;
  if (opts.requireNonce || expect !== null) {
    if (typeof claims.nonce !== "string" || !claims.nonce) fail("the receipt carries no nonce and the relying party requires one");
    if (expect !== null && claims.nonce !== expect) fail("the receipt nonce does not match the nonce the relying party issued");
  }
  if (opts.requireAttestedMode) {
    const why = attestedModeProblem(claims, opts.attesters, opts.modeAttestations, opts.allowEdDSA, now);
    if (why !== null) fail(why);
  }
}

function verify(jws, jwks, opts = {}) {
  try {
    const { header, payload: c, sig, jwk } = openReceipt(jws, jwks, opts.allowEdDSA);
    checkClaims(c);
    checkAccepted(c, opts.profile, header.kid, jwks, opts);
    checkAgainst(c, opts.profile, opts.evidence);
    relyingPartyChecks(c, jwk, c.iat, sig, jwks, opts);
    return [true, "valid"];
  }
  catch (err) { if (err instanceof VTRError) return [false, err.message]; throw err; }
}

// ---- Hybrid receipts, one classical and one ML-DSA signature in the General JSON Serialization of RFC 7515 Section 7.2.1.
// Each signature covers its own protected header and the shared payload, so protected.payload.signature is an ordinary
// compact JWS and every check of a compact JWS applies to it.
const isHybrid = (r) => isPlainObject(r) && has(r, "signatures");

function hybridSignatures(receipt) {  // the compact JWS of each signature, in the order the receipt lists them
  if (!isPlainObject(receipt) || Object.keys(receipt).sort().join() !== "payload,signatures") fail("a hybrid receipt carries exactly payload and signatures");
  const sigs = receipt.signatures;
  if (typeof receipt.payload !== "string" || !Array.isArray(sigs) || sigs.length !== 2 || !sigs.every((x) => isPlainObject(x) && Object.keys(x).sort().join() === "protected,signature" && typeof x.protected === "string" && typeof x.signature === "string")) {
    fail("a hybrid receipt carries exactly two signatures, each with protected and signature");
  }
  return sigs.map((x) => `${x.protected}.${receipt.payload}.${x.signature}`);
}

function hybridPairing(headers) {  // one classical signature and one ML-DSA signature
  if (headers.filter((h) => PQ_ALGS.has(h.alg)).length !== 1) fail("a hybrid receipt carries one classical signature and one ML-DSA signature");
}

function verifyHybrid(receipt, jwks, opts = {}) {
  try {
    const [claims, signers] = verified(receipt, jwks, opts.allowEdDSA);
    for (const [kid] of signers) checkAccepted(claims, opts.profile, kid, jwks, opts);
    checkAgainst(claims, opts.profile, opts.evidence);
    for (const [, jwk, signedAt, sig] of signers) relyingPartyChecks(claims, jwk, signedAt, sig, jwks, { ...opts, requirePq: false });
    return [true, "valid"];
  } catch (err) { if (err instanceof VTRError) return [false, err.message]; throw err; }
}

// The opened batch statement of a batched receipt whose proof leads to the signed root. The JSON type of each member is
// checked before the member is used.
function openBatched(claims, proof, jwks, allowEdDSA) {
  if (!isPlainObject(proof)) fail("proof must be an object");
  const opened = open(proof.batch, jwks, "vtr-batch+jwt", allowEdDSA);
  const batch = opened.payload;
  if (!isPlainObject(batch) || Object.keys(batch).sort().join() !== "iat,iss,root,tree_size,vtr_version" || batch.vtr_version !== claims.vtr_version || !isTime(batch.iat)) fail("the batch statement is malformed");
  if (batch.iss !== claims.iss) fail("the batch was signed by another issuer");
  if (has(proof, "tree_size") && !isTime(proof.tree_size)) fail("tree_size must be an integer");
  if (proof.tree_size !== batch.tree_size) fail("tree_size does not match the signed batch");
  if (!Array.isArray(proof.path) || !proof.path.every((h) => typeof h === "string")) fail("path must be an array of strings");
  if (has(proof, "leaf_index") && !isTime(proof.leaf_index)) fail("leaf_index must be an integer");
  const path = proof.path.map(unb64u);
  let hash;
  try { hash = leaf(unb64u(digest(claims))); }
  catch (err) { if (err instanceof RangeError) fail("the claims are nested too deeply"); throw err; }
  const root = rootFromPath(proof.leaf_index, proof.tree_size, hash, path);
  if (!root || b64u(root) !== batch.root) fail("the inclusion proof does not lead to the signed root");
  return opened;
}

function verifyBatched(receipt, jwks, opts = {}) {
  try {
    if (!receipt || typeof receipt !== "object" || Object.keys(receipt).sort().join() !== "claims,proof") fail("a batched receipt carries exactly claims and proof");
    const { claims, proof } = receipt;
    checkClaims(claims);
    const { header: batchHeader, payload: batch, sig: batchSig, jwk: batchJwk } = openBatched(claims, proof, jwks, opts.allowEdDSA);
    checkAccepted(claims, opts.profile, batchHeader.kid, jwks, opts);
    checkAgainst(claims, opts.profile, opts.evidence);
    relyingPartyChecks(claims, batchJwk, batch.iat, batchSig, jwks, opts);
    return [true, "valid"];
  } catch (err) { if (err instanceof VTRError) return [false, err.message]; if (err instanceof TypeError) return [false, `malformed batched receipt (${err.message})`]; throw err; }
}

// ---- CBOR and COSE_Sign1 (RFC 8949, RFC 9052), the same rules as vtr/tools/vtr.py.
// A small codec with no dependency that reads only the deterministic encoding of RFC 8949 section 4.2.1. Byte strings
// are Buffers, maps are Maps, and the only tag is 18.

const COSE_TAG = 18;
const COSE_ALGS = new Map([[-9, "ES256"], [-19, "Ed25519"], [-48, "ML-DSA-44"], [-49, "ML-DSA-65"], [-50, "ML-DSA-87"]]);  // RFC 9864 and RFC 9964
const [COSE_ALG, COSE_CTYPE, COSE_KID, COSE_CWT, COSE_RECEIPTS, COSE_VDS, COSE_VDP] = [1, 3, 4, 15, 394, 395, 396];
const [CWT_ISS, CWT_SUB] = [1, 2];
const RECEIPT_CTYPE = "application/json";
const TREE_HEAD_CTYPE = "application/vtr-tree-head+json";
const VDS_RFC9162_SHA256 = 1;
const TREE_HEAD_TYP = "vtr-tree-head+jwt";
const HEAD_MEMBERS = ["iat", "iss", "root", "tree_size", "vtr_version"];
const LOG_MEMBERS = ["leaf_index", "path", "tree_head", "tree_size"];
const ANCHOR_METHODS = ["rfc3161", "scitt"];
const LOG_MALFORMED = "the log member must carry leaf_index, tree_size, path and tree_head and may carry anchors";
const CBOR_MALFORMED = "the CBOR is malformed";
const CBOR_NOT_DETERMINISTIC = "the CBOR is not in deterministic form";
const CBOR_MAX_INT = 2 ** 53;

class Tag { constructor(tag, value) { this.tag = tag; this.value = value; } }

function cborHead(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  for (const [info, size] of [[24, 1], [25, 2], [26, 4], [27, 8]]) {
    if (n < 2 ** (8 * size)) {
      const out = Buffer.alloc(1 + size);
      out[0] = (major << 5) | info;
      if (size === 8) out.writeBigUInt64BE(BigInt(n), 1); else out.writeUIntBE(n, 1, size);
      return out;
    }
  }
  return fail(CBOR_MALFORMED);
}

function cborEncode(v) {
  if (v === null) return Buffer.from([0xf6]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === false) return Buffer.from([0xf4]);
  if (typeof v === "number") {
    if (!Number.isInteger(v) || Math.abs(v) > CBOR_MAX_INT) fail(CBOR_MALFORMED);
    return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
  }
  if (v instanceof Uint8Array) return Buffer.concat([cborHead(2, v.length), v]);
  if (typeof v === "string") { const raw = Buffer.from(v, "utf8"); return Buffer.concat([cborHead(3, raw.length), raw]); }
  if (Array.isArray(v)) return Buffer.concat([cborHead(4, v.length), ...v.map(cborEncode)]);
  if (v instanceof Map) {
    const pairs = [...v].map(([k, x]) => [cborEncode(k), cborEncode(x)]).sort((p, q) => Buffer.compare(p[0], q[0]));
    return Buffer.concat([cborHead(5, pairs.length), ...pairs.flat()]);
  }
  if (v instanceof Tag) return Buffer.concat([cborHead(6, v.tag), cborEncode(v.value)]);
  return fail(CBOR_MALFORMED);
}

function cborItem(data, pos, depth) {
  if (depth > 8 || pos >= data.length) fail(CBOR_MALFORMED);
  const major = data[pos] >> 5, info = data[pos] & 31;
  pos += 1;
  let n;
  if (info < 24) n = info;
  else if (info < 28) {
    const size = 2 ** (info - 24);
    if (pos + size > data.length) fail(CBOR_MALFORMED);
    n = size === 8 ? data.readBigUInt64BE(pos) : data.readUIntBE(pos, size);
    pos += size;
    if (major === 7) fail(CBOR_MALFORMED);
    if (n < [24, 256, 65536, 2 ** 32][info - 24]) fail(CBOR_NOT_DETERMINISTIC);
    if (typeof n === "bigint") { if (n > BigInt(CBOR_MAX_INT)) fail(CBOR_MALFORMED); n = Number(n); }
  } else fail(CBOR_MALFORMED);  // reserved values and indefinite lengths
  if (major === 0) { if (n > CBOR_MAX_INT) fail(CBOR_MALFORMED); return [n, pos]; }
  if (major === 1) { if (n >= CBOR_MAX_INT) fail(CBOR_MALFORMED); return [-1 - n, pos]; }
  if (major === 2 || major === 3) {
    if (pos + n > data.length) fail(CBOR_MALFORMED);
    const raw = Buffer.from(data.subarray(pos, pos + n));
    if (major === 2) return [raw, pos + n];
    try { return [new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw), pos + n]; } catch (e) { return fail(CBOR_MALFORMED); }
  }
  if (major === 4) {
    if (n > data.length - pos) fail(CBOR_MALFORMED);
    const out = [];
    for (let i = 0; i < n; i++) { const [item, next] = cborItem(data, pos, depth + 1); out.push(item); pos = next; }
    return [out, pos];
  }
  if (major === 5) {
    if (n > data.length - pos) fail(CBOR_MALFORMED);
    const out = new Map();
    let last = null;
    for (let i = 0; i < n; i++) {
      const start = pos;
      const [key, afterKey] = cborItem(data, pos, depth + 1);
      if (typeof key !== "number" && typeof key !== "string") fail(CBOR_MALFORMED);
      const encoded = Buffer.from(data.subarray(start, afterKey));
      if (last !== null && Buffer.compare(encoded, last) <= 0) fail(CBOR_NOT_DETERMINISTIC);  // unsorted or repeated key
      last = encoded;
      const [value, afterValue] = cborItem(data, afterKey, depth + 1);
      out.set(key, value);
      pos = afterValue;
    }
    return [out, pos];
  }
  if (major === 6) {
    if (n !== COSE_TAG) fail(CBOR_MALFORMED);
    const [item, next] = cborItem(data, pos, depth + 1);
    return [new Tag(n, item), next];
  }
  if (n === 20) return [false, pos];
  if (n === 21) return [true, pos];
  if (n === 22) return [null, pos];
  return fail(CBOR_MALFORMED);
}

function cborDecode(data) {
  data = Buffer.from(data);
  const [item, pos] = cborItem(data, 0, 0);
  if (pos !== data.length) fail(CBOR_MALFORMED);
  return item;
}

const isCose = (r) => r instanceof Uint8Array || (typeof r === "string" && !r.includes("."));
function coseBytes(r) {
  if (r instanceof Uint8Array) return Buffer.from(r);
  try { return unb64u(r); }
  catch (err) { if (err instanceof VTRError) fail(`not a compact JWS or a COSE_Sign1 message (${err.message})`); throw err; }  // text with no dot that is not base64url was never a compact JWS either
}
const sigStructure = (protectedBytes, payload) => cborEncode(["Signature1", protectedBytes, Buffer.alloc(0), payload]);  // RFC 9052 section 4.4

function coseParts(data) {
  const msg = cborDecode(data);
  if (!(msg instanceof Tag) || !Array.isArray(msg.value) || msg.value.length !== 4) fail("not a COSE_Sign1 message");
  const [prot, unprotected, payload, sig] = msg.value;
  if (!Buffer.isBuffer(prot) || !(unprotected instanceof Map) || !Buffer.isBuffer(sig) || !(payload === null || Buffer.isBuffer(payload))) fail("not a COSE_Sign1 message");
  const pmap = cborDecode(prot);
  if (!(pmap instanceof Map)) fail("the protected header is not a map");
  return { prot, pmap, unprotected, payload, sig };
}

function coseSigner(pmap, jwks, allowEdDSA) {
  const alg = pmap.get(COSE_ALG);
  if (!Number.isInteger(alg) && typeof alg !== "string") fail("alg must be an integer");
  if (!COSE_ALGS.has(alg)) fail(`alg ${alg} is not allowed`);
  if (!PQ_ALGS.has(COSE_ALGS.get(alg)) && COSE_ALGS.get(alg) !== "ES256" && !allowEdDSA) fail(`${COSE_ALGS.get(alg)} receipts are refused unless the verifier allows Ed25519`);
  if (!Buffer.isBuffer(pmap.get(COSE_KID))) fail("kid must be a byte string");
  const kid = b64u(pmap.get(COSE_KID));
  const jwk = findKey(jwks, kid);
  if (!jwk) fail("no key in the key set has this kid");
  if (thumbprint(jwk) !== kid) fail("kid is not the RFC 7638 thumbprint of its key");
  const pk = publicKey(jwk);
  checkJwk(jwk, pk.alg);
  if (pk.alg !== COSE_ALGS.get(alg)) fail("alg does not match the key type");
  return { jwk, pk, kid };
}

function checkSignature(pk, data, sig) {
  if (pk.pq) {  // ML-DSA with the empty context string of RFC 9964 Section 5, and a signature of the wrong size is a bad one
    try { return pk.pq.verify(new Uint8Array(sig), new Uint8Array(data), pk.key); } catch (err) { return false; }
  }
  return pk.alg === "ES256"
    ? sig.length === 64 && crypto.verify("sha256", data, { key: pk.key, dsaEncoding: "ieee-p1363" }, sig)
    : crypto.verify(null, data, pk.key, sig);
}

function coseStatement(data, jwks, allowEdDSA, ctype) {
  const { prot, pmap, unprotected, payload, sig } = coseParts(data);
  if ([...pmap.keys()].sort((x, y) => x - y).join() !== [COSE_ALG, COSE_CTYPE, COSE_KID, COSE_CWT].join()) fail("the protected header must carry exactly alg, content type, kid and CWT claims");
  if (pmap.get(COSE_CTYPE) !== ctype) fail(`the content type must be ${ctype}`);
  const cwt = pmap.get(COSE_CWT);
  if (!(cwt instanceof Map) || [...cwt.keys()].sort().join() !== [CWT_ISS, CWT_SUB].join() || ![...cwt.values()].every((x) => typeof x === "string")) fail("the CWT claims must carry exactly iss and sub as text");
  if (payload === null) fail("the payload must not be detached");
  const { jwk, pk, kid } = coseSigner(pmap, jwks, allowEdDSA);
  if (!checkSignature(pk, sigStructure(prot, payload), sig)) fail("bad signature");
  return { pmap, payload, sig, unprotected, jwk, kid };
}

function openCoseReceipt(receipt, jwks, allowEdDSA) {
  const { pmap, payload, sig, unprotected, jwk, kid } = coseStatement(coseBytes(receipt), jwks, allowEdDSA, RECEIPT_CTYPE);
  if (unprotected.size) fail("the unprotected header must be empty");
  let claims;
  try { claims = trp.parseJsonNested(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(payload)); }
  catch (err) { if (err instanceof VTRError) throw err; fail(`malformed payload (${err.message})`); }
  if (!payload.equals(Buffer.from(canonical(claims), "utf8"))) fail("header or payload is not in RFC 8785 canonical form");
  if (PQ_ALGS.has(COSE_ALGS.get(pmap.get(COSE_ALG)))) pqVersion("vtr+jwt", claims);
  const cwt = pmap.get(COSE_CWT);
  if (!claims || typeof claims !== "object" || Array.isArray(claims) || cwt.get(CWT_ISS) !== claims.iss || cwt.get(CWT_SUB) !== claims.sub) fail("the CWT claims do not equal the receipt's iss and sub");
  return { header: { alg: COSE_ALGS.get(pmap.get(COSE_ALG)), kid, typ: "vtr+jwt" }, payload: claims, sig, jwk };
}

const openReceipt = (receipt, jwks, allowEdDSA) => (isCose(receipt) ? openCoseReceipt(receipt, jwks, allowEdDSA) : open(receipt, jwks, "vtr+jwt", allowEdDSA));

// ---- Issuer log, RFC 9162 sections 2.1.3 and 2.1.4. vtr/spec.md, Issuer Log, is normative.

function consistent(first, second, path, firstHash, secondHash) {  // RFC 9162 section 2.1.4.2
  if (!path.length || !(0 < first && first < second)) return false;
  path = path.slice();
  const f = BigInt(first);
  if ((f & (f - 1n)) === 0n) path.unshift(firstHash);
  const half = (x) => Math.floor(x / 2);  // not >>, which wraps at 32 bits
  let fn = first - 1, sn = second - 1;
  while (fn % 2 === 1) { fn = half(fn); sn = half(sn); }
  let fr = path[0], sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = node(c, fr); sr = node(c, sr);
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn = half(fn); sn = half(sn); }
    } else sr = node(sr, c);
    fn = half(fn); sn = half(sn);
  }
  return fr.equals(firstHash) && sr.equals(secondHash) && sn === 0;
}

function checkHead(head) {
  const ok = head && typeof head === "object" && !Array.isArray(head) && Object.keys(head).sort().join() === HEAD_MEMBERS.join()
    && typeof head.root === "string" && isTime(head.iat) && VERSIONS.includes(head.vtr_version) && typeof head.iss === "string"
    && Number.isSafeInteger(head.tree_size) && head.tree_size >= 1;
  if (!ok) fail("the tree head is malformed");
  try { if (unb64u(head.root).length !== 32) fail("x"); } catch (e) { fail("the tree head is malformed"); }
}

function openTreeHead(headJws, jwks, allowEdDSA, label = "the tree head") {
  let opened;
  try { opened = open(headJws, jwks, TREE_HEAD_TYP, allowEdDSA); }
  catch (err) { if (err instanceof VTRError) fail(`${label} is invalid (${err.message})`); throw err; }
  try { checkHead(opened.payload); } catch (err) { if (err instanceof VTRError) fail(`${label} is malformed`); throw err; }
  checkKeyWindow(opened.jwk, opened.payload.iat, `${label} signing key`);
  return { head: opened.payload, sig: opened.sig, jwk: opened.jwk };
}

function hashes(items, what) {
  if (!Array.isArray(items)) fail(`${what} is malformed`);
  let out;
  try { out = items.map(unb64u); } catch (err) { if (err instanceof VTRError) fail(`${what} is malformed`); throw err; }
  if (out.some((h) => h.length !== 32)) fail(`${what} is malformed`);
  return out;
}

const logSubject = (iss) => `${iss}#vtr-log`;
const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof trp.UnsafeInteger);
const keyList = (o) => Object.keys(o).sort();

function checkInclusion(claims, log, jwks, opts) {
  const names = isPlainObject(log) ? keyList(log) : [];
  if (!isPlainObject(log) || !LOG_MEMBERS.every((k) => names.includes(k)) || names.some((k) => !LOG_MEMBERS.includes(k) && k !== "anchors")) {
    fail(LOG_MALFORMED);
  }
  const { head, sig } = openTreeHead(log.tree_head, jwks, opts.allowEdDSA);
  if (head.iss !== claims.iss) fail("the tree head was signed by another issuer");
  if (!isTime(log.tree_size)) fail("tree_size must be an integer");
  if (log.tree_size !== head.tree_size) fail("tree_size does not match the signed tree head");
  const path = hashes(log.path, "the inclusion proof");
  if (!isTime(log.leaf_index)) fail("leaf_index must be an integer");
  const root = rootFromPath(log.leaf_index, log.tree_size, leaf(unb64u(digest(claims))), path);
  if (!root || b64u(root) !== head.root) fail("the inclusion proof does not lead to the signed root");
  if (has(log, "anchors")) checkAnchors(log.tree_head, head, sig, log.anchors, jwks, opts);
}

function checkConsistency(st, jwks, allowEdDSA) {
  if (!isPlainObject(st) || keyList(st).join() !== "first,proof,second") fail("a consistency statement carries exactly first, second and proof");
  const one = openTreeHead(st.first, jwks, allowEdDSA, "the first tree head").head;
  const two = openTreeHead(st.second, jwks, allowEdDSA, "the second tree head").head;
  if (one.iss !== two.iss) fail("the tree heads are from different issuers");
  const path = hashes(st.proof, "the consistency proof");
  const [n1, n2] = [one.tree_size, two.tree_size];
  if (n1 > n2) fail("the first tree head is larger than the second");
  if (n1 === n2) {
    if (path.length) fail("the consistency proof is malformed");
    if (one.root !== two.root) fail("the tree heads have the same size and different roots");
    return;
  }
  if (!consistent(n1, n2, path, unb64u(one.root), unb64u(two.root))) fail("the consistency proof does not lead to both signed roots");
}

function auditLog(dump, jwks, allowEdDSA) {
  const names = isPlainObject(dump) ? keyList(dump) : [];
  if (!isPlainObject(dump) || !["entries", "tree_head"].every((k) => names.includes(k)) || names.some((k) => !["entries", "must_contain", "tree_head"].includes(k))) {
    fail("a log copy carries tree_head and entries and may carry must_contain");
  }
  const { head } = openTreeHead(dump.tree_head, jwks, allowEdDSA);
  const entries = hashes(dump.entries, "the log entries");
  if (entries.length !== head.tree_size) fail(`the log has ${entries.length} entries and the tree head names ${head.tree_size}`);
  if (!entries.length || b64u(merkleRoot(entries.map(leaf))) !== head.root) fail("the log entries do not lead to the signed root");
  const wanted = has(dump, "must_contain") ? dump.must_contain : [];
  if (!Array.isArray(wanted) || !wanted.every((d) => typeof d === "string")) fail("must_contain must be an array of strings");
  for (const d of wanted) {
    if (!dump.entries.includes(d)) fail(`the log does not contain the receipt ${d}`);
  }
}

function splitPoint(n) { let k = 1; while (k * 2 < n) k *= 2; return k; }
function merkleRoot(leaves) {  // RFC 9162 section 2.1.1
  if (leaves.length === 1) return leaves[0];
  const k = splitPoint(leaves.length);
  return node(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

// ---- Anchoring a tree head, as an RFC 3161 token over the head's signature or as a SCITT transparent statement.

function receiptChecked(receiptBytes, statement, transparencyKeys) {  // one COSE Receipt of RFC 9942 for RFC9162_SHA256
  const { prot, pmap, unprotected, payload, sig } = coseParts(receiptBytes);
  if ([...pmap.keys()].sort((x, y) => x - y).join() !== [COSE_ALG, COSE_KID, COSE_VDS].join()) fail("the receipt protected header must carry exactly alg, vds and kid");
  if (pmap.get(COSE_VDS) !== VDS_RFC9162_SHA256) fail("the receipt does not use the RFC9162_SHA256 verifiable data structure");
  if (payload !== null) fail("the receipt payload must be detached");
  const vdp = unprotected.size === 1 ? unprotected.get(COSE_VDP) : undefined;
  const proofs = vdp instanceof Map && vdp.size === 1 ? vdp.get(-1) : undefined;
  if (!Array.isArray(proofs) || !proofs.length || !proofs.every((p) => Buffer.isBuffer(p))) fail("the receipt carries no inclusion proof");
  const content = cborDecode(proofs[0]);
  if (!(Array.isArray(content) && content.length === 3 && Number.isInteger(content[0]) && Number.isInteger(content[1])
        && Array.isArray(content[2]) && content[2].length && content[2].every((h) => Buffer.isBuffer(h) && h.length === 32))) {
    fail("the receipt inclusion proof is malformed");
  }
  const [size, index, path] = content;
  const root = rootFromPath(index, size, leaf(statement), path);
  if (!root) fail("the receipt inclusion proof does not lead to a root");
  const { pk } = coseSigner(pmap, transparencyKeys, true);
  if (!checkSignature(pk, sigStructure(prot, root), sig)) fail("the receipt signature is invalid");
}

function checkScittAnchor(statementB64u, headJws, head, jwks, transparencyKeys, allowEdDSA) {
  const data = coseBytes(statementB64u);
  const { pmap, payload, unprotected } = coseStatement(data, jwks, allowEdDSA, TREE_HEAD_CTYPE);
  if (!payload.equals(unb64u(headJws.split(".")[1]))) fail("the SCITT statement does not carry this tree head");
  const cwt = pmap.get(COSE_CWT);
  if (cwt.get(CWT_ISS) !== head.iss || cwt.get(CWT_SUB) !== logSubject(head.iss)) fail("the SCITT statement CWT claims do not match the tree head");
  const receipts = unprotected.get(COSE_RECEIPTS);
  if ([...unprotected.keys()].some((k) => k !== COSE_RECEIPTS) || !Array.isArray(receipts) || !receipts.length) fail("the SCITT statement carries no receipt");
  if (!transparencyKeys) fail("the verifier has no trusted transparency service key to check the SCITT anchor against");
  const parts = coseParts(data);
  const registered = cborEncode(new Tag(COSE_TAG, [parts.prot, new Map(), parts.payload, parts.sig]));  // an empty unprotected header, as registered
  let first = null;
  for (const r of receipts) {
    try {
      if (!Buffer.isBuffer(r)) fail("the receipt is malformed");
      receiptChecked(r, registered, transparencyKeys);
      return;
    } catch (err) { if (!(err instanceof VTRError)) throw err; first = first || err; }
  }
  throw first;
}

function checkAnchors(headJws, head, headSig, anchors, jwks, opts) {
  if (!Array.isArray(anchors) || !anchors.length) fail("anchors must be a non-empty array");
  const skew = opts.clockSkew === undefined || opts.clockSkew === null ? DEFAULT_CLOCK_SKEW : opts.clockSkew;
  for (const a of anchors) {
    const method = isPlainObject(a) ? a.method : undefined;
    if (!ANCHOR_METHODS.includes(method)) fail("the anchor method must be rfc3161 or scitt");
    const member = method === "rfc3161" ? "token" : "statement";
    if (keyList(a).join() !== ["method", member].sort().join() || typeof a[member] !== "string") fail(`an anchor with method ${method} must carry exactly method and ${member}`);
    if (method === "rfc3161") {
      const stamped = verifyTimestamp(a.token, headSig, opts.tsaCerts);
      if (head.iat > stamped + skew) fail(`the tree head iat ${head.iat} is later than the anchor time ${stamped}`);
    } else checkScittAnchor(a.statement, headJws, head, jwks, opts.transparencyKeys || null, opts.allowEdDSA);
  }
}

// ---- One entry point.

function unwrapContainer(obj) {
  if (!isPlainObject(obj) || !has(obj, "log")) { const [receipt, token] = unwrapTimestamped(obj); return [receipt, token, null]; }
  if (Object.keys(obj).some((k) => !["receipt", "timestamp", "log"].includes(k)) || !has(obj, "receipt")) fail("a logged receipt carries only receipt, log and timestamp");
  if (obj.log === null) fail(LOG_MALFORMED);
  const token = has(obj, "timestamp") ? unwrapTimestamped({ receipt: obj.receipt, timestamp: obj.timestamp })[1] : null;
  return [obj.receipt, token, obj.log];
}

function claimsOf(receipt) {  // the claims of a receipt that already verified
  if (isPlainObject(receipt)) return receipt.claims;
  if (isCose(receipt)) return trp.parseJsonNested(coseParts(coseBytes(receipt)).payload.toString("utf8"));
  return trp.parseJsonNested(unb64u(receipt.split(".")[1]).toString("utf8"));
}

// ---- Nonce consumption store, the same rules and reasons as vtr/tools/vtr.py.
// A relying party that must accept each receipt once keeps a store of the receipts it accepted. The store records the issuer,
// the signing key, the nonce (or the digest of the claims when the receipt has none) and the time at which the receipt stops
// being fresh, and it refuses a second presentation of the same receipt until that time and the clock skew have passed.
// vtr/spec.md, Replay Store, is normative. The file store serves one host. A relying party with several hosts supplies a
// shared store with the same consume method.

const REPLAYED = "the receipt was already presented to this relying party";
const NONCE_STORE_NEEDS_AGE = "the nonce store needs a maximum receipt age";
const NONCE_STORE_MALFORMED = "the nonce store file is malformed";
const NONCE_STORE_LOCK = "the nonce store lock could not be taken";
const NONCE_STORE_LOCK_TIMEOUT = 10;  // seconds a process waits for the lock file of the file store

// The name a nonce store records for a receipt, `nonce:` and the nonce when the receipt carries one and `digest:` and the
// digest of its claims otherwise.
const receiptIdentifier = (claims) => (typeof claims.nonce === "string" && claims.nonce !== "" ? `nonce:${claims.nonce}` : `digest:${digest(claims)}`);

// A store in the memory of one process. consume returns true and records the receipt when it is new, and false when the
// store has an unexpired entry for the same issuer and identifier. An entry is unexpired until expiry plus the clock skew
// has passed.
class MemoryNonceStore {
  constructor(clockSkew = DEFAULT_CLOCK_SKEW) { this.clockSkew = clockSkew; this.seen = new Map(); }
  consume(issuer, kid, ident, expiry, now) {
    for (const [k, v] of this.seen) if (v.exp + this.clockSkew < now) this.seen.delete(k);
    const key = JSON.stringify([issuer, ident]);
    if (this.seen.has(key)) return false;
    this.seen.set(key, { kid, exp: expiry });
    return true;
  }
  // True when the store has an unexpired entry for the issuer and the identifier. It records nothing.
  peek(issuer, ident, now) {
    const v = this.seen.get(JSON.stringify([issuer, ident]));
    return v !== undefined && v.exp + this.clockSkew >= now;
  }
}

// A store in one file of JSON lines, {"exp", "id", "iss", "kid"} on each line, shared by the processes of one host. A process
// takes the lock by creating PATH.lock exclusively, reads the file, prunes entries past their expiry plus the clock skew,
// appends the new entry, writes a temporary file beside the store and renames it over the store, then removes the lock. A
// process that finds the lock waits up to lockTimeout seconds and then throws. A process that dies while it owns the lock
// leaves the file behind, and an operator removes it. The Python verifier reads and writes the same file format and takes the
// same lock.
class FileNonceStore {
  constructor(file, clockSkew = DEFAULT_CLOCK_SKEW, lockTimeout = NONCE_STORE_LOCK_TIMEOUT) { this.file = file; this.clockSkew = clockSkew; this.lockTimeout = lockTimeout; }
  lock() {
    const lock = `${this.file}.lock`;
    fs.mkdirSync(path.dirname(path.resolve(this.file)), { recursive: true });
    const deadline = Date.now() + this.lockTimeout * 1000;
    for (;;) {
      try { const fd = fs.openSync(lock, "wx", 0o600); fs.writeSync(fd, String(process.pid)); fs.closeSync(fd); return lock; }
      catch (err) {
        if (err.code !== "EEXIST") throw err;
        if (Date.now() > deadline) fail(NONCE_STORE_LOCK);
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
  }
  read() {
    let text;
    try { text = fs.readFileSync(this.file, "utf8"); } catch (err) { if (err.code === "ENOENT") return []; throw err; }
    return text.split("\n").filter((line) => line !== "").map((line) => {
      let e;
      try { e = JSON.parse(line); } catch (err) { return fail(NONCE_STORE_MALFORMED); }
      if (!isPlainObject(e) || Object.keys(e).sort().join() !== "exp,id,iss,kid" || !isTime(e.exp) || !["id", "iss", "kid"].every((k) => typeof e[k] === "string")) fail(NONCE_STORE_MALFORMED);
      return e;
    });
  }
  write(entries) {
    const tmp = `${this.file}.${process.pid}.tmp`;
    const fd = fs.openSync(tmp, "w", 0o600);
    try {
      fs.writeSync(fd, entries.map((e) => `${JSON.stringify({ exp: e.exp, id: e.id, iss: e.iss, kid: e.kid })}\n`).join(""));
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, this.file);
  }
  consume(issuer, kid, ident, expiry, now) {
    const lock = this.lock();
    try {
      const kept = this.read().filter((e) => e.exp + this.clockSkew >= now);
      const fresh = !kept.some((e) => e.iss === issuer && e.id === ident);
      if (fresh) kept.push({ exp: expiry, id: ident, iss: issuer, kid });
      this.write(kept);
      return fresh;
    } finally { fs.unlinkSync(lock); }
  }
  // True when the store has an unexpired entry for the issuer and the identifier. It records nothing.
  peek(issuer, ident, now) {
    const lock = this.lock();
    try { return this.read().some((e) => e.iss === issuer && e.id === ident && e.exp + this.clockSkew >= now); }
    finally { fs.unlinkSync(lock); }
  }
}

// True when the store accepts the receipt once. The entry expires when the receipt stops being fresh.
const consumeReceipt = (store, claims, kid, maxAge, now) => store.consume(claims.iss, kid, receiptIdentifier(claims), claims.iat + maxAge, now);

// The check of whatever the receipt is, with the reason it fails. The receipt is a compact JWS, a COSE_Sign1 message
// (a Buffer or base64url text), a batched receipt {claims, proof}, a timestamped receipt {receipt, timestamp}, a logged
// receipt {receipt, log, timestamp?}, a consistency statement {first, second, proof} or a log copy {tree_head, entries}.
// opts.requireInclusion refuses a receipt with no log member and opts.transparencyKeys is the key set of the SCITT
// transparency services the relying party trusts.
// opts.nonceStore is a store with a consume method that records each receipt that passes every check and refuses a second
// presentation with the reason REPLAYED. It needs opts.maxAge, because the entry of a receipt expires when the receipt stops
// being fresh. Without it the check is as before.
function verifyAny(receipt, jwks, opts = {}) {
  const [ok, reason] = verifyAnyReplay(receipt, jwks, opts);
  return halt.gate(ok, reason, receipt, jwks, opts.profile, opts.halt, opts.now, opts.allowEdDSA, opts.tsaCerts);  // opts.halt is the halt options of halt.js prepare
}

function verifyAnyReplay(receipt, jwks, opts = {}) {
  const store = opts.nonceStore;
  if (store === undefined || store === null) return verifyAnyChecks(receipt, jwks, opts);
  if (opts.maxAge === undefined || opts.maxAge === null) return [false, NONCE_STORE_NEEDS_AGE];
  const [ok, reason] = verifyAnyChecks(receipt, jwks, opts);
  if (!ok || (isPlainObject(receipt) && (has(receipt, "entries") || (has(receipt, "proof") && has(receipt, "first"))))) return [ok, reason];
  try {
    const inner = isPlainObject(receipt) && has(receipt, "receipt") ? unwrapContainer(receipt)[0] : receipt;
    const [claims, signers] = verified(inner, jwks, opts.allowEdDSA);
    const now = opts.now === undefined || opts.now === null ? Math.floor(Date.now() / 1000) : opts.now;
    if (!consumeReceipt(store, claims, signers.map((x) => x[0]).join("+"), opts.maxAge, now)) return [false, REPLAYED];
  } catch (err) {
    if (err instanceof VTRError) return [false, err.message];
    if (err && (err.code === "EACCES" || err.code === "EPERM" || err.code === "EROFS" || err.code === "ENOENT" || err.code === "EISDIR")) return [false, `the nonce store could not be read or written (${err.code})`];
    throw err;
  }
  return [true, "valid"];
}

function verifyAnyChecks(receipt, jwks, opts = {}) {
  let log = null;
  try {
    if (isPlainObject(receipt) && has(receipt, "proof") && has(receipt, "first")) { checkConsistency(receipt, jwks, opts.allowEdDSA); return [true, "valid"]; }
    if (isPlainObject(receipt) && has(receipt, "entries")) { auditLog(receipt, jwks, opts.allowEdDSA); return [true, "valid"]; }
    if (isPlainObject(receipt) && has(receipt, "receipt")) {
      let token;
      [receipt, token, log] = unwrapContainer(receipt);
      opts = { ...opts, timestamp: token };
      if (isHybrid(receipt)) return [false, HYBRID_REFUSED];
    }
  } catch (err) { if (err instanceof VTRError) return [false, err.message]; throw err; }
  if (isHybrid(receipt)) {
    const [hok, hreason] = verifyHybrid(receipt, jwks, opts);
    if (hok && opts.requireInclusion) return [false, "the receipt carries no log inclusion proof and the relying party requires one"];
    return [hok, hreason];
  }
  const [ok, reason] = typeof receipt === "string" || receipt instanceof Uint8Array ? verify(receipt, jwks, opts) : verifyBatched(receipt, jwks, opts);
  if (!ok) return [ok, reason];
  try {
    if (log === null) { if (opts.requireInclusion) fail("the receipt carries no log inclusion proof and the relying party requires one"); }
    else checkInclusion(claimsOf(receipt), log, jwks, opts);
    return [true, "valid"];
  } catch (err) {
    if (err instanceof VTRError) return [false, err.message];
    if (err instanceof TypeError) return [false, `malformed logged receipt (${err.message})`];
    throw err;
  }
}

// ---------------------------------------------------------------- receipt sets (TRP Section 16.2)
// ---- Delegated trust and delegation chains, the same rules and reasons as vtr/tools/vtr.py.
// An admission statement lets a trust anchor named in required_standing.trust_anchors admit further issuers, and a
// delegation grant lets an intermediary hand a narrower scope of the profile to a delegate whose receipt names the
// grant in its `grant_digest` claim. TRP Section 16.3 and vtr/spec.md, Delegated Trust, are normative.

const ADMISSION_TYP = "vtr-admission+jwt";
const GRANT_TYP = "vtr-delegation+jwt";
const MAX_CHAIN_DEPTH = 8;
const DIGEST_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const ADMISSION_REQUIRED = ["vtr_version", "iss", "iat", "admits"];
const ADMISSION_OPTIONAL = ["parent", "limits"];
const CONSTRAINT_MEMBERS = ["subjects", "modes", "not_before", "not_after", "max_depth"];
const GRANT_REQUIRED = ["vtr_version", "iss", "iat", "exp", "sub", "delegate", "trp_ref", "clauses", "depth_limit"];
const GRANT_OPTIONAL = ["delegate_key", "parent"];
const ADMISSION_MALFORMED = "the admission statement is malformed";
const GRANT_MALFORMED = "the delegation grant is malformed";

class NoAdmission extends VTRError {}  // no admission statement the verifier has admits the issuer

const isDigest = (v) => typeof v === "string" && DIGEST_PATTERN.test(v);
const nonEmptyStrings = (v) => Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string" && x) && new Set(v).size === v.length;
const isInt = (v) => Number.isSafeInteger(v);
const members = (obj, required, optional) => isPlainObject(obj) && required.every((k) => has(obj, k)) && Object.keys(obj).every((k) => required.includes(k) || optional.includes(k));

function peekStatement(jws) {  // the payload of a compact JWS read before any check, or null
  try {
    if (typeof jws !== "string" || jws.split(".").length !== 3) return null;
    const payload = trp.parseJsonNested(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(unb64u(jws.split(".")[1])));
    return isPlainObject(payload) && typeof payload.iss === "string" ? payload : null;
  } catch (err) { return null; }
}

function statementIndex(items, what) {  // Map of digest to [compact JWS, payload], with unreadable texts left out
  if (items === undefined || items === null) return new Map();
  if (items instanceof Map) return items;
  if (!Array.isArray(items) || !items.every((x) => typeof x === "string")) fail(`${what} must be an array of compact JWS`);
  const out = new Map();
  for (const jws of items) {
    const payload = peekStatement(jws);
    if (payload === null) continue;
    try { out.set(digest(payload), [jws, payload]); } catch (err) { if (!(err instanceof VTRError)) throw err; }
  }
  return out;
}

// Applies the key validity window and the key status list of Relying Party Checks to the key that signed an admission statement
// or a delegation grant, evaluated at `at`, the iat of the receipt. `checks` is null or { keyStatus: {iss: compact JWS}, now }.
function checkSigner(jwks, kid, iss, at, checks, label, allowEdDSA) {
  const jwk = findKey(jwks, kid);
  if (jwk === undefined) return;
  try { checkKeyWindow(jwk, at, `the signing key of ${label}`); }
  catch (err) { if (err instanceof VTRError) fail(err.message.replace(" at iat ", " at the receipt iat ").replace(", iat ", ", receipt iat ")); throw err; }
  const status = checks && checks.keyStatus;
  if (!status || !has(status, iss)) return;
  const now = checks.now === undefined || checks.now === null ? Math.floor(Date.now() / 1000) : checks.now;
  try { checkKeyStatus(status[iss], jwks, iss, kid, at, now, allowEdDSA); }
  catch (err) {
    const m = err instanceof VTRError ? /^the signing key was revoked at (\d+) and iat \d+ is not before that time$/.exec(err.message) : null;
    if (m) fail(`the signing key of ${label} was revoked at ${m[1]} and the receipt iat ${at} is not before that time`);
    throw err;
  }
}

function openStatement(jws, typ, issuerKeys, allowEdDSA, label, who, at, checks) {  // [signing kid, payload]
  const payload = peekStatement(jws);
  const jwks = payload !== null && issuerKeys && own(issuerKeys, payload.iss) ? issuerKeys[payload.iss] : undefined;
  if (!isPlainObject(jwks)) fail(`no key set is known for the ${who}`);
  let opened;
  try {
    const { header, payload: claims } = open(jws, jwks, typ, allowEdDSA);
    opened = [header.kid, claims, jwks];
  } catch (err) {
    if (err instanceof VTRError) fail(`${label} is invalid (${err.message})`);
    throw err;
  }
  if (at !== undefined) checkSigner(opened[2], opened[0], opened[1].iss, at, checks, label, allowEdDSA);
  return [opened[0], opened[1]];
}

const admitsEntryOk = (e) => isPlainObject(e) && Object.keys(e).every((k) => k === "issuer" || k === "keys") && typeof e.issuer === "string" && e.issuer !== ""
  && (!has(e, "keys") || (nonEmptyStrings(e.keys) && e.keys.every((k) => DIGEST_PATTERN.test(k)))) && (has(e, "keys") || e.issuer.startsWith("https://"));
const patternOk = (p) => typeof p === "string" && p !== "" && (p.match(/\*/g) || []).length <= (p.endsWith("*") ? 1 : 0);

function constraintsOk(k) {
  if (!isPlainObject(k) || Object.keys(k).some((x) => !CONSTRAINT_MEMBERS.includes(x))) return false;
  if (has(k, "subjects") && !(nonEmptyStrings(k.subjects) && k.subjects.every(patternOk))) return false;
  if (has(k, "modes") && !(nonEmptyStrings(k.modes) && k.modes.every((m) => MODES.has(m)))) return false;
  for (const name of ["not_before", "not_after"]) if (has(k, name) && !isInt(k[name])) return false;
  if (has(k, "not_before") && has(k, "not_after") && k.not_before > k.not_after) return false;
  const d = has(k, "max_depth") ? k.max_depth : 0;
  return isInt(d) && d >= 0 && d <= MAX_CHAIN_DEPTH;
}

function checkAdmission(c) {
  const ok = members(c, ADMISSION_REQUIRED, ADMISSION_OPTIONAL) && c.vtr_version === DELEGATION_VERSION && typeof c.iss === "string" && c.iss !== "" && isInt(c.iat)
    && Array.isArray(c.admits) && c.admits.length > 0 && c.admits.every(admitsEntryOk)
    && (!has(c, "parent") || isDigest(c.parent)) && (!has(c, "limits") || constraintsOk(c.limits));
  if (!ok) fail(ADMISSION_MALFORMED);
}

function checkGrant(g) {
  const ok = members(g, GRANT_REQUIRED, GRANT_OPTIONAL) && g.vtr_version === DELEGATION_VERSION && ["iss", "sub", "delegate"].every((k) => typeof g[k] === "string" && g[k] !== "")
    && isInt(g.iat) && isInt(g.exp) && g.iat < g.exp
    && isPlainObject(g.trp_ref) && Object.keys(g.trp_ref).sort().join() === "digest,id,version" && Object.values(g.trp_ref).every((v) => typeof v === "string" && v !== "")
    && nonEmptyStrings(g.clauses) && g.clauses.every((x, i) => i === 0 || g.clauses[i - 1] < x)
    && isInt(g.depth_limit) && g.depth_limit >= 0 && g.depth_limit <= MAX_CHAIN_DEPTH
    && (!has(g, "delegate_key") || isDigest(g.delegate_key)) && (!has(g, "parent") || isDigest(g.parent));
  if (!ok) fail(GRANT_MALFORMED);
}

const patternCovers = (wide, narrow) => narrow === wide || (wide.endsWith("*") && narrow.startsWith(wide.slice(0, -1)));
const patternMatches = (sub, pattern) => (pattern.endsWith("*") ? sub.startsWith(pattern.slice(0, -1)) : sub === pattern);

function admissionWidens(child, parent) {
  const c = child.limits || {}, p = parent.limits || {};
  if (has(p, "subjects") && (!has(c, "subjects") || !c.subjects.every((y) => p.subjects.some((x) => patternCovers(x, y))))) return true;
  if (has(p, "modes") && (!has(c, "modes") || !c.modes.every((m) => p.modes.includes(m)))) return true;
  if (has(p, "not_before") && (!has(c, "not_before") || c.not_before < p.not_before)) return true;
  if (has(p, "not_after") && (!has(c, "not_after") || c.not_after > p.not_after)) return true;
  return (has(c, "max_depth") ? c.max_depth : 0) > (has(p, "max_depth") ? p.max_depth : 0) - 1;
}

function admissionWalk(top, index, claims, kid, anchors, issuerKeys, allowEdDSA, checks) {
  const chain = [], seen = new Set();
  let cur = top;
  for (;;) {
    if (seen.has(cur)) fail("the admission chain repeats a statement");
    seen.add(cur);
    chain.push(cur);
    const parent = index.get(cur)[1].parent;
    if (parent === undefined) break;
    if (typeof parent !== "string" || !index.has(parent)) fail("the admission statement names a parent that was not supplied");
    cur = parent;
  }
  chain.reverse();
  const steps = [];
  chain.forEach((dig, i) => {
    const [skid, c] = openStatement(index.get(dig)[0], ADMISSION_TYP, issuerKeys, allowEdDSA, "the admission statement", "issuer of an admission statement", claims.iat, checks);
    checkAdmission(c);
    if (i === 0) {
      if (!anchors.some((a) => isPlainObject(a) && a.issuer === c.iss && a.key === skid)) fail("the admission statement is not signed by a pinned trust anchor key");
    } else {
      const above = steps[steps.length - 1][0];
      const entries = above.admits.filter((e) => e.issuer === c.iss);
      if (entries.length === 0) fail("the issuer of an admission statement is not admitted by the statement above it");
      if (!entries.some((e) => !has(e, "keys") || e.keys.includes(skid))) fail("the signing key of an admission statement is not admitted by the statement above it");
      if ((has(above.limits || {}, "max_depth") ? above.limits.max_depth : 0) < 1) fail("the admission chain is deeper than the maximum depth of the statement above it");
      if (admissionWidens(c, above)) fail("an admission statement widens a constraint of the statement above it");
    }
    steps.push([c, skid]);
  });
  const last = steps[steps.length - 1][0];
  if (!last.admits.some((e) => e.issuer === claims.iss && (!has(e, "keys") || e.keys.includes(kid)))) fail("the signing key is not admitted for this issuer");
  for (const [c] of steps) {
    const k = c.limits || {};
    if (has(k, "subjects") && !k.subjects.some((p) => patternMatches(claims.sub, p))) fail("the receipt subject is outside the admission constraints");
    if (has(k, "modes") && !k.modes.includes(claims.mode)) fail("the receipt mode is outside the admission constraints");
    if (has(k, "not_before") && claims.iat < k.not_before) fail(`the receipt iat ${claims.iat} is before the admission window opens at ${k.not_before}`);
    if (has(k, "not_after") && claims.iat > k.not_after) fail(`the receipt iat ${claims.iat} is after the admission window closes at ${k.not_after}`);
  }
}

function checkAdmitted(claims, kid, anchors, admissions, issuerKeys, allowEdDSA, checks) {
  const index = statementIndex(admissions, "admissions");
  const candidates = [...index].filter(([, [, c]]) => Array.isArray(c.admits) && c.admits.some((e) => isPlainObject(e) && e.issuer === claims.iss)).map(([d]) => d).sort();
  if (candidates.length === 0) throw new NoAdmission("no admission statement admits this issuer");
  let first = null;
  for (const top of candidates) {
    try { admissionWalk(top, index, claims, kid, anchors, issuerKeys, allowEdDSA, checks); return; }
    catch (err) { if (!(err instanceof VTRError)) throw err; if (first === null) first = err; }
  }
  throw first;
}

// Refuses a receipt from an issuer or key the profile does not accept. The flat list passes first, and a chain of
// admission statements from a trust anchor can admit the issuer when it does not.
function checkSource(c, profile, kid, admissions, issuerKeys, allowEdDSA, checks) {
  profile = resolved(profile);
  const req = profile && typeof profile === "object" ? profile.required_standing : undefined;
  const sources = req && typeof req === "object" ? req.accepted_sources : undefined;
  const anchors = req && typeof req === "object" ? req.trust_anchors : undefined;
  const listed = (v) => Array.isArray(v) && v.length > 0;
  if (!listed(sources) && !listed(anchors)) return;
  let flat = "the issuer is not an accepted source for this profile";
  if (listed(sources)) {
    const matches = sources.filter((src) => src.issuer === c.iss);
    if (matches.length > 0 && !(matches.every((src) => has(src, "keys")) && !matches.some((src) => src.keys.includes(kid)))) return;
    if (matches.length > 0) flat = "the signing key is not an accepted key for this issuer";
  }
  if (!listed(anchors)) fail(flat);
  try { checkAdmitted(c, kid, anchors, admissions, issuerKeys, allowEdDSA, checks); }
  catch (err) { if (err instanceof NoAdmission) fail(flat); throw err; }
}

function profileClauses(profile) {  // the clauses a receipt for the profile reports a result for
  profile = resolved(profile);
  const out = new Set();
  for (const [key, prefix, member] of [["scored_signals", "signal:", "signal"], ["hard_rules", "rule:", "rule"]]) {
    for (const item of Array.isArray(profile[key]) ? profile[key] : []) if (isPlainObject(item) && typeof item[member] === "string") out.add(prefix + item[member]);
  }
  return out;
}

function checkDelegation(claims, kid, profile, grants, issuerKeys, requiredParties, admissions, allowEdDSA, checks) {
  profile = resolved(profile);
  const ref = trpRef(profile);
  const index = statementIndex(grants, "grants");
  let cur = claims.grant_digest;
  const chain = [], seen = new Set();
  if (!index.has(cur)) fail("the receipt names a delegation grant that was not supplied");
  for (;;) {
    if (seen.has(cur)) fail("the delegation chain repeats a grant");
    seen.add(cur);
    chain.push(cur);
    const parent = index.get(cur)[1].parent;
    if (parent === undefined) break;
    if (typeof parent !== "string" || !index.has(parent)) fail("the delegation grant names a parent that was not supplied");
    cur = parent;
  }
  chain.reverse();
  const clauses = profileClauses(profile);
  const steps = [];
  chain.forEach((dig, i) => {
    const [gkid, g] = openStatement(index.get(dig)[0], GRANT_TYP, issuerKeys, allowEdDSA, "the delegation grant", "grantor of a delegation grant", claims.iat, checks);
    checkGrant(g);
    if (canonical(g.trp_ref) !== canonical(ref)) fail("a delegation grant names another profile");
    if (g.sub !== claims.sub) fail("a delegation grant is for another subject");
    if (i === 0) {
      const req = isPlainObject(profile.required_standing) ? profile.required_standing : {};
      const listed = (v) => Array.isArray(v) && v.length > 0;
      if (listed(req.accepted_sources) || listed(req.trust_anchors)) {
        try { checkSource({ iss: g.iss, sub: claims.sub, mode: claims.mode, iat: claims.iat }, profile, gkid, admissions, issuerKeys, allowEdDSA, checks); }
        catch (err) { if (err instanceof VTRError) fail("the first grantor of the delegation is not an issuer this profile accepts"); throw err; }
      } else if (!requiredParties.some((p) => p.issuers.includes(g.iss))) fail("the first grantor of the delegation is not an issuer this profile accepts");
      if (!g.clauses.every((x) => clauses.has(x))) fail("the first delegation grant names a clause the profile does not have");
    } else {
      const above = steps[steps.length - 1][0];
      if (g.iss !== above.delegate) fail("a grantor is not the delegate of the grant above it");
      if (has(above, "delegate_key") && above.delegate_key !== gkid) fail("a grantor key is not the key the grant above it names");
      if (above.depth_limit < 1) fail("the delegation chain is deeper than the depth limit of the grant above it");
      if (g.depth_limit > above.depth_limit - 1) fail("a delegation grant widens the depth limit of the grant above it");
      if (!g.clauses.every((x) => above.clauses.includes(x))) fail("a delegation grant widens the scope of the grant above it");
      if (g.iat < above.iat || g.exp > above.exp) fail("the validity of a delegation grant extends beyond the grant above it");
    }
    steps.push([g, gkid]);
  });
  for (const [g] of steps) {
    if (claims.iat < g.iat) fail(`a delegation grant was not yet valid at iat (grant iat ${g.iat}, iat ${claims.iat})`);
    if (claims.iat > g.exp) fail(`a delegation grant had expired at iat (exp ${g.exp}, iat ${claims.iat})`);
  }
  const last = steps[steps.length - 1][0];
  if (last.delegate !== claims.iss) fail("the delegation grant names another delegate");
  if (has(last, "delegate_key") && last.delegate_key !== kid) fail("the delegation grant names another key for the delegate");
  if (has(claims, "results")) {  // a chain checked before its receipt exists, as checkGrants does, has no results to cover the scope
    const outcomes = new Map(claims.results.map((r) => [r.clause, r.outcome]));
    for (const clause of last.clauses) {
      if (!outcomes.has(clause) || outcomes.get(clause) === "inconclusive") fail(`the receipt does not cover the delegated scope, ${clause} has no outcome`);
    }
  }
  return { chain, root: steps[0][0].iss, scope: [...last.clauses] };
}

// Checks a chain of delegation grants before the delegate's receipt exists, with the code of checkDelegation and without the
// coverage of the scope. See check_grants in vtr.py.
function checkGrants(grants, profile, delegate, delegateKid, sub, iat, issuerKeys, opts = {}) {
  profile = resolved(profile);
  if (!isPlainObject(profile)) fail("the profile must be a JSON object");
  const index = statementIndex(grants, "grants");
  const tops = [...index.entries()].filter(([d, [, g]]) => g.delegate === delegate && ![...index.values()].some(([, h]) => h.parent === d)).map(([d]) => d).sort();
  if (tops.length === 0) fail("no delegation grant names this delegate as the end of a chain");
  const claims = { iss: delegate, sub, iat, mode: opts.mode || "enforced", grant_digest: tops[0] };
  return checkDelegation(claims, delegateKid, profile, grants, { ...(issuerKeys || {}) }, setParties(profile, opts.requiredParties), opts.admissions, opts.allowEdDSA, opts.checks);
}

// The check of Verification step 6 for one receipt. A receipt with a `delegation` claim is checked as a delegation chain
// and any other receipt against the profile's accepted sources and trust anchors. A verifier without the profile checks neither.
function checkAccepted(claims, profile, kid, jwks, opts) {
  profile = resolved(profile);
  if (!isPlainObject(profile)) return null;
  const keys = { ...(opts.issuerKeys || {}) };
  if (jwks && !own(keys, claims.iss)) keys[claims.iss] = jwks;
  if (claims.grant_digest !== undefined && claims.grant_digest !== null) {
    return checkDelegation(claims, kid, profile, opts.grants, keys, setParties(profile, opts.requiredParties), opts.admissions, opts.allowEdDSA, opts.checks);
  }
  checkSource(claims, profile, kid, opts.admissions, keys, opts.allowEdDSA, opts.checks);
  return null;
}

// ---- Mode attestation, the same rules and reasons as vtr/tools/vtr.py.
// A receipt states a mode, and an issuer declares `enforced` itself. A mode attestation is a statement that a second party,
// the attester, signs about the receipt issuer. A receipt names one in its optional `mode_attestation` claim, which only a
// version 0.7 receipt may carry, and a relying party that requires attested mode counts an `enforced` receipt only when a valid
// attestation from an accepted attester covers it. vtr/spec.md, Mode Attestation, is normative. The evidence digest of an
// attestation binds the attester's claim to outside evidence, and checking that evidence is the attester's job.

const MODE_ATTESTATION_TYP = "vtr-mode-attestation+jwt";
const ATTESTATION_METHODS = ["audit", "test-harness", "hardware-attestation"];
const EVIDENCE_TYPES = ["eat", "report"];  // an Entity Attestation Token or an audit or test report, each named by digest only
const MODE_ATTESTATION_REQUIRED = ["vtr_version", "iss", "receipt_issuer", "profiles", "enforcement_point", "mode", "method", "nbf", "exp"];
const MODE_ATTESTATION_OPTIONAL = ["evidence"];
const MODE_ATTESTATION_CLAIM = "mode_attestation must be an object with jws, or with digest and an https location";
const MODE_ATTESTATION_MALFORMED = "the mode attestation is malformed";
const unattested = (detail) => `the enforced mode is unattested (${detail})`;

function modeAttestationRefOk(ref) {  // the `mode_attestation` claim of a receipt, either {jws} with a compact JWS or {digest, location}
  if (!isPlainObject(ref)) return false;
  const names = Object.keys(ref).sort().join();
  if (names === "jws") return typeof ref.jws === "string" && ref.jws.split(".").length === 3;
  return names === "digest,location" && isDigest(ref.digest) && typeof ref.location === "string" && ref.location.startsWith("https://") && ref.location.length > "https://".length;
}

function checkModeAttestation(c) {
  const sortedUnique = (a) => a.every((x, i) => i === 0 || a[i - 1] < x);
  let ok = members(c, MODE_ATTESTATION_REQUIRED, MODE_ATTESTATION_OPTIONAL) && c.vtr_version === DELEGATION_VERSION
    && ["iss", "receipt_issuer", "enforcement_point"].every((k) => typeof c[k] === "string" && c[k] !== "")
    && c.mode === "enforced" && ATTESTATION_METHODS.includes(c.method) && isTime(c.nbf) && isTime(c.exp) && c.nbf < c.exp
    && Array.isArray(c.profiles) && c.profiles.length > 0 && c.profiles.every(isDigest) && sortedUnique(c.profiles);
  if (ok && has(c, "evidence")) {
    const ev = c.evidence;
    ok = Array.isArray(ev) && ev.length > 0 && ev.every((e) => isPlainObject(e) && Object.keys(e).sort().join() === "digest,type" && EVIDENCE_TYPES.includes(e.type) && isDigest(e.digest))
      && new Set(ev.map((e) => canonical(e))).size === ev.length;
  }
  if (!ok) fail(MODE_ATTESTATION_MALFORMED);
}

// Checks the mode attestation that the receipt `claims` names and returns its claims. Throws a VTRError with the detail that
// follows `the enforced mode is unattested` at the first check that fails. `attesters` maps each accepted attester to its key
// set, { keys: [...], key_status?: compact JWS }, and `attestations` is an array of compact JWS that a receipt names by digest.
function checkModeAttestationFor(claims, attesters, attestations, allowEdDSA, now) {
  const ref = claims.mode_attestation;
  if (ref === undefined || ref === null) fail("the receipt carries no mode attestation");
  let jws;
  if (has(ref, "jws")) jws = ref.jws;
  else {
    const index = statementIndex(attestations, "mode attestations");
    if (!index.has(ref.digest)) fail("the receipt names a mode attestation that was not supplied");
    jws = index.get(ref.digest)[0];
  }
  const peek = peekStatement(jws);
  if (peek === null) fail(MODE_ATTESTATION_MALFORMED);
  if (peek.iss === claims.iss) fail("the attester is the receipt issuer");
  const jwks = isPlainObject(attesters) && own(attesters, peek.iss) ? attesters[peek.iss] : undefined;
  if (!isPlainObject(jwks)) fail("the attester is not an accepted attester");
  let opened;
  try { opened = open(jws, jwks, MODE_ATTESTATION_TYP, allowEdDSA); }
  catch (err) {
    if (err instanceof VTRError && err.message !== PQ_UNAVAILABLE) fail(`the mode attestation is invalid (${err.message})`);
    throw err;
  }
  const c = opened.payload;
  checkModeAttestation(c);
  const listed = has(jwks, "key_status") ? jwks.key_status : null;
  checkSigner(jwks, opened.header.kid, c.iss, claims.iat, { keyStatus: listed === null ? null : { [c.iss]: listed }, now }, "the mode attestation", allowEdDSA);
  if (c.receipt_issuer !== claims.iss) fail("the mode attestation covers another receipt issuer");
  if (!c.profiles.includes(claims.trp_ref.digest)) fail("the mode attestation does not cover the profile of the receipt");
  if (claims.iat < c.nbf) fail(`the mode attestation was not yet valid at the receipt iat (nbf ${c.nbf}, receipt iat ${claims.iat})`);
  if (claims.iat >= c.exp) fail(`the mode attestation had expired at the receipt iat (exp ${c.exp}, receipt iat ${claims.iat})`);
  return c;
}

// null when the receipt needs no attestation (its mode is not `enforced`) or a valid mode attestation covers it, else the
// reason `the enforced mode is unattested (detail)`. The reason of a missing ML-DSA library is returned as it is.
function attestedModeProblem(claims, attesters, attestations, allowEdDSA, now) {
  if (claims.mode !== "enforced") return null;
  try { checkModeAttestationFor(claims, attesters, attestations, allowEdDSA, now); }
  catch (err) {
    if (!(err instanceof VTRError)) throw err;
    return err.message === PQ_UNAVAILABLE ? err.message : unattested(err.message);
  }
  return null;
}

// verifySet follows verify_set in vtr.py check for check and reason for reason, so the two verifiers return the same
// object for the same set.

const PARTY_CLASSES = ["urn:trp:class:receipt-issuer", "urn:trp:class:intermediary"];
const DEFAULT_PARTY_CLASS = PARTY_CLASSES[0];
const FUTURE_SKEW = 300;  // seconds a receipt's iat may lie after the verification time before it counts as issued in the future
const WORST = { meets: 0, incomplete: 1, does_not_meet: 2 };
const PARTY_STATUS = { meets: "satisfied", incomplete: "incomplete", does_not_meet: "does_not_meet" };
const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
const isCount = (v) => Number.isSafeInteger(v) && v >= 0;

function peekClaims(receipt) {  // the claims a receipt carries, read before any check, or null
  let claims;
  try {
    if (isHybrid(receipt)) claims = trp.parseJsonNested(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(unb64u(receipt.payload)));
    else if (isPlainObject(receipt)) claims = receipt.claims;
    else if (isCose(receipt)) claims = claimsOf(receipt);
    else if (typeof receipt === "string" && receipt.split(".").length === 3) {
      claims = trp.parseJsonNested(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(unb64u(receipt.split(".")[1])));
    } else return null;
  } catch (err) { return null; }
  return isPlainObject(claims) && typeof claims.iss === "string" ? claims : null;
}

// [claims, signers] after Verification checks 1 to 5, where each signer is [signing kid, signing key, signed_at, signature].
// signed_at is the iat of the signed object, a batch statement's for a batched receipt, and signature is its raw octets.
// A hybrid receipt has two signers, each verified as a compact JWS, and every other receipt has one.
function verified(receipt, jwks, allowEdDSA) {
  if (isHybrid(receipt)) {
    const signers = [], headers = [];
    let claims;
    for (const jws of hybridSignatures(receipt)) {
      const opened = openReceipt(jws, jwks, allowEdDSA);
      checkClaims(opened.payload);
      claims = opened.payload;
      headers.push(opened.header);
      signers.push([opened.header.kid, opened.jwk, claims.iat, opened.sig]);
    }
    hybridPairing(headers);
    return [claims, signers];
  }
  if (typeof receipt === "string" || receipt instanceof Uint8Array) {
    const { header, payload: claims, sig, jwk } = openReceipt(receipt, jwks, allowEdDSA);
    checkClaims(claims);
    return [claims, [[header.kid, jwk, claims.iat, sig]]];
  }
  try {
    if (!isPlainObject(receipt) || Object.keys(receipt).sort().join() !== "claims,proof") fail("a batched receipt carries exactly claims and proof");
    const { claims, proof } = receipt;
    checkClaims(claims);
    const { header: batchHeader, payload: batch, sig: batchSig, jwk: batchJwk } = openBatched(claims, proof, jwks, allowEdDSA);
    return [claims, [[batchHeader.kid, batchJwk, batch.iat, batchSig]]];
  } catch (err) {
    if (err instanceof VTRError) throw err;
    if (err instanceof TypeError) fail("malformed batched receipt");
    throw err;
  }
}

function setParties(profile, extra) {  // the profile's required parties first, then the relying party's
  const req = isPlainObject(profile.required_standing) ? profile.required_standing : {};
  const parties = [];
  const labels = new Set();
  for (const [origin, items] of [["profile", req.required_parties || []], ["relying_party", extra || []]]) {
    if (!Array.isArray(items)) fail("required_parties must be an array");
    for (const p of items) {
      if (!isPlainObject(p) || typeof p.party !== "string" || !p.party) fail("each required party needs a party label");
      const issuers = p.issuers;
      if (!Array.isArray(issuers) || issuers.length === 0 || !issuers.every((x) => typeof x === "string" && x)) fail(`required party ${p.party} needs a non-empty issuers array`);
      if (labels.has(p.party)) fail(`the required party label ${p.party} is used twice`);
      const cls = own(p, "class") ? p.class : DEFAULT_PARTY_CLASS;
      if (!PARTY_CLASSES.includes(cls)) fail(`required party ${p.party} names an unknown class`);
      labels.add(p.party);
      parties.push({ party: p.party, class: cls, issuers: [...issuers], source: origin });
    }
  }
  return parties;
}

function chainProblem(items) {  // items hold [index, claims, digest]
  if (items.length < 2) return null;
  const digests = new Set(items.map((x) => x[2]));
  const roots = items.filter((x) => !digests.has(x[1].prev));
  const named = items.filter((x) => digests.has(x[1].prev)).map((x) => x[1].prev);
  if (roots.length !== 1 || named.length !== new Set(named).size) return "the receipts from this issuer do not form one prev chain";
  return null;
}

function inclusionProblem(claims, log, jwks, opts, skew) {  // null when the log member passes Verification step 14, else the reason
  if (log === null) return opts.requireInclusion ? "the receipt carries no log inclusion proof and the relying party requires one" : null;
  try { checkInclusion(claims, log, jwks, { allowEdDSA: opts.allowEdDSA, tsaCerts: opts.tsaCerts, transparencyKeys: opts.transparencyKeys, clockSkew: skew }); }
  catch (err) {
    if (err instanceof VTRError) return err.message;
    if (err instanceof TypeError) return `malformed logged receipt (${err.message})`;
    throw err;
  }
  return null;
}

function verifySet(receipts, issuerKeys, profile, subject, opts = {}) {
  profile = resolved(profile);
  if (!isPlainObject(profile)) fail("the profile must be a JSON object");
  if (typeof subject !== "string" || !subject) fail("the subject must be a non-empty string");
  const now = opts.now === undefined || opts.now === null ? Math.floor(Date.now() / 1000) : opts.now;
  if (!isCount(now)) fail("now must be integer Unix seconds");
  if (!Array.isArray(receipts)) fail("the receipts must be an array");
  if (!isPlainObject(issuerKeys)) fail("the issuer keys must map each issuer to a key set");
  const modes = opts.modes === undefined || opts.modes === null ? ["enforced"] : opts.modes;
  if (!Array.isArray(modes) || modes.length === 0 || !modes.every((m) => typeof m === "string" && MODES.has(m))) fail("modes must list receipt modes");
  const req = isPlainObject(profile.required_standing) ? profile.required_standing : {};
  const ages = [req.max_receipt_age, opts.maxReceiptAge].filter((a) => a !== undefined && a !== null);
  if (!ages.every((a) => isCount(a) && a >= 1)) fail("max_receipt_age must be an integer of at least 1");
  const limit = ages.length ? Math.min(...ages) : null;
  const period = opts.period || {};
  if (!isPlainObject(period) || Object.keys(period).some((k) => k !== "not_before" && k !== "not_after") || !Object.values(period).every(isCount)) {
    fail("period may carry not_before and not_after as integer Unix seconds");
  }
  const keyStatus = opts.keyStatus === undefined || opts.keyStatus === null ? {} : opts.keyStatus;
  if (!isPlainObject(keyStatus) || !Object.values(keyStatus).every((v) => typeof v === "string")) fail("key_status must map each issuer to a compact JWS");
  const skewOpt = opts.clockSkew === undefined || opts.clockSkew === null ? null : opts.clockSkew;
  if (skewOpt !== null && !isCount(skewOpt)) fail("clock_skew must be integer seconds");
  const parties = setParties(profile, opts.requiredParties);
  const ref = trpRef(profile);
  for (const [what, items] of [["admissions", opts.admissions], ["grants", opts.grants]]) {
    if (items !== undefined && items !== null && !Array.isArray(items)) fail(`${what} must be an array of compact JWS`);
  }
  const admissionIndex = statementIndex(opts.admissions, "admissions");
  const grantIndex = statementIndex(opts.grants, "grants");
  let attestationIndex = null;
  if (opts.requireAttestedMode) {
    const a = opts.attesters;
    if (a !== undefined && a !== null && !(isPlainObject(a) && Object.values(a).every(isPlainObject))) fail("attesters must map each attester to a key set");
    const m = opts.modeAttestations;
    if (m !== undefined && m !== null && !Array.isArray(m)) fail("mode attestations must be an array of compact JWS");
    attestationIndex = statementIndex(m, "mode attestations");
  }
  const nonceStore = opts.nonceStore === undefined ? null : opts.nonceStore;
  if (nonceStore !== null && limit === null) fail(NONCE_STORE_NEEDS_AGE);

  const haltState = halt.prepare(profile, opts.halt, now, issuerKeys, opts.allowEdDSA === true, subject);
  const signerChecks = { keyStatus, now };  // applied to the keys of grants and admission statements
  const entries = [];
  const accepted = [];
  const delegated = [];
  const seen = new Map();
  const pending = [];  // accepted receipts the store has not recorded yet
  receipts.forEach((r, i) => {
    const e = { index: i, iss: null, digest: null, status: "accepted", reason: null };
    entries.push(e);
    const set = (status, reason) => { e.status = status; e.reason = reason; };
    let token = null, log = null;
    if (isPlainObject(r) && has(r, "receipt")) {
      try { [r, token, log] = unwrapContainer(r); }
      catch (err) { if (err instanceof VTRError) return set("refused", err.message); throw err; }
    }
    const peek = peekClaims(r);
    if (peek === null) return set("refused", "the receipt cannot be read");
    e.iss = peek.iss;
    const jwks = own(issuerKeys, peek.iss) ? issuerKeys[peek.iss] : undefined;
    if (!isPlainObject(jwks)) return set("refused", "no key set is known for this issuer");
    if (isHybrid(r) && (token !== null || log !== null)) return set("refused", HYBRID_REFUSED);
    let claims, signers;
    try { [claims, signers] = verified(r, jwks, opts.allowEdDSA); }
    catch (err) { if (err instanceof VTRError) return set("refused", err.message); throw err; }
    const d = digest(claims);
    e.digest = d;
    const iat = claims.iat;
    if (canonical(claims.trp_ref) !== canonical(ref)) return set("inconsistent", "the receipt names another profile or another profile digest");
    let deleg = null;
    try {
      for (const [kid, jwk, signedAt, sig] of signers) {  // every key that signed the receipt passes the same checks
        if (claims.grant_digest !== undefined && claims.grant_digest !== null) deleg = checkDelegation(claims, kid, profile, grantIndex, issuerKeys, parties, admissionIndex, opts.allowEdDSA, signerChecks);
        else checkSource(claims, profile, kid, admissionIndex, issuerKeys, opts.allowEdDSA, signerChecks);
        relyingPartyChecks(claims, jwk, signedAt, sig, jwks, {
          allowEdDSA: opts.allowEdDSA, now, keyStatus: has(keyStatus, claims.iss) ? keyStatus[claims.iss] : null, timestamp: token,
          tsaCerts: opts.tsaCerts, requireTimestamp: opts.requireTimestamp, clockSkew: skewOpt === null ? DEFAULT_CLOCK_SKEW : skewOpt,
          requirePq: opts.requirePq === true && signers.length === 1,
        });
      }
    } catch (err) { if (err instanceof VTRError) return set("refused", err.message); throw err; }
    if (deleg !== null) e.delegation = deleg;
    let why;
    if (claims.sub !== subject) set("other_subject", "the receipt is about another subject");
    else if (!modes.includes(claims.mode)) set("mode_not_accepted", `the receipt has mode ${claims.mode}, which is not accepted`);
    else if (opts.requireAttestedMode && (why = attestedModeProblem(claims, opts.attesters, attestationIndex, opts.allowEdDSA, now)) !== null) set(why === PQ_UNAVAILABLE ? "refused" : "mode_not_accepted", why);
    else if (iat > now + (skewOpt === null ? FUTURE_SKEW : skewOpt)) set("future", "the receipt is issued after the verification time");
    else if (limit !== null && now - iat > limit) set("stale", `the receipt is ${now - iat} seconds old, over the limit of ${limit}`);
    else if ((why = inclusionProblem(claims, log, jwks, opts, skewOpt === null ? DEFAULT_CLOCK_SKEW : skewOpt)) !== null) set("refused", why);
    else if ((own(period, "not_before") && iat < period.not_before) || (own(period, "not_after") && iat > period.not_after)) set("outside_period", "the receipt is issued outside the period");
    else if (haltState !== null && (why = halt.refusal(haltState, { ...claims, x_chain: deleg === null ? null : deleg.chain }, () => halt.provenTime(r, token, log, jwks, opts.allowEdDSA === true, opts.tsaCerts))) !== null) set("refused", why);
    else if (seen.has(d)) set("duplicate", `the receipt repeats receipt ${seen.get(d)}`);
    else if (nonceStore !== null && nonceStore.peek(claims.iss, receiptIdentifier(claims), now)) set("refused", REPLAYED);
    else { pending.push([i, claims, signers.map((x) => x[0]).join("+")]); seen.set(d, i); if (deleg !== null) delegated.push([i, claims, d, deleg]); else accepted.push([i, claims, d]); }
  });

  if (parties.length === 0) {  // no party is named, so each issuer that returned a receipt is required
    for (const e of entries) {
      if (e.iss !== null && !has(e, "delegation") && !parties.some((p) => p.issuers[0] === e.iss)) {
        parties.push({ party: e.iss, class: DEFAULT_PARTY_CLASS, issuers: [e.iss], source: "set" });
      }
    }
  }
  const byIssuer = new Map();
  for (const item of accepted) {
    if (!byIssuer.has(item[1].iss)) byIssuer.set(item[1].iss, []);
    byIssuer.get(item[1].iss).push(item);
  }
  const gaps = new Set([...byIssuer].filter(([, items]) => chainProblem(items) !== null).map(([iss]) => iss));
  const byDelegate = new Map();
  for (const item of delegated) {
    if (!byDelegate.has(item[1].iss)) byDelegate.set(item[1].iss, []);
    byDelegate.get(item[1].iss).push(item.slice(0, 3));
  }
  const delegateGap = [...byDelegate.values()].some((items) => chainProblem(items) !== null);
  const delegateViolation = delegated.some(([, c, , dg]) => c.results.some((r) => r.outcome === "violated" && dg.scope.includes(r.clause)));

  const partyOut = parties.map((p) => {
    const mine = accepted.filter((x) => p.issuers.includes(x[1].iss));
    const presented = entries.filter((e) => e.iss !== null && p.issuers.includes(e.iss));
    let status;
    if (p.issuers.some((iss) => gaps.has(iss))) status = "chain_gap";
    else if (presented.length === 0) status = "missing";
    else if (mine.length === 0) status = presented.every((e) => e.status === "stale" || e.status === "future") ? "stale" : "refused";
    else status = PARTY_STATUS[mine.map((x) => x[1].standing.result).reduce((a, b) => (WORST[b] > WORST[a] ? b : a))];
    const out = { ...p, status, receipts: mine.map((x) => x[0]) };
    const under = delegated.filter((x) => p.issuers.includes(x[3].root)).map((x) => x[0]);
    if (under.length > 0) out.delegates = under;
    return out;
  });

  const complete = partyOut.length > 0 && partyOut.every((p) => !["missing", "refused", "chain_gap"].includes(p.status)) && !delegateGap;
  const consistent = entries.every((e) => e.status !== "inconsistent");
  const fresh = entries.every((e) => e.status !== "stale" && e.status !== "future");
  let result;
  if (partyOut.some((p) => p.status === "does_not_meet") || delegateViolation) result = "does_not_meet";
  else if (complete && partyOut.every((p) => p.status === "satisfied") && entries.every((e) => e.status === "accepted" || e.status === "duplicate")) result = "meets";
  else result = "incomplete";
  if (result === "meets" && nonceStore !== null) {  // the set records its receipts only when it meets
    for (const [i, claims, kid] of pending) {
      if (!consumeReceipt(nonceStore, claims, kid, limit, now)) {  // another process recorded it after the check
        entries[i].status = "refused"; entries[i].reason = REPLAYED;
        result = "incomplete";  // a refused receipt prevents meets (TRP Section 16.2, step 7)
        break;
      }
    }
  }
  const out = { result, complete, consistent, fresh, profile: ref, subject, verified_at: now, max_receipt_age: limit, parties: partyOut, receipts: entries };
  if (haltState !== null) out.halt = haltState.report();
  return out;
}

module.exports = { canonical, digest, thumbprint, checkKeyCanonical, checkEd25519Bytes, publicBytes, NOT_CANONICAL, WEAK_ED25519, verify, verifyBatched, verifyHybrid, verifyAny, verifySet, verifyTimestamp, loadCertificates,
  signatureOf, openTreeHead, determination, evaluatorOutput, cborEncode, cborDecode, Tag, VTRError, b64u, unb64u, publicKey, checkJwk, leaf,
  rootFromPath, resolved, FUTURE_SKEW, checkAdmitted, checkDelegation, checkGrants, statementIndex, profileClauses,
  checkModeAttestationFor, attestedModeProblem, MemoryNonceStore, FileNonceStore, receiptIdentifier, REPLAYED,
  parseReceipt, open, peekStatement, peekClaims, unwrapContainer, checkKeyWindow, checkKeyStatus, patternOk, patternMatches, isPlainObject, isDigest, verified, DEFAULT_CLOCK_SKEW };

// JSON.parse reads 2.0 and 2 as one number, and Python does not. The members that a verifier reads as integers are
// leaf_index, tree_size and iat of a receipt and nbf and exp of a key. When the text writes one of them with a fraction or
// an exponent, it becomes NaN here, which every integer check refuses. The functions take the parsed value and the text.
const FRACTION = Symbol("written with a fraction or an exponent");
const TOKENS = /"(?:[^"\\]|\\[\s\S])*"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|[{}\[\]:,]|true|false|null/g;

function writtenForm(text) {  // the shape of valid JSON text, with FRACTION for each such number, or null when it has none
  const tokens = text.match(TOKENS) || [];
  const fraction = (t) => /^-?[0-9]/.test(t) && /[.eE]/.test(t);
  if (!tokens.some(fraction)) return null;
  const root = [];
  const stack = [{ node: root, key: 0 }];
  const put = (value) => { const top = stack[stack.length - 1]; Object.defineProperty(top.node, top.key, { value, writable: true, enumerable: true, configurable: true }); };
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i], top = stack[stack.length - 1];
    if (t === "{" || t === "[") { const node = t === "{" ? {} : []; put(node); stack.push({ node, key: 0 }); }
    else if (t === "}" || t === "]") stack.pop();
    else if (t === ",") { if (Array.isArray(top.node)) top.key += 1; }
    else if (tokens[i + 1] === ":") { top.key = JSON.parse(t); i += 1; }
    else if (t !== ":") put(fraction(t) ? FRACTION : 0);
  }
  return root[0];
}

const member = (value, name) => (value !== null && typeof value === "object" && has(value, name) ? value[name] : undefined);

function markMembers(value, form, names) {
  if (isPlainObject(value)) for (const name of names) if (has(value, name) && member(form, name) === FRACTION) value[name] = NaN;
}

function markReceipt(receipt, form) {
  if (!isPlainObject(receipt)) return;
  markMembers(receipt.claims, member(form, "claims"), ["iat"]);
  for (const k of ["proof", "log"]) markMembers(receipt[k], member(form, k), ["leaf_index", "tree_size"]);
  if (has(receipt, "receipt")) markReceipt(receipt.receipt, member(form, "receipt"));
}

function markKeySet(jwks, form) {
  if (isPlainObject(jwks) && Array.isArray(jwks.keys)) jwks.keys.forEach((k, i) => markMembers(k, member(member(form, "keys"), i), ["nbf", "exp"]));
}

function markKeySets(map, form) {  // an object that maps each issuer or attester to its key set
  if (isPlainObject(map)) for (const k of Object.keys(map)) markKeySet(map[k], member(form, k));
}

function asWritten(value, text, mark) {
  const form = writtenForm(text);
  if (form !== null) mark(value, form);
  return value;
}

const readKeySet = (file) => asWritten(trp.loadJson(file), fs.readFileSync(file, "utf8"), markKeySet);
const readKeySets = (file) => asWritten(trp.loadJson(file), fs.readFileSync(file, "utf8"), markKeySets);
function parseReceipt(text, parse = JSON.parse) { return asWritten(parse(text), text, markReceipt); }

function readReceipts(file) {  // a compact JWS, a batched receipt object or a JSON array of either
  const text = fs.readFileSync(file, "utf8").trim();
  if (text.startsWith("[")) return asWritten([...trp.parseJsonNested(text)], text, (list, form) => list.forEach((r, i) => markReceipt(r, member(form, i))));
  if (text.startsWith("{")) return [parseReceipt(text, trp.parseJsonNested)];
  return [text];
}

// The halt options with the relying party's expected descendant file added. A root that both name keeps the instances of both, and a value of
// the wrong type is passed on so that the halt options check refuses it.
function mergeExpectedDescendants(haltOpts, expected) {
  if (expected === null || expected === undefined) return haltOpts;
  if (haltOpts === null || haltOpts === undefined) return { expected_descendants: expected };
  if (!isPlainObject(haltOpts)) return haltOpts;
  const have = haltOpts.expected_descendants;
  if (!isPlainObject(expected) || !isPlainObject(have)) return { ...haltOpts, expected_descendants: expected };
  const merged = { ...have };
  for (const [r, list] of Object.entries(expected)) {
    merged[r] = Object.prototype.hasOwnProperty.call(have, r) && Array.isArray(have[r]) && Array.isArray(list) ? [...have[r], ...list.filter((x) => !have[r].includes(x))] : list;
  }
  return { ...haltOpts, expected_descendants: merged };
}

function mainSet(args) {
  const VALUE_FLAGS = new Set(["--profile", "--keys", "--policy", "--subject", "--now", "--max-age", "--clock-skew", "--key-status", "--tsa-cert",
    "--transparency-keys", "--base-dir", "--admissions", "--grants", "--attesters", "--mode-attestations", "--nonce-store", "--halt", "--expected-descendants"]);
  const flags = {}; const baseDirs = []; const tsaFiles = []; const files = []; let allowEdDSA = false, requireTimestamp = false, requireInclusion = false, requirePq = false, requireAttestedMode = false;
  for (let i = 0; i < args.length; i++) {
    if (VALUE_FLAGS.has(args[i])) {
      if (i + 1 >= args.length) { console.error(`error: ${args[i]} needs a value`); return 2; }
      if (args[i] === "--base-dir") baseDirs.push(args[++i]); else if (args[i] === "--tsa-cert") tsaFiles.push(args[++i]); else flags[args[i]] = args[++i];
    } else if (args[i] === "--allow-eddsa") allowEdDSA = true;
    else if (args[i] === "--require-timestamp") requireTimestamp = true;
    else if (args[i] === "--require-inclusion") requireInclusion = true;
    else if (args[i] === "--require-pq") requirePq = true;
    else if (args[i] === "--require-attested-mode") requireAttestedMode = true;
    else files.push(args[i]);
  }
  if (!flags["--profile"] || !flags["--keys"] || files.length === 0) {
    console.error("usage: vtr_verify.js set --profile P --keys ISSUERS [--policy F] [--subject S] [--now T] [--max-age S] [--clock-skew S]\n" +
      "         [--key-status FILE] [--tsa-cert FILE]... [--require-timestamp] [--require-inclusion] [--transparency-keys FILE]\n" +
      "         [--admissions FILE] [--grants FILE] [--base-dir DIR] [--allow-eddsa] [--require-pq]\n" +
      "         [--require-attested-mode] [--attesters FILE] [--mode-attestations FILE] [--nonce-store PATH] [--halt FILE] [--expected-descendants FILE] RECEIPT...");
    return 2;
  }
  const int = (v) => (v === undefined ? undefined : /^-?[0-9]+$/.test(v) ? Number(v) : NaN);
  let result;
  try {
    const policy = flags["--policy"] ? trp.loadJson(flags["--policy"]) : {};
    if (!isPlainObject(policy)) fail("the policy must be a JSON object");
    if (flags["--policy"]) asWritten(policy, fs.readFileSync(flags["--policy"], "utf8"), (p, form) => markKeySets(p.attesters, member(form, "attesters")));
    const pick = (flag, key) => (flags[flag] !== undefined ? (flag === "--subject" ? flags[flag] : int(flags[flag])) : policy[key]);
    const skew = pick("--clock-skew", "clock_skew");
    result = verifySet(files.flatMap(readReceipts), readKeySets(flags["--keys"]), trp.loadResolved(flags["--profile"], baseDirs),
      pick("--subject", "subject"), {
        now: pick("--now", "now"), maxReceiptAge: pick("--max-age", "max_receipt_age"), requiredParties: policy.required_parties,
        modes: own(policy, "modes") ? policy.modes : ["enforced"], period: policy.period, allowEdDSA: allowEdDSA || policy.allow_eddsa === true,
        clockSkew: pick("--clock-skew", "clock_skew"), requireTimestamp, requireInclusion, requirePq: requirePq || policy.require_pq === true,
        keyStatus: flags["--key-status"] ? trp.loadJson(flags["--key-status"]) : policy.key_status,
        tsaCerts: tsaFiles.length ? tsaFiles.flatMap((f) => loadCertificates(fs.readFileSync(f))) : undefined,
        transparencyKeys: flags["--transparency-keys"] ? trp.loadJson(flags["--transparency-keys"]) : null,
        admissions: flags["--admissions"] ? trp.loadJson(flags["--admissions"]) : policy.admissions,
        grants: flags["--grants"] ? trp.loadJson(flags["--grants"]) : policy.grants,
        requireAttestedMode: requireAttestedMode || policy.require_attested_mode === true,
        attesters: flags["--attesters"] ? readKeySets(flags["--attesters"]) : policy.attesters,
        modeAttestations: flags["--mode-attestations"] ? trp.loadJson(flags["--mode-attestations"]) : policy.mode_attestations,
        halt: mergeExpectedDescendants(flags["--halt"] ? trp.loadJson(flags["--halt"]) : policy.halt,
          flags["--expected-descendants"] ? trp.loadJson(flags["--expected-descendants"]) : null),
        nonceStore: flags["--nonce-store"] ? new FileNonceStore(flags["--nonce-store"], skew === undefined || skew === null ? DEFAULT_CLOCK_SKEW : skew) : null,
      });
  } catch (err) {
    console.error(`error: ${err.message}`);
    return 2;
  }
  console.log(canonical(result));
  return result.result === "meets" ? 0 : 1;
}

if (require.main === module && process.argv[2] === "set") {
  process.exitCode = mainSet(process.argv.slice(3));
} else if (require.main === module) {
  const a = process.argv.slice(2);
  const opt = (n) => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : null; };
  const num = (n) => { const v = opt(n); if (v === null) return null; if (!/^-?\d+$/.test(v)) { console.error(`${n} takes an integer`); process.exit(2); } return Number(v); };
  const read = (f) => (f ? trp.loadJson(f) : null);  // strict UTF-8, and integers beyond 2^53 kept exact
  const target = a[0];
  if (!target || !opt("--jwks")) {
    console.error("usage: vtr_verify.js RECEIPT --jwks JWKS [--profile P --evidence E] [--base-dir DIR] [--allow-eddsa]\n" +
      "         [--now SECONDS] [--max-age SECONDS] [--clock-skew SECONDS] [--require-nonce] [--expect-nonce VALUE]\n" +
      "         [--key-status FILE] [--tsa-cert FILE]... [--require-timestamp] [--require-inclusion] [--transparency-keys FILE]\n" +
      "         [--require-pq] [--require-attested-mode] [--attesters FILE] [--mode-attestations FILE] [--nonce-store PATH] [--halt FILE] [--expected-descendants FILE]");
    process.exit(2);
  }
  for (const f of ["--halt", "--expected-descendants"]) {
    if (a.includes(f) && !a.includes("--profile")) { console.error(`error: ${f} needs --profile, because only a profile that declares halt applies a halt feed`); process.exit(2); }
  }
  const raw = fs.readFileSync(target);
  const text = raw.toString("utf8").trim();
  const baseDirs = a.flatMap((x, i) => (x === "--base-dir" ? [a[i + 1]] : []));
  const tsaCerts = a.flatMap((x, i) => (x === "--tsa-cert" ? loadCertificates(fs.readFileSync(a[i + 1])) : []));
  const profilePath = opt("--profile");
  const opts = {
    profile: profilePath ? trp.loadResolved(profilePath, baseDirs) : null, evidence: read(opt("--evidence")), allowEdDSA: a.includes("--allow-eddsa"),
    now: num("--now"), maxAge: num("--max-age"), clockSkew: num("--clock-skew"), requireNonce: a.includes("--require-nonce"),
    expectNonce: opt("--expect-nonce"), keyStatus: opt("--key-status") ? fs.readFileSync(opt("--key-status"), "utf8").trim() : null,
    tsaCerts, requireTimestamp: a.includes("--require-timestamp"),
    requireInclusion: a.includes("--require-inclusion"), transparencyKeys: read(opt("--transparency-keys")),
    requirePq: a.includes("--require-pq"),
    requireAttestedMode: a.includes("--require-attested-mode"), attesters: opt("--attesters") ? readKeySets(opt("--attesters")) : null, modeAttestations: read(opt("--mode-attestations")),
    halt: mergeExpectedDescendants(read(opt("--halt")), read(opt("--expected-descendants"))),
  };
  if (opt("--nonce-store")) {
    if (opts.maxAge === null) { console.error(`error: ${NONCE_STORE_NEEDS_AGE}`); process.exit(2); }
    opts.nonceStore = new FileNonceStore(opt("--nonce-store"), opts.clockSkew === null ? DEFAULT_CLOCK_SKEW : opts.clockSkew);
  }
  // A COSE_Sign1 file is either the bytes, which start with the tag byte 0xd2, or their base64url text.
  let input;
  try { input = raw[0] === 0xd2 ? raw : text.startsWith("{") ? parseReceipt(text) : text; }
  catch (err) {
    if (!(err instanceof SyntaxError || err instanceof RangeError)) throw err;
    console.log("the receipt cannot be read");
    process.exit(1);
  }
  const jwks = opt("--jwks") ? readKeySet(opt("--jwks")) : null;
  const [ok, reason] = verifyAny(input, jwks, opts);
  if (reason === PQ_UNAVAILABLE) { console.error(`error: ${reason}`); process.exit(3); }  // the optional ML-DSA package is absent, which the conformance harness records as unsupported
  console.log(reason);
  const state = opts.profile ? halt.receiptReport(input, jwks, opts.profile, opts.halt, opts.now === null ? undefined : opts.now, opts.allowEdDSA) : null;
  if (state !== null) console.log("halt: " + canonical(state));
  process.exitCode = ok ? 0 : 1;  // lets the output finish writing to a pipe
}
