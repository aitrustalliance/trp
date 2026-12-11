// Usage: node node_verify.js REPO RECEIPT_FILE JWKS [PROFILE EVIDENCE]
// Prints the Node.js reference verifier's answer, or the exception it threw.
const fs = require("fs");
const [repo, rf, jf, pf, ef] = process.argv.slice(2);
const v = require(repo + "/vtr/tools/vtr_verify.js");
const rd = (p) => (p && p !== "-" ? JSON.parse(fs.readFileSync(p, "utf8")) : null);
const text = fs.readFileSync(rf, "utf8").trim();
const opts = { profile: rd(pf), evidence: rd(ef), allowEdDSA: false };
try {
  const r = text.startsWith("{") ? v.verifyBatched(JSON.parse(text), rd(jf), opts) : v.verify(text, rd(jf), opts);
  console.log("node:", JSON.stringify(r));
} catch (e) { console.log("node: THREW", e.constructor.name, e.message.slice(0, 120)); }
