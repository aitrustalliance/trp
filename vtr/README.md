# Verifiable Trust Receipt (VTR)

A Verifiable Trust Receipt is a signed statement that one evaluation against a Trust Requirements Profile happened and what it found. Anyone can check who signed it, which profile digest and evidence digest it names, and that nothing changed after signing, and anyone who has the evidence can run the evaluation again and get the same answer. A receipt does not show that the evidence itself is true. `spec.md` is the specification.

| File | Purpose |
|---|---|
| `spec.md` | VTR versions 0.6 and 0.7, with the issuer log, the COSE serialization, post-quantum signatures and an informative profile that registers a receipt with a transparency service |
| `schema/vtr.schema.json` | The claims as JSON Schema |
| `schema/vtr-key-status.schema.json`, `schema/vtr-timestamped.schema.json`, `schema/vtr-key-validity.schema.json` | The key status list, the timestamped receipt and the key validity members as JSON Schema |
| `schema/vtr-hybrid.schema.json`, `schema/vtr-akp-key.schema.json` | The hybrid receipt and the ML-DSA public key as JSON Schema |
| `schema/vtr-tree-head.schema.json`, `schema/vtr-logged.schema.json`, `schema/vtr-consistency.schema.json`, `schema/vtr-log-copy.schema.json` | The issuer log tree head, the logged receipt, the consistency statement and the log copy as JSON Schema |
| `tools/vtr.py` | Reference library for claims, signing, verification, batches, the issuer log and the COSE serialization |
| `tools/vtr_emit.py` | Evaluates evidence against a profile and prints a signed receipt |
| `tools/vtr_verify.py` | Python verifier |
| `tools/vtr_verify.js` | Node.js verifier, written apart from the Python one |
| `tools/make_vectors.py` | Writes the test vectors |
| `tools/make_parity_vectors.py` | Writes the relying party vectors, with a test time-stamping authority created for them |
| `tools/make_robustness_vectors.py` | Writes the invalid vectors for members of the wrong JSON type, lone surrogates and integers written with a fraction |
| `vectors/` | 29 valid and 53 invalid receipts with the profiles and evidence they name, signed by the test keys in `vectors/keys` |
| `tools/make_log_vectors.py` | Writes the issuer log and COSE vectors, with a test transparency service created for them |
| `vectors/relying-party/` | 16 valid and 28 invalid vectors for key windows, key status, time stamp tokens and freshness |
| `vectors/log/` | 24 valid and 46 invalid vectors for inclusion proofs, consistency proofs, log copies and anchors |
| `vectors/cose/` | 25 valid and 26 invalid COSE_Sign1 receipts |
| `tools/make_pq_vectors.py` | Writes the post-quantum vectors with the test keys in `vectors/keys/post-quantum` |
| `vectors/post-quantum/` | 11 valid and 32 invalid vectors for ML-DSA receipts, hybrid receipts, `--require-pq` and ML-DSA keys in windows and key status lists |
| `schema/vtr-mode-attestation.schema.json` | The claims of a mode attestation as JSON Schema |
| `tools/make_mode_attestation_vectors.py` | Writes the mode attestation vectors with the test keys in `vectors/keys/mode-attestation` |
| `vectors/mode-attestation/` | 8 valid and 15 invalid vectors for mode attestations and the option `--require-attested-mode` |

## Use

```bash
pip install cryptography
python vtr/tools/vtr_emit.py --new-key es256 > issuer.pem
python vtr/tools/vtr_emit.py --jwks issuer.pem > jwks.json
python vtr/tools/vtr_emit.py --profile examples/manufacturing-safety/trp.json --evidence evidence.json \
  --key issuer.pem --iss https://evaluator.example.com --sub urn:example:cell:01 > receipt.jws
python vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --profile examples/manufacturing-safety/trp.json --evidence evidence.json
node vtr/tools/vtr_verify.js receipt.jws --jwks jwks.json --profile examples/manufacturing-safety/trp.json --evidence evidence.json
```

The TRP gate in `adapters/gate` signs a receipt for every tool call and tool result it judges. Pass `--receipts receipts.jws --receipt-key issuer.pem` to the Model Context Protocol (MCP) checkpoint, or `receipts=` and `receipt_key=` to `make_gate` in `adapters/frameworks`.

## Checks

`python tests/vtr_check.py` runs both verifiers over every vector and confirms they agree. It confirms both derive the same standing and result digest for every conformance profile and evidence sample, and it checks receipts the gate signs along with Merkle inclusion proofs for every leaf of trees of 1 to 33 receipts.

`python tests/vtr_parity_check.py` runs both verifiers over the vectors in `vectors/relying-party` and confirms they return the same reason. It also runs both command line verifiers with the relying party options, and with the OpenSSL command line installed it runs the whole time stamp path against the test authority.

`python tests/vtr_log_check.py` runs both verifiers over the vectors in `vectors/log` and `vectors/cose`, confirms that each existing receipt vector gives the same result in its JWS and COSE encodings, and runs both command line verifiers on logged receipts, consistency statements, log copies and COSE files. With the Python package `cbor2` and the Node.js package `cbor-x` installed, it also reads every COSE message with them and verifies each signature from their output.

## Relying Party Options

A receipt that uses none of these verifies exactly as before. `spec.md`, Relying Party Checks, defines each one.

```bash
# the issuer publishes a key set with a window and a signed key status list
python vtr/tools/vtr_emit.py --jwks new.pem,1790000000 --jwks old.pem,,1790000000 > jwks.json
python vtr/tools/vtr_emit.py --key-status --key new.pem --iss https://evaluator.example.com --revoke KID,1790000100,compromised > vtr-key-status.jwt

# a relying party that is online keeps both files, and verifies later with no network
python vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --key-status vtr-key-status.jwt --max-age 3600 --expect-nonce CHALLENGE

# a time stamp from an authority the relying party chooses, made in three steps
python vtr/tools/vtr_emit.py --timestamp-request receipt.jws > request.tsq
curl -H 'Content-Type: application/timestamp-query' --data-binary @request.tsq https://tsa.example.com > response.tsr
python vtr/tools/vtr_emit.py --timestamp-attach receipt.jws --timestamp-response response.tsr --tsa-cert tsa.pem > stamped.json
python vtr/tools/vtr_verify.py stamped.json --jwks jwks.json --tsa-cert tsa.pem --require-timestamp
```

## Post-Quantum Signatures

A receipt can carry an ML-DSA signature (FIPS 204, RFC 9964), alone or together with a classical signature in a hybrid receipt. `spec.md`, Post-Quantum Signatures, defines both and they are VTR 0.7. The Python verifier needs `cryptography` 50.0.1 or later and the Node.js verifier needs the npm package `@noble/post-quantum` 0.8.0. Each loads its library only when an ML-DSA key or identifier appears. The Node.js verifier runs on Node.js 18 or later without ML-DSA, and `@noble/post-quantum` 0.8.0 declares Node.js 20.19.0 or later in its `engines` field, so the ML-DSA path needs Node.js 20.19.0 or later.

```bash
pip install cryptography==50.0.1
npm install --no-save --no-package-lock @noble/post-quantum@0.8.0

python vtr/tools/vtr_emit.py --new-key ml-dsa-65 > pq.pem
python vtr/tools/vtr_emit.py --jwks pq.pem > pq-jwks.json

# a receipt with an ML-DSA-65 signature, and a hybrid receipt that adds the ES256 key
python vtr/tools/vtr_emit.py --profile trp.json --evidence evidence.json --key pq.pem --iss https://evaluator.example.com --sub urn:example:cell:01 > pq.jws
python vtr/tools/vtr_emit.py --profile trp.json --evidence evidence.json --key issuer.pem --pq-key pq.pem --iss https://evaluator.example.com --sub urn:example:cell:01 > hybrid.json

# a relying party that refuses receipts without a valid ML-DSA signature
python vtr/tools/vtr_verify.py hybrid.json --jwks jwks.json --require-pq
node vtr/tools/vtr_verify.js pq.jws --jwks pq-jwks.json --require-pq
```

`python tests/pq_check.py` runs both verifiers over `vectors/post-quantum`, regenerates the vectors to show that new signature bytes give the same results, and checks ML-DSA keys in tree heads, key status lists, admission statements, delegation grants and receipt sets.

## Mode Attestation

A receipt states a `mode` that its issuer sets. A mode attestation is a statement that a second party, the attester, signs about the receipt issuer, and a receipt names it in the optional claim `mode_attestation`. A relying party that requires attested mode counts a receipt with the mode `enforced` only when a valid attestation from an attester it accepts covers the issuer, the profile and the receipt `iat`. `spec.md` defines it in Mode Attestation.

```bash
# attesters.json maps each accepted attester to its key set, with an optional key_status member for its signed key status list
python vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --require-attested-mode --attesters attesters.json
node vtr/tools/vtr_verify.js receipt.jws --jwks jwks.json --require-attested-mode --attesters attesters.json --mode-attestations fetched.json
```

`python tests/mode_attestation_check.py` runs both verifiers over `vectors/mode-attestation`, regenerates the vectors, and checks receipt sets, hybrid receipts and the schemas. It needs the packages of the post-quantum checks above, because one attester signs with ML-DSA-65.

## Replay Store

A relying party that must accept each receipt once gives the verifier a store with `--nonce-store PATH` and `--max-age`. The store records the issuer, the signing key, the nonce (or the digest of the claims) and the time the receipt stops being fresh, and a second presentation prints `the receipt was already presented to this relying party`. The file store serves one host, and a relying party with several hosts supplies a shared store that implements the same interface. `spec.md` defines it in Replay Store.

```bash
python vtr/tools/vtr_verify.py receipt.jws --jwks jwks.json --max-age 300 --nonce-store /var/lib/vtr/nonces
node vtr/tools/vtr_verify.js set --profile trp.json --keys issuers.json --subject urn:example:cell:01 --max-age 300 --nonce-store /var/lib/vtr/nonces receipt.jws
```

`python tests/nonce_store_check.py` checks both file stores, the command lines and processes of both languages that race on one store file.

## Issuer Log And COSE

Both are optional, and `spec.md` defines them in Issuer Log and COSE Serialization. A relying party that requires inclusion refuses a receipt the issuer never logged, and a consistency statement or a log copy shows an entry the issuer rewrote or dropped.

```bash
# a receipt as a COSE_Sign1 message in base64url text, which both verifiers read like a JWS
python vtr/tools/vtr_emit.py --profile trp.json --evidence evidence.json --key issuer.pem --iss https://evaluator.example.com --sub urn:example:cell:01 --cose > receipt.cose
python vtr/tools/vtr_verify.py receipt.cose --jwks jwks.json

# a logged receipt, a consistency statement or a log copy, each a JSON file
python vtr/tools/vtr_verify.py logged.json --jwks jwks.json --require-inclusion
python vtr/tools/vtr_verify.py consistency.json --jwks jwks.json
python vtr/tools/vtr_verify.py logcopy.json --jwks jwks.json

# a tree head anchored by RFC 3161 or by a SCITT transparent statement
python vtr/tools/vtr_verify.py logged.json --jwks jwks.json --tsa-cert tsa.pem --transparency-keys service-keys.json
```

The issuer side of the log is the `IssuerLog` class in `tools/vtr.py`, which builds tree heads, inclusion proofs, consistency proofs and logged receipts. This version has no command line tool for it and no network interface.
