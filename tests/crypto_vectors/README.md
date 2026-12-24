# Signature Verification Vectors

`tests/crypto_vectors_check.py` runs these published vectors through the signature verify functions of the Python and Node.js reference implementations of the Trust Requirements Profile (TRP). The check needs no network.

## Sources

| Source | Repository | Commit | License |
|---|---|---|---|
| Project Wycheproof | https://github.com/C2SP/wycheproof | `cb2308fa39a7451e03405ef4796d62dc9924d82d` | Apache License 2.0, the same text as `LICENSE` at the root of this repository |
| Automated Cryptographic Validation Protocol (ACVP) server of the National Institute of Standards and Technology (NIST) | https://github.com/usnistgov/ACVP-Server | `3adf0837732eab0f801b387692b2db2166687208` | NIST software notice, in `acvp/LICENSE-NIST.txt` |

The National Institute of Standards and Technology is the source of the files under `acvp/`.

## Files

The algorithms are the Edwards-curve Digital Signature Algorithm (EdDSA) with Ed25519, the Elliptic Curve Digital Signature Algorithm (ECDSA) with the P-256 and P-384 curves, and the Module-Lattice-Based Digital Signature Algorithm (ML-DSA) of Federal Information Processing Standard (FIPS) 204.

| Vendored File | Upstream Path | Form | Cases |
|---|---|---|---|
| `wycheproof/ed25519_test.json` | `testvectors_v1/ed25519_test.json` | unchanged | 210 |
| `wycheproof/ecdsa_secp256r1_sha256_p1363_test.json` | `testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json` | unchanged | 262 |
| `wycheproof/ecdsa_secp384r1_sha384_p1363_test.json` | `testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json` | unchanged | 280 |
| `wycheproof/mldsa_44_verify_test.json.gz` | `testvectors_v1/mldsa_44_verify_test.json` | subset, compressed | 180 |
| `wycheproof/mldsa_65_verify_test.json.gz` | `testvectors_v1/mldsa_65_verify_test.json` | subset, compressed | 210 |
| `wycheproof/mldsa_87_verify_test.json.gz` | `testvectors_v1/mldsa_87_verify_test.json` | subset, compressed | 241 |
| `acvp/EDDSA-SigVer-1.0/prompt.json` | `gen-val/json-files/EDDSA-SigVer-1.0/prompt.json` | unchanged | 20 |
| `acvp/EDDSA-SigVer-1.0/expectedResults.json` | `gen-val/json-files/EDDSA-SigVer-1.0/expectedResults.json` | unchanged | 20 |
| `acvp/ML-DSA-sigVer-FIPS204/external-pure.json.gz` | `prompt.json` and `expectedResults.json` in `gen-val/json-files/ML-DSA-sigVer-FIPS204` | subset, joined, compressed | 45 |

The ECDSA files use the fixed-width form of r followed by s from the Institute of Electrical and Electronics Engineers (IEEE) P1363 standard, which is the form a JSON Web Signature (JWS) carries.

The subsets were made in December 2026 by `make_subset.py`:

- Wycheproof ML-DSA: every case that is not valid is kept, as is every case with a flag other than `ValidSignature` and every case with a `ctx` member. Of the other valid cases, the first five of each parameter set are kept. The `publicKeyDer` member of each group, a second form of `publicKey`, is left out.
- ACVP ML-DSA: only the groups with the external interface and no pre-hash are kept, which is the form that RFC 9964 uses. `testPassed` is copied from the expected results into each case.

`manifest.json` records both commits, the Secure Hash Algorithm 256 (SHA-256) digest of each upstream file, and the digest and case count of each vendored file. For a compressed file the digest is of the uncompressed bytes. The check fails when a vendored file does not match.

## Paths Under Test

| Path | Python | Node.js | Algorithms |
|---|---|---|---|
| receipt | `Key.from_jwk` and `Key.check` in `vtr/tools/vtr.py` | `publicKey` and `checkSignature` in `vtr/tools/vtr_verify.js` | Ed25519, ES256, ML-DSA |
| attested | `_verify` in `vtr/tools/sources/attested_compute.py` | `verifySig` in `vtr/tools/sources/attested_compute.js` | Ed25519, ES256, ES384 |
| library | the ML-DSA public key of the `cryptography` package | `@noble/post-quantum` | ACVP ML-DSA |

ES256 and ES384 are ECDSA with P-256 and SHA-256, and with P-384 and SHA-384. Receipt verification has no ES384, so the P-384 vectors run through the attested compute path only. The ECDSA check of RFC 3161 time stamps, which reads the Distinguished Encoding Rules (DER) form, is not covered here.

## Result Policy

A `valid` case must be accepted and an `invalid` case must not be accepted. Both runtimes must give the same result, including the reason when a key is refused.

Wycheproof marks some cases `acceptable`, which leaves the decision to the implementation. Only the Ed25519 file has such cases at this commit:

| Flag | Cases | Result | Reason |
|---|---|---|---|
| `SmallOrderPublicKey` | tcId 152 to 159 | refused | The strict key check added in 0.9.1 refuses a small-order point, because a signature under such a key can verify for many messages. The receipt path reports `the key is a small-order Ed25519 point`, and the attested path reports a failed signature. |
| `MixedOrderPublicKey` | tcId 160 to 180 | accepted | The key is the sum of a prime-order point and a small-order point, so it is not itself a small-order point and the strict key check does not cover it. Both libraries verify the signature equation without multiplying by the cofactor, and both accept these cases. |

The one `MixedOrderPublicKey` case that Wycheproof marks `invalid` (tcId 210) is rejected by both runtimes. An `acceptable` case with any other flag stops the check until a decision is added to `ACCEPTABLE` in `tests/crypto_vectors_check.py`.

Neither upstream Ed25519 file at these commits holds a public key with a non-canonical encoding, so these vectors exercise the small-order part of the strict check only. `tests/vtr_check.py` covers non-canonical keys.

## Context Strings

RFC 9964 signs with an empty ML-DSA context string, and both verifiers use only that. A case signed under a non-empty context string must therefore be rejected on the receipt path, even when the upstream file marks it valid. The ACVP cases run a second time on the library path with their context string, where the expected result is the upstream `testPassed`.

The ACVP EdDSA file also holds Ed25519ph and Ed448 groups. The verifiers implement neither, so only the pure Ed25519 group runs.

## Running the Check

```shell
pip install cryptography==50.0.1
npm install --no-save --no-package-lock @noble/post-quantum@0.8.0
python tests/crypto_vectors_check.py --require-ml-dsa
```

Without `--require-ml-dsa`, a runtime that has no ML-DSA support skips the ML-DSA cases and prints a `SKIP` line.

## Refreshing the Vectors

1. Clone both repositories listed under Sources outside this repository.
2. Run `python tests/crypto_vectors/make_subset.py --wycheproof <wycheproof checkout> --acvp <ACVP-Server checkout>`.
3. Run the check. Decide any new `acceptable` flag before it passes.
4. Update the commits and case counts in this file.
