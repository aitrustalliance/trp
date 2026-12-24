# Performance

The reference implementations in this repository are written for clarity and agreement with the specification, and a
production verifier can be much faster. This page explains how to measure them and records one measurement, so anyone
can compare an implementation against the same operations on the same vectors.

## Measuring

```
python tests/benchmark.py --seconds 2 --json results.json
```

The script times four operations in Python and in Node.js, on one core each, using committed test vectors.

| Operation | What It Covers | Vector |
| :-- | :-- | :-- |
| verify | The signature and claims of one receipt | `vtr/vectors/valid/agent-tool-allow.json` |
| verify batch leaf | One receipt of a batch, with its inclusion proof | `vtr/vectors/valid/batch-of-5-leaf-0.json` |
| evaluate | One evaluation of the receipt's profile against its evidence | `vtr/vectors/valid/agent-tool-allow.json` |
| verify and evaluate | The signature and claims plus a re-run of the evaluation, as a relying party checks a receipt | `vtr/vectors/valid/agent-tool-allow.json` |

It prints microseconds per operation and operations per second per core, with the interpreter, library and machine
details. Any speed figure published for TRP comes from this script, with the hardware it ran on. The figures depend on
the machine and its load, so the script is a measurement and never a pass or fail gate in continuous integration.

## Recorded Measurement

Measured on December 23, 2026 on a shared cloud machine with an Intel Xeon processor at 2.30 GHz and 2 logical CPUs,
running Linux, with `--seconds 2`. Treat these as approximate. A dedicated machine gives different figures.

| Operation | Python 3.12.3, cryptography 50.0.1 | Node.js 22.23.5 |
| :-- | --: | --: |
| verify | 535 microseconds, about 1,870 per second | 239 microseconds, about 4,180 per second |
| verify batch leaf | 538 microseconds, about 1,860 per second | 187 microseconds, about 5,340 per second |
| evaluate | 552 microseconds, about 1,810 per second | 64 microseconds, about 15,600 per second |
| verify and evaluate | 2,323 microseconds, about 430 per second | 449 microseconds, about 2,230 per second |

The signature operation itself is a small share of each figure. Most of the time goes to parsing JSON and computing its
canonical form, and each batch leaf repeats the check of the batch signature, which a verifier that checks one batch
signature once and each leaf by its inclusion proof does not need to do.
