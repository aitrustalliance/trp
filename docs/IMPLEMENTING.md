# Writing An Independent Implementation

This guide takes a newcomer from the specification to a conformance report for an evaluator of the Trust Requirements Profile (TRP) or a verifier of the Verifiable Trust Receipt (VTR). A university class or an individual on personal time can aim to finish the Core Evaluator level in a weekend. An implementation in any language counts. A specification gains weight when more than one team has implemented it from the text alone, and the reports this guide describes give the maintainers evidence of that.

## Before You Start

You need a language with a strict JavaScript Object Notation (JSON) parser and a hash function. A verifier also needs the Elliptic Curve Digital Signature Algorithm (ECDSA) on the P-256 curve and the Secure Hash Algorithm 256-bit (SHA-256). The harness needs Python 3.10 or later and no other package. Clone this repository, because the harness reads the test vectors from it.

Write your code from the specification and the vectors. The reference tools in `tools/` and `vtr/tools/` exist to settle questions the text leaves open, and a question you have to settle that way is a gap in the specification. Open an issue for it. Copying reference code removes the independence that makes your report useful.

## Reading Order

Read these in this order. Each item names what you build from it.

1. `spec/trp-spec.md`, [Section 2 Document Format](../spec/trp-spec.md#2-document-format) and [Section 3.1 Identification And Metadata](../spec/trp-spec.md#31-identification-and-metadata), for the shape of a profile and the rules on strict JSON.
2. [Section 3.3 Scored Signals](../spec/trp-spec.md#33-scored-signals) and [Section 3.4 Hard Rules](../spec/trp-spec.md#34-hard-rules), for severity, penalty, missing signals and inconclusive rules.
3. [Section 3.6 Standing Bands](../spec/trp-spec.md#36-standing-bands) and [Section 3.8 Standing Assignment](../spec/trp-spec.md#38-standing-assignment), which decide the standing and the response. Most evaluator cases in the harness exercise these two sections.
4. [Section 4 Referential Integrity](../spec/trp-spec.md#4-referential-integrity), for the profiles an evaluator must refuse.
5. [Section 7 Extensibility](../spec/trp-spec.md#7-extensibility), covering local resolution of `extends` and critical extensions, for the Full Evaluator level.
6. [Section 3.9 Evidence Sources](../spec/trp-spec.md#39-evidence-sources), for foreign receipts that supply evidence, also at the Full Evaluator level.
7. `vtr/spec.md`, in the order Claims, Determination, Canonical Form And Digests, Envelope and Verification, for the Receipt Verifier level. The Reasons section lists the exact text a verifier prints.
8. `vtr/spec.md`, Relying Party Checks, Issuer Log, COSE Serialization and Receipt Sets, with [Section 16.2 Receipt Sets](../spec/trp-spec.md#162-receipt-sets) of the TRP specification, for the Relying Party level. COSE is the CBOR Object Signing and Encryption standard, and CBOR is the Concise Binary Object Representation.
9. `conformance/CONTRACT.md`, for the command line interface your program provides and the members the harness compares.

Skim `tests/evidence/` and `tests/profiles/` while you read Sections 3.3 to 3.8, because each file there is a small worked example with its expected result in members that start with `_expected`.

## Levels

| Level | You build | Needs |
| :-- | :-- | :-- |
| Core Evaluator | Profile parsing, scoring, hard rules, missing evidence and the standing bands of Section 3.8 | `evaluate` |
| Full Evaluator | Core Evaluator plus `extends`, critical extensions, the validity window and evidence sources | `evaluate`, `resolve`, `import-evidence` |
| Receipt Verifier | Signature, digests, claims and accepted sources for receipts in JSON Web Signature (JWS) and COSE form | `verify` |
| Relying Party | Receipt Verifier plus key status, time stamps, freshness, nonces, receipt sets and the issuer log | `verify`, `verify-set` |

`conformance/CONTRACT.md` lists the vector sections each level requires. You can claim one level, and an evaluator and a verifier can come from two different teams.

## Order Of Work

1. Write a command that exits with code 3 for every subcommand. Run the harness and read the output. Every case shows as skipped, which tells you the command line works and how many cases each section has.
2. Build `evaluate` for the `core/evidence` section first. Run `python3 conformance/run.py --evaluator "YOUR COMMAND" --level core -v` after each change. The `-v` option prints every failing case with the value you returned and the value the vector expects.
3. Add the refusal sections. Exit with code 2 and print `error: ` and a message on standard error.
4. Add `resolve` and the rest of the Full Evaluator level, or start the verifier.
5. For the verifier, begin with `verifier/receipts`. Read the first invalid vector, find its reason in the Reasons section of `vtr/spec.md`, and add the check that produces it. The checks run in a fixed order, and the first one that fails names the reason.
6. Use `--match decision` while reason texts still differ, and return to exact mode before you report. A report that claims conformance uses exact mode.

## Running The Harness

From the root of this repository run the command for your implementation.

```shell
python3 conformance/run.py --impl "./my-impl"
python3 conformance/run.py --evaluator "node my-evaluator.js" --verifier "./my-verifier"
python3 conformance/run.py --impl "./my-impl" --level core,full --json report.json
python3 conformance/run.py --list
```

The harness prints one line for each section with its passes, failures and skips, then one status for each level, then one badge line for each role.

```
Core Evaluator     pass
Full Evaluator     incomplete

TRP 0.9 evaluator: 136 of 189, 53 skipped
```

A skip is a case your command declined with exit code 3, and a skip never counts as a pass. The status `incomplete` means no case failed and some were skipped. The option `--require-full` makes the harness exit with code 1 on any skip, which suits a continuous integration (CI) job in your own repository.

The directory `conformance/example-shell/` contains two shell scripts that wrap the reference tools in this repository. They show what a command looks like and let you check the harness on your machine. They are examples and not independent implementations, so a report never lists them.

## Reporting Results

1. Run the harness in exact mode with `--json report.json`, from a clean checkout of a named commit of this repository.
2. Open an issue with the template Implementation Report. The form asks for the name, the language, the repository, the commit you tested, the levels that printed `pass`, the complete harness output, your affiliation and the statements described below.
3. Keep your source public in the repository you name, with a license file, so a maintainer can run the harness against it.

A maintainer runs the harness again on the repository you name. When the result matches your report, the maintainers record the implementation with the name, language, repository and levels you gave. The maintainers decide what appears in a list and in any document that cites implementations.

## Independence

The report asks you to state that you wrote the implementation independently of the TRP maintainers and of any employer that has not approved it. The statement means the following.

- You wrote the code from the specification and the vectors, you did not copy code from the reference tools, and no maintainer wrote or reviewed the code before your report.
- If an employer or a school owns work you do on its time or with its equipment, you have its approval to publish the code and to report it. A student team checks the university policy on student work, and an individual who works on personal time and own equipment can say so in the affiliation field.

This guide is not legal advice. When you are unsure about ownership of your work, ask the employer or the school before you publish.

## Sign-Off And License

Contributions to this repository, such as a fix to a vector or to the harness, carry a Developer Certificate of Origin sign-off. Add it with `git commit -s`, which appends a `Signed-off-by:` line with your name and email address, and which certifies the terms at https://developercertificate.org. This repository is licensed under the Apache License 2.0, in `LICENSE`, and the contributions you offer to it fall under that license. Your own implementation stays in your repository under the license you choose. The Apache License 2.0 is a common choice because it allows use in products and carries a patent grant.

## Questions

Open an issue for a gap in the specification, a vector that looks wrong, a vector that is missing or a contract rule that blocks your design. State the vector path and both values, the one you returned and the one the vector expects. A fix to a vector goes through the change process in `CONTRIBUTING.md` and `GOVERNANCE.md`, and it applies to every implementation at the same time.
