# Test Keys

The private keys in this folder and in the folders under it are published test keys. They sign the test vectors in `vtr/vectors` and the checks in `tests/`, and anyone can read them. They MUST NOT sign real receipts, real time stamps, real admission statements or real delegation grants, and no relying party should accept a signature made with them outside a test.

Secret scanners report these files as committed private keys. Each report is expected, because the keys carry no access to any system.
