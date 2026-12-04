# Witness ledger

This branch is written only by the [witness workflow](https://github.com/Henedo/transparency/actions/workflows/witness.yml).
Every six hours it verifies henedo.com from GitHub's infrastructure with `henedo-verify`, and the first time it
sees a release (or a new verdict for one), it appends a line to [`builds.jsonl`](builds.jsonl).

Each line records the build id, when it was signed and first seen, the verdict, the public log status, how many files
matched, the SHA-256 of the signed manifest and the fingerprint of the key it verified under.

The ledger is a record kept outside Henedo's own infrastructure. If the public log were ever rewritten, the manifest
digests here would no longer match it. It shows what was served to GitHub's runners, at the times they looked: it
cannot show what another visitor was served.
