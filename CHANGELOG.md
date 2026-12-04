# Changelog

This project follows [Semantic Versioning](https://semver.org/). The verdicts, exit statuses and the shape of the
`--json` report are its public interface.

## 1.0.0 (4 December 2026)

First public release.

- `henedo-verify` checks a live site, a copy on disk, or one release's entry in the public log against the pinned
  Ed25519 release key.
- Every file the signed manifest lists is compared by size and SHA-384; redirects are refused and oversized
  responses are cut off.
- The public log must hold the same manifest bytes and signature for the release, and that signature must verify.
- `--json` reports, documented exit statuses and a programmatic API.
- The witness workflow records every release it sees served at henedo.com on the `witness` branch.
