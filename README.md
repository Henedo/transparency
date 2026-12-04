<p align="center">
  <a href="https://henedo.com/transparency/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.png">
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/banner-light.png">
      <img alt="Henedo Transparency. Check the code we serve you. Every release is signed offline and published to a public log." src=".github/assets/banner-light.png" width="100%">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://github.com/Henedo/transparency/actions/workflows/witness.yml"><img alt="Witness: henedo.com verified every six hours" src="https://github.com/Henedo/transparency/actions/workflows/witness.yml/badge.svg"></a>
  <a href="https://github.com/Henedo/transparency/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Henedo/transparency/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Dependencies: none" src="https://img.shields.io/badge/dependencies-none-2d2d2d?style=flat-square&labelColor=1a1a1a">
  <img alt="Node.js 22 or later" src="https://img.shields.io/badge/node-%E2%89%A522-2d2d2d?style=flat-square&logo=nodedotjs&logoColor=white&labelColor=1a1a1a">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-2d2d2d?style=flat-square&labelColor=1a1a1a"></a>
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a>
  &nbsp;·&nbsp;
  <a href="#what-it-checks">What it checks</a>
  &nbsp;·&nbsp;
  <a href="#the-witness">The witness</a>
  &nbsp;·&nbsp;
  <a href="#what-a-pass-means">What a pass means</a>
  &nbsp;·&nbsp;
  <a href="https://henedo.com/transparency/">henedo.com/transparency</a>
</p>

<br>

Henedo encrypts your memories in your browser before they leave your device, which makes the code your browser runs part of the security model. So every Henedo release is signed. A manifest lists the SHA-384 of every page, script, stylesheet and WebAssembly file in the build, an Ed25519 key that never touches a build server signs it, and the signed manifest is published to a public log before the release is served.

`henedo-verify` checks all of it from your own machine, against a key pinned in this repository rather than one the site offers about itself.

## Quick start

```bash
git clone https://github.com/Henedo/transparency.git
cd transparency
node bin/henedo-verify.js
```

Or, without cloning:

```bash
npx github:Henedo/transparency
```

It needs Node.js 22 or later and installs nothing: the verifier uses only Node's own `crypto` and `fetch`. A full check downloads every signed file, about 1,200 files and 32 MB, and takes a few seconds.

```text
Henedo build verification

  Site        https://henedo.com
  Build       1796404610314-ddcfd7ee  signed 2026-12-04 17:16 UTC
  Key         e1a8 3bb3 6f7c 0133 6991 aa6a 4a69 44d1…  keys/transparency-key.pub
  Signature   ✓ valid Ed25519 signature
  Public log  ✓ holds this exact signed manifest  published 2026-12-04 17:16 UTC
  Files       ✓ 1222 of 1222 match  32.1 MB in 2.6 s

  PASS  Every file https://henedo.com served to this machine is byte for byte the file Henedo signed
        for build 1796404610314-ddcfd7ee, and the public log holds the same signed manifest.
```

## What it checks

| Step | What happens | Fails when |
| :-- | :-- | :-- |
| **1. Signature** | Fetches `/transparency-manifest.json` and `/transparency-manifest.sig` and verifies the Ed25519 signature over the exact manifest bytes with the [pinned key](keys/). Nothing in the manifest is read before the signature checks out. | The signature does not verify under the pinned key. |
| **2. Files** | Downloads every file the manifest lists and compares its size and SHA-384. Redirects are refused, and a response that grows past its signed size is cut off and counted as different. | Any file differs. |
| **3. Public log** | Reads the log's entry for the same build. The entry must hold the same manifest bytes and the same signature, and that signature must verify too: an entry's presence alone proves nothing. | The log holds different bytes for the build, or does not list it. This is how split serving shows up: a correctly signed release that was never published. |
| **4. Published key** | Compares the key henedo.com serves at `/.well-known/transparency-key.pub` with the pinned one. | Never. A difference is reported as a note, because the pinned key already decided step 1. |

### Verdicts

| Verdict | Exit status | Meaning |
| :-- | :-: | :-- |
| **PASS** | `0` | Every file in scope matched, and the public log holds the same signed manifest. |
| **FAIL** | `1` | A signature, a file or the log disagrees with what Henedo signed. The report names what. |
| **INCONCLUSIVE** | `2` | Something could not be checked: the network failed, a file could not be fetched, or the log was skipped or unreachable. Never reported as a pass. |
| | `64` | The command line was not understood. |

## Commands

| Command | What it does |
| :-- | :-- |
| `henedo-verify` | Verifies the live site (the same as `henedo-verify site`). |
| `henedo-verify --scope code` | Checks only what runs: scripts, styles and WebAssembly. |
| `henedo-verify dir <path>` | Verifies a copy of a release saved on disk, such as a mirror you made earlier. Links are never followed in place of files. |
| `henedo-verify build <build-id>` | Verifies one release's entry in the public log. Add `--dir <path>` to compare a saved copy against it. |
| `henedo-verify log` | Lists the newest releases in the public log, each with its signature checked. |
| `henedo-verify key` | Shows the pinned key and its fingerprint, and compares it with the one henedo.com serves. |

Every command takes `--json` for a machine-readable report. Run `henedo-verify --help` for every option.

## The witness

Checking once proves little about yesterday. So a [scheduled workflow](.github/workflows/witness.yml) runs `henedo-verify` against henedo.com from GitHub's infrastructure every six hours. The first time it sees a release, or a new verdict for one, it appends a line to [`builds.jsonl`](https://github.com/Henedo/transparency/blob/witness/builds.jsonl) on the `witness` branch: the build id, when it was signed and first seen, the verdict, the log status and the SHA-256 of the signed manifest.

That ledger is a record kept outside Henedo's own infrastructure. If the public log were ever rewritten, its entries would stop matching the digests recorded here. The badge at the top of this page shows the latest run.

The workflow is split so that the job reaching the network can read but never write, and the job that writes the ledger runs no verification.

## What a pass means

A pass means the files this machine received are byte for byte the files Henedo signed for that release, and that the release is in the public log. It has limits, and they matter:

- **It does not prove the signed code is honest.** Henedo's key signs Henedo's code, and a harmful release signed with that key would pass. What signing buys is that such a release could not be quiet: it would be in the public log and in the witness ledger, permanently, for anyone to examine.
- **It describes what was served to you, now.** It cannot see what another visitor was served. A release aimed at one person shows up only when that person checks, which is why the same check runs in the browser at [henedo.com/transparency](https://henedo.com/transparency/).
- **It checks files fetched now,** not the bytes a browser tab already ran.
- **The release signature is Ed25519.** A post-quantum release signature is still to do, as the [security whitepaper](https://github.com/Henedo/security/blob/main/WHITEPAPER.md) states.

## Use it in your own code

```bash
npm install github:Henedo/transparency
```

```js
import { verifySite } from '@henedo/transparency'

const report = await verifySite()
if (report.verdict !== 'pass') {
  console.error(report.summary)
  process.exitCode = 1
}
```

`verifySite`, `verifyDirectory`, `verifyLoggedBuild`, `listBuilds` and `inspectKey` return the same reports the command line prints with `--json`.

## The release format

The manifest is JSON. Its signature is the base64 Ed25519 signature over its exact bytes, served beside it as `transparency-manifest.sig`.

```json
{
  "version": 1,
  "timestamp": "2026-12-04T17:16:50.314Z",
  "buildId": "1796404610314-ddcfd7ee",
  "publicKey": "MCowBQYDK2VwAyEAD/ESGN7zJSQ8+pk6KHuDb2g/MuIwfivQ+v3N28jw8w4=",
  "assets": [
    { "path": "index.html", "sha384": "sha384-…", "size": 391258 },
    { "path": "assets/index-3f9a2c.js", "sha384": "sha384-…", "size": 48211 }
  ]
}
```

Each path is relative to the site's origin and served at `https://henedo.com/<path>`. The same digests appear as Subresource Integrity attributes on the pages' script and stylesheet tags. The public log is the `transparency_manifests` table, which anyone can read; [`src/constants.js`](src/constants.js) holds its address.

## Development

```bash
npm ci
npm test            # 81 tests against local stand-ins for the site and the log
npm run typecheck   # the JavaScript is type-checked through its JSDoc
```

The tests never reach the network. CI also runs the verifier against henedo.com with each change.

## Reporting a vulnerability

If you find a flaw in this tool or in how Henedo signs and publishes releases, email [security@henedo.com](mailto:security@henedo.com). Please do not open a public issue. The [security policy](https://github.com/Henedo/.github/blob/main/SECURITY.md) has the details.

## License

[Apache License 2.0](LICENSE). "Henedo" and the Henedo logo are trademarks of Henedo Inc. and are not covered by the license.
