# The pinned release-signing key

[`transparency-key.pub`](transparency-key.pub) is the Ed25519 public key that verifies Henedo's release manifests. Every check `henedo-verify` makes starts from this file, never from a key the checked site offers about itself.

| | |
| :-- | :-- |
| **Algorithm** | Ed25519 |
| **Purpose** | Verifies the signed manifest of every production release. It signs nothing else and cannot encrypt. |
| **SubjectPublicKeyInfo** | `MCowBQYDK2VwAyEAD/ESGN7zJSQ8+pk6KHuDb2g/MuIwfivQ+v3N28jw8w4=` |
| **SHA-256 of the DER key** | `e1a83bb36f7c01336991aa6a4a6944d1cbf84015768bb5aa2176f0d351907ac4` |
| **Private key** | Kept offline by Henedo. It is never placed on a build server or in a hosted pipeline; signing refuses to run where one is detected. |

## Check it yourself

A pinned key is only as good as your reason to believe it. Compare the fingerprint above through routes that do not depend on each other:

```bash
# This repository
openssl pkey -pubin -in keys/transparency-key.pub -outform DER | shasum -a 256

# The copy henedo.com serves
curl -s https://henedo.com/.well-known/transparency-key.pub | openssl pkey -pubin -outform DER | shasum -a 256

# The key the live manifest names
curl -s https://henedo.com/transparency-manifest.json | grep -o '"publicKey": "[^"]*"'
```

The same key is also published in [Henedo/security](https://github.com/Henedo/security/tree/main/trust-anchors) and compiled into every release of the Henedo web client. `henedo-verify key` compares the pinned key with the one henedo.com serves.

## If the key changes

A new key lands here as a reviewed commit that says why it changed. The key it replaces moves to `keys/retired/` with the dates it was in use, so releases it signed stay checkable. A manifest signed by any other key fails verification, whatever the site serving it says.
