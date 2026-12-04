// @ts-check
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { KeyError, PINNED_KEY_PATH, groupFingerprint, loadPinnedKey, parsePublicKey } from '../src/trust.js'

describe('the pinned key', () => {
  it('is an Ed25519 key', () => {
    const key = loadPinnedKey()
    assert.equal(key.key.asymmetricKeyType, 'ed25519')
    assert.equal(key.source, 'keys/transparency-key.pub')
  })

  it('has the fingerprint keys/README.md publishes', () => {
    const readme = readFileSync(new URL('../keys/README.md', import.meta.url), 'utf8')
    assert.ok(readme.includes(loadPinnedKey().fingerprint), 'keys/README.md must state the pinned key\'s SHA-256')
  })

  it('fingerprints the DER SubjectPublicKeyInfo, as `openssl pkey -pubin -outform DER | shasum -a 256` does', () => {
    const pem = readFileSync(PINNED_KEY_PATH, 'utf8')
    const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64')
    assert.equal(loadPinnedKey().fingerprint, createHash('sha256').update(der).digest('hex'))
  })
})

describe('parsePublicKey', () => {
  const { publicKey } = generateKeyPairSync('ed25519')
  const pem = publicKey.export({ format: 'pem', type: 'spki' }).toString()
  const base64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64')

  it('reads PEM and bare base64 alike', () => {
    assert.equal(parsePublicKey(pem, 'pem').fingerprint, parsePublicKey(base64, 'b64').fingerprint)
    assert.equal(parsePublicKey(pem, 'pem').spki, base64)
  })

  it('refuses keys of other types', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'pem', type: 'spki' }).toString()
    const x25519 = generateKeyPairSync('x25519').publicKey.export({ format: 'pem', type: 'spki' }).toString()
    assert.throws(() => parsePublicKey(rsa, 'rsa'), KeyError)
    assert.throws(() => parsePublicKey(x25519, 'x25519'), KeyError)
  })

  it('refuses text that is not a key', () => {
    assert.throws(() => parsePublicKey('hello', 'text'), KeyError)
    assert.throws(() => parsePublicKey('AAAA', 'short'), KeyError)
  })
})

describe('groupFingerprint', () => {
  it('splits into groups of four', () => {
    assert.equal(groupFingerprint('e1a83bb36f7c'), 'e1a8 3bb3 6f7c')
  })
})
