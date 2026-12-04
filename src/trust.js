// @ts-check
import { createHash, createPublicKey } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { LIMITS } from './constants.js'

/**
 * The release-signing key this repository pins. It is the trust anchor of
 * every check: a manifest counts only if it verifies under this key, never
 * under a key the checked site offers about itself.
 */
export const PINNED_KEY_PATH = fileURLToPath(new URL('../keys/transparency-key.pub', import.meta.url))

/**
 * @typedef {object} TrustedKey
 * @property {import('node:crypto').KeyObject} key
 * @property {string} spki Base64 SubjectPublicKeyInfo, the form Henedo's manifests carry.
 * @property {string} fingerprint Lowercase hex SHA-256 of the DER SubjectPublicKeyInfo.
 * @property {string} source Where the key came from, for reports.
 */

export class KeyError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message)
    this.name = 'KeyError'
  }
}

/**
 * Read an Ed25519 public key written as PEM or as bare base64 SubjectPublicKeyInfo.
 *
 * @param {string} text
 * @param {string} source
 * @returns {TrustedKey}
 */
export function parsePublicKey(text, source) {
  const trimmed = text.trim()
  /** @type {import('node:crypto').KeyObject} */
  let key
  try {
    if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) {
      key = createPublicKey(trimmed)
    } else if (/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
      key = createPublicKey({ key: Buffer.from(trimmed, 'base64'), format: 'der', type: 'spki' })
    } else {
      throw new KeyError('not PEM or base64')
    }
  } catch {
    throw new KeyError(`${source} is not a readable public key.`)
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new KeyError(`${source} is a ${key.asymmetricKeyType ?? 'unknown'} key; Henedo signs releases with Ed25519.`)
  }
  const der = key.export({ format: 'der', type: 'spki' })
  return {
    key,
    spki: der.toString('base64'),
    fingerprint: createHash('sha256').update(der).digest('hex'),
    source,
  }
}

/**
 * @param {string} path
 * @returns {TrustedKey}
 */
export function loadKeyFile(path) {
  let size
  try {
    const stats = statSync(path)
    if (!stats.isFile()) throw new KeyError(`${path} is not a file.`)
    size = stats.size
  } catch (error) {
    if (error instanceof KeyError) throw error
    throw new KeyError(`No key file at ${path}.`)
  }
  if (size > LIMITS.keyBytes) throw new KeyError(`${path} is too large to be a public key.`)
  return parsePublicKey(readFileSync(path, 'utf8'), path)
}

/** @returns {TrustedKey} */
export function loadPinnedKey() {
  const key = loadKeyFile(PINNED_KEY_PATH)
  return { ...key, source: 'keys/transparency-key.pub' }
}

/**
 * The fingerprint written in groups of four, easier to compare by eye.
 *
 * @param {string} fingerprint
 */
export function groupFingerprint(fingerprint) {
  return fingerprint.match(/.{1,4}/g)?.join(' ') ?? fingerprint
}
