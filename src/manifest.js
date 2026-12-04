// @ts-check
import { createHash, verify } from 'node:crypto'
import { LIMITS } from './constants.js'

/**
 * @typedef {object} ManifestAsset
 * @property {string} path Relative to the site's origin, for example `assets/index-3f9a.js`.
 * @property {string} sha384 Subresource Integrity form: `sha384-` and the base64 digest.
 * @property {number} size In bytes.
 */

/**
 * @typedef {object} Manifest
 * @property {1} version
 * @property {string} timestamp When the release was signed (ISO 8601).
 * @property {string} buildId
 * @property {string} publicKey Base64 SubjectPublicKeyInfo of the signing key, as the manifest states it.
 * @property {ManifestAsset[]} assets
 */

export class ManifestError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message)
    this.name = 'ManifestError'
  }
}

export const BUILD_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
const SRI_SHA384 = /^sha384-[A-Za-z0-9+/]{64}$/
const ED25519_SIGNATURE = /^[A-Za-z0-9+/]{86}==$/
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/
const UNSAFE_PATH_CHARACTERS = /[\u0000-\u001f\u007f\\%?#]/

/**
 * Decode a base64 Ed25519 signature (64 bytes).
 *
 * @param {string} text
 * @returns {Buffer}
 */
export function parseSignature(text) {
  const trimmed = text.trim()
  if (!ED25519_SIGNATURE.test(trimmed)) throw new ManifestError('The signature is not a base64 Ed25519 signature.')
  return Buffer.from(trimmed, 'base64')
}

/**
 * Check an Ed25519 signature over the exact manifest bytes.
 *
 * @param {Uint8Array} manifestBytes
 * @param {Buffer} signature
 * @param {import('node:crypto').KeyObject} key
 */
export function verifyManifestSignature(manifestBytes, signature, key) {
  try {
    return verify(null, manifestBytes, key, signature)
  } catch {
    return false
  }
}

/**
 * Whether `path` is a plain relative path that cannot leave the site or a
 * directory it is resolved against.
 *
 * @param {unknown} path
 * @returns {path is string}
 */
export function isSafeAssetPath(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > LIMITS.pathLength) return false
  if (path.startsWith('/') || UNSAFE_PATH_CHARACTERS.test(path)) return false
  return path.split('/').every(segment => segment !== '' && segment !== '.' && segment !== '..')
}

/**
 * Parse and validate manifest bytes. Call only after the signature verified:
 * the shape of an unsigned manifest says nothing.
 *
 * @param {Uint8Array} bytes
 * @returns {Manifest}
 */
export function parseManifest(bytes) {
  /** @type {unknown} */
  let value
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch {
    throw new ManifestError('The manifest is not valid UTF-8 JSON.')
  }
  if (!isRecord(value)) throw new ManifestError('The manifest is not a JSON object.')
  const { version, timestamp, buildId, publicKey, assets } = value
  if (version !== 1) throw new ManifestError(`Manifest version ${JSON.stringify(version)} is not one this tool reads.`)
  if (typeof buildId !== 'string' || !BUILD_ID.test(buildId)) throw new ManifestError('The manifest has no valid build id.')
  if (typeof timestamp !== 'string' || Number.isNaN(Date.parse(timestamp))) throw new ManifestError('The manifest has no valid timestamp.')
  if (typeof publicKey !== 'string' || !BASE64.test(publicKey)) throw new ManifestError('The manifest has no valid public key.')
  if (!Array.isArray(assets) || assets.length === 0 || assets.length > LIMITS.assets) {
    throw new ManifestError('The manifest has no valid list of files.')
  }

  const seen = new Set()
  /** @type {ManifestAsset[]} */
  const parsed = []
  for (const asset of assets) {
    if (!isRecord(asset)) throw new ManifestError('A manifest entry is not an object.')
    const { path, sha384, size } = asset
    if (!isSafeAssetPath(path)) throw new ManifestError(`The manifest lists an unsafe path: ${JSON.stringify(path)}.`)
    if (seen.has(path)) throw new ManifestError(`The manifest lists ${path} twice.`)
    if (typeof sha384 !== 'string' || !SRI_SHA384.test(sha384)) throw new ManifestError(`The manifest has no valid SHA-384 for ${path}.`)
    if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0 || size > LIMITS.assetBytes) {
      throw new ManifestError(`The manifest has no valid size for ${path}.`)
    }
    seen.add(path)
    parsed.push({ path, sha384, size })
  }
  return { version: 1, timestamp, buildId, publicKey, assets: parsed }
}

/**
 * The URL a site serves `path` at, each segment percent-encoded.
 *
 * @param {string} origin
 * @param {string} path
 */
export function assetUrl(origin, path) {
  return `${origin}/${path.split('/').map(encodeURIComponent).join('/')}`
}

/** @param {Uint8Array} bytes */
export function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}
