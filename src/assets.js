// @ts-check
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { lstat, realpath } from 'node:fs/promises'
import { resolve, sep } from 'node:path'
import { FetchError, hashUrl, withRetry } from './http.js'
import { assetUrl } from './manifest.js'

/**
 * @typedef {'all' | 'code'} Scope
 * `all` checks every file the manifest lists. `code` checks only what runs:
 * scripts, styles and WebAssembly.
 */

/**
 * @typedef {object} Mismatch
 * @property {string} path
 * @property {'hash' | 'size'} reason
 * @property {string} expected
 * @property {string} actual
 */

/**
 * @typedef {object} Unavailable
 * @property {string} path
 * @property {string} reason
 */

/**
 * @typedef {object} FileResults
 * @property {Scope} scope
 * @property {number} total Files in scope.
 * @property {number} matched
 * @property {number} bytes Bytes read and hashed.
 * @property {number} durationMs
 * @property {Mismatch[]} mismatched
 * @property {Unavailable[]} unavailable
 */

/**
 * @typedef {object} CheckOptions
 * @property {number} concurrency
 * @property {number} timeoutMs
 * @property {readonly number[]} retryDelaysMs
 * @property {(done: number, total: number) => void} [onProgress]
 */

const CODE_EXTENSIONS = /\.(?:m?js|css|wasm)$/i

/**
 * @param {import('./manifest.js').ManifestAsset[]} assets
 * @param {Scope} scope
 */
export function selectAssets(assets, scope) {
  return scope === 'code' ? assets.filter(asset => CODE_EXTENSIONS.test(asset.path)) : assets
}

/**
 * Download every asset from `origin` and compare it with the manifest.
 *
 * @param {string} origin
 * @param {import('./manifest.js').ManifestAsset[]} assets
 * @param {Scope} scope
 * @param {CheckOptions} options
 * @returns {Promise<FileResults>}
 */
export function checkRemoteAssets(origin, assets, scope, options) {
  return checkAll(assets, scope, options, async asset => {
    try {
      const actual = await withRetry(
        () => hashUrl(assetUrl(origin, asset.path), { timeoutMs: options.timeoutMs, maxBytes: asset.size }),
        options.retryDelaysMs,
      )
      return { kind: 'hashed', ...actual }
    } catch (error) {
      if (error instanceof FetchError && error.kind === 'too-large') return { kind: 'too-large' }
      return { kind: 'unavailable', reason: error instanceof Error ? error.message : String(error) }
    }
  })
}

/**
 * Hash every asset under `directory` and compare it with the manifest. Paths
 * were validated when the manifest was parsed; links are still refused, so a
 * file outside the directory is never read in its place.
 *
 * @param {string} directory
 * @param {import('./manifest.js').ManifestAsset[]} assets
 * @param {Scope} scope
 * @param {CheckOptions} options
 * @returns {Promise<FileResults>}
 */
export async function checkLocalAssets(directory, assets, scope, options) {
  const root = await realpath(directory)
  return checkAll(assets, scope, options, async asset => {
    const path = resolve(root, ...asset.path.split('/'))
    if (!path.startsWith(root + sep)) return { kind: 'unavailable', reason: 'outside the directory' }
    try {
      const stats = await lstat(path)
      if (stats.isSymbolicLink()) return { kind: 'unavailable', reason: 'a link, not a file' }
      if (!stats.isFile()) return { kind: 'unavailable', reason: 'not a file' }
      if (stats.size > asset.size) return { kind: 'too-large' }
      if ((await realpath(path)) !== path) return { kind: 'unavailable', reason: 'reached through a link' }
      return { kind: 'hashed', ...(await hashFile(path)) }
    } catch (error) {
      const code = error && typeof error === 'object' && 'code' in error ? error.code : undefined
      return { kind: 'unavailable', reason: code === 'ENOENT' ? 'missing' : error instanceof Error ? error.message : String(error) }
    }
  })
}

/**
 * @typedef {{ kind: 'hashed', size: number, sha384: string } | { kind: 'too-large' } | { kind: 'unavailable', reason: string }} Observation
 */

/**
 * @param {import('./manifest.js').ManifestAsset[]} assets
 * @param {Scope} scope
 * @param {CheckOptions} options
 * @param {(asset: import('./manifest.js').ManifestAsset) => Promise<Observation>} observe
 * @returns {Promise<FileResults>}
 */
async function checkAll(assets, scope, options, observe) {
  const started = performance.now()
  const selected = selectAssets(assets, scope)
  /** @type {FileResults} */
  const results = { scope, total: selected.length, matched: 0, bytes: 0, durationMs: 0, mismatched: [], unavailable: [] }
  let next = 0
  let done = 0

  async function worker() {
    while (next < selected.length) {
      const asset = selected[next++]
      const observed = await observe(asset)
      if (observed.kind === 'unavailable') {
        results.unavailable.push({ path: asset.path, reason: observed.reason })
      } else if (observed.kind === 'too-large') {
        results.mismatched.push({ path: asset.path, reason: 'size', expected: `${asset.size} bytes`, actual: `more than ${asset.size} bytes` })
      } else {
        results.bytes += observed.size
        if (observed.size !== asset.size) {
          results.mismatched.push({ path: asset.path, reason: 'size', expected: `${asset.size} bytes`, actual: `${observed.size} bytes` })
        } else if (observed.sha384 !== asset.sha384) {
          results.mismatched.push({ path: asset.path, reason: 'hash', expected: asset.sha384, actual: observed.sha384 })
        } else {
          results.matched++
        }
      }
      options.onProgress?.(++done, selected.length)
    }
  }

  const workers = Math.max(1, Math.min(options.concurrency, selected.length))
  await Promise.all(Array.from({ length: workers }, worker))
  results.mismatched.sort(byPath)
  results.unavailable.sort(byPath)
  results.durationMs = Math.round(performance.now() - started)
  return results
}

/**
 * @param {string} path
 * @returns {Promise<{ size: number, sha384: string }>}
 */
function hashFile(path) {
  return new Promise((resolvePromise, reject) => {
    const hash = createHash('sha384')
    let size = 0
    createReadStream(path)
      .on('data', chunk => { size += chunk.length; hash.update(chunk) })
      .on('error', reject)
      .on('end', () => resolvePromise({ size, sha384: `sha384-${hash.digest('base64')}` }))
  })
}

/**
 * @param {{ path: string }} a
 * @param {{ path: string }} b
 */
function byPath(a, b) {
  return a.path < b.path ? -1 : a.path > b.path ? 1 : 0
}
