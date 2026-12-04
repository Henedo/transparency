// @ts-check
import { LIMITS, LOG_TABLE_PATH } from './constants.js'
import { getBytes, withRetry } from './http.js'
import { BUILD_ID, parseSignature, verifyManifestSignature } from './manifest.js'

/**
 * @typedef {object} LogEndpoint
 * @property {string} url Base URL of the log's REST service.
 * @property {string} key Publishable key the REST service expects.
 */

/**
 * @typedef {object} LogRow
 * @property {string} buildId
 * @property {string} signature
 * @property {string} manifestJson The exact signed manifest bytes, as text.
 * @property {string | null} publishedAt
 */

/**
 * Outcome of comparing a manifest with the public log. Only `verified` is a
 * pass; `unavailable` and `skipped` are inconclusive, never a pass.
 *
 * @typedef {'verified' | 'mismatch' | 'not_found' | 'unavailable' | 'skipped'} LogStatus
 */

/**
 * @typedef {object} LogRequestOptions
 * @property {number} timeoutMs
 * @property {readonly number[]} retryDelaysMs
 */

export class LogError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message)
    this.name = 'LogError'
  }
}

const COLUMNS = 'build_id,signature,manifest_json,created_at'

/**
 * The log's row for one build, or null when the log has none.
 *
 * @param {LogEndpoint} endpoint
 * @param {string} buildId
 * @param {LogRequestOptions} options
 * @returns {Promise<LogRow | null>}
 */
export async function fetchLogRow(endpoint, buildId, options) {
  if (!BUILD_ID.test(buildId)) throw new LogError(`${JSON.stringify(buildId)} is not a build id.`)
  const query = new URLSearchParams({ build_id: `eq.${buildId}`, select: COLUMNS })
  const rows = await query_(endpoint, query, LIMITS.logRowBytes, options)
  if (rows.length === 0) return null
  if (rows.length > 1) throw new LogError(`The log returned ${rows.length} rows for build ${buildId}.`)
  const row = rows[0]
  if (row.buildId !== buildId) throw new LogError('The log answered with a different build.')
  return row
}

/**
 * The newest builds in the log, newest first.
 *
 * @param {LogEndpoint} endpoint
 * @param {number} limit
 * @param {LogRequestOptions} options
 * @returns {Promise<LogRow[]>}
 */
export async function listLogRows(endpoint, limit, options) {
  const query = new URLSearchParams({ select: COLUMNS, order: 'created_at.desc', limit: String(limit) })
  return query_(endpoint, query, LIMITS.logListBytes, options)
}

/**
 * Compare a manifest that already verified with the log's row for its build.
 * The row must hold the same bytes and the same signature, and that signature
 * must verify under the trusted key: a row's presence alone proves nothing.
 *
 * @param {LogEndpoint} endpoint
 * @param {{ buildId: string, manifestText: string, signature: string }} served
 * @param {import('node:crypto').KeyObject} key
 * @param {LogRequestOptions} options
 * @returns {Promise<{ status: LogStatus, detail: string | null, publishedAt: string | null }>}
 */
export async function crossCheckLog(endpoint, served, key, options) {
  /** @type {LogRow | null} */
  let row
  try {
    row = await fetchLogRow(endpoint, served.buildId, options)
  } catch (error) {
    return { status: 'unavailable', detail: error instanceof Error ? error.message : String(error), publishedAt: null }
  }
  if (!row) return { status: 'not_found', detail: null, publishedAt: null }
  if (row.signature.trim() !== served.signature.trim()) {
    return { status: 'mismatch', detail: 'The log holds a different signature for this build.', publishedAt: row.publishedAt }
  }
  if (row.manifestJson !== served.manifestText) {
    return { status: 'mismatch', detail: 'The log holds different manifest bytes for this build.', publishedAt: row.publishedAt }
  }
  if (!rowSignatureIsValid(row, key)) {
    return { status: 'mismatch', detail: 'The log row does not verify under the trusted key.', publishedAt: row.publishedAt }
  }
  return { status: 'verified', detail: null, publishedAt: row.publishedAt }
}

/**
 * @param {LogRow} row
 * @param {import('node:crypto').KeyObject} key
 */
export function rowSignatureIsValid(row, key) {
  try {
    return verifyManifestSignature(Buffer.from(row.manifestJson, 'utf8'), parseSignature(row.signature), key)
  } catch {
    return false
  }
}

/**
 * @param {LogEndpoint} endpoint
 * @param {URLSearchParams} query
 * @param {number} maxBytes
 * @param {LogRequestOptions} options
 * @returns {Promise<LogRow[]>}
 */
async function query_(endpoint, query, maxBytes, options) {
  const url = `${endpoint.url}${LOG_TABLE_PATH}?${query}`
  const bytes = await withRetry(
    () => getBytes(url, {
      timeoutMs: options.timeoutMs,
      maxBytes,
      headers: { apikey: endpoint.key, authorization: `Bearer ${endpoint.key}`, accept: 'application/json' },
    }),
    options.retryDelaysMs,
  )
  /** @type {unknown} */
  let value
  try {
    value = JSON.parse(bytes.toString('utf8'))
  } catch {
    throw new LogError('The log did not answer with JSON.')
  }
  if (!Array.isArray(value)) throw new LogError('The log did not answer with a list.')
  return value.map(toRow)
}

/**
 * @param {unknown} value
 * @returns {LogRow}
 */
function toRow(value) {
  if (typeof value !== 'object' || value === null) throw new LogError('The log returned a malformed row.')
  const { build_id: buildId, signature, manifest_json: manifestJson, created_at: publishedAt } = /** @type {Record<string, unknown>} */ (value)
  if (typeof buildId !== 'string' || typeof signature !== 'string' || typeof manifestJson !== 'string') {
    throw new LogError('The log returned a malformed row.')
  }
  return { buildId, signature, manifestJson, publishedAt: typeof publishedAt === 'string' ? publishedAt : null }
}
