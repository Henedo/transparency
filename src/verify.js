// @ts-check
import { readFile, stat } from 'node:fs/promises'
import { join } from 'node:path'
import { checkLocalAssets, checkRemoteAssets } from './assets.js'
import { DEFAULT_LOG, DEFAULT_ORIGIN, DEFAULTS, LIMITS, MANIFEST_PATH, SERVED_KEY_PATH, SIGNATURE_PATH, TOOL } from './constants.js'
import { describeError, getBytes, withRetry } from './http.js'
import { crossCheckLog, fetchLogRow, listLogRows, rowSignatureIsValid } from './log.js'
import { ManifestError, parseManifest, parseSignature, sha256Hex, verifyManifestSignature } from './manifest.js'
import { loadPinnedKey, parsePublicKey } from './trust.js'

/** @typedef {'pass' | 'fail' | 'inconclusive'} Verdict */

/**
 * @typedef {object} Report
 * @property {{ name: string, version: string }} tool
 * @property {'site' | 'dir' | 'build'} command
 * @property {string} target The site, directory or log that was checked.
 * @property {string} checkedAt
 * @property {Verdict} verdict
 * @property {string} summary One sentence that explains the verdict.
 * @property {{ fingerprint: string, source: string }} key The key the check trusted.
 * @property {'valid' | 'invalid' | 'unavailable'} signature
 * @property {null | { buildId: string, timestamp: string, assetCount: number, sha256: string, statesTrustedKey: boolean }} manifest
 * @property {{ status: import('./log.js').LogStatus, detail: string | null, publishedAt: string | null }} log
 * @property {null | import('./assets.js').FileResults} files
 * @property {string[]} notes Observations that do not change the verdict.
 */

/**
 * @typedef {object} CommonOptions
 * @property {import('./trust.js').TrustedKey} [trustedKey] Defaults to the pinned key.
 * @property {import('./log.js').LogEndpoint | null} [log] The public log, or null to skip the cross-check.
 * @property {number} [timeoutMs]
 * @property {readonly number[]} [retryDelaysMs]
 * @property {number} [concurrency]
 * @property {import('./assets.js').Scope} [scope]
 * @property {(done: number, total: number) => void} [onProgress]
 * @property {() => Date} [now]
 */

/**
 * Verify a live site: fetch its signed manifest, check the signature against
 * the trusted key, compare every file it serves with the manifest, and check
 * that the public log holds the same signed manifest.
 *
 * @param {CommonOptions & { origin?: string }} [options]
 * @returns {Promise<Report>}
 */
export async function verifySite(options = {}) {
  const settings = resolve_(options)
  const origin = normalizeOrigin(options.origin ?? DEFAULT_ORIGIN)
  const report = startReport('site', origin, settings)
  const request = { timeoutMs: settings.timeoutMs }

  /** @type {[Buffer, Buffer]} */
  let fetched
  try {
    fetched = await Promise.all([
      withRetry(() => getBytes(`${origin}/${MANIFEST_PATH}`, { ...request, maxBytes: LIMITS.manifestBytes }), settings.retryDelaysMs),
      withRetry(() => getBytes(`${origin}/${SIGNATURE_PATH}`, { ...request, maxBytes: LIMITS.signatureBytes }), settings.retryDelaysMs),
    ])
  } catch (error) {
    return finish(report, 'inconclusive', `The signed manifest could not be fetched from ${origin} (${describeError(error)}), so nothing was checked.`)
  }

  const signed = openSignedManifest(report, fetched[0], fetched[1].toString('utf8'), settings.trustedKey)
  if (!signed) return report

  const [files, log, servedKey] = await Promise.all([
    checkRemoteAssets(origin, signed.manifest.assets, settings.scope, settings),
    settings.log ? crossCheckLog(settings.log, signed, settings.trustedKey.key, settings) : skippedLog(),
    compareServedKey(origin, settings),
  ])
  report.files = files
  report.log = log
  if (servedKey) report.notes.push(servedKey)
  return decide(report, `${origin} served to this machine`)
}

/**
 * Verify a copy of a build on disk, such as a saved mirror of the site.
 *
 * @param {string} directory
 * @param {CommonOptions & { manifestPath?: string, signaturePath?: string }} [options]
 * @returns {Promise<Report>}
 */
export async function verifyDirectory(directory, options = {}) {
  const settings = resolve_(options)
  const report = startReport('dir', directory, settings)
  try {
    if (!(await stat(directory)).isDirectory()) return finish(report, 'inconclusive', `${directory} is not a directory.`)
  } catch {
    return finish(report, 'inconclusive', `There is no directory at ${directory}.`)
  }

  /** @type {[Buffer, Buffer]} */
  let read
  try {
    read = await Promise.all([
      readBounded(options.manifestPath ?? join(directory, MANIFEST_PATH), LIMITS.manifestBytes),
      readBounded(options.signaturePath ?? join(directory, SIGNATURE_PATH), LIMITS.signatureBytes),
    ])
  } catch (error) {
    return finish(report, 'inconclusive', `The signed manifest could not be read (${describeError(error)}), so nothing was checked.`)
  }

  const signed = openSignedManifest(report, read[0], read[1].toString('utf8'), settings.trustedKey)
  if (!signed) return report

  const [files, log] = await Promise.all([
    checkLocalAssets(directory, signed.manifest.assets, settings.scope, settings),
    settings.log ? crossCheckLog(settings.log, signed, settings.trustedKey.key, settings) : skippedLog(),
  ])
  report.files = files
  report.log = log
  return decide(report, `in ${directory}`)
}

/**
 * Verify one build's entry in the public log, and optionally a copy of that
 * build on disk against it.
 *
 * @param {string} buildId
 * @param {CommonOptions & { directory?: string }} [options]
 * @returns {Promise<Report>}
 */
export async function verifyLoggedBuild(buildId, options = {}) {
  const settings = resolve_(options)
  const endpoint = settings.log ?? DEFAULT_LOG
  const report = startReport('build', endpoint.url, settings)

  /** @type {import('./log.js').LogRow | null} */
  let row
  try {
    row = await fetchLogRow(endpoint, buildId, settings)
  } catch (error) {
    report.log = { status: 'unavailable', detail: describeError(error), publishedAt: null }
    return finish(report, 'inconclusive', `The public log could not be read (${describeError(error)}).`)
  }
  if (!row) {
    report.log = { status: 'not_found', detail: null, publishedAt: null }
    return finish(report, 'fail', `The public log has no build ${buildId}.`)
  }

  const signed = openSignedManifest(report, Buffer.from(row.manifestJson, 'utf8'), row.signature, settings.trustedKey)
  if (!signed) return report
  report.log = { status: 'verified', detail: null, publishedAt: row.publishedAt }

  if (!options.directory) {
    report.notes.push('No files were compared. Add --dir to check a copy of this build against it.')
    report.verdict = 'pass'
    report.summary = `The public log's entry for build ${buildId} is signed by the trusted key and lists ${signed.manifest.assets.length} files.`
    return report
  }

  report.files = await checkLocalAssets(options.directory, signed.manifest.assets, settings.scope, settings)
  return decide(report, `in ${options.directory}`)
}

/**
 * @typedef {object} LoggedBuild
 * @property {string} buildId
 * @property {string | null} timestamp
 * @property {string | null} publishedAt
 * @property {number | null} assetCount
 * @property {string} sha256
 * @property {boolean} signatureValid
 */

/**
 * The newest builds in the public log, each with its signature checked.
 *
 * @param {CommonOptions & { limit?: number }} [options]
 * @returns {Promise<{ log: string, key: { fingerprint: string, source: string }, builds: LoggedBuild[] }>}
 */
export async function listBuilds(options = {}) {
  const settings = resolve_(options)
  const endpoint = settings.log ?? DEFAULT_LOG
  const limit = Math.min(Math.max(options.limit ?? DEFAULTS.listLimit, 1), LIMITS.logListRows)
  const rows = await listLogRows(endpoint, limit, settings)
  const builds = rows.map(row => {
    const signatureValid = rowSignatureIsValid(row, settings.trustedKey.key)
    let timestamp = null
    let assetCount = null
    if (signatureValid) {
      try {
        const manifest = parseManifest(Buffer.from(row.manifestJson, 'utf8'))
        timestamp = manifest.timestamp
        assetCount = manifest.assets.length
      } catch { /* a signed but unreadable manifest is reported by its null fields */ }
    }
    return { buildId: row.buildId, timestamp, publishedAt: row.publishedAt, assetCount, sha256: sha256Hex(Buffer.from(row.manifestJson, 'utf8')), signatureValid }
  })
  return { log: endpoint.url, key: keySummary(settings.trustedKey), builds }
}

/**
 * The trusted key, and whether the site serves and signs with the same one.
 *
 * @param {CommonOptions & { origin?: string }} [options]
 */
export async function inspectKey(options = {}) {
  const settings = resolve_(options)
  const origin = normalizeOrigin(options.origin ?? DEFAULT_ORIGIN)
  const trusted = settings.trustedKey
  /** @type {{ fingerprint: string | null, matches: boolean | null, error: string | null }} */
  const served = { fingerprint: null, matches: null, error: null }
  try {
    const bytes = await withRetry(() => getBytes(`${origin}/${SERVED_KEY_PATH}`, { timeoutMs: settings.timeoutMs, maxBytes: LIMITS.keyBytes }), settings.retryDelaysMs)
    const key = parsePublicKey(bytes.toString('utf8'), `${origin}/${SERVED_KEY_PATH}`)
    served.fingerprint = key.fingerprint
    served.matches = key.fingerprint === trusted.fingerprint
  } catch (error) {
    served.error = describeError(error)
  }
  return { origin, trusted: { ...keySummary(trusted), spki: trusted.spki }, served }
}

/**
 * Check the signature, then parse. Records the outcome on `report` and
 * returns null when the manifest cannot be trusted.
 *
 * @param {Report} report
 * @param {Buffer} manifestBytes
 * @param {string} signatureText
 * @param {import('./trust.js').TrustedKey} trustedKey
 * @returns {{ manifest: import('./manifest.js').Manifest, buildId: string, manifestText: string, signature: string } | null}
 */
function openSignedManifest(report, manifestBytes, signatureText, trustedKey) {
  let signature
  try {
    signature = parseSignature(signatureText)
  } catch (error) {
    report.signature = 'invalid'
    finish(report, 'fail', describeError(error))
    return null
  }
  if (!verifyManifestSignature(manifestBytes, signature, trustedKey.key)) {
    report.signature = 'invalid'
    finish(report, 'fail', 'The manifest\'s signature does not verify under the trusted key. Either the manifest was changed after signing or it was signed with another key.')
    return null
  }
  report.signature = 'valid'

  let manifest
  try {
    manifest = parseManifest(manifestBytes)
  } catch (error) {
    finish(report, 'fail', `The manifest is signed but malformed: ${error instanceof ManifestError ? error.message : describeError(error)}`)
    return null
  }
  const statesTrustedKey = manifest.publicKey === trustedKey.spki
  report.manifest = {
    buildId: manifest.buildId,
    timestamp: manifest.timestamp,
    assetCount: manifest.assets.length,
    sha256: sha256Hex(manifestBytes),
    statesTrustedKey,
  }
  if (!statesTrustedKey) report.notes.push('The manifest names a different public key than the one it verified under.')
  return { manifest, buildId: manifest.buildId, manifestText: manifestBytes.toString('utf8'), signature: signatureText.trim() }
}

/**
 * Combine file and log results into the verdict. A failure anywhere fails;
 * anything unchecked makes the result inconclusive; only a complete, matching
 * comparison with a log that holds the same signed manifest passes.
 *
 * @param {Report} report
 * @param {string} subject
 * @returns {Report}
 */
function decide(report, subject) {
  const files = report.files
  const build = report.manifest?.buildId ?? 'this build'
  if (files && files.mismatched.length > 0) {
    const count = files.mismatched.length
    return finish(report, 'fail', `${count} ${count === 1 ? 'file differs' : 'files differ'} from the signed manifest for build ${build}.`)
  }
  if (report.log.status === 'mismatch') {
    return finish(report, 'fail', `The public log holds a different signed manifest for build ${build}, which points to split serving or a changed log entry.`)
  }
  if (report.log.status === 'not_found') {
    return finish(report, 'fail', `The public log does not list build ${build}. Every Henedo release is published to the log before it is served.`)
  }
  if (files && files.total === 0) {
    return finish(report, 'inconclusive', 'No files were in scope, so nothing was compared.')
  }
  if (files && files.unavailable.length > 0) {
    const count = files.unavailable.length
    return finish(report, 'inconclusive', `${count} ${count === 1 ? 'file' : 'files'} could not be read, so ${count === 1 ? 'it was' : 'they were'} not checked. Every file that was read matched.`)
  }
  if (report.log.status === 'unavailable') {
    return finish(report, 'inconclusive', 'Every file matched, but the public log could not be read, so the result is not a pass.')
  }
  if (report.log.status === 'skipped') {
    return finish(report, 'inconclusive', 'Every file matched. The public log was not checked, so the result is not a pass.')
  }
  const scope = files?.scope === 'code' ? 'Every script, style and WebAssembly file' : 'Every file'
  return finish(report, 'pass', `${scope} ${subject} is byte for byte the file Henedo signed for build ${build}, and the public log holds the same signed manifest.`)
}

/**
 * @param {Report} report
 * @param {Verdict} verdict
 * @param {string} summary
 */
function finish(report, verdict, summary) {
  report.verdict = verdict
  report.summary = summary
  return report
}

/**
 * @param {'site' | 'dir' | 'build'} command
 * @param {string} target
 * @param {ReturnType<typeof resolve_>} settings
 * @returns {Report}
 */
function startReport(command, target, settings) {
  return {
    tool: { name: TOOL.name, version: TOOL.version },
    command,
    target,
    checkedAt: settings.now().toISOString(),
    verdict: 'inconclusive',
    summary: '',
    key: keySummary(settings.trustedKey),
    signature: 'unavailable',
    manifest: null,
    log: { status: 'skipped', detail: null, publishedAt: null },
    files: null,
    notes: [],
  }
}

/** @param {CommonOptions} options */
function resolve_(options) {
  return {
    trustedKey: options.trustedKey ?? loadPinnedKey(),
    log: options.log === undefined ? DEFAULT_LOG : options.log,
    timeoutMs: options.timeoutMs ?? DEFAULTS.timeoutMs,
    retryDelaysMs: options.retryDelaysMs ?? DEFAULTS.retryDelaysMs,
    concurrency: Math.min(Math.max(options.concurrency ?? DEFAULTS.concurrency, 1), DEFAULTS.maxConcurrency),
    scope: options.scope ?? 'all',
    onProgress: options.onProgress,
    now: options.now ?? (() => new Date()),
  }
}

/** @param {import('./trust.js').TrustedKey} key */
function keySummary(key) {
  return { fingerprint: key.fingerprint, source: key.source }
}

/** @returns {Promise<Report['log']>} */
async function skippedLog() {
  return { status: 'skipped', detail: null, publishedAt: null }
}

/**
 * A note when the key the site publishes differs from the trusted key. It
 * never changes the verdict: the manifest was already checked against the
 * trusted key, which is the point of pinning it.
 *
 * @param {string} origin
 * @param {ReturnType<typeof resolve_>} settings
 * @returns {Promise<string | null>}
 */
async function compareServedKey(origin, settings) {
  try {
    const bytes = await withRetry(() => getBytes(`${origin}/${SERVED_KEY_PATH}`, { timeoutMs: settings.timeoutMs, maxBytes: LIMITS.keyBytes }), settings.retryDelaysMs)
    const served = parsePublicKey(bytes.toString('utf8'), SERVED_KEY_PATH)
    return served.fingerprint === settings.trustedKey.fingerprint
      ? null
      : `${origin}/${SERVED_KEY_PATH} publishes a different key (${served.fingerprint}) than the one trusted here.`
  } catch {
    return `${origin}/${SERVED_KEY_PATH} could not be read, so the published key was not compared.`
  }
}

/**
 * @param {string} path
 * @param {number} maxBytes
 */
async function readBounded(path, maxBytes) {
  const stats = await stat(path)
  if (!stats.isFile()) throw new Error(`${path} is not a file`)
  if (stats.size > maxBytes) throw new Error(`${path} is larger than ${maxBytes} bytes`)
  return readFile(path)
}

/**
 * Accept an HTTPS origin, or plain HTTP on this machine for local testing.
 *
 * @param {string} value
 * @returns {string}
 */
export function normalizeOrigin(value) {
  /** @type {URL} */
  let url
  try {
    url = new URL(value)
  } catch {
    throw new TypeError(`${value} is not a URL.`)
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new TypeError(`${value} must use HTTPS.`)
  }
  if (url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) {
    throw new TypeError(`${value} must be an origin, such as https://henedo.com, with no path, query or credentials.`)
  }
  return url.origin
}
