#!/usr/bin/env node
// @ts-check
/**
 * The witness: an independent, append-only record of every Henedo release
 * this repository's scheduled workflow has seen served at henedo.com.
 *
 * The workflow runs `henedo-verify --json`, then this script in two steps, in
 * two jobs, so the job that can write to the repository never runs network
 * verification and the job that verifies can never write:
 *
 *   node scripts/witness.js outputs <report.json>   prints `record=` and `verdict=` lines for $GITHUB_OUTPUT
 *   node scripts/witness.js summary <report.json>   prints a Markdown job summary
 *   node scripts/witness.js append  <ledger-dir>    appends $WITNESS_RECORD when it is new, and prints a commit message
 *
 * The ledger lives on the `witness` branch: builds.jsonl, one line for each
 * release (and verdict) first seen, oldest first.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { BUILD_ID } from '../src/manifest.js'
import { formatBytes, formatTime } from '../src/report.js'

export const LEDGER_FILE = 'builds.jsonl'

/**
 * @typedef {object} WitnessRecord
 * @property {string} buildId
 * @property {string} signedAt
 * @property {string} firstSeenAt
 * @property {string} origin
 * @property {'pass' | 'fail' | 'inconclusive'} verdict
 * @property {string} log
 * @property {number} files
 * @property {number} matched
 * @property {string} manifestSha256
 * @property {string} keyFingerprint
 * @property {string} tool
 */

/**
 * @param {import('../src/verify.js').Report} report
 * @returns {WitnessRecord | null} null when no manifest was read, so there is no build to record
 */
export function recordFromReport(report) {
  if (!report.manifest) return null
  return {
    buildId: report.manifest.buildId,
    signedAt: report.manifest.timestamp,
    firstSeenAt: report.checkedAt,
    origin: report.target,
    verdict: report.verdict,
    log: report.log.status,
    files: report.files?.total ?? 0,
    matched: report.files?.matched ?? 0,
    manifestSha256: report.manifest.sha256,
    keyFingerprint: report.key.fingerprint,
    tool: `${report.tool.name}@${report.tool.version}`,
  }
}

/**
 * Validate a record that crossed a job boundary as text.
 *
 * @param {string} text
 * @returns {WitnessRecord}
 */
export function parseRecord(text) {
  /** @type {any} */
  const value = JSON.parse(text)
  const strings = ['buildId', 'signedAt', 'firstSeenAt', 'origin', 'log', 'manifestSha256', 'keyFingerprint', 'tool']
  if (typeof value !== 'object' || value === null) throw new Error('The record is not an object.')
  for (const key of strings) if (typeof value[key] !== 'string' || value[key].length > 256) throw new Error(`The record has no valid ${key}.`)
  if (!BUILD_ID.test(value.buildId)) throw new Error('The record has no valid build id.')
  if (!['pass', 'fail', 'inconclusive'].includes(value.verdict)) throw new Error('The record has no valid verdict.')
  if (!/^[0-9a-f]{64}$/.test(value.manifestSha256) || !/^[0-9a-f]{64}$/.test(value.keyFingerprint)) throw new Error('The record has a malformed digest.')
  for (const key of ['files', 'matched']) if (!Number.isSafeInteger(value[key]) || value[key] < 0) throw new Error(`The record has no valid ${key}.`)
  /** @type {WitnessRecord} */
  const record = {
    buildId: value.buildId, signedAt: value.signedAt, firstSeenAt: value.firstSeenAt, origin: value.origin,
    verdict: value.verdict, log: value.log, files: value.files, matched: value.matched,
    manifestSha256: value.manifestSha256, keyFingerprint: value.keyFingerprint, tool: value.tool,
  }
  return record
}

/**
 * Append the record unless the ledger already holds this build with this
 * verdict and these manifest bytes. Returns whether the ledger changed.
 *
 * @param {string} ledgerDir
 * @param {WitnessRecord} record
 */
export function appendRecord(ledgerDir, record) {
  mkdirSync(ledgerDir, { recursive: true })
  const ledger = join(ledgerDir, LEDGER_FILE)
  const readme = join(ledgerDir, 'README.md')
  if (!existsSync(readme)) writeFileSync(readme, LEDGER_README)
  const seen = existsSync(ledger)
    ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean).map(line => /** @type {WitnessRecord} */ (JSON.parse(line)))
    : []
  const known = seen.some(entry => entry.buildId === record.buildId && entry.verdict === record.verdict && entry.manifestSha256 === record.manifestSha256)
  if (known) return false
  appendFileSync(ledger, `${JSON.stringify(record)}\n`)
  return true
}

/**
 * @param {import('../src/verify.js').Report} report
 * @returns {string}
 */
export function summaryMarkdown(report) {
  const verdict = { pass: '✅ **Pass**', fail: '❌ **Fail**', inconclusive: '⚠️ **Inconclusive**' }[report.verdict]
  const lines = [`### ${verdict}: ${report.target}`, '', report.summary, '', '| | |', '| :-- | :-- |']
  if (report.manifest) {
    lines.push(`| Build | \`${report.manifest.buildId}\` |`, `| Signed | ${formatTime(report.manifest.timestamp)} |`, `| Manifest SHA-256 | \`${report.manifest.sha256}\` |`)
  }
  lines.push(`| Signature | ${report.signature} |`, `| Public log | ${report.log.status.replace('_', ' ')} |`)
  if (report.files) {
    lines.push(`| Files | ${report.files.matched} of ${report.files.total} match (${formatBytes(report.files.bytes)}) |`)
    for (const item of report.files.mismatched.slice(0, 20)) lines.push(`| Differs | \`${item.path}\` |`)
    for (const item of report.files.unavailable.slice(0, 20)) lines.push(`| Not read | \`${item.path}\` (${item.reason}) |`)
  }
  for (const note of report.notes) lines.push('', `> ${note}`)
  return `${lines.join('\n')}\n`
}

const LEDGER_README = `# Witness ledger

This branch is written only by the [witness workflow](https://github.com/Henedo/transparency/actions/workflows/witness.yml).
Every six hours it verifies henedo.com from GitHub's infrastructure with \`henedo-verify\`, and the first time it
sees a release (or a new verdict for one), it appends a line to [\`builds.jsonl\`](builds.jsonl).

Each line records the build id, when it was signed and first seen, the verdict, the public log status, how many files
matched, the SHA-256 of the signed manifest and the fingerprint of the key it verified under.

The ledger is a record kept outside Henedo's own infrastructure. If the public log were ever rewritten, the manifest
digests here would no longer match it. It shows what was served to GitHub's runners, at the times they looked: it
cannot show what another visitor was served.
`

/**
 * The verifier's JSON report, or null when it wrote none (it could not start,
 * or crashed before reporting).
 *
 * @param {string} path
 * @returns {import('../src/verify.js').Report | null}
 */
export function readReport(path) {
  try {
    const value = JSON.parse(readFileSync(path, 'utf8'))
    return value && typeof value === 'object' && typeof value.verdict === 'string' ? value : null
  } catch {
    return null
  }
}

async function cli() {
  const [command, target] = process.argv.slice(2)
  if (command === 'outputs' && target) {
    const report = readReport(target)
    const record = report ? recordFromReport(report) : null
    process.stdout.write(`record=${record ? JSON.stringify(record) : ''}\nverdict=${report?.verdict ?? 'error'}\n`)
    return
  }
  if (command === 'summary' && target) {
    const report = readReport(target)
    process.stdout.write(report ? summaryMarkdown(report) : '### ❌ **No report**\n\nThe verifier did not produce a report. See the job log.\n')
    return
  }
  if (command === 'append' && target) {
    const text = process.env.WITNESS_RECORD?.trim()
    if (!text) return
    const record = parseRecord(text)
    if (appendRecord(target, record)) process.stdout.write(`Witness ${record.buildId}: ${record.verdict}\n`)
    return
  }
  process.stderr.write('Usage: witness.js outputs <report.json> | summary <report.json> | append <ledger-dir>\n')
  process.exitCode = 64
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await cli()
