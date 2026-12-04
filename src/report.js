// @ts-check
import { groupFingerprint } from './trust.js'

/**
 * @typedef {object} Style
 * @property {(text: string) => string} bold
 * @property {(text: string) => string} dim
 * @property {(text: string) => string} red
 * @property {(text: string) => string} yellow
 */

/** @param {boolean} enabled @returns {Style} */
export function createStyle(enabled) {
  /** @param {string} open @param {string} close */
  const wrap = (open, close) => (/** @type {string} */ text) => enabled ? `\u001b[${open}m${text}\u001b[${close}m` : text
  return { bold: wrap('1', '22'), dim: wrap('2', '22'), red: wrap('31', '39'), yellow: wrap('33', '39') }
}

const LABEL_WIDTH = 12
const MAX_LISTED = 10

/**
 * @param {import('./verify.js').Report} report
 * @param {Style} style
 * @returns {string}
 */
export function renderReport(report, style) {
  const titles = { site: 'Henedo build verification', dir: 'Henedo build verification (copy on disk)', build: 'Henedo public log entry' }
  const lines = ['', style.bold(titles[report.command]), '']
  const row = (/** @type {string} */ label, /** @type {string} */ value) => lines.push(`  ${style.dim(label.padEnd(LABEL_WIDTH))}${value}`)
  const mark = (/** @type {'ok' | 'bad' | 'open'} */ state) => state === 'ok' ? '✓' : state === 'bad' ? style.red('✗') : style.yellow('○')

  row(report.command === 'dir' ? 'Directory' : report.command === 'build' ? 'Log' : 'Site', report.target)
  if (report.manifest) {
    row('Build', `${report.manifest.buildId}  ${style.dim(`signed ${formatTime(report.manifest.timestamp)}`)}`)
  }
  row('Key', `${groupFingerprint(report.key.fingerprint).slice(0, 39)}…  ${style.dim(report.key.source)}`)
  row('Signature', {
    valid: `${mark('ok')} valid Ed25519 signature`,
    invalid: `${mark('bad')} does not verify`,
    unavailable: `${mark('open')} not checked`,
  }[report.signature])

  if (report.signature === 'valid') {
    const published = report.log.publishedAt ? style.dim(`  published ${formatTime(report.log.publishedAt)}`) : ''
    row('Public log', {
      verified: `${mark('ok')} holds this exact signed manifest${published}`,
      mismatch: `${mark('bad')} holds a different manifest for this build`,
      not_found: `${mark('bad')} does not list this build`,
      unavailable: `${mark('open')} could not be read${report.log.detail ? style.dim(`  ${report.log.detail}`) : ''}`,
      skipped: `${mark('open')} not checked`,
    }[report.log.status])
  }

  const files = report.files
  if (files) {
    const scope = files.scope === 'code' ? ' scripts, styles and WASM' : ''
    const size = style.dim(`  ${formatBytes(files.bytes)} in ${(files.durationMs / 1000).toFixed(1)} s`)
    const state = files.mismatched.length > 0 ? 'bad' : files.unavailable.length > 0 || files.total === 0 ? 'open' : 'ok'
    row('Files', `${mark(state)} ${files.matched} of ${files.total}${scope} match${size}`)
    for (const item of files.mismatched.slice(0, MAX_LISTED)) {
      lines.push(`  ${''.padEnd(LABEL_WIDTH)}${style.red('differs')}      ${item.path}  ${style.dim(item.reason === 'size' ? `${item.actual}, signed ${item.expected}` : 'different SHA-384')}`)
    }
    for (const item of files.unavailable.slice(0, MAX_LISTED)) {
      lines.push(`  ${''.padEnd(LABEL_WIDTH)}${style.yellow('not read')}     ${item.path}  ${style.dim(item.reason)}`)
    }
    const hidden = Math.max(0, files.mismatched.length - MAX_LISTED) + Math.max(0, files.unavailable.length - MAX_LISTED)
    if (hidden > 0) lines.push(`  ${''.padEnd(LABEL_WIDTH)}${style.dim(`and ${hidden} more (use --json for the full list)`)}`)
  }

  const verdict = { pass: style.bold('PASS'), fail: style.bold(style.red('FAIL')), inconclusive: style.bold(style.yellow('INCONCLUSIVE')) }[report.verdict]
  lines.push('', `  ${verdict}  ${report.summary}`)
  for (const note of report.notes) lines.push(`  ${style.dim('Note')}  ${note}`)
  if (report.verdict === 'pass' && report.command !== 'build') {
    lines.push('', style.dim('  This shows what was served to this machine, now. It cannot show that the signed code is honest,'))
    lines.push(style.dim('  or that every other visitor was served the same files.'))
  }
  lines.push('')
  return lines.join('\n')
}

/**
 * @param {Awaited<ReturnType<typeof import('./verify.js').listBuilds>>} result
 * @param {Style} style
 */
export function renderBuildList(result, style) {
  const lines = ['', style.bold('Henedo public log'), '', `  ${style.dim('Log'.padEnd(LABEL_WIDTH))}${result.log}`, `  ${style.dim('Key'.padEnd(LABEL_WIDTH))}${groupFingerprint(result.key.fingerprint).slice(0, 39)}…  ${style.dim(result.key.source)}`, '']
  lines.push(`  ${style.dim('Build'.padEnd(26))}${style.dim('Signed'.padEnd(22))}${style.dim('Files'.padEnd(8))}${style.dim('Signature')}`)
  for (const build of result.builds) {
    const signature = build.signatureValid ? '✓ valid' : style.red('✗ does not verify')
    const signed = build.timestamp ? formatTime(build.timestamp) : '?'
    lines.push(`  ${build.buildId.padEnd(26)}${signed.padEnd(22)}${String(build.assetCount ?? '?').padEnd(8)}${signature}`)
  }
  if (result.builds.length === 0) lines.push(`  ${style.dim('The log has no builds.')}`)
  lines.push('')
  return lines.join('\n')
}

/**
 * @param {Awaited<ReturnType<typeof import('./verify.js').inspectKey>>} result
 * @param {Style} style
 */
export function renderKey(result, style) {
  const lines = ['', style.bold('Henedo release-signing key'), '']
  const row = (/** @type {string} */ label, /** @type {string} */ value) => lines.push(`  ${style.dim(label.padEnd(LABEL_WIDTH))}${value}`)
  row('Trusted', result.trusted.source)
  row('Algorithm', 'Ed25519 (signs release manifests only; it cannot encrypt)')
  row('SPKI', result.trusted.spki)
  row('SHA-256', groupFingerprint(result.trusted.fingerprint))
  lines.push('')
  if (result.served.error) {
    row('Served', `${style.yellow('○')} ${result.origin}/.well-known/transparency-key.pub could not be read  ${style.dim(result.served.error)}`)
  } else if (result.served.matches) {
    row('Served', `✓ ${result.origin}/.well-known/transparency-key.pub is the same key`)
  } else {
    row('Served', `${style.red('✗')} ${result.origin}/.well-known/transparency-key.pub is a different key`)
    row('', groupFingerprint(result.served.fingerprint ?? ''))
  }
  lines.push('')
  return lines.join('\n')
}

/** @param {string} iso */
export function formatTime(iso) {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`
}

/** @param {number} bytes */
export function formatBytes(bytes) {
  if (bytes < 1000) return `${bytes} B`
  if (bytes < 1_000_000) return `${(bytes / 1000).toFixed(1)} kB`
  return `${(bytes / 1_000_000).toFixed(1)} MB`
}
