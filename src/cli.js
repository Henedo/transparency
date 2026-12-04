// @ts-check
import { parseArgs } from 'node:util'
import { DEFAULT_LOG, DEFAULT_ORIGIN, DEFAULTS, EXIT, LIMITS, TOOL } from './constants.js'
import { describeError } from './http.js'
import { createStyle, renderBuildList, renderKey, renderReport } from './report.js'
import { loadKeyFile, loadPinnedKey } from './trust.js'
import { inspectKey, listBuilds, normalizeOrigin, verifyDirectory, verifyLoggedBuild, verifySite } from './verify.js'

export const USAGE = `${TOOL.name} ${TOOL.version}
Check that the code Henedo serves is the code Henedo signed.

Usage
  ${TOOL.name} [site] [options]          Verify the live site (the default)
  ${TOOL.name} dir <path> [options]      Verify a copy of a build saved on disk
  ${TOOL.name} build <build-id>          Verify one build's entry in the public log
  ${TOOL.name} log [--limit <n>]         List the newest builds in the public log
  ${TOOL.name} key                       Show the trusted key and compare it with the served one

Options
  --origin <url>        Site to verify (default ${DEFAULT_ORIGIN})
  --scope <all|code>    Every signed file, or only scripts, styles and WASM (default all)
  --concurrency <n>     Files fetched at once, 1 to ${DEFAULTS.maxConcurrency} (default ${DEFAULTS.concurrency})
  --key <file>          Trust this Ed25519 public key instead of keys/transparency-key.pub
  --no-log              Skip the public log (the result can then not be a pass)
  --log-url <url>       Public log endpoint (default Henedo's; env HENEDO_LOG_URL)
  --log-key <key>       Publishable key of that endpoint (env HENEDO_LOG_KEY)
  --manifest <file>     dir: the manifest (default <path>/transparency-manifest.json)
  --signature <file>    dir: its signature (default <path>/transparency-manifest.sig)
  --dir <path>          build: also compare a copy of that build on disk
  --limit <n>           log: how many builds, 1 to ${LIMITS.logListRows} (default ${DEFAULTS.listLimit})
  --timeout <ms>        Per-request timeout (default ${DEFAULTS.timeoutMs})
  --json                Print a machine-readable report
  --no-color            Plain text (also NO_COLOR)
  -h, --help            Show this help
  -v, --version         Show the version

Exit status
  0 pass   1 fail   2 inconclusive   64 usage error

Docs: https://github.com/Henedo/transparency`

/**
 * @typedef {object} Io
 * @property {{ write(chunk: string): unknown, isTTY?: boolean }} stdout
 * @property {{ write(chunk: string): unknown, isTTY?: boolean }} stderr
 * @property {Record<string, string | undefined>} env
 */

class UsageError extends Error {}

/**
 * Run the command line tool. Returns the exit status instead of exiting, so
 * it can be tested and embedded.
 *
 * @param {string[]} argv
 * @param {Io} io
 * @returns {Promise<number>}
 */
export async function main(argv, io) {
  /** @type {ReturnType<typeof parse>} */
  let parsed
  try {
    parsed = parse(argv, io.env)
  } catch (error) {
    io.stderr.write(`${TOOL.name}: ${describeError(error)}\nRun ${TOOL.name} --help for usage.\n`)
    return EXIT.usage
  }
  const { command, options } = parsed
  if (command === 'help') { io.stdout.write(`${USAGE}\n`); return EXIT.pass }
  if (command === 'version') { io.stdout.write(`${TOOL.version}\n`); return EXIT.pass }

  const color = !options.json && !options.noColor && !io.env.NO_COLOR && (Boolean(io.stdout.isTTY) || Boolean(io.env.FORCE_COLOR))
  const style = createStyle(color)
  const progress = !options.json && io.stderr.isTTY ? progressPrinter(io.stderr) : undefined

  try {
    const common = {
      trustedKey: options.keyPath ? loadKeyFile(options.keyPath) : loadPinnedKey(),
      log: options.log,
      timeoutMs: options.timeoutMs,
      concurrency: options.concurrency,
      scope: options.scope,
      onProgress: progress?.update,
    }

    if (command === 'log') {
      const result = await listBuilds({ ...common, log: options.log ?? DEFAULT_LOG, limit: options.limit })
      io.stdout.write(options.json ? `${JSON.stringify(result, null, 2)}\n` : renderBuildList(result, style))
      return result.builds.every(build => build.signatureValid) ? EXIT.pass : EXIT.fail
    }
    if (command === 'key') {
      const result = await inspectKey({ ...common, origin: options.origin })
      io.stdout.write(options.json ? `${JSON.stringify(result, null, 2)}\n` : renderKey(result, style))
      return result.served.matches === true ? EXIT.pass : result.served.matches === false ? EXIT.fail : EXIT.inconclusive
    }

    const report = command === 'dir'
      ? await verifyDirectory(parsed.target, { ...common, manifestPath: options.manifestPath, signaturePath: options.signaturePath })
      : command === 'build'
        ? await verifyLoggedBuild(parsed.target, { ...common, directory: options.directory })
        : await verifySite({ ...common, origin: options.origin })
    progress?.clear()
    io.stdout.write(options.json ? `${JSON.stringify(report, null, 2)}\n` : renderReport(report, style))
    return EXIT[report.verdict]
  } catch (error) {
    progress?.clear()
    io.stderr.write(`${TOOL.name}: ${describeError(error)}\n`)
    return EXIT.inconclusive
  }
}

/**
 * @param {string[]} argv
 * @param {Record<string, string | undefined>} env
 */
function parse(argv, env) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      origin: { type: 'string' },
      scope: { type: 'string' },
      concurrency: { type: 'string' },
      key: { type: 'string' },
      'no-log': { type: 'boolean' },
      'log-url': { type: 'string' },
      'log-key': { type: 'string' },
      manifest: { type: 'string' },
      signature: { type: 'string' },
      dir: { type: 'string' },
      limit: { type: 'string' },
      timeout: { type: 'string' },
      json: { type: 'boolean' },
      'no-color': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'v' },
    },
  })

  if (values.help) return { command: 'help', target: '', options: defaults() }
  if (values.version) return { command: 'version', target: '', options: defaults() }

  const [first = 'site', target, ...extra] = positionals
  const commands = ['site', 'dir', 'build', 'log', 'key']
  if (!commands.includes(first)) throw new UsageError(`unknown command ${JSON.stringify(first)}.`)
  const command = /** @type {'site' | 'dir' | 'build' | 'log' | 'key'} */ (first)
  const needsTarget = command === 'dir' || command === 'build'
  if (needsTarget && !target) throw new UsageError(command === 'dir' ? 'dir needs a directory.' : 'build needs a build id.')
  if ((!needsTarget && target) || extra.length > 0) throw new UsageError(`unexpected argument ${JSON.stringify(needsTarget ? extra[0] : target)}.`)

  const scope = values.scope ?? 'all'
  if (scope !== 'all' && scope !== 'code') throw new UsageError('--scope must be all or code.')

  const logUrl = values['log-url'] ?? env.HENEDO_LOG_URL
  const logKey = values['log-key'] ?? env.HENEDO_LOG_KEY
  if (values['no-log'] && (values['log-url'] || values['log-key'])) throw new UsageError('--no-log cannot be combined with --log-url or --log-key.')
  const log = values['no-log']
    ? null
    : { url: logUrl ? normalizeOrigin(logUrl) : DEFAULT_LOG.url, key: logKey ?? DEFAULT_LOG.key }

  return {
    command,
    target: target ?? '',
    options: {
      ...defaults(),
      origin: values.origin ? normalizeOrigin(values.origin) : DEFAULT_ORIGIN,
      scope: /** @type {import('./assets.js').Scope} */ (scope),
      concurrency: integer(values.concurrency, '--concurrency', 1, DEFAULTS.maxConcurrency) ?? DEFAULTS.concurrency,
      keyPath: values.key,
      log,
      manifestPath: values.manifest,
      signaturePath: values.signature,
      directory: values.dir,
      limit: integer(values.limit, '--limit', 1, LIMITS.logListRows) ?? DEFAULTS.listLimit,
      timeoutMs: integer(values.timeout, '--timeout', 1000, 600_000) ?? DEFAULTS.timeoutMs,
      json: Boolean(values.json),
      noColor: Boolean(values['no-color']),
    },
  }
}

function defaults() {
  return {
    origin: DEFAULT_ORIGIN,
    scope: /** @type {import('./assets.js').Scope} */ ('all'),
    concurrency: DEFAULTS.concurrency,
    keyPath: /** @type {string | undefined} */ (undefined),
    log: /** @type {import('./log.js').LogEndpoint | null} */ (DEFAULT_LOG),
    manifestPath: /** @type {string | undefined} */ (undefined),
    signaturePath: /** @type {string | undefined} */ (undefined),
    directory: /** @type {string | undefined} */ (undefined),
    limit: DEFAULTS.listLimit,
    timeoutMs: DEFAULTS.timeoutMs,
    json: false,
    noColor: false,
  }
}

/**
 * @param {string | undefined} value
 * @param {string} flag
 * @param {number} min
 * @param {number} max
 */
function integer(value, flag, min, max) {
  if (value === undefined) return undefined
  if (!/^\d+$/.test(value) || Number(value) < min || Number(value) > max) {
    throw new UsageError(`${flag} must be a whole number from ${min} to ${max}.`)
  }
  return Number(value)
}

/** @param {{ write(chunk: string): unknown }} stream */
function progressPrinter(stream) {
  let last = 0
  let shown = false
  return {
    /** @param {number} done @param {number} total */
    update(done, total) {
      const now = Date.now()
      if (done !== total && now - last < 80) return
      last = now
      shown = true
      stream.write(`\r\u001b[2K  Checking files  ${done} / ${total}`)
    },
    clear() {
      if (shown) stream.write('\r\u001b[2K')
    },
  }
}
