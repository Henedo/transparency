// @ts-check
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { after, before, describe, it } from 'node:test'
import { main } from '../src/cli.js'
import { TOOL } from '../src/constants.js'
import { LOG_KEY, SAMPLE_FILES, buildRelease, capture, logRowFor, makeKeyPair, serveLog, serveSite } from './helpers.js'

const signer = makeKeyPair()
const release = buildRelease(SAMPLE_FILES, { privateKey: signer.privateKey, spki: signer.trusted.spki })

/**
 * @param {string[]} argv
 * @param {Record<string, string>} [env]
 */
async function run(argv, env = {}) {
  const stdout = capture()
  const stderr = capture()
  const status = await main(argv, { stdout, stderr, env })
  return { status, stdout: stdout.text(), stderr: stderr.text() }
}

describe('henedo-verify', () => {
  /** @type {Awaited<ReturnType<typeof serveSite>>} */
  let site
  /** @type {Awaited<ReturnType<typeof serveLog>>} */
  let log
  /** @type {string} */
  let scratch
  /** @type {string[]} */
  let common

  before(async () => {
    site = await serveSite(release, { keyPem: signer.pem })
    log = await serveLog([logRowFor(release)])
    scratch = await mkdtemp(join(tmpdir(), 'henedo-verify-cli-'))
    const keyPath = join(scratch, 'key.pub')
    await writeFile(keyPath, signer.pem)
    common = ['--origin', site.origin, '--key', keyPath, '--log-url', log.endpoint.url, '--log-key', LOG_KEY]
  })
  after(async () => {
    await site.close()
    await log.close()
    await rm(scratch, { recursive: true, force: true })
  })

  it('exits 0 and prints PASS for a matching site', async () => {
    const result = await run(['site', ...common])
    assert.equal(result.status, 0, result.stdout + result.stderr)
    assert.match(result.stdout, /PASS/)
    assert.doesNotMatch(result.stdout, /\u001b\[/, 'no colour when the output is not a terminal')
  })

  it('treats site as the default command', async () => {
    assert.equal((await run(common)).status, 0)
  })

  it('prints a JSON report with --json', async () => {
    const result = await run([...common, '--json'])
    const report = JSON.parse(result.stdout)
    assert.equal(report.verdict, 'pass')
    assert.equal(report.tool.version, TOOL.version)
    assert.equal(report.files.total, Object.keys(SAMPLE_FILES).length)
  })

  it('exits 1 when a file differs', async () => {
    site.overrides['assets/app-1a2b.js'] = { body: 'console.log("swapped")' }
    try {
      const result = await run(common)
      assert.equal(result.status, 1)
      assert.match(result.stdout, /FAIL/)
      assert.match(result.stdout, /assets\/app-1a2b\.js/)
    } finally {
      delete site.overrides['assets/app-1a2b.js']
    }
  })

  it('exits 2 with --no-log, which can never pass', async () => {
    const result = await run(['--origin', site.origin, '--key', join(scratch, 'key.pub'), '--no-log'])
    assert.equal(result.status, 2)
    assert.match(result.stdout, /INCONCLUSIVE/)
  })

  it('reads the log endpoint from the environment', async () => {
    const result = await run(['--origin', site.origin, '--key', join(scratch, 'key.pub')], { HENEDO_LOG_URL: log.endpoint.url, HENEDO_LOG_KEY: LOG_KEY })
    assert.equal(result.status, 0, result.stdout)
  })

  it('lists the log and checks the key', async () => {
    const listed = await run(['log', '--limit', '3', ...common, '--json'])
    assert.equal(listed.status, 0)
    assert.equal(JSON.parse(listed.stdout).builds[0].buildId, release.manifest.buildId)

    const key = await run(['key', ...common])
    assert.equal(key.status, 0)
    assert.match(key.stdout, /is the same key/)
  })

  it('verifies one build from the log', async () => {
    const result = await run(['build', release.manifest.buildId, ...common])
    assert.equal(result.status, 0, result.stdout)
    assert.match(result.stdout, /Henedo public log entry/)
  })

  const usageErrors = {
    'an unknown command': ['frob'],
    'an unknown option': ['--frob'],
    'a missing directory': ['dir'],
    'a missing build id': ['build'],
    'an extra argument': ['log', 'extra'],
    'a bad scope': ['--scope', 'some'],
    'a concurrency out of range': ['--concurrency', '99'],
    'a timeout that is not a number': ['--timeout', 'soon'],
    'a plain HTTP origin': ['--origin', 'http://henedo.com'],
    '--no-log together with --log-url': ['--no-log', '--log-url', 'https://example.com'],
  }
  for (const [name, argv] of Object.entries(usageErrors)) {
    it(`exits 64 for ${name}`, async () => {
      const result = await run(argv)
      assert.equal(result.status, 64)
      assert.match(result.stderr, /--help/)
    })
  }

  it('prints help and the version', async () => {
    assert.match((await run(['--help'])).stdout, /Exit status/)
    assert.equal((await run(['-v'])).stdout.trim(), TOOL.version)
  })

  it('runs as an executable and sets the exit status', () => {
    const bin = fileURLToPath(new URL('../bin/henedo-verify.js', import.meta.url))
    const result = spawnSync(process.execPath, [bin, '--version'], { encoding: 'utf8' })
    assert.equal(result.status, 0)
    assert.equal(result.stdout.trim(), TOOL.version)
  })
})
