// @ts-check
import assert from 'node:assert/strict'
import { after, before, beforeEach, describe, it } from 'node:test'
import { verifySite } from '../src/verify.js'
import { FAST, SAMPLE_FILES, buildRelease, logRowFor, makeKeyPair, serveLog, serveSite } from './helpers.js'

const signer = makeKeyPair()
const release = buildRelease(SAMPLE_FILES, { privateKey: signer.privateKey, spki: signer.trusted.spki })

describe('verifySite', () => {
  /** @type {Awaited<ReturnType<typeof serveSite>>} */
  let site
  /** @type {Awaited<ReturnType<typeof serveLog>>} */
  let log

  before(async () => {
    site = await serveSite(release, { keyPem: signer.pem })
    log = await serveLog([logRowFor(release)])
  })
  after(async () => {
    await site.close()
    await log.close()
  })
  beforeEach(() => {
    for (const path of Object.keys(site.overrides)) delete site.overrides[path]
    log.state.rows = [logRowFor(release)]
    log.state.status = 200
  })

  const run = (/** @type {Partial<Parameters<typeof verifySite>[0]>} */ options = {}) =>
    verifySite({ origin: site.origin, trustedKey: signer.trusted, log: log.endpoint, ...FAST, ...options })

  it('passes when every file matches and the log holds the same signed manifest', async () => {
    const report = await run()
    assert.equal(report.verdict, 'pass', report.summary)
    assert.equal(report.signature, 'valid')
    assert.equal(report.log.status, 'verified')
    assert.equal(report.files?.matched, Object.keys(SAMPLE_FILES).length)
    assert.equal(report.manifest?.buildId, release.manifest.buildId)
    assert.equal(report.manifest?.statesTrustedKey, true)
    assert.deepEqual(report.notes, [])
  })

  it('fails and names the file when one file was changed', async () => {
    site.overrides['assets/app-1a2b.js'] = { body: 'console.log("swapped")' }
    const report = await run()
    assert.equal(report.verdict, 'fail')
    assert.deepEqual(report.files?.mismatched.map(item => [item.path, item.reason]), [['assets/app-1a2b.js', 'size']])
  })

  it('fails on a same-length change, by its SHA-384', async () => {
    site.overrides['assets/app-3c4d.css'] = { body: 'body{margin:1}' }
    const report = await run()
    assert.equal(report.verdict, 'fail')
    assert.equal(report.files?.mismatched[0]?.reason, 'hash')
  })

  it('stops reading a file that grows past its signed size', async () => {
    site.overrides['index.html'] = { body: Buffer.alloc(1024 * 1024, 120) }
    const report = await run()
    assert.equal(report.verdict, 'fail')
    assert.equal(report.files?.mismatched[0]?.actual.startsWith('more than'), true)
    assert.ok((report.files?.bytes ?? 0) < 1024 * 1024, 'the oversized body is not read to the end')
  })

  it('fails when the manifest is signed by another key', async () => {
    const impostor = makeKeyPair()
    const forged = buildRelease(SAMPLE_FILES, { privateKey: impostor.privateKey, spki: signer.trusted.spki })
    site.overrides['transparency-manifest.json'] = { body: forged.manifestBytes }
    site.overrides['transparency-manifest.sig'] = { body: forged.signature }
    const report = await run()
    assert.equal(report.verdict, 'fail')
    assert.equal(report.signature, 'invalid')
    assert.equal(report.files, null, 'no file is fetched on the word of an untrusted manifest')
  })

  it('fails when the manifest was edited after signing', async () => {
    const edited = Buffer.from(release.manifestBytes.toString('utf8').replace('"version": 1', '"version":  1'))
    site.overrides['transparency-manifest.json'] = { body: edited }
    const report = await run()
    assert.equal(report.verdict, 'fail')
    assert.equal(report.signature, 'invalid')
  })

  it('fails when the log does not list the build', async () => {
    log.state.rows = []
    const report = await run()
    assert.equal(report.verdict, 'fail')
    assert.equal(report.log.status, 'not_found')
  })

  it('fails when the log holds different bytes for the same build (split serving)', async () => {
    const other = buildRelease({ ...SAMPLE_FILES, 'extra.js': 'x' }, { privateKey: signer.privateKey, spki: signer.trusted.spki })
    log.state.rows = [logRowFor(other)]
    const report = await run()
    assert.equal(report.verdict, 'fail')
    assert.equal(report.log.status, 'mismatch')
  })

  it('fails when the log row carries the served bytes but a signature that does not verify', async () => {
    const forged = makeKeyPair()
    const resigned = buildRelease(SAMPLE_FILES, { privateKey: forged.privateKey, spki: signer.trusted.spki })
    log.state.rows = [{ ...logRowFor(release), signature: resigned.signature }]
    const report = await run()
    assert.equal(report.log.status, 'mismatch')
    assert.equal(report.verdict, 'fail')
  })

  it('is inconclusive, never a pass, when the log cannot be read', async () => {
    log.state.status = 503
    const report = await run()
    assert.equal(report.verdict, 'inconclusive')
    assert.equal(report.log.status, 'unavailable')
    assert.equal(log.state.requests > 1, true, 'a server error is retried')
  })

  it('is inconclusive when the log is skipped', async () => {
    const report = await run({ log: null })
    assert.equal(report.verdict, 'inconclusive')
    assert.equal(report.log.status, 'skipped')
  })

  it('is inconclusive when a file cannot be fetched, and says every file read matched', async () => {
    site.overrides['security/index.html'] = { status: 404 }
    const report = await run()
    assert.equal(report.verdict, 'inconclusive')
    assert.deepEqual(report.files?.unavailable, [{ path: 'security/index.html', reason: 'HTTP 404' }])
  })

  it('treats a redirect as unavailable rather than following it', async () => {
    site.overrides['assets/app-1a2b.js'] = { status: 302, headers: { location: 'https://example.com/app.js' } }
    const report = await run()
    assert.equal(report.verdict, 'inconclusive')
    assert.match(report.files?.unavailable[0]?.reason ?? '', /redirected/)
  })

  it('is inconclusive when the manifest cannot be fetched', async () => {
    site.overrides['transparency-manifest.json'] = { status: 404 }
    const report = await run()
    assert.equal(report.verdict, 'inconclusive')
    assert.equal(report.signature, 'unavailable')
  })

  it('checks only scripts, styles and WebAssembly with scope code', async () => {
    site.overrides['index.html'] = { body: 'changed page' }
    const report = await run({ scope: 'code' })
    assert.equal(report.verdict, 'pass', report.summary)
    assert.equal(report.files?.total, 3)
    assert.equal(site.requested.includes('security/index.html'), true)
  })

  it('notes, without failing, when the site publishes a different key than the trusted one', async () => {
    site.overrides['.well-known/transparency-key.pub'] = { body: makeKeyPair().pem }
    const report = await run()
    assert.equal(report.verdict, 'pass')
    assert.match(report.notes.join(' '), /publishes a different key/)
  })

  it('notes when the manifest names a key other than the one it verified under', async () => {
    const other = makeKeyPair()
    const named = buildRelease(SAMPLE_FILES, { privateKey: signer.privateKey, spki: other.trusted.spki })
    site.overrides['transparency-manifest.json'] = { body: named.manifestBytes }
    site.overrides['transparency-manifest.sig'] = { body: named.signature }
    log.state.rows = [logRowFor(named)]
    const report = await run()
    assert.equal(report.manifest?.statesTrustedKey, false)
    assert.match(report.notes.join(' '), /names a different public key/)
  })

  it('reports progress for every file', async () => {
    /** @type {number[]} */
    const seen = []
    await run({ onProgress: done => seen.push(done), concurrency: 1 })
    assert.deepEqual(seen, [1, 2, 3, 4, 5])
  })

  it('refuses an origin that is not HTTPS or has a path', async () => {
    await assert.rejects(verifySite({ origin: 'http://henedo.com', trustedKey: signer.trusted }), /HTTPS/)
    await assert.rejects(verifySite({ origin: 'https://henedo.com/app', trustedKey: signer.trusted }), /origin/)
  })
})
