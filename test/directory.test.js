// @ts-check
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { listBuilds, verifyDirectory, verifyLoggedBuild } from '../src/verify.js'
import { FAST, SAMPLE_FILES, buildRelease, logRowFor, makeKeyPair, serveLog } from './helpers.js'

const signer = makeKeyPair()
const release = buildRelease(SAMPLE_FILES, { privateKey: signer.privateKey, spki: signer.trusted.spki })

/**
 * @param {string} root
 * @param {Map<string, Buffer>} files
 */
async function writeRelease(root, files) {
  for (const [path, bytes] of files) {
    await mkdir(dirname(join(root, path)), { recursive: true })
    await writeFile(join(root, path), bytes)
  }
  await writeFile(join(root, 'transparency-manifest.json'), release.manifestBytes)
  await writeFile(join(root, 'transparency-manifest.sig'), release.signature)
}

describe('verifyDirectory and verifyLoggedBuild', () => {
  /** @type {string} */
  let scratch
  /** @type {Awaited<ReturnType<typeof serveLog>>} */
  let log

  before(async () => {
    scratch = await mkdtemp(join(tmpdir(), 'henedo-verify-'))
    log = await serveLog([logRowFor(release)])
  })
  after(async () => {
    await rm(scratch, { recursive: true, force: true })
    await log.close()
  })

  /** @param {string} name */
  async function copy(name) {
    const root = join(scratch, name)
    await writeRelease(root, release.files)
    return root
  }

  it('passes for a complete, unchanged copy', async () => {
    const root = await copy('complete')
    const report = await verifyDirectory(root, { trustedKey: signer.trusted, log: log.endpoint, ...FAST })
    assert.equal(report.verdict, 'pass', report.summary)
    assert.equal(report.command, 'dir')
  })

  it('fails for a changed file', async () => {
    const root = await copy('changed')
    await writeFile(join(root, 'assets/app-1a2b.js'), 'console.log("other")')
    const report = await verifyDirectory(root, { trustedKey: signer.trusted, log: log.endpoint, ...FAST })
    assert.equal(report.verdict, 'fail')
    assert.equal(report.files?.mismatched[0]?.path, 'assets/app-1a2b.js')
  })

  it('is inconclusive for a missing file', async () => {
    const root = await copy('missing')
    await rm(join(root, 'security/index.html'))
    const report = await verifyDirectory(root, { trustedKey: signer.trusted, log: log.endpoint, ...FAST })
    assert.equal(report.verdict, 'inconclusive')
    assert.deepEqual(report.files?.unavailable, [{ path: 'security/index.html', reason: 'missing' }])
  })

  it('never follows a link in place of a file', async () => {
    const root = await copy('linked')
    const outside = join(scratch, 'outside.js')
    await writeFile(outside, 'console.log("signed")')
    await rm(join(root, 'assets/app-1a2b.js'))
    await symlink(outside, join(root, 'assets/app-1a2b.js'))
    const report = await verifyDirectory(root, { trustedKey: signer.trusted, log: log.endpoint, ...FAST })
    assert.equal(report.verdict, 'inconclusive')
    assert.equal(report.files?.unavailable[0]?.reason, 'a link, not a file')
  })

  it('reads the manifest from another place when asked', async () => {
    const root = await copy('elsewhere')
    const manifestPath = join(scratch, 'manifest.json')
    const signaturePath = join(scratch, 'manifest.sig')
    await writeFile(manifestPath, release.manifestBytes)
    await writeFile(signaturePath, release.signature)
    await rm(join(root, 'transparency-manifest.json'))
    const report = await verifyDirectory(root, { trustedKey: signer.trusted, log: log.endpoint, manifestPath, signaturePath, ...FAST })
    assert.equal(report.verdict, 'pass', report.summary)
  })

  it('is inconclusive for a directory that does not exist', async () => {
    const report = await verifyDirectory(join(scratch, 'nowhere'), { trustedKey: signer.trusted, log: null })
    assert.equal(report.verdict, 'inconclusive')
  })

  it('verifies a build straight from the log, then a copy against it', async () => {
    const entry = await verifyLoggedBuild(release.manifest.buildId, { trustedKey: signer.trusted, log: log.endpoint, ...FAST })
    assert.equal(entry.verdict, 'pass', entry.summary)
    assert.equal(entry.files, null)

    const root = await copy('from-log')
    const compared = await verifyLoggedBuild(release.manifest.buildId, { trustedKey: signer.trusted, log: log.endpoint, directory: root, ...FAST })
    assert.equal(compared.verdict, 'pass', compared.summary)
    assert.equal(compared.files?.matched, release.files.size)
  })

  it('fails for a build the log does not hold', async () => {
    const report = await verifyLoggedBuild('1700000000000-ffffffff', { trustedKey: signer.trusted, log: log.endpoint, ...FAST })
    assert.equal(report.verdict, 'fail')
    assert.equal(report.log.status, 'not_found')
  })

  it('lists builds with each signature checked', async () => {
    const forged = makeKeyPair()
    const other = buildRelease(SAMPLE_FILES, { privateKey: forged.privateKey, spki: forged.trusted.spki, buildId: '1796000000001-00000000' })
    log.state.rows = [logRowFor(release), { ...logRowFor(other), created_at: '2026-12-02T00:00:00.000000+00:00' }]
    const result = await listBuilds({ trustedKey: signer.trusted, log: log.endpoint, limit: 5, ...FAST })
    assert.deepEqual(result.builds.map(build => [build.buildId, build.signatureValid]), [
      ['1796000000001-00000000', false],
      [release.manifest.buildId, true],
    ])
    assert.equal(result.builds[1]?.assetCount, release.files.size)
  })
})
