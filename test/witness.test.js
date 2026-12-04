// @ts-check
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { verifySite } from '../src/verify.js'
import { LEDGER_FILE, appendRecord, parseRecord, recordFromReport, summaryMarkdown } from '../scripts/witness.js'
import { FAST, SAMPLE_FILES, buildRelease, logRowFor, makeKeyPair, serveLog, serveSite } from './helpers.js'

const signer = makeKeyPair()
const release = buildRelease(SAMPLE_FILES, { privateKey: signer.privateKey, spki: signer.trusted.spki })

describe('witness', () => {
  /** @type {import('../src/verify.js').Report} */
  let report
  /** @type {string} */
  let scratch

  before(async () => {
    const site = await serveSite(release, { keyPem: signer.pem })
    const log = await serveLog([logRowFor(release)])
    try {
      report = await verifySite({ origin: site.origin, trustedKey: signer.trusted, log: log.endpoint, ...FAST })
    } finally {
      await site.close()
      await log.close()
    }
    scratch = await mkdtemp(join(tmpdir(), 'henedo-witness-'))
  })
  after(() => rm(scratch, { recursive: true, force: true }))

  it('turns a report into a record that survives a round trip as text', () => {
    const record = recordFromReport(report)
    assert.ok(record)
    assert.equal(record.buildId, release.manifest.buildId)
    assert.equal(record.verdict, 'pass')
    assert.deepEqual(parseRecord(JSON.stringify(record)), record)
  })

  it('records nothing when no manifest was read', () => {
    assert.equal(recordFromReport({ ...report, manifest: null }), null)
  })

  it('appends a build once, and again only when its verdict changes', async () => {
    const record = recordFromReport(report)
    assert.ok(record)
    const ledger = join(scratch, 'ledger')
    assert.equal(appendRecord(ledger, record), true)
    assert.equal(appendRecord(ledger, { ...record, firstSeenAt: '2026-12-05T00:00:00.000Z' }), false)
    assert.equal(appendRecord(ledger, { ...record, verdict: 'fail' }), true)
    const lines = (await readFile(join(ledger, LEDGER_FILE), 'utf8')).trim().split('\n')
    assert.equal(lines.length, 2)
    assert.match(await readFile(join(ledger, 'README.md'), 'utf8'), /Witness ledger/)
  })

  it('refuses a malformed record', () => {
    const record = recordFromReport(report)
    assert.ok(record)
    for (const bad of [{ ...record, buildId: '../x' }, { ...record, verdict: 'maybe' }, { ...record, manifestSha256: 'x' }, { ...record, files: -1 }]) {
      assert.throws(() => parseRecord(JSON.stringify(bad)))
    }
    assert.throws(() => parseRecord('null'))
  })

  it('writes a job summary that names the build and the verdict', () => {
    const markdown = summaryMarkdown(report)
    assert.match(markdown, /Pass/)
    assert.ok(markdown.includes(release.manifest.buildId))
  })
})
