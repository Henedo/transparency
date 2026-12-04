// @ts-check
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ManifestError, assetUrl, isSafeAssetPath, parseManifest, parseSignature, verifyManifestSignature } from '../src/manifest.js'
import { SAMPLE_FILES, buildRelease, makeKeyPair } from './helpers.js'

const signer = makeKeyPair()
const release = buildRelease(SAMPLE_FILES, { privateKey: signer.privateKey, spki: signer.trusted.spki })

/** @param {(manifest: any) => void} change */
function mutated(change) {
  const manifest = structuredClone(release.manifest)
  change(manifest)
  return Buffer.from(JSON.stringify(manifest))
}

describe('signature', () => {
  it('verifies over the exact manifest bytes', () => {
    assert.equal(verifyManifestSignature(release.manifestBytes, parseSignature(release.signature), signer.trusted.key), true)
  })

  it('fails when a single byte of the manifest changes', () => {
    const changed = Buffer.from(release.manifestBytes)
    changed[changed.length - 2] ^= 1
    assert.equal(verifyManifestSignature(changed, parseSignature(release.signature), signer.trusted.key), false)
  })

  it('fails under another key', () => {
    assert.equal(verifyManifestSignature(release.manifestBytes, parseSignature(release.signature), makeKeyPair().trusted.key), false)
  })

  it('refuses text that is not a 64-byte base64 signature', () => {
    for (const text of ['', 'not base64!', Buffer.alloc(63).toString('base64'), Buffer.alloc(65).toString('base64')]) {
      assert.throws(() => parseSignature(text), ManifestError)
    }
  })

  it('accepts a trailing newline, as signature files are served', () => {
    assert.equal(parseSignature(`${release.signature}\n`).length, 64)
  })
})

describe('parseManifest', () => {
  it('reads a well-formed manifest', () => {
    const manifest = parseManifest(release.manifestBytes)
    assert.equal(manifest.buildId, release.manifest.buildId)
    assert.equal(manifest.assets.length, Object.keys(SAMPLE_FILES).length)
    assert.deepEqual(manifest.assets[0], release.manifest.assets[0])
  })

  const invalid = {
    'an unknown version': mutated(m => { m.version = 2 }),
    'a build id with a slash': mutated(m => { m.buildId = '../etc' }),
    'an unparseable timestamp': mutated(m => { m.timestamp = 'yesterday' }),
    'no files': mutated(m => { m.assets = [] }),
    'a duplicated path': mutated(m => { m.assets.push(m.assets[0]) }),
    'a digest that is not SHA-384': mutated(m => { m.assets[0].sha384 = 'sha256-abc' }),
    'a negative size': mutated(m => { m.assets[0].size = -1 }),
    'a fractional size': mutated(m => { m.assets[0].size = 1.5 }),
    'a path that climbs out': mutated(m => { m.assets[0].path = '../secret' }),
    'an absolute path': mutated(m => { m.assets[0].path = '/etc/passwd' }),
    'a JSON array': Buffer.from('[]'),
    'invalid UTF-8': Buffer.from([0x7b, 0xff, 0x7d]),
  }
  for (const [name, bytes] of Object.entries(invalid)) {
    it(`refuses ${name}`, () => assert.throws(() => parseManifest(bytes), ManifestError))
  }
})

describe('isSafeAssetPath', () => {
  it('accepts the paths Henedo releases use', () => {
    for (const path of ['index.html', 'assets/index-3f9a.js', 'blog/3-2-1-backup-rule/index.html', '.well-known/x']) {
      assert.equal(isSafeAssetPath(path), true, path)
    }
  })

  it('refuses paths that could leave the site or change meaning when encoded', () => {
    for (const path of ['', '/abs', 'a//b', 'a/./b', 'a/../b', '..', 'a\\b', 'a%2e%2e', 'a?b', 'a#b', 'a\u0000b', 'x'.repeat(1025), 42, null]) {
      assert.equal(isSafeAssetPath(path), false, JSON.stringify(path))
    }
  })
})

describe('assetUrl', () => {
  it('encodes each segment and keeps the slashes', () => {
    assert.equal(assetUrl('https://henedo.com', 'a b/c+d.js'), 'https://henedo.com/a%20b/c%2Bd.js')
  })
})
