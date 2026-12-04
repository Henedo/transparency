// @ts-check
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { createServer } from 'node:http'
import { parsePublicKey } from '../src/trust.js'

export const LOG_KEY = 'test-publishable-key'
export const FAST = Object.freeze({ retryDelaysMs: [0], timeoutMs: 5000 })

/** A fresh Ed25519 key pair and its trusted-key form. */
export function makeKeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const pem = publicKey.export({ format: 'pem', type: 'spki' }).toString()
  return { privateKey, pem, trusted: parsePublicKey(pem, 'test key') }
}

/**
 * Build a signed release the way Henedo's release signing does: a manifest
 * of SHA-384 hashes, signed with Ed25519 over its exact bytes.
 *
 * @param {Record<string, string | Buffer>} contents
 * @param {{ privateKey: import('node:crypto').KeyObject, spki: string, buildId?: string, timestamp?: string }} signer
 */
export function buildRelease(contents, signer) {
  /** @type {Map<string, Buffer>} */
  const files = new Map()
  for (const [path, value] of Object.entries(contents)) files.set(path, Buffer.isBuffer(value) ? value : Buffer.from(value))
  const manifest = {
    version: 1,
    timestamp: signer.timestamp ?? '2026-12-01T10:00:00.000Z',
    buildId: signer.buildId ?? '1796000000000-abcdef01',
    publicKey: signer.spki,
    assets: [...files].map(([path, bytes]) => ({
      path,
      sha384: `sha384-${createHash('sha384').update(bytes).digest('base64')}`,
      size: bytes.length,
    })),
  }
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2))
  const signature = sign(null, manifestBytes, signer.privateKey).toString('base64')
  return { files, manifest, manifestBytes, signature }
}

/** The files of a small release: a page, a script, a stylesheet, a WebAssembly module and a nested page. */
export const SAMPLE_FILES = Object.freeze({
  'index.html': '<!doctype html><title>Henedo</title><script src="/assets/app-1a2b.js"></script>',
  'assets/app-1a2b.js': 'console.log("signed")',
  'assets/app-3c4d.css': 'body{margin:0}',
  'assets/argon2-5e6f.wasm': Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
  'security/index.html': '<!doctype html><title>Security</title>',
})

/**
 * @typedef {{ status?: number, body?: string | Buffer, headers?: Record<string, string> }} Override
 */

/**
 * Serve a release over HTTP on a random local port.
 *
 * @param {ReturnType<typeof buildRelease>} release
 * @param {{ keyPem: string, overrides?: Record<string, Override> }} options
 */
export async function serveSite(release, options) {
  /** @type {Record<string, Override>} */
  const overrides = { ...options.overrides }
  /** @type {Map<string, Buffer>} */
  const routes = new Map(release.files)
  routes.set('transparency-manifest.json', release.manifestBytes)
  routes.set('transparency-manifest.sig', Buffer.from(`${release.signature}\n`))
  routes.set('.well-known/transparency-key.pub', Buffer.from(options.keyPem))
  /** @type {string[]} */
  const requested = []

  const server = createServer((request, response) => {
    const path = decodeURIComponent(new URL(request.url ?? '/', 'http://local').pathname.slice(1))
    requested.push(path)
    const override = overrides[path]
    if (override) {
      response.writeHead(override.status ?? 200, override.headers)
      response.end(override.body ?? '')
      return
    }
    const body = routes.get(path)
    if (!body) {
      response.writeHead(404)
      response.end('not found')
      return
    }
    response.writeHead(200)
    response.end(body)
  })
  const origin = await listen(server)
  return { origin, overrides, requested, close: () => close(server) }
}

/**
 * A stand-in for the public log's REST endpoint.
 *
 * @param {Array<{ build_id: string, signature: string, manifest_json: string, created_at?: string }>} rows
 * @param {{ status?: number }} [options]
 */
export async function serveLog(rows, options = {}) {
  const state = { rows, status: options.status ?? 200, requests: 0 }
  const server = createServer((request, response) => {
    state.requests++
    const url = new URL(request.url ?? '/', 'http://local')
    if (url.pathname !== '/rest/v1/transparency_manifests' || request.headers.apikey !== LOG_KEY || request.headers.authorization !== `Bearer ${LOG_KEY}`) {
      response.writeHead(401)
      response.end('{"message":"unauthorized"}')
      return
    }
    if (state.status !== 200) {
      response.writeHead(state.status)
      response.end('{"message":"unavailable"}')
      return
    }
    const buildFilter = url.searchParams.get('build_id')
    let selected = state.rows.map(row => ({ created_at: '2026-12-01T10:00:01.000000+00:00', ...row }))
    if (buildFilter) selected = selected.filter(row => `eq.${row.build_id}` === buildFilter)
    if (url.searchParams.get('order') === 'created_at.desc') selected.sort((a, b) => b.created_at.localeCompare(a.created_at))
    const limit = Number(url.searchParams.get('limit') ?? Infinity)
    response.writeHead(200, { 'content-type': 'application/json' })
    response.end(JSON.stringify(selected.slice(0, limit)))
  })
  const url = await listen(server)
  return { endpoint: { url, key: LOG_KEY }, state, close: () => close(server) }
}

/** @param {ReturnType<typeof buildRelease>} release */
export function logRowFor(release) {
  return { build_id: release.manifest.buildId, signature: release.signature, manifest_json: release.manifestBytes.toString('utf8') }
}

/**
 * Collects what a command writes, standing in for process.stdout and stderr.
 *
 * @param {boolean} [isTTY]
 */
export function capture(isTTY = false) {
  const chunks = /** @type {string[]} */ ([])
  return { isTTY, write: (/** @type {string} */ chunk) => { chunks.push(chunk); return true }, text: () => chunks.join('') }
}

/** @param {import('node:http').Server} server */
function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      if (!address || typeof address === 'string') return reject(new Error('no port'))
      resolve(`http://127.0.0.1:${address.port}`)
    })
  })
}

/** @param {import('node:http').Server} server */
function close(server) {
  return new Promise(resolve => {
    server.closeAllConnections()
    server.close(() => resolve(undefined))
  })
}
