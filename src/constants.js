// @ts-check
import { readFileSync } from 'node:fs'

/** @type {{ name: string, version: string, homepage: string }} */
const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

export const TOOL = Object.freeze({ name: 'henedo-verify', version: pkg.version })

/** Sent with every request so Henedo can tell verifier traffic apart. Names the tool, never the person running it. */
export const USER_AGENT = `${TOOL.name}/${TOOL.version} (+https://github.com/Henedo/transparency)`

export const DEFAULT_ORIGIN = 'https://henedo.com'

/** Where every Henedo release serves its signed manifest, relative to the site's origin. */
export const MANIFEST_PATH = 'transparency-manifest.json'
export const SIGNATURE_PATH = 'transparency-manifest.sig'
export const SERVED_KEY_PATH = '.well-known/transparency-key.pub'

/**
 * The public transparency log: the `transparency_manifests` table, readable by
 * anyone through its REST endpoint. Every release is published there before it
 * is served. The key below is the publishable key the henedo.com web client
 * ships to every visitor. It is not a secret: it grants only what the
 * database allows an anonymous caller.
 * Override both with --log-url and --log-key, or HENEDO_LOG_URL and HENEDO_LOG_KEY.
 */
export const DEFAULT_LOG = Object.freeze({
  url: 'https://zitnbjsnxtijfbitdhih.supabase.co',
  key: 'sb_publishable_0eUVGLEaPMqopZ59QcZh9g_vbijmh6z',
})

export const LOG_TABLE_PATH = '/rest/v1/transparency_manifests'

export const LIMITS = Object.freeze({
  /** The live manifest is about 210 KB for 1,200 files. */
  manifestBytes: 4 * 1024 * 1024,
  signatureBytes: 1024,
  keyBytes: 4096,
  assets: 50_000,
  assetBytes: 512 * 1024 * 1024,
  pathLength: 1024,
  logRowBytes: 8 * 1024 * 1024,
  logListBytes: 64 * 1024 * 1024,
  logListRows: 50,
})

export const DEFAULTS = Object.freeze({
  timeoutMs: 20_000,
  concurrency: 8,
  maxConcurrency: 32,
  listLimit: 10,
  /** Waits before the second and third attempt of a request that failed on the network or with a 5xx. */
  retryDelaysMs: Object.freeze([300, 1200]),
})

/** Exit status of the command line tool. */
export const EXIT = Object.freeze({ pass: 0, fail: 1, inconclusive: 2, usage: 64 })
