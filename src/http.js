// @ts-check
import { createHash } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'
import { USER_AGENT } from './constants.js'

/** @typedef {'network' | 'timeout' | 'status' | 'redirect' | 'too-large'} FetchFailure */

/** A request that did not produce the bytes it was asked for. */
export class FetchError extends Error {
  /**
   * @param {FetchFailure} kind
   * @param {string} message
   * @param {number} [status]
   */
  constructor(kind, message, status) {
    super(message)
    this.name = 'FetchError'
    this.kind = kind
    this.status = status
  }

  /** Network failures, timeouts and server errors may pass; anything else will not. */
  get retryable() {
    return this.kind === 'network' || this.kind === 'timeout' || (this.kind === 'status' && (this.status ?? 0) >= 500)
  }
}

/**
 * @typedef {object} RequestOptions
 * @property {number} timeoutMs Ceiling for the whole request, body included.
 * @property {number} maxBytes A body longer than this is refused while it streams.
 * @property {Record<string, string>} [headers]
 */

/**
 * Stream one GET response into `onChunk`. Redirects are refused rather than
 * followed: every file Henedo signs is served at its own address, so a
 * redirect is never the answer to a verification request.
 *
 * @param {string} url
 * @param {RequestOptions} options
 * @param {(chunk: Uint8Array) => void} onChunk
 * @returns {Promise<number>} the number of body bytes read
 */
export async function streamGet(url, options, onChunk) {
  const tooLarge = new AbortController()
  const signal = AbortSignal.any([AbortSignal.timeout(options.timeoutMs), tooLarge.signal])
  /** @type {Response} */
  let response
  try {
    response = await fetch(url, {
      redirect: 'manual',
      signal,
      headers: { 'user-agent': USER_AGENT, accept: '*/*', 'cache-control': 'no-cache', ...options.headers },
    })
  } catch (error) {
    throw toFetchError(error, options.timeoutMs)
  }

  if (response.status !== 200) {
    await response.body?.cancel().catch(() => {})
    if (response.status >= 300 && response.status < 400) {
      throw new FetchError('redirect', `redirected (HTTP ${response.status})`, response.status)
    }
    throw new FetchError('status', `HTTP ${response.status}`, response.status)
  }

  let size = 0
  try {
    if (response.body) {
      for await (const chunk of response.body) {
        size += chunk.byteLength
        if (size > options.maxBytes) {
          tooLarge.abort()
          throw new FetchError('too-large', `larger than ${options.maxBytes} bytes`)
        }
        onChunk(chunk)
      }
    }
  } catch (error) {
    throw error instanceof FetchError ? error : toFetchError(error, options.timeoutMs)
  }
  return size
}

/**
 * GET a whole body into memory.
 *
 * @param {string} url
 * @param {RequestOptions} options
 * @returns {Promise<Buffer>}
 */
export async function getBytes(url, options) {
  /** @type {Uint8Array[]} */
  const chunks = []
  await streamGet(url, options, chunk => chunks.push(chunk))
  return Buffer.concat(chunks)
}

/**
 * GET a body and return its size and SHA-384 in Subresource Integrity form,
 * without holding it in memory.
 *
 * @param {string} url
 * @param {RequestOptions} options
 * @returns {Promise<{ size: number, sha384: string }>}
 */
export async function hashUrl(url, options) {
  const hash = createHash('sha384')
  const size = await streamGet(url, options, chunk => hash.update(chunk))
  return { size, sha384: `sha384-${hash.digest('base64')}` }
}

/**
 * Run `task`, trying again after each delay when it fails in a way that may
 * pass (a dropped connection, a timeout or a server error).
 *
 * @template T
 * @param {() => Promise<T>} task
 * @param {readonly number[]} delaysMs
 * @returns {Promise<T>}
 */
export async function withRetry(task, delaysMs) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await task()
    } catch (error) {
      if (!(error instanceof FetchError) || !error.retryable || attempt >= delaysMs.length) throw error
      await sleep(delaysMs[attempt])
    }
  }
}

/**
 * @param {unknown} error
 * @param {number} timeoutMs
 * @returns {FetchError}
 */
function toFetchError(error, timeoutMs) {
  if (error instanceof FetchError) return error
  const name = error instanceof Error ? error.name : ''
  if (name === 'TimeoutError') return new FetchError('timeout', `no answer within ${timeoutMs} ms`)
  const cause = error instanceof Error && error.cause instanceof Error ? error.cause : undefined
  const code = cause && 'code' in cause && typeof cause.code === 'string' ? cause.code : undefined
  const message = code ?? cause?.message ?? (error instanceof Error ? error.message : String(error))
  return new FetchError('network', message)
}

/**
 * One short phrase for an error, for reports.
 *
 * @param {unknown} error
 * @returns {string}
 */
export function describeError(error) {
  if (error instanceof Error) return error.message
  return String(error)
}
