// @ts-check
/**
 * Programmatic API. The command line tool in bin/ is built on these exports.
 *
 * @example
 *   import { verifySite } from '@henedo/transparency'
 *   const report = await verifySite()
 *   if (report.verdict !== 'pass') console.error(report.summary)
 */
export { verifySite, verifyDirectory, verifyLoggedBuild, listBuilds, inspectKey, normalizeOrigin } from './verify.js'
export { parseManifest, parseSignature, verifyManifestSignature, isSafeAssetPath, assetUrl, ManifestError } from './manifest.js'
export { crossCheckLog, fetchLogRow, listLogRows, LogError } from './log.js'
export { loadPinnedKey, loadKeyFile, parsePublicKey, PINNED_KEY_PATH, KeyError } from './trust.js'
export { DEFAULT_LOG, DEFAULT_ORIGIN, EXIT, TOOL } from './constants.js'
