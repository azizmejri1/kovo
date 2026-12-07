/**
 * Non-AuthZ proof diagnostic ceilings (split from `run-safety-budgets.ts`, re-exported there).
 *
 * `maxNamedHandles`: eligible non-privileged persona handles named in an `oob_privileged_persona_forbidden`
 * rejection reason. Overflow is never silently clipped: the remainder is counted in `omitted` and rendered
 * as `(+N more)` in the reason so the truncation stays visible in the receipt.
 */
export const OOB_PERSONA_HINT_BUDGETS = Object.freeze({
  maxNamedHandles: 4,
} as const)

/**
 * C27 W0D zero-dependency archive fixtures (binary ZIP/TAR upload canaries):
 * `maxEntries` / `maxTotalBytes` / `maxEntryBytes` bound one built archive (memory + target parser load);
 * an over-cap archive is never silently clipped — `buildCanaryZip` / `buildCanaryTar` count the dropped
 * entries/bytes in `omitted` and the upload choreography emits them in `verify.upload_browser_exec.evaluated`.
 * `maxNameChars` / `maxPathDepth` bound each relative entry path (no absolute / traversal entries).
 */
export const ARCHIVE_FIXTURE_BUDGETS = Object.freeze({
  maxEntries: 16,
  maxEntryBytes: 128 * 1024,
  maxTotalBytes: 256 * 1024,
  maxNameChars: 200,
  maxPathDepth: 8,
} as const)

/**
 * C27 W0D real Playwright upload→render custody choreography ceilings: bindings/assets observed per run
 * (`maxBindingWitnesses`, evicted witnesses are counted in the emitted event), rendered body chars inspected
 * (`maxRenderBodyChars`) and the per-run sink nonce alphabet/length (`minNonceChars` / `maxNonceChars`).
 * Hitting a bound truncates explicitly in the `verify.upload_browser_exec.evaluated` payload.
 */
export const UPLOAD_BROWSER_CHOREO_BUDGETS = Object.freeze({
  maxAssets: 5,
  maxBindingWitnesses: 64,
  maxRenderBodyChars: 256 * 1024,
  minNonceChars: 22,
  maxNonceChars: 128,
} as const)
