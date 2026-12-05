/**
 * Runtime-facing execution ports (Council 15 Phase 2B).
 *
 * The runtime layer (sandbox worker backend, agent prompt builders) applies two transforms without importing the
 * verify layer:
 *  - the inline `kovo_verify` script normalizer `prepareVerifyScript` — a pure string primitive that lives HERE as
 *    the single definition; `verify/script/verify-runner.ts` (local attempts) re-exports it and the sandbox
 *    worker backend (`runtime/sandbox/worker-backend.ts`) stages scripts through it;
 *  - the response-policy evidence projection (`response-checks.ts:responseEvidence`), whose rule table lives in
 *    the storage layer, so `response-checks.ts` registers it here at load time. There is no inert default: a
 *    response-analysis prompt built without it registered is a wiring bug and fails closed.
 */
import type { PreparedObservation, ResponseCheckId } from '../../../domain.ts'

/** Structural view of an observation the response-evidence projection reads. */
export interface ResponseEvidenceObservation extends PreparedObservation {
  origin: string
  finalOrigin: string
  source: string
}

/** Projects the observed fields for the selected response checks. */
export type ResponseEvidenceBuilder = (
  observation: ResponseEvidenceObservation,
  checks: readonly ResponseCheckId[],
) => Record<string, unknown>

let responseEvidenceBuilder: ResponseEvidenceBuilder | null = null

/** Install the response-evidence projection (called once by `response-checks.ts` at load). */
export function registerResponseEvidenceBuilder(builder: ResponseEvidenceBuilder): void {
  responseEvidenceBuilder = builder
}

/** Project response-check evidence through the registered builder. */
export function buildResponseEvidence(
  observation: ResponseEvidenceObservation,
  checks: readonly ResponseCheckId[],
): Record<string, unknown> {
  if (!responseEvidenceBuilder) {
    throw new Error(
      'response evidence builder is not registered: load response-checks.ts before building response-analysis prompts.',
    )
  }
  return responseEvidenceBuilder(observation, checks)
}

/** Strip accidental outer markdown code fences (```ts ... ```) from LLM scripts. */
export function stripCodeFences(rawCode: string): string {
  const trimmed = rawCode.trim()
  const match = /^```[a-zA-Z0-9_-]*[ \t]*\r?\n([\s\S]*?)\r?\n```$/.exec(trimmed)
  return match ? match[1]! : rawCode
}

function normalizeTsSdkImports(code: string): string {
  return code
    .replace(
      /(\bfrom\s*)(['"])(?:\.\/)?kovo_verify(?:\.(?:ts|mts|js|mjs))?\2/g,
      "$1'./kovo_verify.ts'",
    )
    .replace(
      /\bimport\(\s*(['"])(?:\.\/)?kovo_verify(?:\.(?:ts|mts|js|mjs))?\1\s*\)/g,
      "import('./kovo_verify.ts')",
    )
}

function splitLeadingTsImports(code: string): { imports: string; body: string } {
  const lines = code.split(/\r?\n/)
  const importLines: string[] = []
  let i = 0
  let inBlockComment = false
  let inImport = false
  while (i < lines.length) {
    const line = lines[i]!
    const trimmed = line.trim()
    if (inImport) {
      importLines.push(line)
      if (
        /\bfrom\s*['"][^'"]+['"]\s*;?$/.test(trimmed) ||
        /^import\s*['"][^'"]+['"]\s*;?$/.test(trimmed)
      ) {
        inImport = false
      }
      i += 1
      continue
    }
    if (inBlockComment) {
      importLines.push(line)
      if (trimmed.includes('*/')) inBlockComment = false
      i += 1
      continue
    }
    if (!trimmed || trimmed.startsWith('//')) {
      importLines.push(line)
      i += 1
      continue
    }
    if (trimmed.startsWith('/*')) {
      importLines.push(line)
      if (!trimmed.includes('*/')) inBlockComment = true
      i += 1
      continue
    }
    if (/^import\s+(?!\()/.test(trimmed)) {
      importLines.push(line)
      const completeSingle =
        /\bfrom\s*['"][^'"]+['"]\s*;?$/.test(trimmed) ||
        /^import\s*['"][^'"]+['"]\s*;?$/.test(trimmed) ||
        /^import\s+\w+\s*=\s*require\(/.test(trimmed)
      if (!completeSingle) inImport = true
      i += 1
      continue
    }
    break
  }
  const hasRealImport = importLines.some(line => /^\s*import\s+(?!\()/.test(line))
  if (!hasRealImport) return { imports: '', body: code }
  return {
    imports: importLines.join('\n'),
    body: lines.slice(i).join('\n'),
  }
}

/**
 * Normalize an inline `kovo_verify` script so every documented authoring style works identically:
 *   1. Explicit `runVerification(...)` / `runEntrypoint(...)` / `KOVO_PROOF_RESULT_FILE` -> run as-is (with SDK import paths normalized).
 *   2. `export default async (ctx) => ...` / `export default defineVerification(...)` / `export default { verify(ctx) {} }` -> invoke via `runEntrypoint`.
 *   3. Named `export async function verify(ctx)` / `async function verify(ctx)` -> invoke via `runEntrypoint`.
 *   4. Bare inline script body using `ctx` (`await ctx.prove_access_boundary(...)`) -> wrap in `runEntrypoint(async (ctx) => { ... })`.
 *   5. Standalone scripts without `ctx` (e.g. stdout-only or raw probes) -> run verbatim (fail closed as `claims_missing`).
 *
 * Idempotent: calling twice produces the exact same output. Never fabricates claims.
 */
export function prepareVerifyScript(
  rawCode: string,
  runtime: 'ts' = 'ts',
  defaultTitle?: string,
): string {
  if (runtime !== 'ts') {
    throw new Error(
      `Unsupported verification runtime: ${String(runtime)}. kovo_verify supports TypeScript only (runtime='ts').`,
    )
  }
  const unfenced = stripCodeFences(rawCode)
  const trimmed = unfenced.trim()
  if (!trimmed) return rawCode
  const titleLiteral = JSON.stringify(defaultTitle?.trim() || 'Verification script proof')

  // TypeScript runtime
  const normalized = normalizeTsSdkImports(unfenced)
  if (
    /\b(?:runVerification|runEntrypoint|__kovo_run)\s*\(/.test(normalized) ||
    /\bKOVO_PROOF_RESULT_FILE\b/.test(normalized)
  ) {
    return normalized
  }

  const needsDefineAlias =
    /\bdefineVerification\s*\(/.test(normalized) &&
    !/\bimport\b[^;]*\bdefineVerification\b/.test(normalized)
  const sdkImport = needsDefineAlias
    ? "import { defineVerification, runEntrypoint as __kovo_run } from './kovo_verify.ts'\n"
    : "import { runEntrypoint as __kovo_run } from './kovo_verify.ts'\n"

  const exportDefaultRe = /(^|;[ \t]*|\n[ \t]*)export\s+default\s+/
  if (exportDefaultRe.test(normalized)) {
    const rewritten = normalized.replace(exportDefaultRe, '$1const __kovo_default_export = ')
    return `${sdkImport}${rewritten}\n;\nawait __kovo_run(__kovo_default_export, ${titleLiteral})\n`
  }

  const hasExportVerify =
    /^[ \t]*export\s+(?:(?:async\s+)?function\s+verify\s*\(|(?:const|let|var)\s+verify\s*=)/m.test(
      normalized,
    )
  const hasTopLevelVerify = /^[ \t]*(?:async\s+)?function\s+verify\s*\(/m.test(normalized)
  if (hasExportVerify || hasTopLevelVerify) {
    const hasSetup =
      /^[ \t]*(?:export\s+)?(?:(?:async\s+)?function\s+setup\s*\(|(?:const|let|var)\s+setup\s*=)/m.test(
        normalized,
      )
    const hasCleanup =
      /^[ \t]*(?:export\s+)?(?:(?:async\s+)?function\s+cleanup\s*\(|(?:const|let|var)\s+cleanup\s*=)/m.test(
        normalized,
      )
    const hooks = [
      'verify',
      ...(hasSetup ? ['setup'] : []),
      ...(hasCleanup ? ['cleanup'] : []),
    ].join(', ')
    return `${sdkImport}${normalized}\n;\nawait __kovo_run({ ${hooks} }, ${titleLiteral})\n`
  }

  if (/\bctx\b/.test(normalized)) {
    const { imports, body } = splitLeadingTsImports(normalized)
    const prefix = imports ? `${sdkImport}${imports}\n` : sdkImport
    const bodyTrimmed = body.trim()
    // Standalone function expression (e.g. `async (ctx) => { ... }` or `async function(ctx) { ... }`)
    const isStandaloneFnExpr =
      /^(?:async\s+)?(?:\(\s*ctx\b[^)]*\)\s*=>|ctx\s*=>|function\s*(?:[A-Za-z_$][\w$]*)?\s*\(\s*ctx\b[^)]*\))/.test(
        bodyTrimmed,
      )
    if (isStandaloneFnExpr) {
      const expr = bodyTrimmed.replace(/;\s*$/, '')
      return `${prefix}await __kovo_run((\n${expr}\n), ${titleLiteral})\n`
    }
    return `${prefix}await __kovo_run(async (ctx) => {\n${body}\n}, ${titleLiteral})\n`
  }

  return normalized
}
