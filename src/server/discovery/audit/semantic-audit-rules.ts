/**
 * Semantic-audit dynamic-rule validation and serialization (Opengrep / ast-grep YAML), plus repo-id / git-ref
 * input sanitizers (the RegExp-compiling validators stay in `semantic-audit.ts`). Split from `semantic-audit.ts`, which re-exports every public symbol unchanged.
 */
import { z } from 'zod'
import { auditSinkKindSchema } from './semantic-audit-types.ts'

// Character-length bound on model-authored metavariable regexes (ReDoS / input-size guard; oversize patterns are
// rejected outright, never truncated).
// kovo-cap: physical:DYNAMIC_RULE_REGEX_REDOS_GUARD
export const MAX_REGEX_LENGTH = 256

const SAFE_REPO_ID_RE =
  /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}(?:\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}){0,3}$/
const SAFE_GIT_REF_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/
const SAFE_RULE_ID_RE = /^[a-z0-9][a-z0-9._-]{2,96}$/i

export const dynamicRuleSpecSchema = z.object({
  id: z.string().trim().regex(SAFE_RULE_ID_RE),
  engine: z.enum(['opengrep', 'ast-grep']),
  languages: z
    .array(
      z
        .string()
        .trim()
        .regex(/^[a-z0-9_-]{1,32}$/i),
    )
    .min(1)
    .max(6),
  severity: z.enum(['critical', 'high', 'medium', 'low']).default('high'),
  cwe: z
    .string()
    .trim()
    .regex(/^CWE-\d{1,5}$/)
    .optional(),
  sinkKind: auditSinkKindSchema.default('other'),
  message: z.string().trim().min(3).max(400),
  mode: z.enum(['pattern', 'taint']).default('pattern'),
  patterns: z.array(z.string().trim().min(3).max(1000)).max(8).optional(),
  excludePatterns: z.array(z.string().trim().min(3).max(500)).max(6).optional(),
  taintSources: z.array(z.string().trim().min(3).max(500)).max(8).optional(),
  taintSinks: z.array(z.string().trim().min(3).max(500)).max(8).optional(),
  taintSanitizers: z.array(z.string().trim().min(3).max(500)).max(8).optional(),
  metavariableRegex: z
    .record(z.string().regex(/^\$[A-Z0-9_]{1,32}$/), z.string().min(1).max(MAX_REGEX_LENGTH))
    .optional(),
})
export type DynamicRuleSpec = z.output<typeof dynamicRuleSpecSchema>

export interface ValidatedDynamicRule {
  spec: DynamicRuleSpec
  yaml: string
  sha256: string
}

export interface VariantSweepQuery {
  id: string
  engine: 'opengrep' | 'ast-grep'
  description: string
  rule: ValidatedDynamicRule
  callGraphSymbol?: string
}

// ============================================================================
// Validation & Sanitization Layer
// ============================================================================

export function normalizeRepoIdentifier(raw: string): string {
  const clean = raw
    .trim()
    .replace(/^\/repos\//, '')
    .replace(/\/+$/, '')
  if (
    !clean ||
    /[\0\r\n\\]/.test(clean) ||
    clean.startsWith('/') ||
    clean.split('/').includes('..') ||
    !SAFE_REPO_ID_RE.test(clean)
  ) {
    throw new Error(`Invalid repository identifier: ${raw}`)
  }
  return clean
}

export const FORBIDDEN_RULE_TEXT_RE =
  /(?:^|\n)\s*(?:fix|fix-regex|paths|metadata)\s*:|https?:\/\/|\x00/i
export const YAML_ANCHOR_ALIAS_RE = /(?:^|\s)[&*][a-zA-Z0-9_-]+/
export const YAML_TAG_RE = /!![a-zA-Z0-9_:-]+/
const TRIVIAL_WILDCARD_RE = /^(?:\$[A-Z0-9_]+|\.{3}|\$\$\$|\*+|\.\*|\.\+)$/

export function checkPatternSafety(p: string): string | null {
  if (!p || p.length < 3) return 'Pattern too short.'
  if (TRIVIAL_WILDCARD_RE.test(p.trim()))
    return `Overly broad wildcard pattern "${p.trim()}" rejected.`
  if (FORBIDDEN_RULE_TEXT_RE.test(p)) return 'Pattern contains forbidden directive or URL.'
  if (YAML_TAG_RE.test(p)) return 'Custom YAML tags (!!) are not allowed.'
  if (
    /(?:^|\s)&[a-zA-Z_][a-zA-Z0-9_-]*\b|\*[a-zA-Z_][a-zA-Z0-9_-]*\b/.test(p) &&
    !p.includes('SELECT *') &&
    !p.includes('* FROM')
  ) {
    return 'YAML anchors/aliases (&/*) are not allowed.'
  }
  return null
}

export function serializeOpengrepRule(spec: DynamicRuleSpec): string {
  const ogSev =
    spec.severity === 'critical' || spec.severity === 'high'
      ? 'ERROR'
      : spec.severity === 'medium'
        ? 'WARNING'
        : 'INFO'
  const lines: string[] = [
    'rules:',
    `  - id: ${JSON.stringify(spec.id)}`,
    `    languages: [${spec.languages.map(l => JSON.stringify(l)).join(', ')}]`,
    `    severity: ${ogSev}`,
    `    message: ${JSON.stringify(spec.message)}`,
    '    metadata:',
    `      sinkKind: ${JSON.stringify(spec.sinkKind)}`,
  ]
  if (spec.cwe) lines.push(`      cwe: ${JSON.stringify(spec.cwe)}`)

  if (spec.mode === 'taint' && spec.taintSources?.length && spec.taintSinks?.length) {
    lines.push('    mode: taint')
    lines.push('    pattern-sources:')
    for (const s of spec.taintSources) lines.push(`      - pattern: ${JSON.stringify(s)}`)
    if (spec.taintSanitizers?.length) {
      lines.push('    pattern-sanitizers:')
      for (const sn of spec.taintSanitizers) lines.push(`      - pattern: ${JSON.stringify(sn)}`)
    }
    lines.push('    pattern-sinks:')
    for (const sk of spec.taintSinks) lines.push(`      - pattern: ${JSON.stringify(sk)}`)
  } else {
    const patterns = spec.patterns ?? []
    if (
      spec.excludePatterns?.length ||
      (spec.metavariableRegex && Object.keys(spec.metavariableRegex).length > 0)
    ) {
      lines.push('    patterns:')
      if (patterns.length === 1) {
        lines.push(`      - pattern: ${JSON.stringify(patterns[0])}`)
      } else {
        lines.push('      - pattern-either:')
        for (const p of patterns) lines.push(`          - pattern: ${JSON.stringify(p)}`)
      }
      for (const ex of spec.excludePatterns ?? []) {
        lines.push(`      - pattern-not: ${JSON.stringify(ex)}`)
      }
      for (const [mvar, re] of Object.entries(spec.metavariableRegex ?? {})) {
        lines.push('      - metavariable-regex:')
        lines.push(`          metavariable: ${JSON.stringify(mvar)}`)
        lines.push(`          regex: ${JSON.stringify(re)}`)
      }
    } else if (patterns.length === 1) {
      lines.push(`    pattern: ${JSON.stringify(patterns[0])}`)
    } else {
      lines.push('    pattern-either:')
      for (const p of patterns) lines.push(`      - pattern: ${JSON.stringify(p)}`)
    }
  }
  return lines.join('\n') + '\n'
}

export function serializeAstGrepRule(spec: DynamicRuleSpec): string {
  const sgLangMap: Record<string, string> = {
    typescript: 'typescript',
    ts: 'typescript',
    tsx: 'tsx',
    javascript: 'javascript',
    js: 'javascript',
    jsx: 'jsx',
    python: 'python',
    py: 'python',
    go: 'go',
    java: 'java',
  }
  const lang = sgLangMap[spec.languages[0].toLowerCase()] ?? spec.languages[0].toLowerCase()
  const sgSev =
    spec.severity === 'critical' || spec.severity === 'high'
      ? 'error'
      : spec.severity === 'medium'
        ? 'warning'
        : 'info'
  const patterns = spec.patterns ?? []
  const lines: string[] = [
    `id: ${JSON.stringify(spec.id)}`,
    `language: ${JSON.stringify(lang)}`,
    `severity: ${sgSev}`,
    `message: ${JSON.stringify(spec.message)}`,
    'rule:',
  ]
  if (patterns.length === 1) {
    lines.push(`  pattern: ${JSON.stringify(patterns[0])}`)
  } else {
    lines.push('  any:')
    for (const p of patterns) lines.push(`    - pattern: ${JSON.stringify(p)}`)
  }
  if (spec.excludePatterns?.length) {
    lines.push('  not:')
    lines.push('    any:')
    for (const ex of spec.excludePatterns) lines.push(`      - pattern: ${JSON.stringify(ex)}`)
  }
  return lines.join('\n') + '\n'
}

export function sanitizeGitDiffBase(ref?: string): string | undefined {
  if (ref === undefined) return undefined
  const clean = ref.trim()
  if (!clean) return undefined
  if (
    clean.startsWith('-') ||
    clean.includes('..') ||
    clean.includes('@{') ||
    /[~^:\s\\*?\[\x00-\x1f]/.test(clean) ||
    !SAFE_GIT_REF_RE.test(clean)
  ) {
    throw new Error(`Unsafe git diff base ref rejected: ${ref}`)
  }
  return clean
}

export function stripJsonFences(raw: string): string {
  const trimmed = raw.trim()
  const fence = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i)
  if (fence) return fence[1].trim()
  const start = trimmed.indexOf('{')
  const end = trimmed.lastIndexOf('}')
  if (start >= 0 && end > start) return trimmed.slice(start, end + 1)
  return trimmed
}
