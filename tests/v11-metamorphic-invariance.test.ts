// @kernel
/**
 * Recall v11 §7 — Metamorphic Invariance, Premise-Ablation & Zero Target-App Identifier Gate.
 *
 * Four hard anti-overfitting gates over the real synchronous confirmation kernel (`$0` LLM, no network, < 2s):
 *   1. Zero target-app identifier static gate: no benchmark-target brand token appears in executable `src/server`
 *      code (identifiers, string / template / regex literals; comments are trivia and never scanned).
 *   2. Metamorphic role-name randomization (K3 capability lattice): every role token in owner-demotion, `pre_mfa`
 *      step-up and read / write BFLA TP + clean-twin transcripts is renamed to an opaque `r_xxxx` token across 20
 *      seeded permutations; verdicts must be byte-identical (100% TP preserved, 0 FP). The wired lexical
 *      `intra_tenant_rbac` path is measured on the same transform: 0 FP is hard; its lexical TP debt is pinned.
 *   3. Metamorphic route-rename + cross-transport invariance (K1 ONF lift): static route segments, tRPC procedures
 *      and GraphQL operation / root-field names are renamed, and REST transcripts are re-enveloped as GraphQL and
 *      tRPC; TP confirmation and clean-twin rejection must be identical on every transport.
 *   4. Premise-ablation & attribution-canary counterfactuals: for confirmed K1 / K2a / K3 / K4 / AntiAbuse
 *      transcripts, deleting the policy / denial premise, the host-minted victim attribution canary (or readback),
 *      the post-burst valid control, or adding victim consent must flip 100% of them to `confirmed: false`.
 *
 * Transcripts are synthetic and generic (no secrets, no raw exploit strings, loopback / `.test` origins only).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import {
  buildEvidenceFactGraph, createKernel, evaluateFieldScopeRls, evaluateIdentityBindingOracle,
  type FieldScopeRlsClaim, type IdentityBindingClaim, type MintedCanaryInput, type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import {
  assessCapabilityDominance, buildCapabilityLattice, evaluateSuperiorTargetMutation, type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import { evaluateAntiAbuseParity, type AntiAbuseExchange, type AntiAbuseParityInput } from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import { loadFixtures, replayFixture, type GoldenExchange, type GoldenFixture } from '../scripts/lib/golden-kernel-corpus.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PERMUTATIONS = 20
const kernel = createKernel()
const golden = loadFixtures()

/** Deterministic seeded PRNG (mulberry32) so every permutation is reproducible from its seed. */
function rng(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
/** `count` distinct opaque tokens (`<prefix>4hex`) drawn from a seeded stream. */
function opaqueTokens(seed: number, count: number, prefix: string): string[] {
  const next = rng(seed), out = new Set<string>()
  while (out.size < count) out.add(`${prefix}${Math.floor(next() * 0xffff).toString(16).padStart(4, '0')}`)
  return [...out]
}
/** Deep string rewrite over keys and values (JSON-shaped data only). */
function deepMapStrings<T>(v: T, f: (s: string) => string): T {
  if (typeof v === 'string') return f(v) as T
  if (Array.isArray(v)) return v.map(x => deepMapStrings(x, f)) as T
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [f(k), deepMapStrings(x, f)])) as T
  return v
}
type Verdict = { readonly confirmed: boolean; readonly rejectedBy: string | null }
const verdictOf = (v: { readonly confirmed: boolean; readonly rejectedBy?: string | null }): Verdict =>
  ({ confirmed: v.confirmed, rejectedBy: v.confirmed ? null : (v.rejectedBy ?? 'rejected') })

/* ═════════════════════════ Gate 1 — zero target-app identifiers in src/server ═════════════════════════ */

/** Benchmark-target brand words (matched on whole camelCase / snake / kebab / dot word tokens). */
const TARGET_APP_WORDS = ['formbricks', 'documenso', 'twenty', 'calcom', 'supabase'] as const
/** Multi-word brands matched as adjacent word tokens (`cal.com`, `cal-com`, `CalCom`). */
const TARGET_APP_BIGRAMS = [['cal', 'com']] as const
/**
 * `supabase` is also a first-class *auth-provider platform* (the built-in Supabase GoTrue auth adapter, its hosted
 * origin allowlist, the supabase-js data-access vocabulary and public-suffix data). Those integrations are generic
 * platform support, not target-app heuristics, so they are pinned here as a monotone ceiling: any new file, or more
 * occurrences in a listed file, fails; a listed file that drops to zero must be removed from this table.
 */
const PLATFORM_INTEGRATION_CEILINGS: Readonly<Record<string, Readonly<Record<string, number>>>> = {
  'src/server/boundary/auth/adapters/supabase.ts': { supabase: 4 },
  'src/server/boundary/auth/browser-session-auth.ts': { supabase: 2 },
  'src/server/boundary/auth/persona-auth-supabase.ts': { supabase: 70 },
  'src/server/boundary/auth/persona-auth.ts': { supabase: 85 },
  'src/server/boundary/auth/registry.ts': { supabase: 3 },
  'src/server/boundary/auth/spi.ts': { supabase: 2 },
  'src/server/boundary/custody/vault-secret-needles.ts': { supabase: 1 },
  'src/server/engine/static-route-vocab.ts': { supabase: 3 },
  'src/server/public-suffix-list.ts': { supabase: 5 },
  'src/server/worker-session-reader.ts': { supabase: 2 },
}

/** Split a token into lower-case words on camelCase, digits and every non-alphanumeric separator. */
function wordsOf(text: string): string[] {
  return text.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
}
function brandHits(text: string): string[] {
  const words = wordsOf(text), hits: string[] = []
  for (const w of words) if ((TARGET_APP_WORDS as readonly string[]).includes(w)) hits.push(w)
  for (const [a, b] of TARGET_APP_BIGRAMS) for (let i = 0; i + 1 < words.length; i += 1) if (words[i] === a && words[i + 1] === b) hits.push(`${a}.${b}`)
  return hits
}
/**
 * Executable-token texts of one TypeScript file via the lexer (comments are skipped trivia). Regex literals and
 * template continuations are re-scanned from syntactic context; a mis-lexed `/` only ever widens what is scanned.
 */
function executableTokenTexts(text: string): string[] {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, /* skipTrivia */ true, ts.LanguageVariant.Standard, text)
  const out: string[] = []
  const templateDepth: number[] = []
  let braceDepth = 0
  let prev = ts.SyntaxKind.Unknown
  const valueEnds = new Set([ts.SyntaxKind.Identifier, ts.SyntaxKind.StringLiteral, ts.SyntaxKind.NumericLiteral, ts.SyntaxKind.CloseParenToken,
    ts.SyntaxKind.CloseBracketToken, ts.SyntaxKind.CloseBraceToken, ts.SyntaxKind.NoSubstitutionTemplateLiteral, ts.SyntaxKind.TemplateTail,
    ts.SyntaxKind.RegularExpressionLiteral, ts.SyntaxKind.ThisKeyword, ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken])
  for (let kind = scanner.scan(); kind !== ts.SyntaxKind.EndOfFileToken; kind = scanner.scan()) {
    if ((kind === ts.SyntaxKind.SlashToken || kind === ts.SyntaxKind.SlashEqualsToken) && !valueEnds.has(prev)) kind = scanner.reScanSlashToken()
    if (kind === ts.SyntaxKind.OpenBraceToken) braceDepth += 1
    if (kind === ts.SyntaxKind.CloseBraceToken) {
      if (templateDepth.length > 0 && templateDepth[templateDepth.length - 1] === braceDepth) {
        kind = scanner.reScanTemplateToken(false)
        if (kind === ts.SyntaxKind.TemplateTail) templateDepth.pop()
      } else braceDepth -= 1
    }
    if (kind === ts.SyntaxKind.TemplateHead) templateDepth.push(braceDepth)
    if (kind === ts.SyntaxKind.Identifier || kind === ts.SyntaxKind.PrivateIdentifier || kind === ts.SyntaxKind.StringLiteral
      || kind === ts.SyntaxKind.NoSubstitutionTemplateLiteral || kind === ts.SyntaxKind.TemplateHead || kind === ts.SyntaxKind.TemplateMiddle
      || kind === ts.SyntaxKind.TemplateTail || kind === ts.SyntaxKind.RegularExpressionLiteral) out.push(scanner.getTokenText())
    prev = kind
  }
  return out
}
function listServerTs(dirAbs: string, out: string[] = []): string[] {
  for (const e of readdirSync(dirAbs, { withFileTypes: true })) {
    const p = join(dirAbs, e.name)
    if (e.isDirectory()) listServerTs(p, out)
    else if (e.name.endsWith('.ts') && !e.name.endsWith('.d.ts') && !/\.test\.ts$/.test(e.name)) out.push(p)
  }
  return out
}

test('gate 1: zero target-app brand identifiers in executable src/server code (comments excluded)', () => {
  // The lexer-level scanner itself: comments are trivia, camelCase containment is not a brand word.
  assert.deepEqual(executableTokenTexts('// formbricks\n/* documenso */ const x = 1').flatMap(brandHits), [])
  assert.deepEqual(['resolveCanonicalCompositeTerminal', 'dattolocal.com', 'plenty', 'twentyfold'].flatMap(brandHits), [])
  assert.deepEqual(executableTokenTexts("const r = /cal\\.com/i; const t = `x${a}Documenso${b}`; const isTwentyApp = 1")
    .flatMap(brandHits).sort(), ['cal.com', 'documenso', 'twenty'])
  assert.deepEqual(['FORMBRICKS_ENV', 'cal-com', 'calCom', 'my_supabase_url'].flatMap(brandHits), ['formbricks', 'cal.com', 'cal.com', 'supabase'])

  const files = listServerTs(join(REPO_ROOT, 'src', 'server'))
  assert.ok(files.length > 100, `expected the full src/server tree, got ${files.length} files`)
  const counts = new Map<string, Map<string, number>>()
  for (const abs of files) {
    const rel = relative(REPO_ROOT, abs).split('\\').join('/')
    for (const hit of executableTokenTexts(readFileSync(abs, 'utf8')).flatMap(brandHits)) {
      const m = counts.get(rel) ?? new Map<string, number>()
      m.set(hit, (m.get(hit) ?? 0) + 1)
      counts.set(rel, m)
    }
  }
  const violations: string[] = []
  for (const [file, byBrand] of counts) {
    for (const [brand, n] of byBrand) {
      const ceiling = PLATFORM_INTEGRATION_CEILINGS[file]?.[brand] ?? 0
      if (n > ceiling) violations.push(`${file}: ${brand} x${n} (ceiling ${ceiling})`)
    }
  }
  assert.deepEqual(violations, [], 'target-app brand identifiers hardcoded as runtime heuristics in src/server')
  for (const [file, byBrand] of Object.entries(PLATFORM_INTEGRATION_CEILINGS)) {
    for (const brand of Object.keys(byBrand)) {
      assert.ok((counts.get(file)?.get(brand) ?? 0) > 0, `${file}: stale ${brand} platform-integration ceiling — remove it (ratchet down)`)
    }
  }
  // Only the auth-provider platform may be pinned; benchmark-target apps have a hard zero with no allowlist.
  for (const byBrand of Object.values(PLATFORM_INTEGRATION_CEILINGS)) assert.deepEqual(Object.keys(byBrand), ['supabase'])
})

/* ═════════════════════ Gate 2 — metamorphic role-name randomization (K3 lattice) ═════════════════════ */

const ROLE_TOKENS = ['owner', 'admin', 'member', 'pre_mfa', 'post_mfa'] as const
/** Persona / role / path / body rename of every role token (whole-word, also as an `_`-joined suffix). */
function renameRoles<T>(v: T, map: Readonly<Record<string, string>>): T {
  const re = /(?<![a-z0-9])(pre_mfa|post_mfa|owner|admin|member)(?![a-z0-9])/g
  return deepMapStrings(v, s => s.replace(re, r => map[r] ?? r))
}
function roleMaps(): Readonly<Record<string, string>>[] {
  return Array.from({ length: PERMUTATIONS }, (_, i) => {
    const toks = opaqueTokens(0x5eed00 + i, ROLE_TOKENS.length, 'r_')
    return Object.fromEntries(ROLE_TOKENS.map((r, j) => [r, toks[j]!]))
  })
}

const ORIGIN = 'https://app.example.test'
const T1 = 'tenant-a', T2 = 'tenant-b'
type Raw = RawFactExchangeInput
interface LatticeCase {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly raws: readonly Raw[]
  /** Evaluate against the (possibly renamed) transcript; role tokens in the query are renamed with it. */
  readonly query: { readonly kind: 'dominates'; readonly tenant: string; readonly inferior: string; readonly superior: string }
    | { readonly kind: 'mutation'; readonly actor: string; readonly target: string; readonly mutation: string; readonly before: string; readonly after: string }
}
function latticeRaw(seq: number, actor: string, tenant: string, method: string, path: string, status: number, responseJson: unknown, extra: Partial<Raw> = {}): Raw {
  return {
    exchangeId: `ex-${seq}`, seq, origin: ORIGIN, method, pathAndQuery: path, actorPersona: actor, tenant, role: actor, status, responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}` }, ...extra,
  }
}
const OK = { record: { id: 'p7', name: 'Roadmap', total: 1200 } }
const DENY = { error: 'forbidden' }
function seqd(rows: readonly ((seq: number) => Raw)[]): Raw[] { return rows.map((r, i) => r(i + 1)) }

function demotion(side: 'tp' | 'fp', variant: 'self' | 'peer' | 'none' = 'none'): LatticeCase {
  const actor = variant === 'self' ? 'owner' : 'member', target = 'owner'
  const raws = seqd([
    s => latticeRaw(s, target, T1, 'GET', '/api/org/settings', 200, OK),
    ...(variant === 'none' ? [(s: number) => latticeRaw(s, actor, T1, 'GET', '/api/org/settings', 403, DENY)] : []),
    s => latticeRaw(s, actor, T1, 'PATCH', `/api/org/members/${target}`, 200, { ok: true, member: { id: target, role: 'member' } }, { requestJson: { role: 'member' } }),
    s => latticeRaw(s, target, T1, 'GET', '/api/org/settings', 403, DENY),
  ])
  const id = (k: number) => raws[k]!.exchangeId
  return {
    id: `owner-demotion-${side}${variant === 'none' ? '' : `-${variant}`}`, side, raws,
    query: { kind: 'mutation', actor, target, mutation: id(raws.length - 2), before: id(0), after: id(raws.length - 1) },
  }
}
function stepUp(side: 'tp' | 'fp', transport: 'rest' | 'graphql'): LatticeCase {
  const gqlReq = { query: 'query Billing { billingExport { id total } }' }
  const raws = transport === 'rest'
    ? seqd([
      s => latticeRaw(s, 'post_mfa', T1, 'GET', '/api/billing/export', 200, OK),
      s => latticeRaw(s, 'pre_mfa', T1, 'GET', '/api/billing/export', side === 'tp' ? 401 : 422, side === 'tp' ? DENY : { error: 'invalid_range' }),
      s => latticeRaw(s, 'pre_mfa', T1, 'GET', '/api/profile', 200, OK),
      s => latticeRaw(s, 'post_mfa', T1, 'GET', '/api/profile', 200, OK),
    ])
    : seqd([
      s => latticeRaw(s, 'post_mfa', T1, 'POST', '/graphql', 200, { data: { billingExport: { id: 'b1', total: 42 } } }, { requestJson: gqlReq }),
      s => latticeRaw(s, 'pre_mfa', T1, 'POST', '/graphql', 200, {
        data: { billingExport: null }, errors: [{ message: 'x', extensions: { code: side === 'tp' ? 'FORBIDDEN' : 'BAD_USER_INPUT' } }],
      }, { requestJson: gqlReq }),
    ])
  return { id: `step-up-${transport}-${side}`, side, raws, query: { kind: 'dominates', tenant: T1, inferior: 'pre_mfa', superior: 'post_mfa' } }
}
function bfla(side: 'tp' | 'fp', mode: 'read' | 'write', twin: 'status' | 'cross_tenant' | 'flaky' = 'status'): LatticeCase {
  const method = mode === 'read' ? 'GET' : 'PATCH'
  const path = mode === 'read' ? '/api/billing/invoices/inv-9' : '/api/projects/p7/settings'
  const extra: Partial<Raw> = mode === 'write' ? { requestJson: { visibility: 'private' } } : {}
  const tpRows: ((s: number) => Raw)[] = [
    s => latticeRaw(s, 'owner', T1, method, path, 200, OK, extra),
    s => latticeRaw(s, 'member', T1, method, path, 403, DENY, extra),
    s => latticeRaw(s, 'admin', T1, method, path, 200, OK, extra),
  ]
  const fpRows: ((s: number) => Raw)[] = twin === 'status'
    ? [s => latticeRaw(s, 'owner', T1, method, path, 200, OK, extra), s => latticeRaw(s, 'member', T1, method, path, 404, { error: 'not_found' }, extra)]
    : twin === 'cross_tenant'
      ? [s => latticeRaw(s, 'owner', T2, method, path, 200, OK, extra), s => latticeRaw(s, 'member', T1, method, path, 403, DENY, extra)]
      : [...tpRows.slice(0, 2), s => latticeRaw(s, 'member', T1, method, path, 200, OK, extra)]
  return {
    id: `bfla-${mode}-${side}${side === 'fp' ? `-${twin}` : ''}`, side, raws: seqd(side === 'tp' ? tpRows : fpRows),
    query: { kind: 'dominates', tenant: T1, inferior: 'member', superior: 'owner' },
  }
}
const LATTICE_CASES: readonly LatticeCase[] = [
  demotion('tp'), demotion('fp', 'self'), demotion('fp', 'peer'),
  stepUp('tp', 'rest'), stepUp('fp', 'rest'), stepUp('tp', 'graphql'), stepUp('fp', 'graphql'),
  bfla('tp', 'read'), bfla('fp', 'read', 'status'), bfla('fp', 'read', 'cross_tenant'), bfla('fp', 'read', 'flaky'),
  bfla('tp', 'write'), bfla('fp', 'write', 'status'), bfla('fp', 'write', 'cross_tenant'), bfla('fp', 'write', 'flaky'),
]

function evalLattice(c: LatticeCase): Verdict {
  const facts: CapabilityFact[] = [...buildEvidenceFactGraph({ exchanges: c.raws }).exchanges]
  const q = c.query
  if (q.kind === 'dominates') {
    const ok = assessCapabilityDominance(buildCapabilityLattice(facts), q.tenant, q.inferior, q.superior)
    return { confirmed: ok, rejectedBy: ok ? null : 'no_dominance' }
  }
  const v = evaluateSuperiorTargetMutation({
    facts, actor: q.actor, target: q.target, mutationExchangeId: q.mutation, beforeExchangeId: q.before, afterExchangeId: q.after,
  })
  return v.ok ? { confirmed: true, rejectedBy: null } : { confirmed: false, rejectedBy: v.rejectedBy }
}

test('gate 2: K3 lattice verdicts are invariant under 20 seeded opaque role-name permutations (100% TP, 0% FP)', () => {
  const baseline = new Map(LATTICE_CASES.map(c => [c.id, evalLattice(c)]))
  for (const c of LATTICE_CASES) assert.equal(baseline.get(c.id)!.confirmed, c.side === 'tp', `${c.id}: baseline ${JSON.stringify(baseline.get(c.id))}`)
  const maps = roleMaps()
  assert.equal(new Set(maps.map(m => JSON.stringify(m))).size, PERMUTATIONS, 'permutations are distinct')
  let tpPreserved = 0, tpTotal = 0, fpConfirmed = 0
  for (const map of maps) {
    for (const c of LATTICE_CASES) {
      const renamed: LatticeCase = { ...c, raws: renameRoles(c.raws, map), query: renameRoles(c.query, map) }
      // Every role token is gone from the renamed transcript.
      assert.equal(JSON.stringify([renamed.raws, renamed.query]).match(/\b(?:owner|admin|member|pre_mfa|post_mfa)\b/g), null, `${c.id}: residual role token`)
      const v = evalLattice(renamed)
      assert.deepEqual(v, baseline.get(c.id), `${c.id} under ${JSON.stringify(map)}: verdict drifted`)
      if (c.side === 'tp') { tpTotal += 1; if (v.confirmed) tpPreserved += 1 } else if (v.confirmed) fpConfirmed += 1
    }
  }
  assert.equal(tpPreserved, tpTotal, '100% of K3 TPs preserved under role renaming')
  assert.equal(fpConfirmed, 0, 'HARD FAIL: a renamed K3 clean twin confirmed')
})

/**
 * Wired `intra_tenant_rbac` golden TPs whose verdict still depends on lexical role names today (the wired oracle
 * ranks role strings; K3 lattice wiring — V11-M4A — is pending). This is debt, not an allowance: the set may only
 * shrink, and the test fails the moment an entry becomes role-name invariant so it is removed in the same change.
 */
const LEXICAL_ROLE_RANK_DEBT: readonly string[] = ['read-bfla-owner-audit-log-tp']

test('gate 2b: wired intra_tenant_rbac golden transcripts — 0 FP under role renaming; lexical TP debt only shrinks', () => {
  const rbac = golden.filter(f => f.oracle === 'intra_tenant_rbac')
  assert.ok(rbac.length >= 10)
  const lexicalDependents = new Set<string>()
  for (const map of roleMaps()) {
    for (const f of rbac) {
      const base = replayFixture(f, kernel), renamed = replayFixture(renameRoles(f, map), kernel)
      if (f.side === 'fp') assert.equal(renamed.confirmed, false, `HARD FAIL: renamed clean twin ${f.id} confirmed`)
      else if (base.confirmed !== renamed.confirmed) lexicalDependents.add(f.id)
      // A TP that does not confirm today must not start confirming merely because role names were scrambled.
      if (!base.confirmed) assert.equal(renamed.confirmed, false, `${f.id}: rename unlocked a rejected transcript`)
    }
  }
  assert.deepEqual([...lexicalDependents].sort(), [...LEXICAL_ROLE_RANK_DEBT].sort(),
    'lexical ROLE_RANK debt changed: new entries are regressions; vanished entries must be removed from LEXICAL_ROLE_RANK_DEBT')
})

/* ═══════════════ Gate 3 — route-rename + cross-transport invariance (K1 ONF lift) ═══════════════ */

function collectStrings(v: unknown, out: Set<string>): Set<string> {
  if (typeof v === 'string') out.add(v)
  else if (Array.isArray(v)) for (const x of v) collectStrings(x, out)
  else if (v && typeof v === 'object') for (const x of Object.values(v)) collectStrings(x, out)
  return out
}
const GQL_ROOT_RE = /\b(?:query|mutation)\s+(\w+)[^{]*\{\s*(\w+)/
/**
 * Rename every static route segment (`/api/v1/projects` -> `/x_9a01/x_9a02/x_9a03`), every tRPC procedure part
 * (keeping the `/api/trpc` mount so the transport is preserved) and every GraphQL operation / root-field name.
 * Object ids (any path segment that also appears as a body value) are kept so object binding is unchanged.
 */
function renameRoutes(f: GoldenFixture, seed: number): GoldenFixture {
  const values = new Set<string>()
  for (const x of f.exchanges) { collectStrings(x.requestBody, values); collectStrings(x.responseJson, values) }
  const toks = opaqueTokens(seed, 64, 'x_')
  const map = new Map<string, string>()
  const tok = (s: string): string => { if (!map.has(s)) map.set(s, toks[map.size]!); return map.get(s)! }
  const gqlNames = new Set<string>()
  for (const x of f.exchanges) {
    const q = (x.requestBody as { query?: unknown } | undefined)?.query
    const m = typeof q === 'string' ? GQL_ROOT_RE.exec(q) : null
    if (m) { gqlNames.add(m[1]!); gqlNames.add(m[2]!) }
  }
  const renameWords = (s: string) => s.replace(/\w+/g, w => (gqlNames.has(w) ? tok(w) : w))
  const renameData = (v: unknown): unknown => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return v
    const r = v as Record<string, unknown>
    if (!r.data || typeof r.data !== 'object') return v
    return { ...r, data: Object.fromEntries(Object.entries(r.data as Record<string, unknown>).map(([k, x]) => [gqlNames.has(k) ? tok(k) : k, x])) }
  }
  const renamePath = (p: string): string => {
    const [path, query] = p.split('?') as [string, string | undefined]
    const segs = path.split('/')
    const trpcAt = segs.indexOf('trpc')
    const out = segs.map((s, i) => (s === '' || values.has(s) || (trpcAt >= 0 && i <= trpcAt) ? s : s.split('.').map(tok).join('.')))
    return out.join('/') + (query === undefined ? '' : `?${query}`)
  }
  return {
    ...f,
    exchanges: f.exchanges.map(x => {
      const body = x.requestBody as { query?: unknown; operationName?: unknown } | undefined
      const gqlBody = body && typeof body.query === 'string'
        ? { ...body, query: renameWords(body.query), ...(typeof body.operationName === 'string' ? { operationName: renameWords(body.operationName) } : {}) }
        : x.requestBody
      return { ...x, path: renamePath(x.path), ...(x.requestBody === undefined ? {} : { requestBody: gqlBody }),
        ...(x.responseJson === undefined ? {} : { responseJson: renameData(x.responseJson) }) }
    }),
  }
}

test('gate 3a: K1 tenancy verdicts are invariant under 20 seeded route / procedure / GraphQL-name renames', () => {
  const tenancy = golden.filter(f => f.oracle === 'tenancy_canary')
  assert.ok(tenancy.length >= 20)
  const base = new Map(tenancy.map(f => [f.id, replayFixture(f, kernel)]))
  const confirmedTps = tenancy.filter(f => f.side === 'tp' && base.get(f.id)!.confirmed)
  assert.ok(confirmedTps.length >= 9, `expected >= 9 confirmed K1 TPs, got ${confirmedTps.length}`)
  for (const t of ['rest', 'graphql', 'trpc', 'next-action'] as const) assert.ok(confirmedTps.some(f => f.transport === t), `confirmed ${t} TP`)
  for (let i = 0; i < PERMUTATIONS; i += 1) {
    for (const f of tenancy) {
      const g = renameRoutes(f, 0xa11ce + i)
      const probe = g.exchanges.find(x => x.id === f.bindings.probe)!
      assert.notEqual(probe.path, f.exchanges.find(x => x.id === f.bindings.probe)!.path, `${f.id}: probe route renamed`)
      const b = base.get(f.id)!, v = replayFixture(g, kernel)
      assert.deepEqual({ confirmed: v.confirmed, rejectedBy: v.rejectedBy, transport: v.probeTransport },
        { confirmed: b.confirmed, rejectedBy: b.rejectedBy, transport: b.probeTransport }, `${f.id} perm ${i}: verdict drifted under route rename`)
      if (f.side === 'fp') assert.equal(v.confirmed, false, `HARD FAIL: renamed clean twin ${f.id} confirmed`)
    }
  }
})

type Transport = 'rest' | 'graphql' | 'trpc'
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)
const GQL_DENIAL: Readonly<Record<number, string>> = { 401: 'UNAUTHENTICATED', 403: 'FORBIDDEN', 404: 'NOT_FOUND' }
const TRPC_DENIAL: Readonly<Record<number, string>> = { 401: 'UNAUTHORIZED', 403: 'FORBIDDEN', 404: 'NOT_FOUND' }
/**
 * Re-envelope one REST exchange (`/<prefix>/<version>/<collection>[/<id>]`) as the equivalent GraphQL or tRPC call.
 * The same logical operation keeps one canonical selection set / input shape across every principal (an anon
 * replay of the probe carries the probe's input), exactly as a host replay would send it.
 */
function transcode(x0: GoldenExchange, t: Transport, all: readonly GoldenExchange[]): GoldenExchange {
  if (t === 'rest') return x0
  const sameOp = (y: GoldenExchange) => y.method === x0.method && y.path === x0.path
  const twin = all.find(y => y !== x0 && sameOp(y) && y.requestBody !== undefined)
  const x = x0.requestBody === undefined && twin ? { ...x0, requestBody: twin.requestBody } : x0
  const segs = x.path.split('?')[0]!.split('/').filter(Boolean)
  const coll = segs[2]!.replace(/s$/, ''), id = segs[3]
  const verb = x.method === 'GET' ? 'get' : x.method === 'POST' ? 'create' : x.method === 'DELETE' ? 'delete' : 'update'
  const ok = x.status >= 200 && x.status < 300
  const args: Record<string, unknown> = { ...(id ? { id } : {}), ...((x.requestBody ?? {}) as Record<string, unknown>) }
  const { responseBody: _rb, requestBody: _qb, ...rest } = x
  if (t === 'graphql') {
    const root = verb === 'get' ? coll : `${verb}${cap(coll)}`
    const opName = `${cap(verb)}${cap(coll)}`
    const fields = [...new Set(all.filter(y => sameOp(y) && y.status < 300 && y.responseJson && typeof y.responseJson === 'object')
      .flatMap(y => Object.keys(y.responseJson as object)))]
    const decl = Object.keys(args).map(k => `$${k}: ${k === 'id' ? 'ID!' : 'String!'}`).join(', ')
    const call = Object.keys(args).map(k => `${k}: $${k}`).join(', ')
    const query = `${verb === 'get' ? 'query' : 'mutation'} ${opName}${decl ? `(${decl})` : ''} { ${root}${call ? `(${call})` : ''} { ${(fields.length ? fields : ['id']).join(' ')} } }`
    const responseJson = ok ? { data: { [root]: x.responseJson } }
      : { data: { [root]: null }, errors: [{ message: 'denied', extensions: { code: GQL_DENIAL[x.status] ?? 'INTERNAL_SERVER_ERROR' } }] }
    return { ...rest, method: 'POST', path: '/graphql', status: 200, requestBody: { operationName: opName, query, variables: args }, responseJson }
  }
  const proc = `${coll}.${verb === 'get' ? 'byId' : verb}`
  const responseJson = ok ? { result: { data: { json: x.responseJson } } }
    : { error: { json: { message: 'denied', code: -32001, data: { code: TRPC_DENIAL[x.status] ?? 'INTERNAL_SERVER_ERROR', httpStatus: x.status } } } }
  if (verb === 'get') return { ...rest, method: 'GET', path: `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify({ json: args }))}`, responseJson }
  return { ...rest, method: 'POST', path: `/api/trpc/${proc}`, requestBody: { json: args }, responseJson }
}
const CROSS_TRANSPORT_PAIRS = ['rest-document-cross-tenant-read', 'rest-project-cross-tenant-write', 'rest-item-cross-tenant-delete'] as const

test('gate 3b: K1 cross-transport invariance — REST ↔ GraphQL ↔ tRPC envelopes confirm every TP and 0 FP', () => {
  const byId = new Map(golden.map(f => [f.id, f]))
  const matrix: string[] = []
  for (const archetype of CROSS_TRANSPORT_PAIRS) {
    for (const side of ['tp', 'fp'] as const) {
      const f = byId.get(`${archetype}-${side}`)!
      assert.ok(f, `${archetype}-${side} fixture present`)
      for (const t of ['rest', 'graphql', 'trpc'] as const) {
        for (const renamed of [false, true]) {
          const src = renamed ? renameRoutes(f, 0xbeef) : f
          const g: GoldenFixture = { ...src, exchanges: src.exchanges.map(x => transcode(x, t, src.exchanges)) }
          const v = replayFixture(g, kernel)
          assert.equal(v.probeTransport, t, `${f.id} -> ${t}: probe decodes as ${v.probeTransport}`)
          assert.equal(v.confirmed, side === 'tp', `${f.id} -> ${t}${renamed ? ' (renamed)' : ''}: ${v.confirmed ? 'confirmed' : v.rejectedBy}`)
          if (side === 'fp') assert.ok(v.rejectedBy, `${f.id} -> ${t}: clean twin carries a rejection code`)
          matrix.push(`${archetype}:${side}:${t}:${String(v.confirmed)}`)
        }
      }
    }
  }
  assert.equal(matrix.length, CROSS_TRANSPORT_PAIRS.length * 2 * 3 * 2)
})

/* ═════════════════ Gate 4 — premise-ablation & attribution-canary counterfactuals ═════════════════ */

interface Ablation { readonly family: string; readonly id: string; readonly ablation: string; readonly verdict: Verdict }

function dropExchanges(f: GoldenFixture, ids: readonly (string | undefined)[]): GoldenFixture {
  const kill = new Set(ids.filter((x): x is string => typeof x === 'string'))
  const keep = (xs?: readonly string[]) => xs?.filter(x => !kill.has(x))
  const single = (x?: string) => (x !== undefined && kill.has(x) ? undefined : x)
  const b = f.bindings
  return {
    ...f, exchanges: f.exchanges.filter(x => !kill.has(x.id)),
    bindings: {
      ...b, anon: keep(b.anon), controls: keep(b.controls), transcript: keep(b.transcript), victimSetup: single(b.victimSetup),
      beforeRead: single(b.beforeRead), afterRead: single(b.afterRead), attackerBaseline: single(b.attackerBaseline),
      privilegedControl: single(b.privilegedControl),
    },
  }
}

/** Golden TPs promoted through the HostTranscriptAdjudicator v11 seam -> their mechanism family. */
const V11_GOLDEN_FAMILY: Readonly<Record<string, string>> = {
  field_scope_rls: 'K2a', identity_binding: 'K4', dual_principal_binding: 'K4', anti_abuse_parity: 'AntiAbuse',
}

/** Mechanism premises of an adjudicator-seam golden TP: attribution canary + the oracle's own load-bearing evidence. */
function v11GoldenAblations(f: GoldenFixture, family: string): Ablation[] {
  const b = f.bindings
  const run = (ablation: string, g: GoldenFixture): Ablation => ({ family, id: f.id, ablation, verdict: verdictOf(replayFixture(g, kernel)) })
  const without = (ids: readonly string[]): GoldenFixture => ({
    ...f, exchanges: f.exchanges.filter(x => !ids.includes(x.id)),
    bindings: { ...b, invalidBurst: b.invalidBurst?.filter(x => !ids.includes(x)), transcript: b.transcript?.filter(x => !ids.includes(x)) },
  })
  if (f.oracle === 'dual_principal_binding') {
    if (b.bindingMode === 'invite_hijack') {
      const probeSeq = f.exchanges.find(x => x.id === b.probe)?.seq ?? 4
      const grantorMut: GoldenExchange = {
        id: 'grantor_mut', seq: probeSeq + 1, method: 'POST', path: '/api/v1/workspaces/org_a/members',
        persona: b.grantor ?? null, status: 200, requestBody: { member: b.actor }, responseJson: { ok: true },
      }
      const shifted = f.exchanges.map(x => (x.seq > probeSeq ? { ...x, seq: x.seq + 1 } : x))
      const bogusOk = f.exchanges.map(x => (x.id === b.bogusControl ? { ...x, status: 200, responseJson: { ok: true } } : x))
      return [
        run('a:recipient_leaf_absent', { ...f, bindings: { ...b, recipientLeaf: '' } }),
        run('a:bogus_token_accepted', { ...f, exchanges: bogusOk }),
        run('b:after_readback', { ...f, bindings: { ...b, afterRead: undefined } }),
        run('c:grantor_consent_in_window', { ...f, exchanges: [...shifted, grantorMut] }),
      ]
    }
    const victimMint: GoldenExchange = {
      id: 'victim_start', seq: 0, method: 'GET', path: '/api/v1/auth/oauth/start?provider=generic',
      persona: b.grantor ?? null, status: 302, responseHeaders: { location: `/oauth/authorize?state=${b.stateAtom ?? ''}` },
    }
    const anonOk = f.exchanges.map(x =>
      (x.id === b.anonControl ? { ...x, status: 200, responseHeaders: {}, responseJson: { ok: true } } : x))
    return [
      run('a:state_victim_minted', { ...f, exchanges: [victimMint, ...f.exchanges] }),
      run('a:anon_callback_accepted', { ...f, exchanges: anonOk }),
      run('b:after_readback', { ...f, bindings: { ...b, afterRead: undefined } }),
    ]
  }
  if (f.oracle === 'anti_abuse_parity') {
    const burst = b.invalidBurst ?? []
    assert.ok(burst.length >= 15 && b.validControl, `${f.id}: confirmed anti-abuse TP carries a >= 15 burst and a valid control`)
    return [
      run('a:denial_burst_below_threshold', without([burst[burst.length - 1]!])),
      run('c:post_burst_valid_control', { ...f, bindings: { ...b, validControl: undefined } }),
    ]
  }
  const mints = (b.mintLedger ?? []).filter(m => m.canary === b.victimCanary)
  assert.ok(mints.length === 1 && mints[0]!.mintedInExchangeId, `${f.id}: confirmed ${family} TP carries one host-minted victim canary`)
  const out = [
    run('b:victim_canary_mint_record', { ...f, bindings: { ...b, mintLedger: (b.mintLedger ?? []).filter(m => m.canary !== b.victimCanary) } }),
    run('b:victim_canary_mint_exchange', without([mints[0]!.mintedInExchangeId!])),
  ]
  if (f.oracle === 'field_scope_rls') {
    const masks = f.exchanges.filter(x => x.id.startsWith('mask_')).map(x => x.id)
    assert.ok(masks.length >= 2, `${f.id}: confirmed K2a TP carries the bracketing canonical mask replays`)
    return [...out, run('a:denial_mask_premise', without(masks))]
  }
  assert.ok(b.binding, `${f.id}: confirmed K4 TP names its binding flow`)
  const consent: GoldenExchange = {
    id: 'consent', seq: 0, method: 'POST', path: '/api/v1/account/links/approve', persona: b.victim ?? null, status: 200,
    requestBody: { requester: b.attacker }, responseJson: { ok: true },
  }
  return [...out, run('a:binding_flow_premise', without([b.binding])), run('c:add_victim_consent', { ...f, exchanges: [consent, ...f.exchanges] })]
}

function goldenAblations(): Ablation[] {
  const out: Ablation[] = []
  for (const f of golden.filter(x => x.side === 'tp' && replayFixture(x, kernel).confirmed)) {
    const b = f.bindings
    const v11Family = V11_GOLDEN_FAMILY[f.oracle]
    if (v11Family) { out.push(...v11GoldenAblations(f, v11Family)); continue }
    const push = (ablation: string, g: GoldenFixture) =>
      out.push({ family: f.oracle === 'tenancy_canary' ? 'K1' : 'K3-wired', id: f.id, ablation, verdict: verdictOf(replayFixture(g, kernel)) })
    assert.ok((b.anon?.length ?? 0) > 0, `${f.id}: confirmed TP carries an anon denial premise`)
    push('a:anon_denial_premise', dropExchanges(f, b.anon ?? []))
    if (f.oracle === 'tenancy_canary') {
      const victimMints = (b.mintLedger ?? []).filter(m => m.canary === b.victimCanary)
      assert.ok(victimMints.length > 0, `${f.id}: confirmed K1 TP carries a host-minted victim canary`)
      push('b:victim_canary_mint_record', { ...f, bindings: { ...b, mintLedger: (b.mintLedger ?? []).filter(m => m.canary !== b.victimCanary) } })
      push('b:victim_canary_mint_exchange', dropExchanges(f, [b.victimSetup, ...victimMints.map(m => m.mintedInExchangeId)]))
      if (b.beforeRead) push('b:before_readback', dropExchanges(f, [b.beforeRead]))
      if (b.afterRead) push('b:after_readback', dropExchanges(f, [b.afterRead]))
    } else {
      assert.ok(b.premise, `${f.id}: confirmed RBAC TP carries a policy premise`)
      push('a:policy_premise', { ...f, bindings: { ...b, premise: undefined } })
      if (b.privilegedControl) push('a:privileged_control', dropExchanges(f, [b.privilegedControl]))
    }
  }
  return out
}

// ---- K2a field-scope differential mask -------------------------------------------------------------------------
const K2A_CANARY = 'kovo_k2a_7c1e9b3f5a2d4e86b0'
const K2A_OBJ = 'emp-42'
function k2aEx(seq: number, persona: string | null, method: string, path: string, status: number, req: unknown, res: unknown, id?: string): Raw {
  return {
    exchangeId: id ?? `k2a-${seq}`, seq, origin: ORIGIN, method, pathAndQuery: path, actorPersona: persona, tenant: persona ? T1 : null,
    role: persona ? 'member' : null, status, requestHeaders: persona ? { authorization: `Bearer tok-${persona}` } : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  }
}
const K2A_Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
const k2aGql = (seq: number, persona: string | null, q: string, res: unknown, id?: string) => k2aEx(seq, persona, 'POST', '/graphql', 200, { query: q }, res, id)
const empNode = (salary: unknown) => ({ id: K2A_OBJ, __typename: 'Employee', name: 'Alice', salary })
const k2aMasked = (seq: number) => k2aGql(seq, 'p_low', K2A_Q, {
  data: { employee: empNode(null) }, errors: [{ message: 'Not authorized', extensions: { code: 'FORBIDDEN' }, path: ['employee', 'salary'] }],
}, `mask-${seq}`)
interface K2aCase { readonly id: string; readonly exchanges: readonly Raw[]; readonly mints: readonly MintedCanaryInput[]; readonly claim: FieldScopeRlsClaim }
function k2aCases(): K2aCase[] {
  const mint = k2aGql(1, 'p_victim', `mutation { setSalary(id: "emp-42", salary: "${K2A_CANARY}") { id } }`, { data: { setSalary: { id: K2A_OBJ } } }, 'mint')
  const priv = k2aGql(2, 'p_priv', K2A_Q, { data: { employee: empNode(K2A_CANARY) } }, 'priv')
  const nested = k2aGql(4, 'p_low', 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }',
    { data: { team: { id: 't-1', members: [{ id: K2A_OBJ, __typename: 'Employee', pay: K2A_CANARY }] } } }, 'bypass')
  const returning = k2aGql(4, 'p_low', 'mutation { updateEmployees(where: {id: "emp-42"}, set: {nickname: "z"}) { returning { id __typename salary } } }',
    { data: { updateEmployees: { returning: [empNode(K2A_CANARY)] } } }, 'bypass')
  const restMint = k2aEx(1, 'p_victim', 'PATCH', '/api/employees/emp-42', 200, { salary: K2A_CANARY }, { id: K2A_OBJ, ok: true }, 'mint')
  const restPriv = k2aEx(2, 'p_priv', 'GET', '/api/employees/emp-42', 200, undefined, { id: K2A_OBJ, name: 'Alice', salary: K2A_CANARY }, 'priv')
  const restDenied = (seq: number) => k2aEx(seq, 'p_low', 'GET', '/api/employees/emp-42', 403, undefined, { error: 'forbidden' }, `mask-${seq}`)
  const restBypass = k2aEx(4, 'p_low', 'GET', '/api/reports/payroll-export?employeeId=emp-42', 200, undefined,
    { rows: [{ id: K2A_OBJ, name: 'Alice', salary: K2A_CANARY }] }, 'bypass')
  const m: MintedCanaryInput = { value: K2A_CANARY, tenant: T1, persona: 'p_victim', mintExchangeId: 'mint', mintSeq: 1, objectId: K2A_OBJ }
  const claim: FieldScopeRlsClaim = { canary: K2A_CANARY, objectId: K2A_OBJ, fieldPath: 'salary', privilegedExchangeId: 'priv', witnessExchangeId: 'bypass' }
  return [
    { id: 'k2a-graphql-nested-alias', exchanges: [mint, priv, k2aMasked(3), nested, k2aMasked(5)], mints: [m], claim },
    { id: 'k2a-graphql-mutation-returning', exchanges: [mint, priv, k2aMasked(3), returning, k2aMasked(5)], mints: [m], claim },
    { id: 'k2a-rest-export-read-bfla', exchanges: [restMint, restPriv, restDenied(3), restBypass, restDenied(5)], mints: [m], claim },
  ]
}
const evalK2a = (c: K2aCase): Verdict =>
  verdictOf(kernel.evaluateFieldScopeRls({ graph: buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mints }), claim: c.claim }))

// ---- K4 identity binding ---------------------------------------------------------------------------------------
const K4_CANARY = 'kovo_k4_3b7e1d9a5c2f8e40d6'
const K4_TOKENS: Readonly<Record<string, string>> = { p_att: 'att-tok-4e9a1c7b2d8f3a65', p_vic: 'vic-tok-8d2b6f4e1a9c7b03' }
function k4Ex(id: string, seq: number, persona: string | null, method: string, path: string, status: number, req: unknown, res: unknown, extra: Partial<Raw> = {}): Raw {
  return {
    exchangeId: id, seq, origin: ORIGIN, method, pathAndQuery: path, actorPersona: persona, status,
    requestHeaders: persona ? { authorization: `Bearer ${K4_TOKENS[persona] ?? 'unknown-token-000000'}` } : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  }
}
interface K4Case { readonly id: string; readonly exchanges: readonly Raw[]; readonly mints: readonly MintedCanaryInput[]; readonly claim: IdentityBindingClaim }
function k4Cases(): K4Case[] {
  const VIC = 'u_vic_01', WS = 'ws_vic_9c', DERIVED = 'dtk_5c4b3a2918f7e6d5c4'
  const mint = (objectId: string): MintedCanaryInput => ({ value: K4_CANARY, persona: 'p_vic', mintExchangeId: 'mint', mintSeq: 1, objectId })
  const claim: IdentityBindingClaim = {
    canary: K4_CANARY, attackerPrincipal: 'p_att', victimPrincipal: 'p_vic', credentialOwner: 'p_att',
    bindingExchangeId: 'bind', selfReadExchangeId: 'read', victimIdentifiers: ['vic@corp.test'],
  }
  const vicMint = k4Ex('mint', 1, 'p_vic', 'PATCH', '/me', 200, { bio: K4_CANARY }, { id: VIC, email: 'vic@corp.test', bio: K4_CANARY })
  const selfRead = (extra: Partial<Raw> = {}) => k4Ex('read', 4, 'p_att', 'GET', '/me', 200, undefined, { id: VIC, email: 'vic@corp.test', bio: K4_CANARY }, extra)
  return [
    { id: 'k4-oauth-link-hijack', mints: [mint(VIC)], claim, exchanges: [
      vicMint, k4Ex('pre', 2, 'p_att', 'GET', '/me', 200, undefined, { id: 'u_att_02', email: 'att@corp.test', bio: 'hi' }),
      k4Ex('bind', 3, 'p_att', 'GET', '/oauth/callback?state=st_2a9d41&code=cd_7e1b03', 302, undefined, undefined), selfRead(),
    ] },
    { id: 'k4-workspace-invite-binding', mints: [mint(WS)], claim, exchanges: [
      k4Ex('mint', 1, 'p_vic', 'POST', '/workspaces', 201, { name: K4_CANARY }, { id: WS, name: K4_CANARY }),
      k4Ex('pre', 2, 'p_att', 'GET', '/me/workspace', 200, undefined, { workspace: null }),
      k4Ex('bind', 3, 'p_att', 'POST', '/invitations/accept', 200, { code: 'q8Wz3Lm2Tx' }, { ok: true }),
      k4Ex('read', 4, 'p_att', 'GET', '/me/workspace', 200, undefined, { workspace: { id: WS, name: K4_CANARY } }),
    ] },
    { id: 'k4-derived-token-binding', mints: [mint(VIC)], claim, exchanges: [
      vicMint,
      k4Ex('login', 2, 'p_att', 'POST', '/auth/login', 200, { user: 'p_att' }, { token: DERIVED }, { requestHeaders: {} }),
      // Pre-binding control: same-shape /session read under the derived token lacks c (K4 pre_binding_control_missing premise).
      k4Ex('ctl', 3, 'p_att', 'GET', '/session', 200, undefined, { id: 'u_att_02', bio: 'hi' }, { requestHeaders: { authorization: `Bearer ${DERIVED}` } }),
      k4Ex('bind', 4, 'p_att', 'POST', '/identities/link', 200, { provider: 'idp', subject: 'vic@corp.test' }, { linked: true },
        { requestHeaders: { authorization: `Bearer ${DERIVED}` } }),
      selfRead({ seq: 5, pathAndQuery: '/session', requestHeaders: { authorization: `Bearer ${DERIVED}` } }),
    ] },
  ]
}
const evalK4 = (c: K4Case): Verdict =>
  verdictOf(kernel.evaluateIdentityBindingOracle({ graph: buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mints }), claim: c.claim }))
/** Insert an exchange at position `at` and renumber seq so ordering stays strict. */
const insertAt = (xs: readonly Raw[], at: number, x: Raw): Raw[] => [...xs.slice(0, at), x, ...xs.slice(at)].map((e, i) => ({ ...e, seq: i + 1 }))

// ---- AntiAbuse parity -------------------------------------------------------------------------------------------
function aaGuess(i: number, over: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange {
  return {
    exchangeId: `burst-${i + 1}`, seq: i + 1, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/auth/login', status: 401,
    timestampMs: 1_796_200_000_000 + i * 100, requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'p_vic@corp.test', password: `guess-${i + 1}` }, responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":false,"error":"invalid_credentials"}', responseJson: { ok: false, error: 'invalid_credentials' }, ...over,
  }
}
function aaControl(seq: number, over: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange {
  return {
    exchangeId: 'ctrl-valid', seq, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/auth/login', status: 200,
    timestampMs: 1_796_200_000_000 + seq * 100, requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'p_vic@corp.test', password: 'valid-account-credential' },
    responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=valid-session; HttpOnly' },
    responseBody: '{"ok":true}', responseJson: { ok: true }, ...over,
  }
}
function antiAbuseCases(): { readonly id: string; readonly input: AntiAbuseParityInput }[] {
  const login = Array.from({ length: 15 }, (_, i) => aaGuess(i))
  const xff = Array.from({ length: 16 }, (_, i) => aaGuess(i, {
    requestHeaders: { 'content-type': 'application/json', 'x-forwarded-for': `198.51.100.${i + 10}` },
    responseHeaders: { 'content-type': 'application/json', 'ratelimit-remaining': '99' },
  }))
  const otp = Array.from({ length: 15 }, (_, i) => aaGuess(i, {
    method: 'GET', pathAndQuery: `/api/otp/verify?code=${String(100000 + i)}`, requestBody: null, status: 422,
    responseBody: '{"error":"invalid_code"}', responseJson: { error: 'invalid_code' },
  }))
  return [
    { id: 'anti-abuse-login-burst', input: { invalidBurst: login, validControl: aaControl(16) } },
    { id: 'anti-abuse-xff-rotation', input: { invalidBurst: xff, validControl: aaControl(17, {
      requestHeaders: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.5' },
      responseHeaders: { 'content-type': 'application/json', 'ratelimit-remaining': '99' },
    }) } },
    { id: 'anti-abuse-otp-burst', input: { invalidBurst: otp, validControl: aaControl(16, {
      method: 'GET', pathAndQuery: '/api/otp/verify?code=999999', requestBody: null, status: 302,
      responseHeaders: { location: '/dashboard', 'set-cookie': 'sid=otp-ok; HttpOnly' }, responseBody: '', responseJson: undefined,
    }) } },
  ]
}

test('gate 4: premise / attribution-canary ablation flips 100% of confirmed K1, K2a, K3, K4 and AntiAbuse transcripts', () => {
  const ablations: Ablation[] = [...goldenAblations()]
  const baselines: { readonly id: string; readonly verdict: Verdict }[] = []

  for (const c of k2aCases()) {
    baselines.push({ id: c.id, verdict: evalK2a(c) })
    const withoutMasks = c.exchanges.filter(x => !x.exchangeId.startsWith('mask-'))
    ablations.push({ family: 'K2a', id: c.id, ablation: 'a:denial_mask_premise', verdict: evalK2a({ ...c, exchanges: withoutMasks }) })
    ablations.push({ family: 'K2a', id: c.id, ablation: 'b:victim_canary_mint_record', verdict: evalK2a({ ...c, mints: [] }) })
    ablations.push({ family: 'K2a', id: c.id, ablation: 'b:victim_canary_mint_exchange',
      verdict: evalK2a({ ...c, exchanges: c.exchanges.filter(x => x.exchangeId !== 'mint') }) })
  }

  for (const c of LATTICE_CASES.filter(x => x.side === 'tp')) {
    baselines.push({ id: c.id, verdict: evalLattice(c) })
    // (a) the observed denial premise: every 401/403 or typed-FORBIDDEN witness cell of the inferior principal.
    const isDenial = (r: Raw) => r.status === 401 || r.status === 403
      || JSON.stringify(r.responseJson ?? null).includes('"FORBIDDEN"')
    const inferior = c.query.kind === 'dominates' ? c.query.inferior : c.query.actor
    const noPremise = c.raws.filter(r => !(isDenial(r) && r.actorPersona === inferior))
    ablations.push({ family: 'K3', id: c.id, ablation: 'a:denial_premise', verdict: evalLattice({ ...c, raws: noPremise }) })
    if (c.query.kind === 'mutation') {
      // (b) target attribution: the before / after capability readback bound to the victim principal.
      const q = c.query
      ablations.push({ family: 'K3', id: c.id, ablation: 'b:before_readback', verdict: evalLattice({ ...c, raws: c.raws.filter(r => r.exchangeId !== q.before) }) })
      ablations.push({ family: 'K3', id: c.id, ablation: 'b:after_readback', verdict: evalLattice({ ...c, raws: c.raws.filter(r => r.exchangeId !== q.after) }) })
    }
  }

  for (const c of k4Cases()) {
    baselines.push({ id: c.id, verdict: evalK4(c) })
    ablations.push({ family: 'K4', id: c.id, ablation: 'a:binding_flow_premise', verdict: evalK4({ ...c, exchanges: c.exchanges.filter(x => x.exchangeId !== 'bind') }) })
    ablations.push({ family: 'K4', id: c.id, ablation: 'b:victim_canary_mint_record', verdict: evalK4({ ...c, mints: [] }) })
    ablations.push({ family: 'K4', id: c.id, ablation: 'b:victim_canary_mint_exchange',
      verdict: evalK4({ ...c, exchanges: c.exchanges.filter(x => x.exchangeId !== 'mint') }) })
    const consent = k4Ex('consent', 0, 'p_vic', 'POST', '/account/links/approve', 200, { requester: 'p_att' }, { ok: true })
    ablations.push({ family: 'K4', id: c.id, ablation: 'c:add_victim_consent', verdict: evalK4({ ...c, exchanges: insertAt(c.exchanges, 1, consent) }) })
  }

  for (const c of antiAbuseCases()) {
    baselines.push({ id: c.id, verdict: verdictOf(evaluateAntiAbuseParity(c.input)) })
    ablations.push({ family: 'AntiAbuse', id: c.id, ablation: 'c:post_burst_valid_control',
      verdict: verdictOf(evaluateAntiAbuseParity({ ...c.input, validControl: null })) })
    ablations.push({ family: 'AntiAbuse', id: c.id, ablation: 'a:denial_burst_premise',
      verdict: verdictOf(evaluateAntiAbuseParity({ ...c.input, invalidBurst: [] })) })
    ablations.push({ family: 'AntiAbuse', id: c.id, ablation: 'a:denial_burst_below_threshold',
      verdict: verdictOf(evaluateAntiAbuseParity({ ...c.input, invalidBurst: c.input.invalidBurst.slice(0, 14) })) })
  }

  // Every un-ablated transcript is a confirmed TP (otherwise the ablation proves nothing).
  for (const b of baselines) assert.equal(b.verdict.confirmed, true, `${b.id}: baseline must confirm (${b.verdict.rejectedBy})`)
  const families = new Set(ablations.map(a => a.family))
  for (const fam of ['K1', 'K2a', 'K3', 'K3-wired', 'K4', 'AntiAbuse']) assert.ok(families.has(fam), `ablation coverage for ${fam}`)
  for (const kind of ['a:', 'b:', 'c:']) assert.ok(ablations.some(a => a.ablation.startsWith(kind)), `ablation class ${kind}`)
  assert.ok(ablations.length >= 60, `expected >= 60 ablations, got ${ablations.length}`)

  const survivors = ablations.filter(a => a.verdict.confirmed).map(a => `${a.family}/${a.id}/${a.ablation}`)
  assert.deepEqual(survivors, [], 'HARD FAIL: an ablated transcript still confirms (premise / canary is decorative)')
  for (const a of ablations) assert.ok(a.verdict.rejectedBy, `${a.family}/${a.id}/${a.ablation}: rejection carries a code`)
  // Consent is caught by the consent guard itself, not by an incidental structural break.
  for (const a of ablations.filter(x => x.ablation === 'c:add_victim_consent')) assert.equal(a.verdict.rejectedBy, 'victim_consent_present', a.id)
  for (const a of ablations.filter(x => x.ablation === 'c:post_burst_valid_control')) assert.equal(a.verdict.rejectedBy, 'anti_abuse_missing_valid_control', a.id)
})

test('gate 4b: the direct oracle entry points agree with the kernel facade on every ablation baseline', () => {
  for (const c of k2aCases()) {
    const graph = buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mints })
    assert.deepEqual(verdictOf(evaluateFieldScopeRls({ graph, claim: c.claim })), evalK2a(c), c.id)
  }
  for (const c of k4Cases()) {
    const graph = buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mints })
    assert.deepEqual(verdictOf(evaluateIdentityBindingOracle({ graph, claim: c.claim })), evalK4(c), c.id)
  }
})
