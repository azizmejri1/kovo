/**
 * Stream 12 (`TAXONOMY: a`): taxonomy exhaustiveness contract gate.
 *
 * `src/vuln-taxonomy.ts` is the single source of truth for class -> CWE / OWASP cell / label. This gate enforces:
 *   1. Zero `unclassified` fallbacks: every class emitted by the taxonomy itself, the trace compiler's terminal routing,
 *      the v9 kernel persist path (`live-adapters.ts` / `verify-persona-scope.ts`, scanned statically to keep this suite
 *      fast), the modern-SaaS corroborator + copy, the SCA scanner's `ScaVulnClass`, and every registered oracle label
 *      resolves via `resolveVulnTaxonomy` AND `agentProofAttribution` to a concrete CWE, a real OWASP cell, a non-empty
 *      label, and a SARIF rule.
 *   2. All 11 OWASP cells are populated and every display table (report, run state, run meta, UI, CLI) derives from or
 *      agrees with `OWASP_CATEGORY_META`.
 *   3. Zero alias collisions.
 *   4. Disambiguation invariants (anonymous proof != BOLA, cross-tenant != unclassified, upload / rate-limit / SCA cells).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { owaspCategoryLabels } from '../src/components/run-state.ts'
import { CATS, prettyCat } from '../src/components/run/meta.ts'
import { humanizeCategory } from '../src/components/run/views/finding-proof-model.ts'
import { owaspCategories, type OwaspCategory } from '../src/domain.ts'
import { owaspCategoryTitles } from '../src/report-summary.ts'
import { categoryToOwaspCoverageCategory } from '../src/server/coverage-category.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import { canonicalRuleId } from '../src/server/sarif-export.ts'
import { CORROBORATED_ORACLE_LABELS } from '../src/server/engine/corroborated-finding-copy.ts'
import { kernelFindingVulnClass, UNAUTHENTICATED_PROOF_VULN_CLASS } from '../src/server/engine/finding-narrative.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify.ts'
import { CORROBORATED_GRADER_CATEGORY } from '../src/server/verify/inline/modern-saas-corroborator.ts'
import {
  CANONICAL_CLASS_TO_OWASP,
  OWASP_CATEGORY_LABELS,
  OWASP_CATEGORY_META,
  TRACE_TERMINAL_CLASS_ALIASES,
  VULN_TAXONOMY,
  resolveVulnTaxonomy,
} from '../src/vuln-taxonomy.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// The published CLI is untyped `.mjs` (it cannot import `src/`); load its taxonomy mirror with an explicit shape.
const { CLASS_CATEGORY_TO_OWASP, categoryChecklist } = await import(pathToFileURL(join(REPO_ROOT, 'packages/cli/src/fix-prompt.mjs')).href) as {
  CLASS_CATEGORY_TO_OWASP: Readonly<Record<string, string>>
  categoryChecklist: (category: string) => readonly string[]
}
const src = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8')
const CWE_RE = /^CWE-\d+$/
const OWASP: ReadonlySet<string> = new Set(owaspCategories)

/** Body of `export function <name>(` up to the first top-level closing brace. */
function functionBody(text: string, name: string): string {
  const start = text.indexOf(`export function ${name}(`)
  assert.ok(start >= 0, `function ${name} not found`)
  const end = text.indexOf('\n}\n', start)
  assert.ok(end > start, `function ${name} has no closing brace`)
  return text.slice(start, end)
}

/** Snake-case string literals returned / assigned as a class (not compared against with `===`). */
function emittedClassLiterals(body: string): string[] {
  return [...body.matchAll(/(?<!===\s?)'([a-z][a-z_]+)'/g)].map(m => m[1]!)
}

/** v9 kernel persist path: classes `vulnClassForInvariant` / the verifier fallback / `ownerSetupVulnClass` can emit. */
function liveAdapterClasses(): string[] {
  const live = src('src/server/engine/live-adapters.ts')
  const fromInvariant = emittedClassLiterals(functionBody(live, 'vulnClassForInvariant'))
    .filter(c => !['derived_crypto_binding', 'tenant_isolation', 'privilege_boundary', 'state_conservation', 'credential_revocation', 'trust_boundary_forgery', 'privileged_state_mutation'].includes(c))
  const fallback = /vulnClass = draft\.terminal\.impactTier === 'privileged_state_mutation' \? '([a-z_]+)' : '([a-z_]+)'/.exec(live)
  assert.ok(fallback, 'verifier temporal-revocation fallback literal not found')
  const owner = /export function ownerSetupVulnClass\([^)]*\): ([^{]+)\{/.exec(src('src/server/engine/verify-persona-scope.ts'))
  assert.ok(owner, 'ownerSetupVulnClass signature not found')
  const ownerClasses = [...owner[1]!.matchAll(/'([a-z_]+)'/g)].map(m => m[1]!)
  const all = [...new Set([...fromInvariant, fallback[1]!, fallback[2]!, ...ownerClasses, UNAUTHENTICATED_PROOF_VULN_CLASS])]
  // Sentinels: a scanner that silently goes blind must fail, not pass vacuously.
  for (const must of ['webhook_forgery', 'cross_tenant_data_access', 'economic_conservation', 'temporal_revocation', 'cryptographic_scope_replay', 'privilege_escalation', 'broken_access_control', 'bola', 'missing_authentication']) {
    assert.ok(all.includes(must), `live-adapters class scan lost sentinel "${must}" (got ${all.join(', ')})`)
  }
  return all
}

/** `ScaVulnClass` union members from the SCA lockfile scanner. */
function scaVulnClasses(): string[] {
  const m = /export type ScaVulnClass =([\s\S]*?)\n\n/.exec(src('src/server/engine/sca-lockfile-scanner.ts'))
  assert.ok(m, 'ScaVulnClass union not found')
  const classes = [...m[1]!.matchAll(/'([a-z_]+)'/g)].map(x => x[1]!)
  assert.ok(classes.length >= 15 && classes.includes('dependency_vuln') && classes.includes('prototype_pollution'), `ScaVulnClass scan looks blind: ${classes.join(', ')}`)
  return classes
}

const EMITTERS: Readonly<Record<string, readonly string[]>> = {
  'vuln-taxonomy': VULN_TAXONOMY.flatMap(e => [e.id, ...e.aliases]),
  'trace-proof-compiler': Object.entries(TRACE_TERMINAL_CLASS_ALIASES).flatMap(([terminal, aliases]) => [terminal, ...aliases]),
  'live-adapters': liveAdapterClasses(),
  'modern-saas-corroborator': Object.keys(CORROBORATED_GRADER_CATEGORY),
  'corroborated-finding-copy': Object.keys(CORROBORATED_ORACLE_LABELS),
  'sca-lockfile-scanner': scaVulnClasses(),
  'oracle-spec': DEFAULT_ORACLE_SPEC_REGISTRY.list().flatMap(spec => [spec.canonicalVulnClass, ...spec.labels]),
}

describe('taxonomy exhaustiveness: zero unclassified fallbacks', () => {
  for (const [emitter, classes] of Object.entries(EMITTERS)) {
    it(`${emitter}: every emitted class resolves to a concrete CWE, OWASP cell, label, and SARIF rule`, () => {
      assert.ok(classes.length > 0, `${emitter} emitted no classes`)
      for (const cls of new Set(classes)) {
        const tax = resolveVulnTaxonomy(cls)
        assert.ok(tax, `${emitter} class "${cls}" is not in src/vuln-taxonomy.ts`)
        assert.match(tax.cwe, CWE_RE, `${cls} canonical CWE`)
        assert.ok(tax.cweFamily.includes(tax.cwe), `${cls} family must include its canonical CWE`)
        assert.ok(OWASP.has(tax.owaspCategory), `${cls} OWASP cell ${tax.owaspCategory}`)
        assert.ok(tax.label.trim() && tax.title.trim() && tax.categoryTitle.trim() && tax.impact.trim() && tax.remediation.trim(), `${cls} copy`)
        const attr = agentProofAttribution(cls)
        assert.equal(attr.unclassified, false, `${cls} attributes as unclassified`)
        assert.deepEqual([attr.cwe, attr.category, attr.label], [tax.cwe, tax.owaspCategory, tax.label], `${cls} attribution drift`)
        assert.equal(categoryToOwaspCoverageCategory(cls), tax.owaspCategory, `${cls} coverage cell drift`)
        const persisted = canonicalRuleId({ category: attr.category, cwe: attr.cwe } as Parameters<typeof canonicalRuleId>[0])
        assert.equal(persisted.id, tax.cwe, `${cls} SARIF rule id`)
        assert.ok(persisted.name.includes(OWASP_CATEGORY_LABELS[tax.owaspCategory]), `${cls} SARIF rule name`)
        for (const cwe of [undefined, 'unclassified']) {
          const rule = canonicalRuleId({ category: cls, cwe } as Parameters<typeof canonicalRuleId>[0])
          if (OWASP.has(cls)) continue
          assert.deepEqual([rule.id, rule.cweNumber], [tax.cwe, tax.cwe.slice(4)], `${cls} class-shaped category SARIF fallback (cwe=${cwe})`)
          assert.ok(rule.name.includes(tax.title), `${cls} SARIF fallback name`)
        }
      }
    })
  }

  it('trace-compiler terminal routing never crosses an OWASP cell and keeps no private alias table', () => {
    for (const [terminal, aliases] of Object.entries(TRACE_TERMINAL_CLASS_ALIASES)) {
      const cell = resolveVulnTaxonomy(terminal)!.owaspCategory
      for (const alias of aliases) assert.equal(resolveVulnTaxonomy(alias)!.owaspCategory, cell, `${alias} -> ${terminal} crosses OWASP cells`)
    }
    const compiler = src('src/server/trace-proof-compiler.ts')
    assert.match(compiler, /TRACE_TERMINAL_CLASS_ALIASES/)
    assert.doesNotMatch(compiler, /\['dual_tenant_abac',\s*'cross_tenant/, 'trace-proof-compiler.ts re-grew a private alias table')
  })

  it('finding-narrative keeps no unclassified-authz label workaround', () => {
    assert.doesNotMatch(src('src/server/engine/finding-narrative.ts'), /UNCLASSIFIED_AUTHZ_LABELS/)
  })

  it('corroborated grader-key categories project onto the oracle class OWASP cell (CLI mirror included)', () => {
    for (const [cls, graderKey] of Object.entries(CORROBORATED_GRADER_CATEGORY)) {
      assert.equal(categoryToOwaspCoverageCategory(graderKey), resolveVulnTaxonomy(cls)!.owaspCategory, `${graderKey} coverage cell`)
    }
    for (const [key, cell] of Object.entries(CLASS_CATEGORY_TO_OWASP)) {
      assert.equal(categoryToOwaspCoverageCategory(key), cell, `CLI CLASS_CATEGORY_TO_OWASP.${key} drifted from the taxonomy`)
      assert.ok(categoryChecklist(key).length > 0, `CLI checklist empty for ${key}`)
    }
  })
})

describe('taxonomy exhaustiveness: OWASP cells and display tables', () => {
  it('all 11 OWASP cells have >= 1 taxonomy entry and a canonical label', () => {
    assert.equal(owaspCategories.length, 11)
    assert.deepEqual(Object.keys(OWASP_CATEGORY_META).sort(), [...owaspCategories].sort())
    assert.deepEqual(Object.keys(OWASP_CATEGORY_LABELS).sort(), [...owaspCategories].sort())
    for (const cell of owaspCategories) {
      assert.ok(VULN_TAXONOMY.some(e => e.owaspCategory === cell), `OWASP cell ${cell} has no taxonomy entry`)
      assert.ok(OWASP_CATEGORY_LABELS[cell].trim(), `OWASP cell ${cell} has no label`)
      assert.ok(categoryChecklist(cell).length > 0, `CLI checklist missing OWASP cell ${cell}`)
    }
  })

  it('report, run-state, run meta, and UI labels all derive from OWASP_CATEGORY_META', () => {
    assert.deepEqual({ ...owaspCategoryTitles }, { ...OWASP_CATEGORY_LABELS })
    assert.deepEqual({ ...owaspCategoryLabels }, { ...OWASP_CATEGORY_LABELS })
    assert.deepEqual(CATS.map(c => c[2]), ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K'])
    for (const [id, label, letter, short] of CATS) {
      const meta = OWASP_CATEGORY_META[id as OwaspCategory]
      assert.ok(meta, `meta.ts CATS has unknown cell ${id}`)
      assert.deepEqual([label, letter, short], [meta.label, meta.letter, meta.short])
      assert.equal(prettyCat(id), meta.label)
      assert.equal(humanizeCategory(id), meta.label)
    }
    // Single source: no other module re-declares the OWASP cell title literals.
    for (const rel of ['src/report-summary.ts', 'src/components/run-state.ts', 'src/components/run/meta.ts', 'src/components/run/views/finding-proof-model.ts', 'src/server/sarif-export.ts']) {
      assert.doesNotMatch(src(rel), /'DNS Takeover & Infra'|'DNS & infra'|'Logic & race'/, `${rel} re-declares OWASP cell labels`)
    }
  })

  it('every OWASP cell id that is also a taxonomy alias resolves to its own cell', () => {
    for (const cell of owaspCategories) {
      const tax = resolveVulnTaxonomy(cell)
      if (tax) assert.equal(tax.owaspCategory, cell, `OWASP id ${cell} aliases into ${tax.id} (${tax.owaspCategory})`)
      assert.equal(categoryToOwaspCoverageCategory(cell), cell)
    }
  })
})

describe('taxonomy exhaustiveness: alias uniqueness', () => {
  it('no alias (or id) maps to two different entries, and CANONICAL_CLASS_TO_OWASP agrees with every entry', () => {
    const owner = new Map<string, string>()
    const norm = (raw: string) => raw.trim().toLowerCase().replace(/[\s/-]+/g, '_')
    for (const entry of VULN_TAXONOMY) {
      for (const alias of new Set([entry.id, ...entry.aliases])) {
        const key = norm(alias)
        const prev = owner.get(key)
        assert.ok(prev === undefined || prev === entry.id, `alias "${alias}" maps to both ${prev} and ${entry.id}`)
        owner.set(key, entry.id)
        assert.equal(CANONICAL_CLASS_TO_OWASP[key.replace(/_/g, '-')], entry.owaspCategory, `CANONICAL_CLASS_TO_OWASP drift for ${alias}`)
      }
    }
    assert.equal(new Set(VULN_TAXONOMY.map(e => e.id)).size, VULN_TAXONOMY.length, 'duplicate taxonomy ids')
  })
})

describe('taxonomy exhaustiveness: disambiguation invariants', () => {
  const route = { method: 'POST', path: '/v1/tools/web-search' }

  it('an unauthenticated 1-hop access proof never persists CWE-639 / bola', () => {
    for (const vulnClass of ['broken_access_control', 'bola', 'idor']) {
      for (const hopActors of [[null], ['anon'], ['unauthenticated']]) {
        const cls = kernelFindingVulnClass({ vulnClass, hopActors, exchanges: [], ...route })
        const attr = agentProofAttribution(cls)
        assert.notEqual(resolveVulnTaxonomy(cls)!.id, 'bola')
        assert.notEqual(attr.cwe, 'CWE-639')
        assert.equal(attr.category, 'auth-identity')
        assert.ok(['CWE-306', 'CWE-287'].includes(attr.cwe), attr.cwe)
      }
    }
    assert.deepEqual([resolveVulnTaxonomy('missing_authentication')!.cwe, resolveVulnTaxonomy('auth_bypass')!.cwe], ['CWE-306', 'CWE-287'])
  })

  it('a 2-persona cross-tenant victim-setup IDOR maps to cross_tenant_data_access (CWE-639, broken-access-control)', () => {
    const cls = kernelFindingVulnClass({ vulnClass: 'cross_tenant_data_access', hopActors: ['user-a', 'user-b'], exchanges: [], ...route })
    assert.equal(cls, 'cross_tenant_data_access')
    const attr = agentProofAttribution(cls)
    assert.deepEqual([resolveVulnTaxonomy(cls)!.id, attr.cwe, attr.category, attr.unclassified], ['cross_tenant_data_access', 'CWE-639', 'broken-access-control', false])
    assert.equal(resolveVulnTaxonomy('owner_setup_idor')!.id, 'cross_tenant_data_access')
  })

  it('modern-SaaS oracle classes land in their own cells', () => {
    const at = (cls: string) => { const t = resolveVulnTaxonomy(cls)!; return [t.id, t.cwe, t.owaspCategory] }
    assert.deepEqual(at('signed_url_upload_policy'), ['signed_url_upload_policy', 'CWE-400', 'upload-storage'])
    assert.deepEqual(at('unrestricted_upload'), ['signed_url_upload_policy', 'CWE-400', 'upload-storage'])
    assert.deepEqual(at('xff_ratelimit_bypass'), ['xff_ratelimit_bypass', 'CWE-307', 'business-logic-race'])
    assert.deepEqual(at('sca_corroborated_cve'), ['vulnerable_component', 'CWE-1395', 'misconfig-exposure'])
    // The bare broad `rate_limit_bypass` token stays unmapped in the taxonomy (R3-11 N2) but still projects to its cell.
    assert.equal(resolveVulnTaxonomy('rate_limit_bypass'), null)
    assert.equal(categoryToOwaspCoverageCategory('rate_limit_bypass'), 'business-logic-race')
  })
})
