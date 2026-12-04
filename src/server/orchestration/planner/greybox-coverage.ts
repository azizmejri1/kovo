/**
 * Universal LLM-gated grey-box coverage guidance, anti-spin continuation capping,
 * minted-capability read-only -> mutating terminal escalation, and code-audit closure guards.
 *
 * Strictly zero app/route hardcoding, zero `new RegExp(...)`, and strictly 0% effect under
 * `--no-llm` / `capabilityTier === 0` / white-box (`sourceMounted === true`).
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { listMountedRepos, projectReposDir } from '../../remediation/github-repo-sync.ts'
import type { Run, Store } from '../../store.ts'

export interface StructuredChainHopInput { hop?: number; origin?: string; method?: string; endpoint: string; role?: string }
export interface StructuredMultiHopStepFields { stepKind?: 'single_surface' | 'multi_hop_chain'; chainHops?: readonly StructuredChainHopInput[]; terminalVulnClass?: string }

const HRC_STUB_TITLE_RE = /^High-risk route coverage\b/i

/** True when a chain step is a single-route High-risk route coverage (HRC) stub (or its continuation). */
export function isSingleRouteHrcStub(step: { title?: string | null }): boolean { return typeof step.title === 'string' && HRC_STUB_TITLE_RE.test(step.title.trim()) }

const CODE_AUDIT_CLOSED_TEXT_RE = /\b(?:closed|ruled[-_\s]?out|refuted|hardened|not[\s-]+vulnerable|false[\s-]+positive|re-?verified|benign|confirmed[\s-]+safe)\b/i
const CODE_AUDIT_CLOSED_STATUSES = new Set([
  'closed', 'ruled_out', 'ruled-out', 'refuted', 'hardened', 'not_vulnerable', 'not-vulnerable',
  'false_positive', 'false-positive', 're_verified', 're-verified', 'reverified', 'benign',
  'confirmed_safe', 'confirmed-safe', 'safe', 'negative', 'not_reproducible',
])

export function normalizeHopEndpoint(raw: string): { origin?: string; path: string } {
  const trimmed = raw.trim()
  if (/^https?:\/\//i.test(trimmed)) { try { const url = new URL(trimmed); return { origin: url.origin, path: normalizeRouteTemplate(`${url.pathname}${url.search}`) } } catch { return { path: '/' } } }
  return { path: normalizeRouteTemplate(trimmed.startsWith('/') ? trimmed : `/${trimmed}`) }
}
/** True when a code-audit / policy-gap fact reports closure, refutation, or hardening (never promotable). */
export function isClosedOrRefutedAuditFact(fact: { summary: string; data: unknown }): boolean {
  const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<string, unknown>
  if (data.closed === true || data.ruledOut === true || data.vulnerable === false || data.confirmedSafe === true) return true
  for (const key of ['status', 'verdict', 'outcome', 'resolution', 'disposition']) { const raw = data[key]; if (typeof raw === 'string' && CODE_AUDIT_CLOSED_STATUSES.has(raw.trim().toLowerCase())) return true }
  const fields: string[] = [fact.summary]
  for (const key of ['title', 'status', 'verdict', 'outcome', 'resolution', 'hypothesis', 'summary', 'detail', 'notes']) { const raw = data[key]; if (typeof raw === 'string' && raw.trim()) fields.push(raw.trim()) }
  return CODE_AUDIT_CLOSED_TEXT_RE.test(fields.join(' ').slice(0, 2400))
}
/** True when a run has mounted source repositories or an active Source-First Code Audit worker. */
export function hasActiveSourceAuditContext(storage: Store, run: Pick<Run, 'id' | 'projectId'>, explicitSourceMounted?: boolean): boolean {
  if (explicitSourceMounted !== undefined) return explicitSourceMounted
  let mounted = false
  try { mounted = listMountedRepos(projectReposDir(storage.directory, run.projectId)).length > 0 } catch { mounted = false }
  if (mounted) return true
  try { return storage.workerList(run.id).some(w => w.phase === 'threat_model' && /code\s+audit/i.test(w.title)) } catch { return false }
}

