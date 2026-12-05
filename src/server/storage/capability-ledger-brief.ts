/**
 * CapabilityLedger hop-checkpoint brief helpers: secret-free text / handle sanitizers, workflow
 * notebook scrubbing, ordered byte-budget trim stages, and primary root-to-terminal spine selection.
 */
import { redact, scanSecrets } from '../redact.ts'
import { DERIVED_HANDLE_GLOBAL_RE } from './capability-ledger-types.ts'
import type {
  CausalEdge,
  HopCheckpointBrief,
  HopWorkflowNotebook,
} from './capability-ledger-types.ts'

const OPAQUE_BRIEF_HANDLE_RE =
  /^(?:cap|state|ref|hop|handle|secret|artifact|id):[A-Za-z0-9:._/-]{1,96}$/
const RAW_BRIEF_SECRET_RE =
  /(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|Bearer\s+\S+|\b(?:sk|pk|pat|ghp|tok|api)[_-][A-Za-z0-9_-]{12,}\b|[A-Fa-f0-9]{32,}|[A-Za-z0-9+/]{36,}={0,2})/g

export function truncateBriefText(text: string, maxLen: number): string {
  const t = text.trim()
  return t.length <= maxLen ? t : maxLen <= 1 ? t.slice(0, maxLen) : `${t.slice(0, maxLen - 1)}…`
}
export function truncateUtf8Bytes(text: string, maxBytes: number): string {
  let out = text.trim()
  while (out.length > 0 && Buffer.byteLength(out, 'utf8') > maxBytes)
    out = [...out].slice(0, -1).join('')
  return out
}
export function sanitizeCheckpointHandleRef(raw: string, fallback: string): string {
  const t = raw.trim()
  if (!t) return fallback
  if (OPAQUE_BRIEF_HANDLE_RE.test(t)) return t
  if (RAW_BRIEF_SECRET_RE.test(t)) {
    RAW_BRIEF_SECRET_RE.lastIndex = 0
    return fallback
  }
  return t.slice(0, 80)
}
export const sanitizeCheckpointText = (text: string, maxLen: number): string =>
  truncateBriefText(text.replace(RAW_BRIEF_SECRET_RE, '[redacted-handle]'), maxLen)

export function scrubNotebookItem(raw: string, maxLen: number): string {
  const handles: string[] = []
  let s = raw.replace(DERIVED_HANDLE_GLOBAL_RE, h => {
    handles.push(h)
    return `__CAP_H_${handles.length - 1}__`
  })
  s = redact(s).replace(RAW_BRIEF_SECRET_RE, '[redacted-handle]')
  for (const { replacePattern } of EXTRA_SECRET_PATTERNS) {
    s = s.replace(replacePattern, '[redacted-handle]')
  }
  if (scanSecrets(s, { jsonPaths: false, maxMatches: 1 }).length > 0) s = '[redacted-handle]'
  s = s.replace(/__CAP_H_(\d+)__/g, (_, i) => handles[Number(i)] ?? '[cap_handle]')
  return truncateBriefText(s, maxLen)
}

export function sanitizeWorkflowNotebook(
  nb?: HopWorkflowNotebook,
): HopWorkflowNotebook | undefined {
  if (!nb) return undefined
  const clean = (
    items: readonly string[] | undefined,
    maxItems: number,
    maxLen: number,
  ): string[] =>
    [
      ...new Set(
        (items ?? []).map(v => scrubNotebookItem(String(v ?? ''), maxLen)).filter(Boolean),
      ),
    ].slice(0, maxItems)
  const discoveredRoutes = clean(nb.discoveredRoutes, 10, 88),
    verifiedHypotheses = clean(nb.verifiedHypotheses, 6, 110)
  const triedRecipes = clean(nb.triedRecipes, 10, 110),
    openHypotheses = clean(nb.openHypotheses, 6, 110)
  if (
    !discoveredRoutes.length &&
    !verifiedHypotheses.length &&
    !triedRecipes.length &&
    !openHypotheses.length
  )
    return undefined
  return {
    ...(discoveredRoutes.length ? { discoveredRoutes } : {}),
    ...(verifiedHypotheses.length ? { verifiedHypotheses } : {}),
    ...(triedRecipes.length ? { triedRecipes } : {}),
    ...(openHypotheses.length ? { openHypotheses } : {}),
  }
}

export const EXTRA_SECRET_PATTERNS: ReadonlyArray<{
  kind: string
  pattern: RegExp
  replacePattern: RegExp
}> = [
  {
    kind: 'basic_auth',
    pattern: /\bBasic\s+[A-Za-z0-9+/=]{8,}/i,
    replacePattern: /\bBasic\s+[A-Za-z0-9+/=]{8,}/gi,
  },
  {
    kind: 'private_key',
    pattern: /-----BEGIN\s+[A-Z0-9 ]*(?:PRIVATE|RSA|EC|OPENSSH|PGP|SECRET)\s+KEY-----/i,
    replacePattern: /-----BEGIN\s+[A-Z0-9 ]*(?:PRIVATE|RSA|EC|OPENSSH|PGP|SECRET)\s+KEY-----/gi,
  },
  {
    kind: 'api_key',
    pattern: /\b(?:AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/,
    replacePattern: /\b(?:AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
  },
  {
    kind: 'cookie_pair',
    pattern:
      /\b(?:session(?:id|_id|_token)?|sid|connect\.sid|jsessionid|auth_token|csrf_?token)\s*=\s*[A-Za-z0-9._~%+/=-]{6,}/i,
    replacePattern:
      /\b(?:session(?:id|_id|_token)?|sid|connect\.sid|jsessionid|auth_token|csrf_?token)\s*=\s*[A-Za-z0-9._~%+/=-]{6,}/gi,
  },
  {
    kind: 'cookie_attributes',
    pattern: /\b[A-Za-z0-9_.-]{2,32}=[^;\s]{6,}\s*;\s*(?:HttpOnly|Secure|SameSite|Path=)/i,
    replacePattern: /\b[A-Za-z0-9_.-]{2,32}=[^;\s]{6,}\s*;\s*(?:HttpOnly|Secure|SameSite|Path=)/gi,
  },
  {
    kind: 'credential_header',
    pattern: /\b(?:x-api-key|x-auth-token|x-session-token)\s*:\s*\S{4,}/i,
    replacePattern: /\b(?:x-api-key|x-auth-token|x-session-token)\s*:\s*\S{4,}/gi,
  },
  {
    kind: 'key_value',
    pattern:
      /\b(?:signing[_-]?(?:key|salt)|hmac[_-]?(?:key|secret)|access[_-]?token|refresh[_-]?token|id[_-]?token|private[_-]?key|passwd)\s*[:=]\s*(?:"[^"]{4,}"|'[^']{4,}'|[^\s&,;]{4,})/i,
    replacePattern:
      /\b(?:signing[_-]?(?:key|salt)|hmac[_-]?(?:key|secret)|access[_-]?token|refresh[_-]?token|id[_-]?token|private[_-]?key|passwd)\s*[:=]\s*(?:"[^"]{4,}"|'[^']{4,}'|[^\s&,;]{4,})/gi,
  },
]

type BriefTrimStage = (brief: HopCheckpointBrief) => boolean
const NOTEBOOK_TRIM_ORDER: ReadonlyArray<keyof HopWorkflowNotebook> = [
  'triedRecipes',
  'discoveredRoutes',
  'openHypotheses',
  'verifiedHypotheses',
]
const noteOmittedHop = (brief: HopCheckpointBrief, idx: number): boolean => {
  brief.verifiedHops.splice(idx, 1)
  brief.omittedEarlierHops = (brief.omittedEarlierHops ?? 0) + 1
  return true
}
const dropMiddle = (items: unknown[] | undefined): boolean =>
  Boolean(items && items.length > 2 && items.splice(Math.floor(items.length / 2), 1))

/**
 * Ordered byte-budget trim stages. Secondary chatter (pruned branches, notebook, verbose draft
 * snippets) goes first; off-spine / redundant hops next; the contiguous root-to-terminal spine is
 * only thinned from the middle as a last resort, so the root hop and terminal hop always survive.
 */
export const BRIEF_TRIM_STAGES: readonly BriefTrimStage[] = [
  b => {
    if (!b.prunedBranches?.length) return false
    b.prunedBranches.pop()
    if (!b.prunedBranches.length) delete b.prunedBranches
    return true
  },
  b => {
    const nb = b.workflowNotebook,
      k = nb && NOTEBOOK_TRIM_ORDER.find(key => nb[key]?.length)
    if (!nb || !k) {
      delete b.workflowNotebook
      return false
    }
    nb[k]!.pop()
    if (!nb[k]!.length) delete nb[k]
    if (!Object.keys(nb).length) delete b.workflowNotebook
    return true
  },
  b => {
    const d = b.proofDraft
    if (!d?.scriptSkeleton) return false
    const lines = d.scriptSkeleton.split('\n')
    lines.pop()
    if (lines.length) d.scriptSkeleton = lines.join('\n')
    else delete d.scriptSkeleton
    return true
  },
  b =>
    Boolean(
      b.proofDraft?.missingEvidence &&
      b.proofDraft.missingEvidence.length > 1 &&
      b.proofDraft.missingEvidence.pop(),
    ),
  b => {
    const idx = b.verifiedHops.map(h => Boolean(h.offSpine)).lastIndexOf(true)
    return idx >= 0 && noteOmittedHop(b, idx)
  },
  b => {
    const seen = new Set<string>()
    const idx = b.verifiedHops.findIndex(h => seen.has(h.capId) || !seen.add(h.capId))
    return idx > 0 && noteOmittedHop(b, idx)
  },
  b => {
    if (b.capabilityHandles.length <= 1) return false
    const hopCaps = new Set(b.verifiedHops.map(h => h.capId)),
      last = b.capabilityHandles.length - 1
    const idx = b.capabilityHandles.findIndex((h, i) => i > 0 && i < last && hopCaps.has(h))
    if (idx > 0) {
      b.capabilityHandles.splice(idx, 1)
      return true
    }
    return dropMiddle(b.capabilityHandles)
  },
  b => dropMiddle(b.proofDraft?.orderedHops),
  b => {
    if (!b.proofDraft) return false
    delete b.proofDraft
    return true
  },
  b => b.verifiedHops.length > 2 && noteOmittedHop(b, Math.floor(b.verifiedHops.length / 2)),
]

export function compactBriefScalars(brief: HopCheckpointBrief): void {
  brief.branchKey = truncateUtf8Bytes(brief.branchKey, 24)
  brief.capabilityHandles = brief.capabilityHandles.slice(-1).map(h => truncateUtf8Bytes(h, 32))
  brief.nextGoal = {
    targetSurfaceKey: truncateUtf8Bytes(brief.nextGoal.targetSurfaceKey, 32),
    surface: brief.nextGoal.surface,
    service: truncateUtf8Bytes(brief.nextGoal.service, 24),
    endpoint: truncateUtf8Bytes(brief.nextGoal.endpoint, 24),
    hypothesisClass: truncateUtf8Bytes(brief.nextGoal.hypothesisClass, 24),
    goal: truncateUtf8Bytes(brief.nextGoal.goal, 24),
  }
  delete brief.fuseWithBranchKey
}

/**
 * Last-resort hop compaction: shrink per-hop strings, then thin toward the root hop. The root hop is
 * dropped only if even a lone compacted root cannot fit the hard byte cap (degenerate budgets).
 */
export function compactSpineHops(brief: HopCheckpointBrief, overBudget: () => boolean): void {
  brief.verifiedHops = brief.verifiedHops.map(h => {
    const { role: _role, at: _at, ...rest } = h
    return {
      ...rest,
      receiptId: truncateUtf8Bytes(h.receiptId, 24),
      capId: truncateUtf8Bytes(h.capId, 40),
      service: truncateUtf8Bytes(h.service, 16),
      tenant: truncateUtf8Bytes(h.tenant, 12),
      actor: truncateUtf8Bytes(h.actor, 12),
    }
  })
  while (overBudget() && brief.verifiedHops.length > 0)
    noteOmittedHop(brief, brief.verifiedHops.length > 2 ? 1 : brief.verifiedHops.length - 1)
}

/**
 * Primary root-to-terminal spine: walk back from the terminal cap, always through the precondition
 * with the longest path to an attacker root (ties broken lexically), so side branches are off-spine.
 */
export function primaryHopSpine(
  terminalCapId: string,
  incomingEdgeByCap: ReadonlyMap<string, CausalEdge>,
): Set<string> {
  const height = new Map<string, number>()
  const heightOf = (capId: string, visiting: Set<string>): number => {
    const known = height.get(capId)
    if (known !== undefined) return known
    if (visiting.has(capId)) return 0
    visiting.add(capId)
    const pre = incomingEdgeByCap.get(capId)?.preconditionCapIds ?? []
    const h = pre.length ? 1 + Math.max(...pre.map(id => heightOf(id, visiting))) : 0
    visiting.delete(capId)
    height.set(capId, h)
    return h
  }
  const spine = new Set<string>([terminalCapId])
  let cur: string | undefined = terminalCapId
  while (cur) {
    const pre: string[] = incomingEdgeByCap.get(cur)?.preconditionCapIds ?? []
    const next: string | undefined = [...pre]
      .filter(id => !spine.has(id))
      .sort((a, b) => heightOf(b, new Set()) - heightOf(a, new Set()) || a.localeCompare(b))[0]
    if (next) spine.add(next)
    cur = next
  }
  return spine
}
