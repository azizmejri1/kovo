/**
 * Unverified-lead export: the single formatter for `leads.json`, the Markdown
 * "Unverified Leads (Not Confirmed Findings)" appendix, and opt-in SARIF review rows. A lead is any
 * active `projectRunFindings` item whose disposition is `unverified` (needs_review, pending,
 * inconclusive, dismissed, or a `confirmed` status whose verification class is not runtime-confirmed).
 * Leads are never confirmed findings and never feed confirmed counts, exit codes, or receipts.
 */
import type { FindingsViewInputRow, ProjectedFindingItem } from '../../../findings-view.ts'
import type { NamedSecret } from '../../redact.ts'
import { codeSpan, inline } from './report-export-markdown.ts'

/** Loose input row: any finding-shaped row, optionally carrying verifier diagnostics. */
export interface LeadSourceRow {
  id: string
  origin: string
  status: string
  severity: string
  title?: string
  category?: string | null
  cwe?: string | null
  endpoint?: string | null
  method?: string | null
  pathTemplate?: string | null
  oracle?: string | null
  oracleId?: string | null
  rejectCode?: string | null
  reasonCode?: string | null
  missingFact?: string | null
  witnessKind?: string | null
  verificationStatus?: string | null
  exchangeIds?: readonly string[] | null
}

export interface UnverifiedLeadRecord {
  findingId: string
  title: string
  severity: string
  status: string
  method: string | null
  pathTemplate: string | null
  oracle: string | null
  rejectCode: string | null
  missingFact: string | null
  witnessKind: string | null
  exchangeIds: string[]
}

export interface UnverifiedLeadsDocument {
  schema: 'kovo.unverified-leads/v1'
  runId: string
  confirmed: false
  notice: string
  unverifiedLeadsCount: number
  leads: UnverifiedLeadRecord[]
}

export const UNVERIFIED_LEADS_HEADING = '## Unverified Leads (Not Confirmed Findings)'
const LEADS_NOTICE =
  'Unverified leads are observations Kovo did not confirm. They are not findings and are excluded from confirmed counts.'
const HTTP_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(\S+)/i
const ID_SEGMENT_RE =
  /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,})$/i

const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)

function templatePath(raw: string): string | null {
  let path = raw
  try {
    path = new URL(raw, 'http://lead.invalid').pathname
  } catch {
    path = raw.split(/[?#]/)[0] ?? raw
  }
  if (!path.startsWith('/')) return null
  return path
    .split('/')
    .map(seg => (ID_SEGMENT_RE.test(seg) ? '{id}' : seg))
    .join('/')
}

function splitEndpoint(endpoint: string | null): { method: string | null; path: string | null } {
  if (!endpoint) return { method: null, path: null }
  const m = HTTP_METHOD_RE.exec(endpoint)
  return m ? { method: m[1]!.toUpperCase(), path: m[2]! } : { method: null, path: endpoint }
}

/** Project one unverified item into its secret-free diagnostic tuple. */
export function buildUnverifiedLeadRecord(
  item: ProjectedFindingItem<LeadSourceRow>,
): UnverifiedLeadRecord {
  const f = item.finding
  const ep = splitEndpoint(str(f.endpoint))
  const rawPath = str(f.pathTemplate) ?? ep.path
  return {
    findingId: f.id,
    title: str(f.title) ?? '(untitled lead)',
    severity: item.effectiveSeverity,
    status: f.status,
    method: str(f.method)?.toUpperCase() ?? ep.method,
    pathTemplate: rawPath ? templatePath(rawPath) : null,
    oracle: str(f.oracle) ?? str(f.oracleId) ?? str(f.category) ?? str(f.cwe),
    rejectCode: str(f.rejectCode) ?? str(f.reasonCode) ?? str(f.verificationStatus) ?? f.status,
    missingFact: str(f.missingFact),
    witnessKind: str(f.witnessKind) ?? item.backingKind,
    exchangeIds: [...(f.exchangeIds ?? [])],
  }
}

/**
 * Only active, non-dismissed `unverified` items become leads; confirmed, advisory, suppressed,
 * excluded and operator-dismissed rows never do.
 */
export function selectUnverifiedLeads<T extends FindingsViewInputRow>(
  items: readonly ProjectedFindingItem<T>[],
): ProjectedFindingItem<T>[] {
  return items.filter(
    item =>
      item.disposition === 'unverified' &&
      item.excludedReason === undefined &&
      item.finding.status !== 'dismissed',
  )
}

/** `leads.json` document — deliberately disjoint from confirmed exports (`confirmed: false`). */
export function buildUnverifiedLeadsDocument(
  runId: string,
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
): UnverifiedLeadsDocument {
  const leads = selectUnverifiedLeads(items).map(buildUnverifiedLeadRecord)
  return {
    schema: 'kovo.unverified-leads/v1',
    runId,
    confirmed: false,
    notice: LEADS_NOTICE,
    unverifiedLeadsCount: leads.length,
    leads,
  }
}

export function formatUnverifiedLeadsJson(
  runId: string,
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
): string {
  return JSON.stringify(buildUnverifiedLeadsDocument(runId, items), null, 2) + '\n'
}

/** Markdown appendix lines; empty when there are no leads. */
export function buildUnverifiedLeadsAppendix(
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
  secrets: readonly NamedSecret[],
  zdr = false,
): string[] {
  const leads = selectUnverifiedLeads(items).map(buildUnverifiedLeadRecord)
  if (!leads.length) return []
  const cell = (v: string | null) => (v ? inline(v, secrets) : '—')
  const lines = [
    UNVERIFIED_LEADS_HEADING,
    '',
    `${LEADS_NOTICE} Each row is **unverified** and listed for follow-up only.`,
    '',
    '| Lead | Method | Path template | Oracle | Reject code | Missing fact | Witness kind | Exchanges |',
    '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
  ]
  for (const lead of leads) {
    const exchanges = lead.exchangeIds.length
      ? lead.exchangeIds.map(id => codeSpan(id, secrets, zdr)).join(', ')
      : '—'
    lines.push(
      `| ${cell(lead.title)} (unverified) | ${cell(lead.method)} | ${cell(lead.pathTemplate)} | ${cell(lead.oracle)} | ` +
        `${cell(lead.rejectCode)} | ${cell(lead.missingFact)} | ${cell(lead.witnessKind)} | ${exchanges} |`,
    )
  }
  lines.push('')
  return lines
}
