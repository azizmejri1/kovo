/**
 * Unverified-lead export: the single formatter for `leads.json`, the Markdown
 * "Unverified Leads (Not Confirmed Findings)" appendix, and opt-in SARIF review rows. A lead is any
 * active `projectRunFindings` item whose disposition is `unverified` (needs_review, pending,
 * inconclusive, dismissed, or a `confirmed` status whose verification class is not runtime-confirmed),
 * plus every live (non-superseded, non-dismissed) C19 kernel-rejected `verification_leads` row
 * (`StoredVerificationLead`, the storage form of `src/lead.ts:VerificationLead`: no severity).
 * Leads are never confirmed findings and never feed confirmed counts, exit codes, or receipts.
 */
import type { FindingsViewInputRow, ProjectedFindingItem } from '../../../findings-view.ts'
import type { NamedSecret } from '../../redact.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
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
  /** Backing finding (legacy finding-backed lead); `null` for a stored verification lead. */
  findingId: string | null
  /** Stored C19 verification lead id (`verification_leads.id`); absent for finding-backed leads. */
  leadId?: string
  /** Stored verification leads only: the lead's origin (finding-backed rows keep it on the finding). */
  origin?: string
  title: string
  /** Finding-backed leads only; a stored verification lead carries no severity (`null`). */
  severity: string | null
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

/** Project one stored kernel-rejected verification lead (no severity, no replay spec). */
export function buildStoredLeadRecord(lead: StoredVerificationLead): UnverifiedLeadRecord {
  return {
    findingId: null,
    leadId: lead.id,
    origin: lead.origin,
    title: `Unverified ${lead.vulnClass} lead on ${lead.method} ${lead.pathTemplate}`,
    severity: null,
    status: lead.operatorDisposition,
    method: lead.method,
    pathTemplate: templatePath(lead.pathTemplate) ?? lead.pathTemplate,
    oracle: lead.oracle,
    rejectCode: lead.rejectCode ?? lead.admitClass,
    missingFact: lead.missingFact,
    witnessKind: lead.witnessKind,
    exchangeIds: [...lead.exchangeIds],
  }
}

/** Live stored leads: never superseded by a confirmed finding, never operator-dismissed. */
export function selectStoredLeads(
  leads: readonly StoredVerificationLead[],
): StoredVerificationLead[] {
  return leads.filter(l => !l.supersededByFindingId && l.operatorDisposition !== 'dismissed')
}

const allLeadRecords = (
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
  stored: readonly StoredVerificationLead[],
): UnverifiedLeadRecord[] => [
  ...selectUnverifiedLeads(items).map(buildUnverifiedLeadRecord),
  ...selectStoredLeads(stored).map(buildStoredLeadRecord),
]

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
  stored: readonly StoredVerificationLead[] = [],
): UnverifiedLeadsDocument {
  const leads = allLeadRecords(items, stored)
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
  stored: readonly StoredVerificationLead[] = [],
): string {
  return JSON.stringify(buildUnverifiedLeadsDocument(runId, items, stored), null, 2) + '\n'
}

/** Markdown appendix lines; empty when there are no leads. */
export function buildUnverifiedLeadsAppendix(
  items: readonly ProjectedFindingItem<LeadSourceRow>[],
  secrets: readonly NamedSecret[],
  zdr = false,
  stored: readonly StoredVerificationLead[] = [],
): string[] {
  const leads = allLeadRecords(items, stored)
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
