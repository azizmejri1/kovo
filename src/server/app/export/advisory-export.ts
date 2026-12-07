/**
 * Human-review-only GitHub Private Vulnerability Reporting (PVR) advisory bundle exporter.
 *
 * Writes ONE local directory per confirmed CVSS v3.1 High/Critical finding (`isGate6AdvisoryEligible`, the single
 * authoritative band gate shared with `Execution.autoCertifyHighSeverityPatch`; Medium metadata bugs never qualify):
 *
 *   - `ghsa-advisory.json`     — GitHub PVR report body shape (summary, description, severity | cvss_vector_string, cwe_ids)
 *   - `advisory.md`            — reviewer-facing write-up + sign-off checklist
 *   - `remediation.patch`      — the Gate-6 patch proposal diff (empty when no proposal exists)
 *   - `reproducer.mjs`         — dry-run-by-default replay plan (credentials never embedded)
 *   - `disclosure-target.json` — `autoSubmitted: false`, `reviewStatus: 'PENDING_HUMAN_SIGNOFF'`, Gate-6 + dedupe status
 *
 * There is no submission path: this module performs zero network I/O. Every file passes the run's exact persona
 * secret needles plus value-shape credential redaction (`redactForExport`, incl. encoded variants) before it is
 * written (owner-only modes). The optional OSV/GHSA duplicate check is offline: it compares against records the
 * operator supplies (`loadKnownAdvisoriesFile`). Each export emits `advisory.bundle.exported`, which
 * `listExportedAdvisoryBundles` (`kovo advisory list`) projects back.
 */
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import type { DynamicRetestVerdict, Finding, PatchProposalStatus } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import { cvssV31Severity } from '../../../shared/cvss-v31.ts'
import { personaSecrets, resolveRunPersonas } from '../../boundary/custody/vault.ts'
import type { TriagedFinding } from '../../core/dedup/finding-codec.ts'
import {
  gate6AdvisoryBand,
  isGate6CertifiedPatch,
  type Gate6AdvisoryExportResult,
} from '../../execution.ts'
import { redactForExport, type NamedSecret } from '../../redact.ts'
import type { PatchProposal, Store } from '../../store.ts'

export const ADVISORY_BUNDLE_EXPORTED_EVENT = 'advisory.bundle.exported'
export const ADVISORY_REVIEW_STATUS = 'PENDING_HUMAN_SIGNOFF'
export const ADVISORY_BUNDLE_FILES = [
  'ghsa-advisory.json',
  'advisory.md',
  'remediation.patch',
  'reproducer.mjs',
  'disclosure-target.json',
] as const
/** Physical ceiling on an operator-supplied OSV/GHSA records file (offline dedupe input). */
export const MAX_KNOWN_ADVISORIES_FILE_BYTES = 16 * 1024 * 1024

/** One operator-supplied OSV or GHSA record, normalized for the offline duplicate check. */
export interface KnownAdvisoryRecord {
  id: string
  aliases: string[]
  packages: string[]
  cweIds: string[]
}
export interface AdvisoryDuplicateMatch {
  id: string
  aliases: string[]
  matchedPackages: string[]
  matchedCweIds: string[]
}
export type AdvisoryDedupeStatus = 'not_checked' | 'no_known_duplicate' | 'possible_duplicate'

export interface AdvisoryBundleSummary {
  bundleId: string
  runId: string
  findingId: string
  cvssScore: number
  severity: 'high' | 'critical'
  bundleDir: string
  files: string[]
  gate6Certified: boolean
  dynamicRetestVerdict: DynamicRetestVerdict | null
  patchStatus: PatchProposalStatus | null
  dedupeStatus: AdvisoryDedupeStatus
  duplicateIds: string[]
  autoSubmitted: false
  reviewStatus: typeof ADVISORY_REVIEW_STATUS
}

export interface ExportAdvisoryBundleInput {
  storage: Store
  runId: string
  findingId: string
  /** Gate-6 patch proposal (latest saved one when exporting offline); `null` exports an uncertified bundle. */
  patch: PatchProposal | null
  outDir: string
  knownAdvisories?: readonly KnownAdvisoryRecord[]
  now?: () => number
}

export type AdvisoryExportResult = Gate6AdvisoryExportResult & { summary?: AdvisoryBundleSummary }

const normalizeCwe = (raw: unknown): string | null => {
  const digits = String(raw ?? '')
    .trim()
    .toUpperCase()
    .replace('CWE-', '')
  return digits && Number.isInteger(Number(digits)) ? `CWE-${Number(digits)}` : null
}
const normalizePackage = (raw: unknown): string | null => {
  const name = String(raw ?? '')
    .trim()
    .toLowerCase()
  return name ? name : null
}
const strings = (raw: unknown): unknown[] => (Array.isArray(raw) ? raw : [])
const record = (raw: unknown): Record<string, unknown> =>
  raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {}
const uniq = (values: Iterable<string | null>): string[] => [
  ...new Set([...values].filter((v): v is string => Boolean(v))),
]

/** Normalize OSV (`id`/`aliases`/`affected[].package`/`database_specific.cwe_ids`) and GHSA REST records. */
export function normalizeKnownAdvisories(raw: unknown): KnownAdvisoryRecord[] {
  const top = record(raw)
  const items = Array.isArray(raw) ? raw : strings(top.vulns ?? top.advisories)
  const out: KnownAdvisoryRecord[] = []
  for (const item of items) {
    const r = record(item)
    const id = String(r.id ?? r.ghsa_id ?? '').trim()
    if (!id) continue
    const aliases = uniq(
      [...strings(r.aliases), r.cve_id, ...strings(r.identifiers).map(i => record(i).value)].map(
        a => (typeof a === 'string' && a.trim() ? a.trim() : null),
      ),
    )
    const packages = uniq([
      ...strings(r.affected).map(a => normalizePackage(record(record(a).package).name)),
      ...strings(r.vulnerabilities).map(v => normalizePackage(record(record(v).package).name)),
    ])
    const cweIds = uniq([
      ...strings(record(r.database_specific).cwe_ids).map(normalizeCwe),
      ...strings(r.cwes).map(c => normalizeCwe(record(c).cwe_id)),
      ...strings(r.cwe_ids).map(normalizeCwe),
    ])
    out.push({ id, aliases, packages, cweIds })
  }
  return out
}

/** Read + normalize an operator-supplied OSV/GHSA JSON file (bounded by `MAX_KNOWN_ADVISORIES_FILE_BYTES`). */
export function loadKnownAdvisoriesFile(path: string): KnownAdvisoryRecord[] {
  const abs = resolve(path)
  const st = statSync(abs)
  if (!st.isFile()) throw new Error('--known-advisories must point at a regular JSON file.')
  if (st.size > MAX_KNOWN_ADVISORIES_FILE_BYTES) {
    throw new Error(`--known-advisories file exceeds ${MAX_KNOWN_ADVISORIES_FILE_BYTES} bytes.`)
  }
  return normalizeKnownAdvisories(JSON.parse(readFileSync(abs, 'utf8')))
}

/** Offline duplicate check: a known record that shares an affected package AND a CWE is a possible duplicate. */
export function findDuplicateAdvisories(
  candidate: { packages: readonly string[]; cweIds: readonly string[] },
  known: readonly KnownAdvisoryRecord[],
): AdvisoryDuplicateMatch[] {
  const pkgs = new Set(uniq(candidate.packages.map(normalizePackage)))
  const cwes = new Set(uniq(candidate.cweIds.map(normalizeCwe)))
  const matches: AdvisoryDuplicateMatch[] = []
  for (const rec of known) {
    const matchedPackages = rec.packages.filter(p => pkgs.has(p))
    const matchedCweIds = rec.cweIds.filter(c => cwes.has(c))
    if (matchedPackages.length && matchedCweIds.length)
      matches.push({ id: rec.id, aliases: rec.aliases, matchedPackages, matchedCweIds })
  }
  return matches
}

/** Replay plan embedded in `reproducer.mjs` (redacted; sensitive headers dropped; credentials never embedded). */
export interface ReproducerPlan {
  specKind: string
  origin: string | null
  steps: Array<{
    id: string
    role: string
    description: string
    method: string
    pathAndQuery: string
    persona?: string
    expectedStatus?: unknown
    headers: Record<string, string>
    jsonBody?: unknown
    textBody?: string
  }>
}

/** Dry-run-by-default replay script; `--execute --origin <url>` replays only against an origin the human names. */
export function buildReproducerScript(bundleId: string, plan: ReproducerPlan): string {
  return [
    '#!/usr/bin/env node',
    `// Kovo advisory reproducer for ${bundleId} — HUMAN REVIEW ONLY. Generated locally; nothing was sent upstream.`,
    '// Default: dry run (prints the replay plan). To replay against a target you are authorized to test:',
    '//   node reproducer.mjs --execute --origin <authorized-origin>',
    '// Persona credentials are never embedded. Supply each persona credential header via env',
    '//   KOVO_REPRO_PERSONA_<HANDLE> = "<Header-Name>=<value>"  (HANDLE upper-cased, other chars -> _)',
    `const PLAN = ${JSON.stringify(plan, null, 2)}`,
    'const argv = process.argv.slice(2)',
    "const execute = argv.includes('--execute')",
    "const originAt = argv.indexOf('--origin')",
    'const origin = originAt >= 0 ? argv[originAt + 1] : PLAN.origin',
    'function personaHeaders(handle) {',
    '  if (!handle) return {}',
    '  const { env } = process',
    "  const raw = env['KOVO_REPRO_PERSONA_' + handle.toUpperCase().replace(/[^A-Z0-9]/g, '_')]",
    "  const at = raw ? raw.indexOf('=') : -1",
    '  return at > 0 ? { [raw.substring(0, at).trim()]: raw.substring(at + 1).trim() } : {}',
    '}',
    "if (execute && !origin) throw new Error('Pass --origin <authorized-origin> to replay.')",
    'for (const step of PLAN.steps) {',
    "  const line = step.role + ' ' + step.method + ' ' + step.pathAndQuery + (step.persona ? ' as ' + step.persona : '')",
    "  if (!execute) { console.log('[plan] ' + line + ' expect ' + JSON.stringify(step.expectedStatus ?? 'any')); continue }",
    "  const init = { method: step.method, headers: { ...step.headers, ...personaHeaders(step.persona) }, redirect: 'manual' }",
    "  if (step.jsonBody !== undefined) { init.body = JSON.stringify(step.jsonBody); init.headers['content-type'] = 'application/json' }",
    '  else if (step.textBody !== undefined) init.body = step.textBody',
    '  const res = await fetch(new URL(step.pathAndQuery, origin), init)',
    "  console.log('[' + res.status + '] ' + line)",
    '}',
    "if (!execute) console.log(PLAN.steps.length ? 'Dry run only.' : 'No HTTP replay plan (' + PLAN.specKind + '); see advisory.md.')",
    '',
  ].join('\n')
}

function bundleIdFor(runId: string, finding: Pick<Finding, 'id' | 'fingerprintHash'>): string {
  // The fingerprint (when present) collapses re-confirmations of the same defect onto one bundle directory.
  const key = finding.fingerprintHash
    ? `fp:${finding.fingerprintHash}`
    : `run:${runId}:${finding.id}`
  return `KOVO-ADV-${createHash('sha256').update(key).digest('hex').substring(0, 16)}`
}

function reproducerPlan(
  storage: Store,
  runId: string,
  replaySpecId: string | null | undefined,
): ReproducerPlan {
  if (!replaySpecId) return { specKind: 'none', origin: null, steps: [] }
  const spec: DeclarativeReplaySpec = storage.getReplaySpec(runId, replaySpecId).spec
  if (spec.kind !== 'http_chain') return { specKind: spec.kind, origin: null, steps: [] }
  return {
    specKind: spec.kind,
    origin: spec.origin,
    steps: spec.steps.map(step => ({
      id: step.id,
      role: step.role,
      description: step.description,
      method: step.request.method,
      pathAndQuery: step.request.pathAndQuery,
      ...(step.request.persona ? { persona: step.request.persona } : {}),
      ...(step.expectedStatus !== undefined ? { expectedStatus: step.expectedStatus } : {}),
      headers: Object.fromEntries(
        Object.entries(step.request.headers ?? {}).filter(
          ([name]) => !isSensitiveHttpHeaderName(name),
        ),
      ),
      ...(step.request.jsonBody !== undefined ? { jsonBody: step.request.jsonBody } : {}),
      ...(step.request.textBody !== undefined ? { textBody: step.request.textBody } : {}),
    })),
  }
}

function advisoryMarkdown(
  bundleId: string,
  finding: Finding,
  score: number,
  band: string,
  repo: string,
  gate6: Record<string, unknown>,
  dedupe: { status: AdvisoryDedupeStatus; matches: AdvisoryDuplicateMatch[] },
): string {
  const locations = (finding.codeLocations ?? []).map(
    l => `- \`${l.repo}/${l.file}:${l.startLine}-${l.endLine}\``,
  )
  const dupes = dedupe.matches.map(
    m => `- ${m.id} (${[...m.matchedPackages, ...m.matchedCweIds].join(', ')})`,
  )
  return [
    `# ${finding.title}`,
    '',
    `> **${ADVISORY_REVIEW_STATUS}** — generated locally by Kovo for human review. Nothing has been submitted upstream`,
    '> (`autoSubmitted: false`). A maintainer-facing report is filed only after a human signs off.',
    '',
    `- Bundle: \`${bundleId}\``,
    `- Repository: \`${repo}\``,
    `- CVSS v3.1: **${score.toFixed(1)} (${band})**${finding.cvssVector ? ` \`${finding.cvssVector}\`` : ''}`,
    ...[
      finding.cwe ? `- Weakness: ${finding.cwe}` : '',
      finding.category ? `- Category: ${finding.category}` : '',
    ].filter(Boolean),
    `- Gate-6 patch certification: ${gate6.certified ? 'certified (dynamic retest: fixed)' : 'not certified'}`,
    '',
    '## Description',
    '',
    finding.reason,
    ...(finding.impact ? ['', '## Impact', '', finding.impact] : []),
    ...(locations.length ? ['', '## Affected code', '', ...locations] : []),
    '',
    '## Reproduction',
    '',
    'See `reproducer.mjs` (dry run by default; persona credentials are never embedded).',
    ...(finding.recheck ? ['', finding.recheck] : []),
    '',
    '## Remediation',
    '',
    finding.remediation,
    '',
    'Proposed patch: `remediation.patch`.',
    '',
    '## Duplicate check (offline OSV/GHSA)',
    '',
    dedupe.status === 'not_checked'
      ? 'Not checked (no known-advisory records supplied).'
      : dedupe.status,
    ...dupes,
    '',
    '## Reviewer sign-off checklist',
    '',
    '- [ ] Reproduced against an environment you are authorized to test',
    '- [ ] Severity / CVSS vector reviewed',
    '- [ ] Bundle re-checked for secrets and customer data',
    '- [ ] Duplicate check reviewed against the upstream advisory database',
    "- [ ] Reported manually through the repository's private vulnerability reporting form",
    '',
  ].join('\n')
}

/** Build + write one advisory bundle. Below-band, unconfirmed, or superseded findings are skipped (never written). */
export function exportAdvisoryBundle(input: ExportAdvisoryBundleInput): AdvisoryExportResult {
  const { storage, runId, findingId, patch } = input
  const finding = storage.runDetail(runId).findings.find(f => f.id === findingId)
  if (!finding) return { status: 'skipped', reason: 'finding_not_found' }
  // BH24-01: the triage-aware band — `false_positive` / `accepted_risk` / `severityOverride` below High never export.
  const band = gate6AdvisoryBand(finding as TriagedFinding)
  if (!band || typeof finding.cvssScore !== 'number') {
    return { status: 'skipped', reason: 'below_cvss_high_band_or_unconfirmed' }
  }
  const score = finding.cvssScore
  // An operator override that re-bands the finding wins over the raw vector so GHSA never contradicts SARIF.
  const vectorMatchesBand = cvssV31Severity(score) === band
  const run = storage.run(runId)
  const secrets: NamedSecret[] = personaSecrets(
    resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds),
  )
  const repo = patch?.repo || finding.codeLocations?.[0]?.repo || 'unknown'
  const cweIds = uniq([normalizeCwe(finding.cwe)])
  const dedupeMatches = input.knownAdvisories
    ? findDuplicateAdvisories({ packages: [repo], cweIds }, input.knownAdvisories)
    : []
  const dedupe = {
    status: (!input.knownAdvisories
      ? 'not_checked'
      : dedupeMatches.length
        ? 'possible_duplicate'
        : 'no_known_duplicate') as AdvisoryDedupeStatus,
    matches: dedupeMatches,
  }
  const gate6Certified = isGate6CertifiedPatch(patch)
  const gate6 = {
    certified: gate6Certified,
    patchId: patch?.id ?? null,
    patchStatus: patch?.status ?? null,
    dynamicRetestVerdict: patch?.dynamicRetestVerdict ?? null,
    callerCompatibility: patch?.callerCompatibility ?? null,
  }
  const bundleId = bundleIdFor(runId, finding)
  const bundleDir = join(resolve(input.outDir), bundleId)
  const ghsa = {
    summary: finding.title,
    description: advisoryMarkdown(bundleId, finding, score, band, repo, gate6, dedupe),
    ...(finding.cvssVector && vectorMatchesBand
      ? { cvss_vector_string: finding.cvssVector }
      : { severity: band }),
    cwe_ids: cweIds,
    vulnerabilities: [
      {
        package: { ecosystem: 'other', name: repo },
        vulnerable_version_range: null,
        patched_versions: null,
      },
    ],
  }
  const disclosure = {
    schema: 'kovo.advisory.disclosure-target/v1',
    bundleId,
    channel: 'github-private-vulnerability-reporting',
    repository: repo,
    autoSubmitted: false,
    reviewStatus: ADVISORY_REVIEW_STATUS,
    finding: {
      runId,
      findingId: finding.id,
      fingerprint: finding.fingerprintHash ?? null,
      cvssScore: score,
      severity: band,
    },
    gate6,
    dedupe,
    files: [...ADVISORY_BUNDLE_FILES],
    generatedAt: new Date((input.now ?? Date.now)()).toISOString(),
  }
  const contents: Record<(typeof ADVISORY_BUNDLE_FILES)[number], string> = {
    'ghsa-advisory.json': JSON.stringify(ghsa, null, 2) + '\n',
    'advisory.md': ghsa.description,
    'remediation.patch': patch?.diff ?? '',
    'reproducer.mjs': buildReproducerScript(
      bundleId,
      reproducerPlan(storage, runId, finding.replaySpecId),
    ),
    'disclosure-target.json': JSON.stringify(disclosure, null, 2) + '\n',
  }
  mkdirSync(bundleDir, { recursive: true, mode: 0o700 })
  for (const name of ADVISORY_BUNDLE_FILES) {
    writeFileSync(join(bundleDir, name), redactForExport(contents[name], secrets), {
      mode: name === 'reproducer.mjs' ? 0o700 : 0o600,
    })
  }
  const summary: AdvisoryBundleSummary = {
    bundleId,
    runId,
    findingId: finding.id,
    cvssScore: score,
    severity: band,
    bundleDir,
    files: [...ADVISORY_BUNDLE_FILES],
    gate6Certified,
    dynamicRetestVerdict: gate6.dynamicRetestVerdict,
    patchStatus: gate6.patchStatus,
    dedupeStatus: dedupe.status,
    duplicateIds: dedupe.matches.map(m => m.id),
    autoSubmitted: false,
    reviewStatus: ADVISORY_REVIEW_STATUS,
  }
  storage.event(
    runId,
    ADVISORY_BUNDLE_EXPORTED_EVENT,
    `Advisory bundle ${bundleId} exported locally for human review (not submitted).`,
    {
      ...summary,
    },
  )
  return { status: 'exported', bundleId, bundleDir, summary }
}

/** Project every `advisory.bundle.exported` event of a run (latest export per bundle wins), paging the event log. */
export function listExportedAdvisoryBundles(
  storage: Store,
  runId: string,
): AdvisoryBundleSummary[] {
  const byId = new Map<string, AdvisoryBundleSummary>()
  let after = 0
  for (;;) {
    const page = storage.eventsAfter(runId, after)
    if (!page.length) break
    for (const ev of page) {
      if (ev.kind !== ADVISORY_BUNDLE_EXPORTED_EVENT) continue
      const d = record(ev.detail)
      if (
        typeof d.bundleId !== 'string' ||
        typeof d.findingId !== 'string' ||
        typeof d.cvssScore !== 'number'
      )
        continue
      byId.set(d.bundleId, d as unknown as AdvisoryBundleSummary)
    }
    after = page[page.length - 1]!.id
  }
  return [...byId.values()]
}
