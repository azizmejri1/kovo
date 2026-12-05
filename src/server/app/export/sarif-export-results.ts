/**
 * One failing SARIF `result` per reportable (or operator-suppressed) projected finding: rule
 * registration, physical/logical locations, approved patch fixes, composite code flows, operator
 * triage suppressions and the `properties.kovo` evidence envelope.
 */
import { createHash } from 'node:crypto'
import { normalizeFindingSeverity } from '../../../findings-view.ts'
import type { ProjectedFindingItem } from '../../../findings-view.ts'
import { computeFindingFingerprint } from '../../core/dedup/dedupe.ts'
import type { PortableCompositeReceiptRecord } from '../../receipt-export.ts'
import { redact, redactForExport } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { parseArtifactChangesFromPatch } from './sarif-export-redact.ts'
import { SEVERITY_TO_SCORE, canonicalRuleId, severityToSarifLevel } from './sarif-export-rules.ts'
import type {
  SarifCodeFlow,
  SarifCompositeReceiptInput,
  SarifFindingInput,
  SarifFix,
  SarifLocation,
  SarifPatchInput,
  SarifReportingDescriptor,
  SarifResult,
  SarifSuppression,
} from './sarif-export-types.ts'

/** Shared per-log state the facade's `buildSarifLog` threads through every result builder. */
export interface SarifResultContext {
  readonly secrets: readonly NamedSecret[]
  readonly approved: ReadonlySet<string>
  readonly rules: SarifReportingDescriptor[]
  readonly ensureRule: (id: string, factory: () => SarifReportingDescriptor) => number
  readonly patchesByFinding: ReadonlyMap<string, SarifPatchInput[]>
  readonly compositeByFinding: ReadonlyMap<string, PortableCompositeReceiptRecord[]>
  readonly normalize: (item: SarifCompositeReceiptInput) => PortableCompositeReceiptRecord
  /** The facade's public `compositeReceiptsToSarifCodeFlows`, bound to this log's secrets/ZDR. */
  readonly toCodeFlows: (records: readonly PortableCompositeReceiptRecord[]) => SarifCodeFlow[]
  readonly approvedExchangeIds?: ReadonlySet<string>
  readonly replaySpecShaById?: ReadonlyMap<string, string>
}

type SarifRuleMeta = ReturnType<typeof canonicalRuleId>

function ensureFindingRule(
  ctx: SarifResultContext,
  finding: SarifFindingInput,
  ruleMeta: SarifRuleMeta,
  level: SarifReportingDescriptor['defaultConfiguration']['level'],
  secScore: string,
  isStaticVerified: boolean,
): number {
  const { secrets, rules, ensureRule } = ctx
  const ruleIndex = ensureRule(ruleMeta.id, () => ({
    id: ruleMeta.id,
    name: ruleMeta.name,
    shortDescription: { text: redactForExport(ruleMeta.name, secrets) },
    fullDescription: {
      text: redact(
        finding.impact ||
          finding.reason ||
          `Security vulnerability classified under ${ruleMeta.id}.`,
        secrets,
      ),
    },
    help: {
      text: redact(
        finding.remediation || 'Apply defense-in-depth remediation and re-verify.',
        secrets,
      ),
      markdown: redact(
        `**Remediation:** ${finding.remediation}\n\n${finding.recheck ? `**Recheck:** ${finding.recheck}` : ''}`.trim(),
        secrets,
      ),
    },
    defaultConfiguration: { level },
    properties: {
      'security-severity': secScore,
      tags: [
        'security',
        ...(ruleMeta.cweNumber ? [`external/cwe/cwe-${ruleMeta.cweNumber}`] : []),
        ...(finding.category ? [`kovo/category/${finding.category}`] : []),
      ],
      precision: isStaticVerified ? 'high' : 'very-high',
    },
  }))

  // Keep rule security-severity at the highest observed severity for this CWE.
  const ruleObj = rules[ruleIndex]
  if (
    ruleObj.properties['security-severity'] &&
    Number(secScore) > Number(ruleObj.properties['security-severity'])
  ) {
    ruleObj.properties['security-severity'] = secScore
  }
  return ruleIndex
}

function buildFindingLocations(
  finding: SarifFindingInput,
  ruleMeta: SarifRuleMeta,
  endpoint: string,
  secrets: readonly NamedSecret[],
): SarifLocation[] {
  const logicalName = `${finding.origin}${endpoint.startsWith('/') ? endpoint : '/' + endpoint}`
  const logicalLoc = {
    name: redact(logicalName, secrets),
    fullyQualifiedName: redact(
      `${finding.origin}::${finding.category ?? ruleMeta.id}::${endpoint}`,
      secrets,
    ),
    kind: 'endpoint',
  }

  const locations: SarifLocation[] = []
  const codeLocs = finding.codeLocations ?? []
  if (codeLocs.length > 0) {
    for (const loc of codeLocs) {
      const uri =
        loc.repo && !loc.file.startsWith(loc.repo + '/')
          ? `${loc.repo}/${loc.file}`.replace(/^\/+/, '')
          : loc.file.replace(/^\/+/, '')
      locations.push({
        physicalLocation: {
          artifactLocation: { uri: redact(uri, secrets) },
          region: {
            startLine: Math.max(1, loc.startLine),
            ...(loc.endLine && loc.endLine >= loc.startLine ? { endLine: loc.endLine } : {}),
            ...(loc.snippet ? { snippet: { text: redact(loc.snippet, secrets) } } : {}),
          },
        },
        logicalLocations: [logicalLoc],
      })
    }
  } else {
    locations.push({ logicalLocations: [logicalLoc] })
  }
  return locations
}

function buildFindingFixes(
  approvedPatches: readonly SarifPatchInput[],
  finding: SarifFindingInput,
  secrets: readonly NamedSecret[],
): SarifFix[] {
  const fixes: SarifFix[] = []
  for (const patch of approvedPatches) {
    const artifactChanges = parseArtifactChangesFromPatch(patch, secrets)
    if (!artifactChanges.length) continue
    fixes.push({
      description: {
        text: redact(
          `Kovo verified patch (${patch.id.slice(0, 8)})${patch.dynamicRetestVerdict === 'fixed' ? ' [dynamically retested: reproduced -> fixed]' : ''}: ${patch.reviewNotes?.split('\n')[0] || finding.remediation}`,
          secrets,
        ),
      },
      artifactChanges,
    })
  }
  return fixes
}

function collectMatchedComposites(
  ctx: SarifResultContext,
  finding: SarifFindingInput,
): PortableCompositeReceiptRecord[] {
  const { approved, compositeByFinding, normalize } = ctx
  const matchedComposites: PortableCompositeReceiptRecord[] = []
  const seenChainIds = new Set<string>()
  for (const comp of compositeByFinding.get(finding.id) ?? []) {
    if (!seenChainIds.has(comp.chainId)) {
      seenChainIds.add(comp.chainId)
      matchedComposites.push(comp)
    }
  }
  if (finding.compositeReceipt) {
    const normalized = normalize(finding.compositeReceipt)
    if (
      !normalized.hops.some(h => !approved.has(h.origin)) &&
      !seenChainIds.has(normalized.chainId)
    ) {
      seenChainIds.add(normalized.chainId)
      matchedComposites.push(normalized)
    }
  }
  return matchedComposites
}

function buildFindingSuppressions(
  projected: ProjectedFindingItem<SarifFindingInput>,
  suppressed: boolean,
  secrets: readonly NamedSecret[],
): {
  suppressedBy: ProjectedFindingItem<SarifFindingInput>['suppressedBy']
  suppressions: SarifSuppression[] | undefined
} {
  const finding = projected.finding
  const triage = finding.operatorTriage
  const suppressedBy =
    projected?.suppressedBy ??
    (triage?.status === 'false_positive' || triage?.status === 'accepted_risk'
      ? triage.status
      : undefined)
  const suppressions: SarifSuppression[] | undefined =
    suppressed && suppressedBy
      ? [
          {
            kind: 'external',
            status: 'accepted',
            justification: redact(
              triage?.notes?.trim()
                ? `[${suppressedBy}] ${triage.notes.trim()}`
                : suppressedBy === 'false_positive'
                  ? 'Marked false positive via operator triage.'
                  : 'Marked accepted risk via operator triage.',
              secrets,
            ),
            properties: {
              triageStatus: suppressedBy,
              ...(triage?.updatedAt ? { updatedAt: new Date(triage.updatedAt).toISOString() } : {}),
            },
          },
        ]
      : undefined
  return { suppressedBy, suppressions }
}

export function buildFindingSarifResult(
  ctx: SarifResultContext,
  projected: ProjectedFindingItem<SarifFindingInput>,
  suppressed: boolean,
  isStaticVerified: boolean,
): SarifResult {
  const { secrets } = ctx
  const finding = projected.finding
  const effectiveSeverity = projected.effectiveSeverity
  const machineSeverity = normalizeFindingSeverity(finding.severity)
  const backingKind = projected.backingKind
  const disposition = projected.disposition
  const ruleMeta = canonicalRuleId(finding)
  const level = severityToSarifLevel(effectiveSeverity)
  const secScore = SEVERITY_TO_SCORE[effectiveSeverity] ?? '5.5'

  const ruleIndex = ensureFindingRule(ctx, finding, ruleMeta, level, secScore, isStaticVerified)

  const endpoint = finding.endpoint || '/'
  const locations = buildFindingLocations(finding, ruleMeta, endpoint, secrets)

  const fp =
    finding.fingerprintHash ||
    computeFindingFingerprint({
      origin: finding.origin,
      cwe: ruleMeta.id,
      category: finding.category,
      endpoint,
    }).hash

  const approvedExchanges = (finding.exchangeIds ?? []).filter(
    id => !ctx.approvedExchangeIds || ctx.approvedExchangeIds.has(id),
  )
  const replaySpecSha256 = finding.replaySpecId
    ? ctx.replaySpecShaById?.get(finding.replaySpecId)
    : undefined

  const verificationTier = isStaticVerified
    ? 'static_verified'
    : finding.verificationTier === 'baseline_confirmed' || finding.findingKind === 'baseline_check'
      ? 'baseline_confirmed'
      : 'runtime_confirmed'
  const runtimeProofGap = isStaticVerified
    ? finding.runtimeProofGap ||
      'Verified deterministically via air-gapped static AST/SAST re-execution; runtime exploitation was not executed.'
    : undefined

  const approvedPatches = ctx.patchesByFinding.get(finding.id) ?? []
  const fixes = buildFindingFixes(approvedPatches, finding, secrets)

  const messageText = redact(
    `[${verificationTier === 'static_verified' ? 'Static Advisory' : verificationTier === 'baseline_confirmed' ? 'Baseline Confirmed' : 'Runtime Confirmed'}] ${finding.title} (${finding.origin}): ${finding.reason}`,
    secrets,
  )

  const matchedComposites = collectMatchedComposites(ctx, finding)
  const codeFlows = matchedComposites.length > 0 ? ctx.toCodeFlows(matchedComposites) : []

  const { suppressedBy, suppressions } = buildFindingSuppressions(projected, suppressed, secrets)

  return {
    ruleId: ruleMeta.id,
    ruleIndex,
    kind: 'fail',
    level,
    message: { text: messageText },
    locations,
    ...(codeFlows.length > 0 ? { codeFlows } : {}),
    partialFingerprints: {
      'kovo/v3/fingerprint': fp,
      primaryLocationLineHash: createHash('sha256')
        .update(`${finding.id}:${fp}`)
        .digest('hex')
        .slice(0, 32),
    },
    ...(fixes.length > 0 ? { fixes } : {}),
    ...(suppressions ? { suppressions } : {}),
    properties: {
      kovo: {
        findingId: finding.id,
        origin: finding.origin,
        severity: effectiveSeverity,
        effectiveSeverity,
        machineSeverity,
        status: finding.status,
        disposition,
        backingKind,
        ...(suppressedBy ? { triageStatus: suppressedBy } : {}),
        category: finding.category ?? null,
        cwe: ruleMeta.id,
        verificationTier,
        runtimeConfirmed: !isStaticVerified,
        tierSection: suppressed ? 'suppressed' : isStaticVerified ? 'static_advisory' : 'confirmed',
        ...(runtimeProofGap ? { runtimeProofGap } : {}),
        exchangeIds: approvedExchanges,
        ...(replaySpecSha256 ? { replaySpecSha256 } : {}),
        ...(matchedComposites.length > 0
          ? {
              compositeChains: matchedComposites.map(c => ({
                chainId: c.chainId,
                hopCount: c.hopCount,
                replayMode: c.replayMode,
                ...(c.patchBrokeHopId ? { patchBrokeHopId: c.patchBrokeHopId } : {}),
              })),
            }
          : {}),
        ...(finding.counterevidence ? { counterevidence: finding.counterevidence } : {}),
        ...(finding.confidenceRationale
          ? { confidenceRationale: finding.confidenceRationale }
          : {}),
        ...(finding.severityChangeConditions
          ? { severityChangeConditions: finding.severityChangeConditions }
          : {}),
        remediation: finding.remediation,
      },
    },
  }
}
