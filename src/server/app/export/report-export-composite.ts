import type {
  PortableCompositeEdgeBinding,
  PortableCompositeReceiptRecord,
} from '../../receipt-export.ts'
import { redact, redactZdr } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { codeSpan, inline, scrubMarkdownText } from './report-export-markdown.ts'

function formatEdgeBindingDetail(
  edge: PortableCompositeEdgeBinding,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): string {
  const d = edge.bindingDetail
  if (edge.kind === 'value_binding') {
    const parts: string[] = []
    if (d.capabilityHandle) parts.push(`capability ${codeSpan(d.capabilityHandle, secrets, zdr)}`)
    if (d.valueDigest) {
      // kovo-cap: render:digest-preview-in-markdown-badge
      parts.push(`digest ${codeSpan(d.valueDigest.slice(0, 16) + '...', secrets, zdr)}`)
    }
    return parts.join(', ') || 'host-signed value handoff'
  }
  if (edge.kind === 'derived_crypto_binding') {
    const parts: string[] = []
    if (d.sourceCapabilityId) parts.push(`source ${codeSpan(d.sourceCapabilityId, secrets, zdr)}`)
    if (d.derivedCapabilityId)
      parts.push(`derived ${codeSpan(d.derivedCapabilityId, secrets, zdr)}`)
    if (d.alg) parts.push(`alg ${codeSpan(d.alg, secrets, zdr)}`)
    return parts.join(', ') || 'host-attested crypto derivation'
  }
  if (edge.kind === 'state_transition_binding') {
    const parts: string[] = []
    if (d.entityId) parts.push(`entity ${codeSpan(d.entityId, secrets, zdr)}`)
    if (d.mutationKind) parts.push(`mutation ${codeSpan(d.mutationKind, secrets, zdr)}`)
    if (d.ablationExchangeIds?.length)
      parts.push(`${d.ablationExchangeIds.length} ablation control(s)`)
    return parts.join(', ') || 'clean-session ablation state transition'
  }
  const parts: string[] = []
  if (d.channel) parts.push(`channel ${codeSpan(d.channel, secrets, zdr)}`)
  if (d.correlationId) parts.push(`correlation ${codeSpan(d.correlationId, secrets, zdr)}`)
  return parts.join(', ') || 'async pivot correlation'
}

/**
 * Render already-normalized multi-hop composite chains (`Hop 1 -> ... -> Terminal Impact`) as Markdown.
 * The facade normalizes every input into a `PortableCompositeReceiptRecord` first.
 */
export function renderCompositeChainMarkdown(
  records: readonly PortableCompositeReceiptRecord[],
  secrets: readonly NamedSecret[],
  zdr: boolean,
): string {
  const lines: string[] = ['## Multi-Hop Causal Chains', '']
  for (const record of records) {
    const heading = record.title
      ? `${inline(scrubMarkdownText(record.title, secrets, zdr), secrets)} (${codeSpan(record.chainId, secrets, zdr)})`
      : `Chain ${codeSpan(record.chainId, secrets, zdr)} — ${codeSpan(record.terminalVulnClass, secrets, zdr)}`

    const modeBadge =
      record.replayMode === 'fresh_clean_replay'
        ? record.confirmed
          ? '`[Mode-A Verified]` (fresh_clean_replay)'
          : '`[Mode-A Unverified]` (fresh_clean_replay)'
        : record.confirmed
          ? '`[Mode-B Verified]` (one_shot_transcript)'
          : '`[Mode-B Unverified]` (one_shot_transcript)'

    const hopSequence = record.hops
      .map(hop => `Hop ${hop.order} (${codeSpan(hop.hopId, secrets, zdr)})`)
      .join(' -> ')

    lines.push(
      `### ${heading}`,
      '',
      `- **Terminal class** ${codeSpan(record.terminalVulnClass, secrets, zdr)}${record.severity ? ` · **Severity** ${inline(record.severity, secrets)}` : ''}${record.cwe ? ` · **CWE** ${codeSpan(record.cwe, secrets, zdr)}` : ''} · **Hops** ${record.hopCount}`,
      `- **Verification** ${modeBadge}${record.verificationReason ? ` — ${inline(scrubMarkdownText(record.verificationReason, secrets, zdr), secrets)}` : ''}`,
    )
    if (record.patchBrokeHopId) {
      const verdictText = record.patchRetestVerdict ? ` (${record.patchRetestVerdict})` : ''
      lines.push(
        `- **Patch retest** Chain broken at ${codeSpan(record.patchBrokeHopId, secrets, zdr)} (\`patchBrokeHopId\`: ${codeSpan(record.patchBrokeHopId, secrets, zdr)})${verdictText}`,
      )
    } else if (record.patchRetestVerdict) {
      const compText = record.compositeVerdict
        ? ` (${codeSpan(record.compositeVerdict, secrets, zdr)})`
        : ''
      lines.push(`- **Patch retest** ${inline(record.patchRetestVerdict, secrets)}${compText}`)
    }
    lines.push(
      `- **DAG path** ${hopSequence} -> **Terminal Impact** (${codeSpan(record.terminalImpact.terminalHopId, secrets, zdr)})`,
      '',
      '| Hop | Hop ID | Surface | Actor | Target | Causal Binding | Delta |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
    )

    const incomingByHop = new Map<string, PortableCompositeEdgeBinding[]>()
    for (const edge of record.causalEdges) {
      const arr = incomingByHop.get(edge.toHopId) ?? []
      arr.push(edge)
      incomingByHop.set(edge.toHopId, arr)
    }

    for (const hop of record.hops) {
      const incoming = incomingByHop.get(hop.hopId) ?? []
      const bindingCell =
        incoming.length > 0
          ? incoming
              .map(
                e =>
                  `${codeSpan(e.fromHopId, secrets, zdr)} --[${codeSpan(e.kind, secrets, zdr)}]-->`,
              )
              .join('; ')
          : 'Root'
      const targetStr = `${hop.method ? `${hop.method} ` : ''}${hop.origin}${hop.pathAndQuery ?? ''}`
      const actorCell = hop.actor ? codeSpan(hop.actor, secrets, zdr) : '_derived-capability_'
      const hopTag = [
        `Hop ${hop.order}`,
        ...(hop.hopId === record.terminalImpact.terminalHopId ? ['**(Terminal)**'] : []),
        ...(record.patchBrokeHopId === hop.hopId ? ['**(Patch broke here)**'] : []),
      ].join(' ')
      lines.push(
        `| ${hopTag} | ${codeSpan(hop.hopId, secrets, zdr)} | ${codeSpan(hop.surface, secrets, zdr)} | ${actorCell} | ${codeSpan(targetStr, secrets, zdr)} | ${bindingCell} | ${inline(scrubMarkdownText(hop.claimedDelta, secrets, zdr), secrets)} |`,
      )
    }

    lines.push(
      '',
      `- **Terminal Impact** (${codeSpan(record.terminalImpact.terminalHopId, secrets, zdr)}): ${inline(scrubMarkdownText(record.terminalImpact.claimedImpact, secrets, zdr), secrets)}`,
    )
    if (record.causalEdges.length > 0) {
      lines.push('', '#### Causal Edge Bindings', '')
      for (const edge of record.causalEdges) {
        const verifiedTag =
          edge.verified === true ? ' · verified' : edge.verified === false ? ' · unverified' : ''
        lines.push(
          `- ${codeSpan(edge.fromHopId, secrets, zdr)} -> ${codeSpan(edge.toHopId, secrets, zdr)} (${codeSpan(edge.kind, secrets, zdr)}${verifiedTag}) — ${formatEdgeBindingDetail(edge, secrets, zdr)}`,
        )
      }
    }
    lines.push('')
  }

  const raw = lines.join('\n')
  return zdr ? redactZdr(raw, secrets) : redact(raw, secrets)
}
