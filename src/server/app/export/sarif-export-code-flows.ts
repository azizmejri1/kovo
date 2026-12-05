/**
 * Composite receipt DAG -> OASIS SARIF 2.1.0 `codeFlows` / `threadFlows`. Receipt normalization is
 * injected by the facade so each item is normalized in the original order.
 */
import type { PortableCompositeReceiptRecord } from '../../receipt-export.ts'
import type { NamedSecret } from '../../redact.ts'
import { redactDeep } from './sarif-export-redact.ts'
import type {
  SarifCodeFlow,
  SarifCompositeReceiptInput,
  SarifThreadFlowLocation,
} from './sarif-export-types.ts'

export function buildCompositeCodeFlows(
  items: readonly SarifCompositeReceiptInput[],
  normalize: (item: SarifCompositeReceiptInput) => PortableCompositeReceiptRecord,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): SarifCodeFlow[] {
  const codeFlows: SarifCodeFlow[] = []

  for (const raw of items) {
    const record = normalize(raw)
    const incomingByHop = new Map<string, Array<{ fromHopId: string; kind: string }>>()
    const outgoingByHop = new Map<string, Array<{ toHopId: string; kind: string }>>()
    for (const edge of record.causalEdges) {
      const inc = incomingByHop.get(edge.toHopId) ?? []
      inc.push({ fromHopId: edge.fromHopId, kind: edge.kind })
      incomingByHop.set(edge.toHopId, inc)
      const out = outgoingByHop.get(edge.fromHopId) ?? []
      out.push({ toHopId: edge.toHopId, kind: edge.kind })
      outgoingByHop.set(edge.fromHopId, out)
    }

    const threadFlowLocations: SarifThreadFlowLocation[] = record.hops.map(hop => {
      const incoming = incomingByHop.get(hop.hopId) ?? []
      const outgoing = outgoingByHop.get(hop.hopId) ?? []
      const incomingBindingKinds = incoming.map(e => e.kind)
      const outgoingBindingKinds = outgoing.map(e => e.kind)
      const route = hop.pathAndQuery || '/'
      const methodPrefix = hop.method ? `${hop.method} ` : ''
      const isTerminal = hop.hopId === record.terminalImpact.terminalHopId
      const patchBrokeHere = record.patchBrokeHopId === hop.hopId

      const bindingClause =
        incoming.length > 0
          ? ` via ${incoming.map(e => `${e.kind} from ${e.fromHopId}`).join(', ')}`
          : ' (root hop)'
      const actorClause = hop.actor ? ` [actor: ${hop.actor}]` : ''
      const suffixFlags = [
        ...(isTerminal ? ['[Terminal Impact]'] : []),
        ...(patchBrokeHere ? [`[Patch broke chain at ${hop.hopId}]`] : []),
      ].join(' ')

      const locationText = [
        `Hop ${hop.order}/${record.hops.length} (${hop.hopId}) [${hop.surface}] ${methodPrefix}${hop.origin}${route}${bindingClause}${actorClause}: ${hop.claimedDelta}`,
        ...(suffixFlags ? [suffixFlags] : []),
      ].join(' ')

      const kinds = [
        hop.surface,
        ...(incomingBindingKinds.length > 0 ? incomingBindingKinds : ['entry']),
        ...(isTerminal ? ['terminal_impact'] : []),
      ]

      return {
        executionOrder: hop.order,
        location: {
          logicalLocations: [
            {
              name: `${hop.surface}:${methodPrefix}${route}`,
              fullyQualifiedName: `${hop.origin}::${hop.surface}::${route}::${hop.hopId}`,
              kind: hop.surface,
            },
          ],
          message: { text: locationText },
        },
        kinds,
        importance: hop.order === 1 || isTerminal ? 'essential' : 'important',
        properties: {
          kovo: {
            chainId: record.chainId,
            hopId: hop.hopId,
            hopIndex: hop.order,
            surface: hop.surface,
            origin: hop.origin,
            method: hop.method,
            route,
            actor: hop.actor,
            incomingBindingKinds,
            outgoingBindingKinds,
            isTerminal,
            ...(patchBrokeHere ? { patchBrokeHopId: hop.hopId } : {}),
          },
        },
      }
    })

    const modeLabel =
      record.replayMode === 'fresh_clean_replay'
        ? 'Mode-A fresh_clean_replay'
        : 'Mode-B one_shot_transcript'
    const patchClause = record.patchBrokeHopId ? `; patchBrokeHopId=${record.patchBrokeHopId}` : ''
    const flowMsg = `Multi-hop causal chain ${record.chainId} (${record.hops.length} hops, ${record.terminalVulnClass}, ${modeLabel}${patchClause}): ${record.terminalImpact.claimedImpact}`

    codeFlows.push({
      message: { text: flowMsg },
      threadFlows: [
        {
          id: record.chainId,
          message: {
            text: `${record.hops.map(h => `${h.hopId}[${h.surface}]`).join(' -> ')} -> Terminal Impact`,
          },
          locations: threadFlowLocations,
        },
      ],
    })
  }

  return redactDeep(codeFlows, secrets, zdr)
}
