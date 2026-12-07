/**
 * Cited 5-arm `mass_assignment` authority-twin projection (before / benign / clean twin / restricted / after), moved
 * from `non-authz-trace-verify.ts`. The restricted leaf is a probe leaf the benign twin never writes, premise-backed
 * leaves first; the host attaches `writerAuthority` + `restrictedFieldPremise` (never worker arguments). No diff leaf
 * yields an empty (malformed) path so the kernel rejects fail-closed instead of guessing a positional leaf.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { NonAuthzCustodyRequest } from '../inline/non-authz-dispatch.ts'
import {
  isProtoSeg,
  readJsonPath,
  samePath,
  scalarLeaves,
  type ScalarLeaf,
} from './non-authz-choreo-primitives.ts'
import { bindRestrictedPremise, type MassPremiseSources } from './non-authz-mass-assign-premise.ts'
import {
  decodeResponseJson,
  extractProtocolInputScope,
  protocolArmOf,
} from './protocol-input-scope.ts'

export function buildMassAssignTraceCustody(
  facts: readonly Readonly<HostExchangeFact>[],
  sources: MassPremiseSources,
): NonAuthzCustodyRequest {
  const [before, benign, clean, restricted, after] = facts
  // DTO-relative leaves of any envelope (object, GraphQL, tRPC `{ json }`, root JSON array frames).
  const probeInput = extractProtocolInputScope(restricted?.rawRequestBody)
  const rpc = probeInput?.kind === 'trpc'
  const arm = (f?: Readonly<HostExchangeFact>) =>
    f ? protocolArmOf(f, rpc) : ({} as ReturnType<typeof protocolArmOf>)
  const dtoLeaves = (f?: Readonly<HostExchangeFact>) => {
    const input = extractProtocolInputScope(f?.rawRequestBody)
    const framed = input && input.frame.length > 0
    return scalarLeaves(framed ? readJsonPath(input.root, input.frame).value : input?.root)
  }
  const benignLeaves = dtoLeaves(benign)
  const probeLeaves = dtoLeaves(restricted)
  const actor = restricted?.actor ?? ''
  const authority = actor ? (sources.writerAuthorityOf?.(actor) ?? null) : null
  const bind = ([p, v]: ScalarLeaf) =>
    restricted ? bindRestrictedPremise(restricted, p, v, sources, authority) : null
  // Restricted = a probe leaf the benign twin never writes (premised first); benign = a distinct control leaf.
  const diffLeaves = probeLeaves.filter(([p]) => !benignLeaves.some(([bp]) => samePath(bp, p)))
  const restrictedLeaf: ScalarLeaf | undefined =
    diffLeaves.find(l => bind(l) !== null) ?? diffLeaves[0]
  const [writePath, attackerValue]: ScalarLeaf = restrictedLeaf ?? [[], '']
  const premise = restrictedLeaf ? bind(restrictedLeaf) : null
  const [benignPath, benignValue] = benignLeaves.find(
    ([p, v]) => !samePath(p, writePath) && v !== attackerValue,
  ) ??
    benignLeaves[0] ?? [['benign'], '']
  // Restricted READ path: where the after-readback holds the attacker value under the written leaf key.
  const leafName = writePath.at(-1)
  const readPath =
    scalarLeaves(after ? decodeResponseJson(after, rpc) : undefined).find(
      ([p, v]) => v === attackerValue && p.at(-1) === leafName && !p.some(isProtoSeg),
    )?.[0] ?? writePath.filter(seg => !isProtoSeg(seg))
  return {
    family: 'protocol_state',
    input: {
      oracle: 'authority_twin_mass_assign',
      input: {
        vulnClass: 'mass_assignment' as const,
        ...(authority ? { writerAuthority: authority } : {}),
        ...(premise ? { restrictedFieldPremise: premise } : {}),
        restrictedWritePath: [...writePath],
        restrictedReadPath: [...readPath],
        attackerValue,
        benignFieldPath: [...benignPath],
        benignValue,
        beforeReadback: arm(before),
        benignControlWrite: arm(benign),
        cleanTwinReadback: arm(clean),
        probeWrite: arm(restricted),
        afterReadback: arm(after),
      },
    },
  }
}
