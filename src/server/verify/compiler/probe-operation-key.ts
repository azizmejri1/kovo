/**
 * Canonical operation key of a witness-replayed attacker probe, decoded from the exact wire request the confirmation
 * kernel judges (`decodeProtocolRequest` over the recorded probe fact), never from the investigator's template alone.
 *
 * A multiplexed GraphQL probe therefore carries its `#gql:<kind>:<field>` operation id on EVERY mount path
 * (`/graphql`, `/api/graphql`, `/metadata`, `/v1/gql`, ...): the role-premise lookup and the kernel's probe binding
 * share one key derivation, so a premise re-keyed onto that key binds the probe the kernel evaluates. Fail-closed: a
 * round without a recorded probe, or rounds whose probes decode to different operations, keep the template key.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { decodeFact } from '../inline/choreograph-primitives.ts'
import type { WitnessReplayRound, WitnessReplaySuccess } from './trace-witness-plan.ts'

/** The round's recorded attacker probe fact, if the replayer recorded one. */
export function attackerProbeOf(round: WitnessReplayRound): Readonly<HostExchangeFact> | undefined {
  const id = round.arms.attacker_probe
  return id ? round.factLog.getExchange(id) : undefined
}

/** Operation key every replayed attacker probe decodes to (one distinct key), else the replay's template key. */
export function replayedProbeOperationKey(
  replay: Pick<WitnessReplaySuccess, 'operationKey' | 'rounds'>,
): string {
  const keys = new Set<string>()
  for (const round of replay.rounds) {
    const probe = attackerProbeOf(round)
    if (probe) keys.add(decodeFact(probe).operationKey)
  }
  return keys.size === 1 ? [...keys][0]! : replay.operationKey
}
