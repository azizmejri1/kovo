/**
 * Host-side operand minting for stored (2-step) compute-expression proofs.
 *
 * The stored kernel rejects any request that carries a challenge operand outside its expression
 * (`operand_outside_expr`). Persona credentials, cookies, paths, and other request material the host sends on every
 * arm are not under the minter's control, so a random hex bearer token can contain a digit-bounded run that equals a
 * freshly minted operand and spuriously reject a true positive. The minter therefore re-mints until no operand appears
 * digit-bounded in the request material already observed on the control exchanges.
 */
import { defaultHostMintedOracle, type HostMintedExpressionChallenge } from '../../proof-receipt.ts'
import type { injectionExpressionIntent } from '../inline/differential-arg-shaping.ts'

// kovo-cap: physical:STORED_EXPR_MINT_ATTEMPTS — re-mints until a challenge shares no operand with its sibling or the
// control requests' own material (credentials / path / body).
const MINT_ATTEMPTS = 16

/** Request material the host sends regardless of the challenge (control exchanges' path, body, and headers). */
export interface StoredMintRequestView {
  readonly pathAndQuery: string
  readonly requestBody?: string | null | undefined
  readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
}

const isDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9'

function carriesBounded(hay: string, n: string): boolean {
  for (let i = hay.indexOf(n); i >= 0; i = hay.indexOf(n, i + 1)) {
    if (!isDigit(hay[i - 1]) && !isDigit(hay[i + n.length])) return true
  }
  return false
}

const viewText = (v: StoredMintRequestView): string =>
  [v.pathAndQuery, v.requestBody ?? '', ...Object.values(v.requestHeaders ?? {})].join('\n')

/** Two independent host-minted challenges sharing no operand (the stored kernel requires 4 distinct factors), none
 *  of which already appears digit-bounded in the control requests. Throws (fail closed) when no clear pair mints. */
export function mintStoredChallengePair(
  family: ReturnType<typeof injectionExpressionIntent>['family'],
  runId: string,
  controls: readonly StoredMintRequestView[],
): readonly [HostMintedExpressionChallenge, HostMintedExpressionChallenge] {
  const material = controls.map(viewText)
  const taken = new Set<number>()
  const mintClear = (): HostMintedExpressionChallenge => {
    for (let i = 0; i < MINT_ATTEMPTS; i++) {
      const ch = defaultHostMintedOracle.mintExpressionChallenge(family, '*', { runId })
      const ops = [ch.operandA, ch.operandB]
      if (ops.some(o => taken.has(o))) continue
      if (ops.some(o => material.some(t => carriesBounded(t, String(o))))) continue
      for (const o of ops) taken.add(o)
      return ch
    }
    throw new Error(
      'Could not mint an expression challenge whose operands are absent from the control requests.',
    )
  }
  const a = mintClear()
  return [a, mintClear()]
}
