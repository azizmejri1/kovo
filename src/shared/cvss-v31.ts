/**
 * Pure FIRST.org CVSS v3.1 Base Score calculator (spec §7.1 formulas, Appendix A `Roundup`) and canonical vector
 * string. Isomorphic (no node built-ins): `Finding.cvssComponents` in `src/domain.ts` and the server-side
 * deterministic calibrator (`src/server/verify/cvss-v31.ts`) share these types.
 */

export type CvssV31AttackVector = 'N' | 'A' | 'L' | 'P'
export type CvssV31Level = 'L' | 'H'
export type CvssV31Privileges = 'N' | 'L' | 'H'
export type CvssV31UserInteraction = 'N' | 'R'
export type CvssV31Scope = 'U' | 'C'
export type CvssV31Impact = 'N' | 'L' | 'H'

/** The eight CVSS v3.1 base metrics. */
export interface CvssV31Components {
  readonly AV: CvssV31AttackVector
  readonly AC: CvssV31Level
  readonly PR: CvssV31Privileges
  readonly UI: CvssV31UserInteraction
  readonly S: CvssV31Scope
  readonly C: CvssV31Impact
  readonly I: CvssV31Impact
  readonly A: CvssV31Impact
}

export type CvssV31Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'

const AV_WEIGHT: Readonly<Record<CvssV31AttackVector, number>> = {
  N: 0.85,
  A: 0.62,
  L: 0.55,
  P: 0.2,
}
const AC_WEIGHT: Readonly<Record<CvssV31Level, number>> = { L: 0.77, H: 0.44 }
const UI_WEIGHT: Readonly<Record<CvssV31UserInteraction, number>> = { N: 0.85, R: 0.62 }
const CIA_WEIGHT: Readonly<Record<CvssV31Impact, number>> = { N: 0, L: 0.22, H: 0.56 }

function privilegesWeight(pr: CvssV31Privileges, scope: CvssV31Scope): number {
  if (pr === 'N') return 0.85
  if (pr === 'L') return scope === 'C' ? 0.68 : 0.62
  return scope === 'C' ? 0.5 : 0.27
}

/** CVSS v3.1 Appendix A `Roundup`: smallest 1-decimal number >= input, robust to floating-point noise. */
export function cvssRoundUp(value: number): number {
  const scaled = Math.round(value * 100000)
  return scaled % 10000 === 0 ? scaled / 100000 : (Math.floor(scaled / 10000) + 1) / 10
}

/** CVSS v3.1 Base Score (0.0–10.0, one decimal). */
export function cvssV31BaseScore(m: CvssV31Components): number {
  const iss = 1 - (1 - CIA_WEIGHT[m.C]) * (1 - CIA_WEIGHT[m.I]) * (1 - CIA_WEIGHT[m.A])
  const impact = m.S === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
  if (impact <= 0) return 0
  const exploitability =
    8.22 * AV_WEIGHT[m.AV] * AC_WEIGHT[m.AC] * privilegesWeight(m.PR, m.S) * UI_WEIGHT[m.UI]
  const raw = m.S === 'U' ? impact + exploitability : 1.08 * (impact + exploitability)
  return cvssRoundUp(Math.min(raw, 10))
}

/** Canonical `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_` vector (spec metric order). */
export function cvssV31Vector(m: CvssV31Components): string {
  return `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`
}

/** FIRST.org qualitative rating mapped onto the Kovo finding severity vocabulary (`None` -> `informational`). */
export function cvssV31Severity(score: number): CvssV31Severity {
  if (score >= 9) return 'critical'
  if (score >= 7) return 'high'
  if (score >= 4) return 'medium'
  if (score > 0) return 'low'
  return 'informational'
}
