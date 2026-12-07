/**
 * Host-vs-kernel privileged-control parity for the live intra-tenant RBAC verifier (layer `verify`).
 *
 * The host selects a privileged control with the kernel's OWN target identity (`sameConcreteTarget` over
 * `buildOracleFactGraph([control, probe])`, read-only import): same operation, base path and query, and for a non-REST
 * transport a byte-identical request body, OR the kernel's `markerSwapControl`: a same-tenant non-REST mutation
 * whose body equals the probe's except the probe's host-marker leaves, swapped for a benign marker-free scalar. When the only
 * same-target candidates differ in marker-bearing leaves but fail that strict swap (e.g. a non-benign replacement), the
 * kernel's resulting `missing_privileged_control` is named `priv_control_marker_conflict` (actionable hint).
 * C26-W2 / R3-05 F6: for a REST DELETE or multiplexed RPC mutation probe, a distinct-entity control is admitted only through
 * the kernel's own `disposableTwinProbe` + `evaluateDisposableTwin` over the host-complete transcript (same template /
 * one entity-id body leaf, transcript-attested twin mints).
 */
import {
  disposableTwinProbe,
  evaluateDisposableTwin,
} from '../../kernel/oracles/intra-tenant-rbac-twin.ts'
import {
  buildOracleFactGraph,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  sameConcreteTarget,
  type OracleExchangeLike,
} from '../../kernel/oracles/tenancy-visibility.ts'
import { markerSwapControl } from '../../kernel/oracles/intra-tenant-rbac.ts'

export const PRIV_CONTROL_MARKER_CONFLICT = 'priv_control_marker_conflict'
export type PrivControlParity = 'parity' | 'marker_conflict' | 'mismatch'

/** Kernel parity of one privileged-control candidate against the probe (`readbackMarker`: host marker the probe submitted). */
export function privControlParity(
  control: OracleExchangeLike,
  probe: OracleExchangeLike,
  readbackMarker?: string,
): PrivControlParity {
  const facts = buildOracleFactGraph([control, probe]).exchangesById
  const cF = facts.get(oracleFactId(control)),
    pF = facts.get(oracleFactId(probe))
  if (!cF || !pF) return 'mismatch'
  // Kernel's own marker-swap predicate (no drift): same-tenant non-REST mutation control modulo host-marker leaves.
  if (sameConcreteTarget(cF, pF) || markerSwapControl(cF, pF, readbackMarker)) return 'parity'
  if (
    pF.transport === 'rest' ||
    !readbackMarker ||
    !requestContainsLiteral(pF, readbackMarker) ||
    requestContainsLiteral(cF, readbackMarker)
  ) {
    return 'mismatch'
  }
  // Same target modulo the request body (re-judged with the probe's body), and the bodies differ ONLY in marker-bearing leaves.
  const bodyTwin = { ...control, requestBody: probe.requestBody }
  const tF = buildOracleFactGraph([bodyTwin, probe]).exchangesById.get(oracleFactId(bodyTwin))
  const sameModuloMarker = sameJsonModuloMarker(
    jsonOf(pF.requestJson, pF.requestBody),
    jsonOf(cF.requestJson, cF.requestBody),
    readbackMarker,
  )
  return tF && sameConcreteTarget(tF, pF) && sameModuloMarker ? 'marker_conflict' : 'mismatch'
}

const jsonOf = (json: unknown, raw: string | null): unknown => {
  if (json !== undefined) return json
  try {
    return raw === null ? null : (JSON.parse(raw) as unknown)
  } catch {
    return raw
  }
}
/** Structural equality where only probe string leaves carrying `marker` may differ (the control leaf must be a marker-free string). */
function sameJsonModuloMarker(probeV: unknown, ctrlV: unknown, marker: string): boolean {
  if (typeof probeV === 'string' && probeV.includes(marker))
    return typeof ctrlV === 'string' && !ctrlV.includes(marker)
  if (Array.isArray(probeV)) {
    return (
      Array.isArray(ctrlV) &&
      probeV.length === ctrlV.length &&
      probeV.every((v, i) => sameJsonModuloMarker(v, ctrlV[i], marker))
    )
  }
  if (!probeV || typeof probeV !== 'object') return probeV === ctrlV
  if (!ctrlV || typeof ctrlV !== 'object' || Array.isArray(ctrlV)) return false
  const p = probeV as Record<string, unknown>,
    c = ctrlV as Record<string, unknown>,
    pk = Object.keys(p).sort(),
    ck = Object.keys(c).sort()
  return (
    pk.length === ck.length &&
    pk.every((k, i) => k === ck[i] && sameJsonModuloMarker(p[k], c[k], marker))
  )
}

/**
 * Kernel-parity privileged controls among `eligible` (role / tenant / status already host-checked), plus the marker conflict:
 * no candidate has parity and at least one is a marker-differing non-REST same-target control.
 */
export function selectParityPrivilegedControls<T extends OracleExchangeLike>(
  eligible: readonly T[],
  probe: T,
  readbackMarker?: string,
  transcript?: readonly T[],
): { readonly controls: T[]; readonly markerConflict: boolean } {
  const twin = disposableTwinParity(probe, transcript)
  const judged = eligible.map(ex => [ex, privControlParity(ex, probe, readbackMarker)] as const)
  const controls = judged.flatMap(([ex, p]) =>
    p === 'parity' || (p === 'mismatch' && twin(ex)) ? [ex] : [],
  )
  return {
    controls,
    markerConflict: controls.length === 0 && judged.some(([, p]) => p === 'marker_conflict'),
  }
}

/** Structured pre-reject reason (code-prefixed, secret-free). */
export const privControlMarkerConflictReason = (): string =>
  `${PRIV_CONTROL_MARKER_CONFLICT}: every same-operation privileged control differs from the non-REST probe in its host ` +
  'readback-marker body beyond a benign marker-leaf swap; the kernel requires an otherwise identical body and a probe-only marker'

/** Kernel's own disposable-twin predicate (REST DELETE / RPC mutation probe), judged over the host-complete transcript. */
function disposableTwinParity<T extends OracleExchangeLike>(
  probe: T,
  transcript: readonly T[] | undefined,
): (control: T) => boolean {
  if (!transcript) return () => false
  const all = transcript.some(ex => oracleFactId(ex) === oracleFactId(probe))
    ? transcript
    : [...transcript, probe]
  const graph = buildOracleFactGraph(all)
  const pF = graph.exchangesById.get(oracleFactId(probe))
  if (!graph.integrity.ok || !pF || !disposableTwinProbe(pF)) return () => false
  const tenant = normStr(probe.actorTenant)
  return control => {
    const cF = graph.exchangesById.get(oracleFactId(control))
    return Boolean(
      cF &&
      !sameConcreteTarget(cF, pF) &&
      evaluateDisposableTwin(graph, control, cF, probe, pF, tenant).ok,
    )
  }
}
