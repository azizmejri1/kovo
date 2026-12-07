/**
 * Route keys of a compiled sink hypothesis (single source for co-location matching: the per-unit dossier groups
 * hypotheses of other families that share a live-bound unit's route).
 */
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import { isLiveBoundOperation } from '../discovery/audit/sink-hypothesis-slices.ts'
import { ALTERNATE_ROUTES_HINT_MARKER } from '../discovery/audit/sink-template-compile.ts'

/** `METHOD /path` of a structured operation key (`http:POST /a`, `server_action:POST /p#action:x` -> `POST /a`, `POST /p`). */
const operationRouteKey = (operationKey: string): string =>
  (operationKey.replace(/^[a-z_]+:/, '').split('#')[0] ?? '').trim()

/** `GET /a`, `GET /b` from the compiled `alternate routes: /a, /b` request-shape segment (structural delimiter). */
const alternateRoutesOf = (h: Pick<CompiledSinkHypothesis, 'requestShapeHint'>): string[] => {
  const hint = h.requestShapeHint ?? ''
  const at = hint.indexOf(ALTERNATE_ROUTES_HINT_MARKER)
  if (at < 0) return []
  const tail = hint.slice(at + ALTERNATE_ROUTES_HINT_MARKER.length).split(';')[0] ?? ''
  return tail
    .split(',')
    .map(r => r.trim())
    .filter(r => r.startsWith('/'))
    .map(r => `GET ${r}`)
}

/**
 * Route keys a hypothesis binds: an offline template keeps its exact `template:<file>` key; a live-bound one its
 * `METHOD /path` plus every compiled `alternate routes:` entry.
 */
export const hypothesisRouteKeys = (
  h: Pick<CompiledSinkHypothesis, 'operationKey' | 'requestShapeHint'>,
): readonly string[] =>
  isLiveBoundOperation(h.operationKey)
    ? [...new Set([operationRouteKey(h.operationKey), ...alternateRoutesOf(h)])]
    : [h.operationKey]
