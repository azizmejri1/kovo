/**
 * `emit_blueprint` endpoint shape guard (defensive white-box QA): an auditor that names the Python / Java helper it
 * traced (`/pkg.module.validate_url`) instead of the HTTP route mounting the view sends every live probe to a path the
 * server never routes (404). Such a dotted module pseudo-path is refused with a structured hint unless the host has
 * OBSERVED it as a live route (or it is a tRPC procedure); static route guesses (a `@mock.patch('pkg.mod.fn')` decorator
 * lexed as a route) never override the refusal.
 */
import { dottedModuleSegment } from '../core/url/dotted-module-path.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import { isTrpcPath } from './matrix-sweep-protocol-slots.ts'

/** Actionable refusal detail for a dotted module pseudo-path endpoint, else `undefined` (accepted). */
export function pseudoModuleEndpointHint(
  endpoint: string,
  knowledge: Pick<AppKnowledgeIndex, 'entries'>,
): string | undefined {
  const segment = dottedModuleSegment(endpoint)
  if (!segment || isTrpcPath(endpoint)) return undefined
  const known = knowledge.entries.some(
    e =>
      e.kind === 'live_route' &&
      (e.pathTemplate === endpoint || (e.pathTemplate ?? '').includes(segment)),
  )
  if (known) return undefined
  return (
    `endpoint segment "${segment}" is a dotted module / function identifier, not an HTTP route. Trace the helper ` +
    'back to the view that calls it and pass the route that mounts that view (urls.py path / router registration / ' +
    'controller mapping, or a live_route from repo_search) as endpoint; keep the helper as sinkFile + sinkLine'
  )
}
