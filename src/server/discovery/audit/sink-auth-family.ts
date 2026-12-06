/**
 * `missing_authentication` (CWE-306) family of the SinkHypothesisCompiler (split from `sink-hypothesis-compiler.ts`).
 *
 * A mutating REST entrypoint binds when it carries NO identity evidence: every route / mount guard label is
 * non-identity plumbing (`nonIdentityGuardLabels`: validators, CSRF / rate-limit / upload middleware, built-in framework
 * plumbing, AST-verified passthrough middleware) and no deny gate sits in the handler or its first hop (tier `public`).
 * Where the middleware chain is fully visible (a proven Express / Fastify / Hono record) that alone binds; where a global
 * layer can be invisible (Next.js middleware, Nest global guards, polyglot filter chains / base controllers) it binds
 * only when at least half of the same framework's sibling mutations DO carry identity evidence (sibling divergence).
 *
 * Credential-lifecycle and public-intake paths (sign-in, sign-up, OAuth, password reset, webhooks, health) are public by
 * design and never bind. Each hypothesis carries the route's request shape (validator schema fields, multipart file
 * fields, CSRF `Origin` requirement) and a structurally chosen guarded sibling (the anonymous 401/403 premise).
 */
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import * as cg from './sink-callgraph-binder.ts'
import { nonIdentityGuardLabels, type RequestShapeHints } from './sink-entry-index.ts'
import * as ps from './sink-polyglot-scope.ts'

/** Structural view of a compiler entrypoint the auth family reads. */
export interface AuthEntry {
  readonly rec: RouteGuardIRRecord
  readonly kind: string
  readonly name: string
  readonly inputKeys: readonly string[]
  readonly mutation: boolean
  readonly tier: cg.PrivilegeTier
  readonly shape?: RequestShapeHints
}
/** Optional request-shaping fields a `missing_authentication` hypothesis carries. */
export interface AuthHypothesisExtra {
  readonly requestShapeHint?: string
  readonly guardedSibling?: string
}
export type AuthEmit = (
  k: 'missing_authentication',
  at: { readonly file: string; readonly depth: number },
  line: number,
  unbound: readonly string[],
  why: string,
  extra?: AuthHypothesisExtra,
) => void

/** Frameworks whose whole middleware chain (app / mount / route `use`) is visible in the route IR. */
const VISIBLE_CHAIN: ReadonlySet<string> = new Set(['express', 'fastify', 'hono'])
/** Polyglot frameworks declaring routes in a table apart from the handler (`routes.rb`, `routes/web.php`, `urls.py`). */
const ROUTE_TABLE: ReadonlySet<string> = new Set(['rails', 'laravel', 'django'])
/** Credential-lifecycle / public-intake path segments (normalized: lower-case, `-` / `_` dropped). */
const LIFECYCLE_SEGMENTS: ReadonlySet<string> = new Set([
  'login',
  'signin',
  'signup',
  'register',
  'oauth',
  'authorize',
  'forgot',
  'forgotpassword',
  'reset',
  'resetpassword',
  'verifyemail',
  'passkey',
  'passkeys',
  'signout',
  'logout',
  'callback',
  'webhook',
  'webhooks',
  'subscribe',
  'unsubscribe',
  'csrf',
  'health',
  'healthz',
  'ping',
])
/** Public token-redemption pairs (`/embed/start`, `/embed/redeem`). */
const LIFECYCLE_PAIRS: ReadonlySet<string> = new Set(['embed/start', 'embed/redeem'])
/** Segments that never make a guarded-sibling premise (bearer-token and explicitly public namespaces). */
const SIBLING_EXCLUDED: ReadonlySet<string> = new Set(['token', 'tokens', 'public'])

const segmentsOf = (path: string): string[] =>
  (path.split(/[#?]/)[0] ?? '')
    .split('/')
    .filter(Boolean)
    .map(s => s.toLowerCase().split('-').join('').split('_').join(''))

/** Credential-lifecycle / public-intake route (sign-in, OAuth, reset, webhook, health, embed token redemption). */
export function isPublicOrCredentialLifecyclePath(path: string): boolean {
  const segs = segmentsOf(path)
  return segs.some(
    (s, i) => LIFECYCLE_SEGMENTS.has(s) || LIFECYCLE_PAIRS.has(`${s}/${segs[i + 1] ?? ''}`),
  )
}

/**
 * Guarded sibling (`METHOD /path`) whose anonymous 401/403 is the CWE-306 non-public premise: an identity-guarded route
 * of the same parent namespace, never the probed route or one nested under it, never a token / public / lifecycle
 * path. Prefers a same-verb direct sibling, then a deeper `GET` sub-route; shortest path, then lexical, wins ties.
 */
function guardedSibling<E extends AuthEntry>(
  e: E,
  open: ReadonlyMap<E, boolean>,
): string | undefined {
  const self = e.rec.pathTemplate
  const depth = segmentsOf(self).length
  if (depth < 2 || !self.startsWith('/')) return undefined
  const parent = self.split('/').slice(0, -1).join('/')
  const cands = [...open]
    .filter(([s, isOpen]) => !isOpen && s !== e && s.kind === e.kind)
    .map(([s]) => s.rec)
    .filter(
      r =>
        r.pathTemplate.startsWith(`${parent}/`) &&
        r.pathTemplate !== self &&
        !r.pathTemplate.startsWith(`${self}/`) &&
        !segmentsOf(r.pathTemplate).some(s => SIBLING_EXCLUDED.has(s)) &&
        !isPublicOrCredentialLifecyclePath(r.pathTemplate),
    )
  const rank = (a: RouteGuardIRRecord, b: RouteGuardIRRecord): number =>
    segmentsOf(a.pathTemplate).length - segmentsOf(b.pathTemplate).length ||
    (a.pathTemplate < b.pathTemplate ? -1 : a.pathTemplate > b.pathTemplate ? 1 : 0)
  const direct = cands.filter(
    r => r.method === e.rec.method && segmentsOf(r.pathTemplate).length === depth,
  )
  const deeper = cands.filter(r => r.method === 'GET' && segmentsOf(r.pathTemplate).length > depth)
  const pick = direct.sort(rank)[0] ?? deeper.sort(rank)[0]
  return pick ? `${pick.method} ${pick.pathTemplate}` : undefined
}

/**
 * Bind `missing_authentication` over the compiled entrypoints. `tierOf(e, labels)` re-derives an entry's tier from its
 * identity guard labels alone (the compiler's `entryTier`); `mk(e)` is the entry's emitter.
 */
export function authFamily<E extends AuthEntry>(
  entries: readonly E[],
  g: cg.SinkCallGraph,
  tierOf: (e: E, labels: readonly string[]) => cg.PrivilegeTier,
  mk: (e: E) => AuthEmit,
): void {
  // Identity-open verdict per REST entrypoint (reads too: a guarded read is a sibling premise).
  const open = new Map<E, boolean>()
  for (const e of entries) {
    if (e.kind !== 'http' && e.kind !== 'polyglot_controller') continue
    if (e.kind === 'polyglot_controller') {
      // A route-table verb whose controller action never resolved has an unknown guard lineage: no evidence either way.
      if (!e.rec.handler && ROUTE_TABLE.has(e.rec.framework)) continue
      if (
        e.rec.framework === 'django' &&
        ps.drfDefaultAuth(g.files) &&
        !ps.optsOutOfAuth(e.rec, g.files)
      )
        continue
      open.set(e, e.rec.guardChain.every(ps.isOpenGuard))
      continue
    }
    const plumbing = nonIdentityGuardLabels(g, e.rec)
    const labels = e.rec.guardChain.filter(l => !plumbing.has(l))
    const tier = labels.length === e.rec.guardChain.length ? e.tier : tierOf(e, labels)
    open.set(e, tier === 'public')
  }
  for (const [e, isOpen] of open) {
    if (!isOpen || !e.mutation || isPublicOrCredentialLifecyclePath(e.rec.pathTemplate)) continue
    const sibs = [...open].filter(
      ([s]) => s !== e && s.mutation && s.rec.framework === e.rec.framework,
    )
    const guarded = sibs.filter(([, o]) => !o).length
    // Only a proven record (every path piece and mount edge bound in the AST) shows its WHOLE chain.
    const visible =
      (VISIBLE_CHAIN.has(e.rec.framework) && e.rec.provenance === 'proven') ||
      ps.optsOutOfAuth(e.rec, g.files)
    if (!visible && (guarded === 0 || guarded * 2 < sibs.length)) continue
    const why = visible
      ? `${e.rec.method} ${e.name} mutates state with no authentication middleware or identity check`
      : `${e.rec.method} ${e.name} carries no identity guard while ${guarded}/${sibs.length} sibling mutation(s) do`
    const at = e.rec.handler ?? { file: e.rec.sourceFile, line: e.rec.line }
    const names = [
      ...(e.inputKeys.length ? e.inputKeys : e.rec.paramSlots.map(p => p.name)),
      ...(e.shape?.fields ?? []),
    ]
    const sibling = guardedSibling(e, open)
    const extra: AuthHypothesisExtra = {
      ...(e.shape?.hint ? { requestShapeHint: e.shape.hint } : {}),
      ...(sibling ? { guardedSibling: sibling } : {}),
    }
    mk(e)('missing_authentication', { file: at.file, depth: 0 }, at.line, names, why, extra)
  }
}
