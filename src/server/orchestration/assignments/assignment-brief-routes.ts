/**
 * Assignment brief route classification and balanced multi-origin endpoint selection.
 */

import type { AssignmentBriefRoute } from './assignment-brief-types.ts'

const BRIEF_MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const BRIEF_ID_SEGMENT_RE =
  /^(?::[^/]+|\{[^}]+\}|\[[^\]]+\]|<[^>]+>|\{\{id\}\}|\d{2,16}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i
const BRIEF_STATIC_ASSET_RE = /\.(?:js|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|html?)$/i

function classifyBriefRoute(
  methodRaw: string,
  pathRaw: string,
): {
  isMutating: boolean
  isNonGet: boolean
  hasIdParam: boolean
  hasParamSubResource: boolean
  hasQuery: boolean
  isStaticAsset: boolean
} {
  const method = (methodRaw || 'GET').toUpperCase()
  const bare = (pathRaw || '/').split(/[?#]/, 1)[0] || '/'
  const segs = bare.split('/').filter(Boolean)
  const paramIdx = segs.findIndex(seg => BRIEF_ID_SEGMENT_RE.test(seg))
  return {
    isMutating: BRIEF_MUTATING_METHODS.has(method),
    isNonGet: method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS',
    hasIdParam: paramIdx >= 0,
    hasParamSubResource: paramIdx >= 0 && paramIdx < segs.length - 1,
    hasQuery: (pathRaw || '').includes('?'),
    isStaticAsset: BRIEF_STATIC_ASSET_RE.test(bare),
  }
}

export function routeSignal(route: AssignmentBriefRoute): number {
  const shape = classifyBriefRoute(route.method, route.path)
  const methodWeight = shape.isMutating ? 14 : shape.isNonGet ? 10 : 0
  const paramPathWeight = (shape.hasIdParam ? 8 : 0) + (shape.hasParamSubResource ? 4 : 0)
  const staticPenalty = shape.isStaticAsset ? -30 : 0
  const params = route.params?.length ?? 0
  return (
    (route.riskScore ?? 0) + methodWeight + paramPathWeight + staticPenalty + Math.min(params, 4)
  )
}

export type SelectableBriefEndpoint = {
  origin: string
  method: string
  pathTemplate: string
  riskScore: number
}

export function selectBalancedBriefOriginRoutes(
  endpoints: readonly SelectableBriefEndpoint[],
  maxPerOrigin = 6,
): SelectableBriefEndpoint[] {
  if (maxPerOrigin <= 0 || !endpoints.length) return []
  const byKey = new Map<
    string,
    { ep: SelectableBriefEndpoint; score: number; bucket: 'mutating' | 'param_read' | 'plain_read' }
  >()
  for (const ep of endpoints) {
    const method = (ep.method || 'GET').toUpperCase()
    const path = ep.pathTemplate || '/'
    const key = `${method} ${path}`
    const shape = classifyBriefRoute(method, path)
    const bucket =
      shape.isMutating || shape.isNonGet
        ? 'mutating'
        : shape.hasIdParam || shape.hasQuery
          ? 'param_read'
          : 'plain_read'
    const score =
      (ep.riskScore ?? 0) +
      (shape.isMutating ? 28 : shape.isNonGet ? 20 : 0) +
      (shape.hasIdParam ? 16 : 0) +
      (shape.hasParamSubResource ? 10 : 0) +
      (shape.hasQuery ? 6 : 0) +
      (path.trim() === '/' ? -20 : 0) +
      (shape.isStaticAsset ? -40 : 0)
    const prev = byKey.get(key)
    if (!prev || score > prev.score) byKey.set(key, { ep, score, bucket })
  }
  const sortBucket = (list: Array<{ ep: SelectableBriefEndpoint; score: number }>) =>
    list.sort(
      (a, b) =>
        b.score - a.score ||
        a.ep.pathTemplate.localeCompare(b.ep.pathTemplate) ||
        a.ep.method.localeCompare(b.ep.method),
    )
  const mutating = sortBucket([...byKey.values()].filter(x => x.bucket === 'mutating'))
  const paramReads = sortBucket([...byKey.values()].filter(x => x.bucket === 'param_read'))
  const plainReads = sortBucket([...byKey.values()].filter(x => x.bucket === 'plain_read'))

  // Reserve explicit balanced slots per origin (2 mutating + 1 param read + 1 read for cap<=4;
  // 3 mutating + 2 param reads + 1 read for cap>=6), then backfill in priority order.
  const picked: SelectableBriefEndpoint[] = []
  const used = new Set<string>()
  const pushFrom = (list: Array<{ ep: SelectableBriefEndpoint }>, count: number) => {
    let added = 0
    for (const item of list) {
      if (added >= count || picked.length >= maxPerOrigin) break
      const key = `${(item.ep.method || 'GET').toUpperCase()} ${item.ep.pathTemplate}`
      if (used.has(key)) continue
      used.add(key)
      picked.push(item.ep)
      added += 1
    }
  }
  const mutatingReserve = maxPerOrigin <= 4 ? Math.min(2, maxPerOrigin) : Math.min(3, maxPerOrigin)
  const paramReserve = maxPerOrigin <= 4 ? 1 : 2
  pushFrom(mutating, mutatingReserve)
  pushFrom(paramReads, Math.min(paramReserve, Math.max(0, maxPerOrigin - picked.length)))
  pushFrom(plainReads, Math.min(1, Math.max(0, maxPerOrigin - picked.length)))
  pushFrom(mutating, maxPerOrigin - picked.length)
  pushFrom(paramReads, maxPerOrigin - picked.length)
  pushFrom(plainReads, maxPerOrigin - picked.length)
  return picked
}
