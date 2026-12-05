/**
 * Program Graph — router mount resolution: index router definitions and mount specs, walk the mount
 * DAG (cycle/diamond/fan-out/depth bounded) and materialize every mounted route instance. The
 * facade-owned mount-target heuristic arrives as a predicate from `program-graph.ts`.
 */
import type { Extraction, MountSpec, ProgramRoute, RouterDef } from './program-graph-types.ts'
import {
  EMPTY_STRINGS,
  MAX_MIDDLEWARE_PER_ROUTE,
  MAX_MOUNTED_ROUTES,
  MAX_MOUNTS_PER_ROUTER,
  MAX_MOUNT_PATH_LENGTH,
  MAX_ROUTER_MOUNT_DEPTH,
  MAX_ROUTER_MOUNT_STEPS,
  MAX_TOTAL_WARNINGS,
  guardsFromMiddleware,
  joinPathsBounded,
  mergeBoundedUnique,
  routeParamNames,
} from './program-graph-helpers.ts'

/** Bounded warning sink plus the warn-once counters shared across the resolve phases. */
type MountWarnState = {
  readonly pushWarn: (msg: string) => void
  cycleWarnings: number
  pathWarned: boolean
}

type MountIndex = {
  readonly routers: Map<string, RouterDef>
  readonly mountsByParent: Map<string, Array<{ mount: MountSpec; child: RouterDef }>>
  readonly hasParent: Set<string>
}

type MountInstancesByRouter = Map<string, Array<{ base: string; chain: MountSpec[] }>>

function indexRouterMounts(
  extractions: readonly Extraction[],
  looksLikeRouterMountTarget: (mount: MountSpec) => boolean,
  state: MountWarnState,
): MountIndex {
  const { pushWarn } = state
  const routers = new Map<string, RouterDef>()
  const mounts: MountSpec[] = []
  for (const extraction of extractions) {
    for (const router of extraction.routers) routers.set(router.key, router)
    mounts.push(...extraction.mounts)
  }

  const byName = new Map<string, RouterDef[]>()
  const routerStems: Array<{ router: RouterDef; stem: string }> = []
  for (const router of routers.values()) {
    const list = byName.get(router.name) ?? []
    list.push(router)
    byName.set(router.name, list)
    routerStems.push({
      router,
      stem: router.file.replaceAll('\\', '/').replace(/\.(?:[cm]?[jt]sx?)$/, ''),
    })
  }
  const resolveChild = (mount: MountSpec): RouterDef | undefined => {
    if (mount.childKey && routers.has(mount.childKey)) return routers.get(mount.childKey)
    const candidates = byName.get(mount.childName) ?? []
    if (candidates.length === 1) return candidates[0]
    if (mount.childFile) {
      const target = mount.childFile.replaceAll('\\', '/')
      const inTarget = routerStems.filter(c => c.stem.endsWith(target)).map(c => c.router)
      if (inTarget.length === 1) return inTarget[0]
      const exported = inTarget.filter(c => c.exported)
      if (exported.length === 1) return exported[0]
    }
    return undefined
  }

  const mountsByParent = new Map<string, Array<{ mount: MountSpec; child: RouterDef }>>()
  const hasParent = new Set<string>()
  let unresolvedWarnings = 0

  for (const mount of mounts) {
    const child = resolveChild(mount)
    if (!mount.parentKey || !routers.has(mount.parentKey)) {
      if (unresolvedWarnings < 20) {
        pushWarn(
          `Unresolved router mount parent "${mount.parentName}" -> "${mount.childName}" (${mount.prefix || '/'}) at ${mount.file}:${mount.line}`,
        )
        unresolvedWarnings += 1
      }
      continue
    }
    if (!child) {
      if (looksLikeRouterMountTarget(mount) && unresolvedWarnings < 20) {
        pushWarn(
          `Unresolved router mount target "${mount.childName}" (${mount.prefix || '/'}) at ${mount.file}:${mount.line}`,
        )
        unresolvedWarnings += 1
      }
      continue
    }
    if (child.key === mount.parentKey) {
      if (state.cycleWarnings < 10) {
        pushWarn(
          `Skipped self-mounting router cycle on ${child.key} at ${mount.file}:${mount.line}`,
        )
        state.cycleWarnings += 1
      }
      continue
    }
    const list = mountsByParent.get(mount.parentKey) ?? []
    list.push({ mount, child })
    mountsByParent.set(mount.parentKey, list)
    hasParent.add(child.key)
  }
  return { routers, mountsByParent, hasParent }
}

function walkRouterMounts(index: MountIndex, state: MountWarnState): MountInstancesByRouter {
  const { routers, mountsByParent, hasParent } = index
  const { pushWarn } = state
  let mountFanoutWarned = false
  let depthWarned = false
  let stepsWarned = false

  // Key mount expansion by `(mountPath, childKey)` rather than global `settled.has(childKey)` so a
  // shared sub-router mounted at multiple prefixes (e.g., `/v1` + `/v2`, `/org` + `/admin`) retains
  // every mounted prefix & guard chain. Cycles are blocked strictly along `pathVisited`.
  const mountsByRouter = new Map<string, Array<{ base: string; chain: MountSpec[] }>>()
  const visitedMounts = new Set<string>()
  const reachedRouters = new Set<string>()
  let steps = 0

  const walk = (
    routerKey: string,
    currentBase: string,
    chain: MountSpec[],
    pathVisited: Set<string>,
    depth: number,
  ): void => {
    if (steps >= MAX_ROUTER_MOUNT_STEPS) {
      if (!stepsWarned) {
        pushWarn(`Router mount expansion capped at ${MAX_ROUTER_MOUNT_STEPS} steps`)
        stepsWarned = true
      }
      return
    }
    const mountInstanceKey = `${currentBase}\0${routerKey}`
    if (visitedMounts.has(mountInstanceKey)) return
    visitedMounts.add(mountInstanceKey)
    reachedRouters.add(routerKey)
    steps += 1

    const existingInstances = mountsByRouter.get(routerKey) ?? []
    if (existingInstances.length >= MAX_MOUNTS_PER_ROUTER) {
      if (!mountFanoutWarned) {
        pushWarn(
          `Router mount fan-out capped at ${MAX_MOUNTS_PER_ROUTER} prefixes for ${routerKey}`,
        )
        mountFanoutWarned = true
      }
      return
    }
    existingInstances.push({ base: currentBase, chain })
    mountsByRouter.set(routerKey, existingInstances)

    if (depth >= MAX_ROUTER_MOUNT_DEPTH) {
      if (!depthWarned && (mountsByParent.get(routerKey)?.length ?? 0) > 0) {
        pushWarn(`Router mount depth capped at ${MAX_ROUTER_MOUNT_DEPTH} levels`)
        depthWarned = true
      }
      return
    }

    const children = mountsByParent.get(routerKey)
    if (!children) return
    for (const { mount, child } of children) {
      if (pathVisited.has(child.key)) {
        if (state.cycleWarnings < 10) {
          pushWarn(
            `Skipped cyclic router mount ${routerKey} -> ${child.key} at ${mount.file}:${mount.line}`,
          )
          state.cycleWarnings += 1
        }
        continue
      }
      const stepBase = joinPathsBounded(currentBase, mount.prefix)
      const nextBase = stepBase !== null ? joinPathsBounded(stepBase, child.prefix) : null
      if (nextBase === null) {
        if (!state.pathWarned) {
          pushWarn(`Skipped mounted path exceeding ${MAX_MOUNT_PATH_LENGTH} chars on ${child.key}`)
          state.pathWarned = true
        }
        continue
      }
      if (visitedMounts.has(`${nextBase}\0${child.key}`)) continue
      pathVisited.add(child.key)
      walk(child.key, nextBase, [...chain, mount], pathVisited, depth + 1)
      pathVisited.delete(child.key)
    }
  }

  // First traverse from zero-in-degree root routers (normal apps & lassos).
  for (const router of routers.values()) {
    if (hasParent.has(router.key) || reachedRouters.has(router.key)) continue
    walk(router.key, router.prefix, [], new Set([router.key]), 0)
  }
  // Then traverse any remaining pure-cycle components without an external root.
  for (const router of routers.values()) {
    if (reachedRouters.has(router.key)) continue
    walk(router.key, router.prefix, [], new Set([router.key]), 0)
  }
  return mountsByRouter
}

function materializeMountedRoutes(
  extractions: readonly Extraction[],
  routers: ReadonlyMap<string, RouterDef>,
  mountsByRouter: MountInstancesByRouter,
  state: MountWarnState,
): ProgramRoute[] {
  const { pushWarn } = state
  // Share precomputed router+mount middleware/guards/mountedFrom arrays by reference across routes
  // within each `(routerKey, mountInstanceIdx)` instead of cloning them per route (`R2-H-25`).
  const routerSharedCache = new Map<
    string,
    { middleware: string[]; guards: string[]; mountedFrom: string[] }
  >()
  const getRouterShared = (routerKey: string, instanceIdx: number, chain: MountSpec[]) => {
    const cacheKey = `${routerKey}\0${instanceIdx}`
    let cached = routerSharedCache.get(cacheKey)
    if (cached) return cached
    const router = routers.get(routerKey)
    const mwSeen = new Set<string>()
    const mw: string[] = []
    const pushMw = (list: readonly string[]) => {
      for (const item of list) {
        if (mw.length >= MAX_MIDDLEWARE_PER_ROUTE) break
        if (!mwSeen.has(item)) {
          mwSeen.add(item)
          mw.push(item)
        }
      }
    }
    if (router?.middleware.length) pushMw(router.middleware)
    for (const m of chain) {
      if (mw.length >= MAX_MIDDLEWARE_PER_ROUTE) break
      if (m.middleware.length) pushMw(m.middleware)
    }
    const middleware = mw.length > 0 ? mw : EMPTY_STRINGS
    const guards = guardsFromMiddleware(middleware)
    const mountedFrom = chain.map(m => m.prefix).filter(Boolean)
    cached = {
      middleware,
      guards,
      mountedFrom: mountedFrom.length > 0 ? mountedFrom : EMPTY_STRINGS,
    }
    routerSharedCache.set(cacheKey, cached)
    return cached
  }

  const routes: ProgramRoute[] = []
  const seen = new Set<string>()
  let routeCapWarned = false
  for (const extraction of extractions) {
    for (const raw of extraction.routes) {
      if (routes.length >= MAX_MOUNTED_ROUTES) {
        if (!routeCapWarned) {
          pushWarn(`Mounted routes capped at ${MAX_MOUNTED_ROUTES}`)
          routeCapWarned = true
        }
        break
      }
      const mountInstances = raw.routerKey
        ? (mountsByRouter.get(raw.routerKey) ?? [
            { base: routers.get(raw.routerKey)?.prefix ?? '', chain: [] },
          ])
        : [{ base: '', chain: [] }]
      for (let instanceIdx = 0; instanceIdx < mountInstances.length; instanceIdx += 1) {
        if (routes.length >= MAX_MOUNTED_ROUTES) {
          if (!routeCapWarned) {
            pushWarn(`Mounted routes capped at ${MAX_MOUNTED_ROUTES}`)
            routeCapWarned = true
          }
          break
        }
        const instance = mountInstances[instanceIdx]!
        const path = raw.routerKey
          ? joinPathsBounded(instance.base, raw.path)
          : raw.path.length <= MAX_MOUNT_PATH_LENGTH
            ? raw.path
            : null
        if (path === null) {
          if (!state.pathWarned) {
            pushWarn(
              `Skipped mounted path exceeding ${MAX_MOUNT_PATH_LENGTH} chars at ${raw.file}:${raw.line}`,
            )
            state.pathWarned = true
          }
          continue
        }
        const shared = raw.routerKey
          ? getRouterShared(raw.routerKey, instanceIdx, instance.chain)
          : undefined
        const mountedFrom = shared ? shared.mountedFrom : EMPTY_STRINGS
        const middleware = shared
          ? mergeBoundedUnique(shared.middleware, raw.middleware, MAX_MIDDLEWARE_PER_ROUTE)
          : raw.middleware.length > MAX_MIDDLEWARE_PER_ROUTE
            ? raw.middleware.slice(0, MAX_MIDDLEWARE_PER_ROUTE)
            : raw.middleware
        const rawGuards = raw.guards.length > 0 ? raw.guards : guardsFromMiddleware(raw.middleware)
        const guards = shared
          ? mergeBoundedUnique(shared.guards, rawGuards, MAX_MIDDLEWARE_PER_ROUTE)
          : rawGuards.length > MAX_MIDDLEWARE_PER_ROUTE
            ? rawGuards.slice(0, MAX_MIDDLEWARE_PER_ROUTE)
            : rawGuards
        const id = `route:${raw.method}:${path}:${raw.file}:${raw.line}`
        if (seen.has(id)) continue
        seen.add(id)
        const pathParams = routeParamNames(path)
        const mergedParams =
          raw.input.params.length === 0
            ? pathParams
            : pathParams.length === 0
              ? raw.input.params
              : mergeBoundedUnique(raw.input.params, pathParams, 32)
        routes.push({
          id,
          framework: raw.framework,
          method: raw.method,
          path,
          file: raw.file,
          line: raw.line,
          handler: raw.handler,
          input:
            mergedParams === raw.input.params ? raw.input : { ...raw.input, params: mergedParams },
          middleware,
          guards,
          mountedFrom,
          extraction: raw.extraction,
        })
      }
    }
    if (routes.length >= MAX_MOUNTED_ROUTES) break
  }
  return routes
}

/** Resolve every router mount chain into concrete mounted routes (bounded, cycle-safe). */
export function resolveMountedRoutes(
  extractions: readonly Extraction[],
  looksLikeRouterMountTarget: (mount: MountSpec) => boolean,
): { routes: ProgramRoute[]; warnings: string[] } {
  const warnings: string[] = []
  const state: MountWarnState = {
    pushWarn: (msg: string) => {
      if (warnings.length < MAX_TOTAL_WARNINGS) warnings.push(msg)
    },
    cycleWarnings: 0,
    pathWarned: false,
  }
  const index = indexRouterMounts(extractions, looksLikeRouterMountTarget, state)
  const mountsByRouter = walkRouterMounts(index, state)
  const routes = materializeMountedRoutes(extractions, index.routers, mountsByRouter, state)
  return { routes, warnings }
}
