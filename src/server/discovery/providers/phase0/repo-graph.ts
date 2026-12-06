/**
 * Mounted-repo ProgramGraph extraction for Phase 0: graph input collection (sources, manifests,
 * Dockerfiles, compose and ingress files), service discovery, and the route/hypothesis fold of the
 * extracted graph. Count bounds and guard-chain patterns stay pinned in `phase0-recon.ts`.
 */
import { existsSync, realpathSync } from 'node:fs'
import { extname, join } from 'node:path'
import { UntrustedComputeAbortedError } from '../../../core/ports/runtime-discovery.ts'
import { bindUnmappedServicesByName } from '../../../core/url/app-origin-match.ts'
import {
  listMountedRepos,
  snapshotSourceFiles,
  type StaticWorkspaceSnapshot,
} from '../../../static-workspace-snapshot.ts'
import { collectVacuousGuardNames, isVacuousGuardLabel } from '../../audit/guard-body-liveness.ts'
import { operationSuffixOf } from '../../graph/nest-graphql-resolvers.ts'
import {
  deriveCodeToRuntimeHypotheses,
  extractProgramGraph,
  mapServicesToOrigins,
  type CodeToRuntimeHypothesis,
  type CommitDiffSignal,
  type MonorepoService,
  type ProgramGraph,
  type ServiceOriginMapping,
} from '../../graph/program-graph.ts'
import {
  enumerateWorkspaceFiles,
  selectWorkspaceFiles,
  workspaceEnumerationCeiling,
} from '../../workspace-file-budget.ts'
import { repoRelativeCodeLocation } from '../code-routes.ts'
import { runBoundedPool } from '../phase0-concurrency.ts'
import { phase0Host } from './host.ts'
import {
  PROGRAM_GRAPH_WORKER_PAYLOAD_BUDGET_BYTES,
  estimateSourceFilesPayloadBytes,
  extractProgramGraphInPayloadChunks,
} from './program-graph-payload-chunks.ts'
import { normalizeDiscoveryTemplate } from './js-harvest.ts'
import {
  MULTI_REPO_GRAPH_WORKER_TIMEOUT_MS,
  authRequirementFromGuards,
  mergeProgramGraphs,
  monorepoOriginInput,
  partitionSourceFilesByRepo,
  resolveRouteOrigin,
  routeParamsFromGraph,
  type RepoProgramGraphExtraction,
  type RouteOriginResolution,
} from './program-graph-merge.ts'
import {
  COMPOSE_BASENAME_RE,
  GRAPH_SOURCE_EXTENSIONS,
  INGRESS_BASENAME_RE,
  SKIP_DIRS,
  isGraphInputFilename,
  readRepoRegularFile,
  recordTruncationEntry,
  repoBasename,
  type RepoGraphInputs,
} from './repo-files.ts'
import type { Phase0TruncationRecord, StaticExtractedRoute } from './types.ts'
import { extractProgramGraphInWorker, mapServicesToOriginsInWorker } from './untrusted-tasks.ts'

/**
 * Bounded walk of the mounted `/repos` tree collecting Program Graph inputs. Symlinks are never
 * followed and file sizes are capped, so graph extraction can run on an untrusted mount.
 * Collects ALL compose and ingress files with path-prefix retention and reports truncation telemetry
 * whenever any finite DoS cap is reached.
 */
function collectRepoGraphInputs(
  reposDir: string,
  maxFiles: number = phase0Host().MAX_REPO_GRAPH_FILES,
): RepoGraphInputs | null {
  const {
    MAX_REPO_COMPOSE_FILES,
    MAX_REPO_DOCKERFILES,
    MAX_REPO_INGRESS_FILES,
    MAX_REPO_MANIFESTS,
  } = phase0Host()
  const inputs: RepoGraphInputs = {
    sourceFiles: [],
    dockerfiles: [],
    manifests: [],
    composeFiles: [],
    ingressFiles: [],
    mountedRepos: [],
    truncations: [],
  }
  if (!reposDir || !existsSync(reposDir)) return null
  let rootReal: string
  try {
    rootReal = realpathSync(reposDir)
  } catch {
    return null
  }
  inputs.mountedRepos = phase0MountedRepos(reposDir, undefined).filter(
    mounted => mounted && (existsSync(join(rootReal, mounted)) || !mounted.includes('/')),
  )
  let dockerfilesObserved = 0
  let manifestsObserved = 0
  let composeObserved = 0
  let ingressObserved = 0
  // Prioritized fair-share selection shared with StaticWorkspaceSnapshot: one huge sibling package never starves the server tree.
  const { entries } = enumerateWorkspaceFiles(rootReal, {
    maxEntries: workspaceEnumerationCeiling(maxFiles),
    includeDir: name => !SKIP_DIRS.has(name) && !name.startsWith('.git'),
    includeFile: (name, _rel, size) =>
      size <= 256 * 1024 && !name.startsWith('.git') && isGraphInputFilename(name),
  })
  const selection = selectWorkspaceFiles(entries, maxFiles)
  for (const { name, full, rel } of selection.selected) {
    const base = name.toLowerCase()
    const ext = extname(name).toLowerCase()
    const isCompose = COMPOSE_BASENAME_RE.test(name)
    const isDockerfile = /^dockerfile(?:\.[^/]*)?$/i.test(name)
    const isManifest = base === 'package.json'
    const looksIngress = INGRESS_BASENAME_RE.test(name)
    const isYaml = ext === '.yaml' || ext === '.yml'
    const content = readRepoRegularFile(full)
    if (content === null) continue
    if (GRAPH_SOURCE_EXTENSIONS.has(ext)) inputs.sourceFiles.push({ path: rel, content })
    if (isDockerfile) {
      dockerfilesObserved += 1
      if (inputs.dockerfiles.length < MAX_REPO_DOCKERFILES)
        inputs.dockerfiles.push({ path: rel, content })
    }
    if (isManifest) {
      manifestsObserved += 1
      if (inputs.manifests.length < MAX_REPO_MANIFESTS)
        inputs.manifests.push({ path: rel, content })
    }
    if (isCompose) {
      composeObserved += 1
      if (inputs.composeFiles.length < MAX_REPO_COMPOSE_FILES)
        inputs.composeFiles.push({ path: rel, content })
      if (inputs.compose === undefined) inputs.compose = content
    }
    const hasIngressKind = isYaml && content.slice(0, 8000).includes('kind: Ingress')
    if (looksIngress || hasIngressKind) {
      ingressObserved += 1
      if (inputs.ingressFiles.length < MAX_REPO_INGRESS_FILES)
        inputs.ingressFiles.push({ path: rel, content })
      if (inputs.ingress === undefined) inputs.ingress = content
    }
  }
  recordTruncationEntry(inputs.truncations, 'repo_graph_files', maxFiles, selection.observed)
  recordTruncationEntry(
    inputs.truncations,
    'repo_dockerfiles',
    MAX_REPO_DOCKERFILES,
    dockerfilesObserved,
  )
  recordTruncationEntry(inputs.truncations, 'repo_manifests', MAX_REPO_MANIFESTS, manifestsObserved)
  recordTruncationEntry(
    inputs.truncations,
    'repo_compose_files',
    MAX_REPO_COMPOSE_FILES,
    composeObserved,
  )
  recordTruncationEntry(
    inputs.truncations,
    'repo_ingress_files',
    MAX_REPO_INGRESS_FILES,
    ingressObserved,
  )
  return inputs.sourceFiles.length > 0 ||
    inputs.dockerfiles.length > 0 ||
    inputs.composeFiles.length > 0 ||
    inputs.ingressFiles.length > 0
    ? inputs
    : null
}

/** Candidate monorepo service roots from mounted repos, Dockerfiles and top-level manifests. */
function discoverGraphServices(
  inputs: RepoGraphInputs,
  maxServices: number = phase0Host().MAX_REPO_GRAPH_SERVICES,
): MonorepoService[] {
  const services = new Map<string, MonorepoService>()
  const add = (root: string, name: string) => {
    const cleanRoot = root.replace(/\/$/, '')
    if (services.has(cleanRoot)) return
    services.set(cleanRoot, { name, ...(cleanRoot ? { root: cleanRoot } : {}) })
  }
  for (const mounted of inputs.mountedRepos) add(mounted, repoBasename(mounted))
  for (const dockerfile of inputs.dockerfiles) {
    const root = dockerfile.path.replace(/\/Dockerfile(?:\..*)?$/i, '')
    add(root, repoBasename(root) || 'app')
  }
  // Manifests only contribute roots at the mounted-repo root or one level below (avoid exposing
  // every workspace package as a distinct origin candidate).
  for (const manifest of inputs.manifests) {
    const root = manifest.path.replace(/\/package\.json$/, '')
    const ownerRepoDepth = inputs.mountedRepos.find(
      mounted => root === mounted || root.startsWith(`${mounted}/`),
    )
      ? inputs.mountedRepos
          .find(mounted => root === mounted || root.startsWith(`${mounted}/`))!
          .split('/').length
      : 0
    const depth = root ? root.split('/').length : 0
    if (ownerRepoDepth === 0 || depth > ownerRepoDepth + 1) continue
    add(root, repoBasename(root) || 'app')
  }
  const all = [...services.values()]
  recordTruncationEntry(inputs.truncations, 'repo_graph_services', maxServices, all.length)
  return all.slice(0, maxServices)
}

function authClassFromGuards(guards: readonly string[]): StaticExtractedRoute['authClass'] {
  const { ADMIN_CHAIN_RE, TENANT_CHAIN_RE } = phase0Host()
  if (guards.some(guard => ADMIN_CHAIN_RE.test(guard))) return 'admin'
  if (guards.some(guard => TENANT_CHAIN_RE.test(guard))) return 'tenant'
  if (guards.length > 0) return 'auth'
  return 'unguarded'
}

/** Mounted repos as `owner/repo` (snapshot list when present, else the repos-dir listing without the `/repos/` mount root). */
export function phase0MountedRepos(
  reposDir: string | undefined,
  snapshot: StaticWorkspaceSnapshot | undefined,
): readonly string[] {
  return (
    snapshot?.mountedRepos ??
    (reposDir ? listMountedRepos(reposDir).map(mounted => mounted.replace(/^\/repos\//, '')) : [])
  ) // `owner/repo`
}

function collectGraphExtractionInputs(input: {
  reposDir?: string
  maxFiles?: number
  staticSnapshot?: StaticWorkspaceSnapshot
}): { inputs: RepoGraphInputs; precomputedGraph?: ProgramGraph } | null {
  const { MAX_REPO_COMPOSE_FILES, MAX_REPO_INGRESS_FILES, MAX_REPO_MANIFESTS } = phase0Host()
  if (input.staticSnapshot) {
    const snap = input.staticSnapshot
    const sourceFiles = snapshotSourceFiles(snap)
    const dockerfiles = snap.dockerfiles.map(d => ({ path: d.path, content: d.content }))
    const truncations: Phase0TruncationRecord[] = []
    const composeFiles: Array<{ path: string; content: string }> = []
    const ingressFiles: Array<{ path: string; content: string }> = []
    let composeObserved = 0
    let ingressObserved = 0
    for (const [relPath, content] of snap.sourceByPath.entries()) {
      const base = relPath.split('/').pop() ?? relPath
      const ext = extname(base).toLowerCase()
      const isYaml = ext === '.yaml' || ext === '.yml'
      if (COMPOSE_BASENAME_RE.test(base)) {
        composeObserved += 1
        if (composeFiles.length < MAX_REPO_COMPOSE_FILES)
          composeFiles.push({ path: relPath, content })
      }
      if (
        INGRESS_BASENAME_RE.test(base) ||
        (isYaml && content.slice(0, 8000).includes('kind: Ingress'))
      ) {
        ingressObserved += 1
        if (ingressFiles.length < MAX_REPO_INGRESS_FILES)
          ingressFiles.push({ path: relPath, content })
      }
    }
    if (composeFiles.length === 0 && snap.compose !== undefined) {
      composeFiles.push({ path: 'docker-compose.yml', content: snap.compose })
    }
    if (ingressFiles.length === 0 && snap.ingress !== undefined) {
      ingressFiles.push({ path: 'ingress.yaml', content: snap.ingress })
    }
    const pkgManifests = snap.manifests.filter(
      m =>
        m.name.toLowerCase() === 'package.json' || m.name.toLowerCase().endsWith('/package.json'),
    )
    // Prioritized snapshot selection still drops files past its budget: surface it instead of truncating silently.
    if (snap.walkStats.maxFiles !== undefined)
      recordTruncationEntry(
        truncations,
        'repo_graph_files',
        snap.walkStats.maxFiles,
        snap.walkStats.filesObserved ?? 0,
      )
    recordTruncationEntry(truncations, 'repo_manifests', MAX_REPO_MANIFESTS, pkgManifests.length)
    recordTruncationEntry(
      truncations,
      'repo_compose_files',
      MAX_REPO_COMPOSE_FILES,
      composeObserved,
    )
    recordTruncationEntry(
      truncations,
      'repo_ingress_files',
      MAX_REPO_INGRESS_FILES,
      ingressObserved,
    )
    if (
      sourceFiles.length === 0 &&
      dockerfiles.length === 0 &&
      composeFiles.length === 0 &&
      ingressFiles.length === 0
    )
      return null
    return {
      inputs: {
        sourceFiles,
        dockerfiles,
        manifests: pkgManifests
          .slice(0, MAX_REPO_MANIFESTS)
          .map(m => ({ path: m.name, content: m.content })),
        ...(snap.compose !== undefined ? { compose: snap.compose } : {}),
        composeFiles,
        ...(snap.ingress !== undefined ? { ingress: snap.ingress } : {}),
        ingressFiles,
        mountedRepos: [...snap.mountedRepos],
        truncations,
      },
      precomputedGraph: snap.programGraph,
    }
  }
  if (!input.reposDir) return null
  const inputs = collectRepoGraphInputs(input.reposDir, input.maxFiles)
  if (!inputs) return null
  return { inputs }
}

function finalizeRepoProgramGraphExtraction(
  inputs: RepoGraphInputs,
  graph: ProgramGraph,
  origins: readonly string[],
  recentDiffSignals?: readonly CommitDiffSignal[],
  precomputedOriginMappings?: ServiceOriginMapping[],
): RepoProgramGraphExtraction {
  const {
    ADMIN_CHAIN_RE,
    GLOBAL_AUTH_GUARD_RE,
    TENANT_CHAIN_RE,
    capRankedRepoRoutes,
    detectSinksAndGuards,
    scoreEndpointRisk,
  } = phase0Host()
  const services = discoverGraphServices(inputs)
  // C10-A: services with no compose/ingress/port evidence get a second chance via the shared name-token origin matcher.
  const originMappings = bindUnmappedServicesByName(
    precomputedOriginMappings ??
      (services.length ? mapServicesToOrigins(monorepoOriginInput(services, origins, inputs)) : []),
    origins,
  )
  const filesByPath = new Map(inputs.sourceFiles.map(file => [file.path, file.content])),
    vacuousGuards = collectVacuousGuardNames(inputs.sourceFiles) // body-inspected
  const globalGuards = graph.globalMiddleware.filter(
    name =>
      ADMIN_CHAIN_RE.test(name) || TENANT_CHAIN_RE.test(name) || GLOBAL_AUTH_GUARD_RE.test(name),
  )
  const routeOrigins: Record<string, RouteOriginResolution> = {}
  const routes: StaticExtractedRoute[] = []
  for (const route of graph.routes) {
    // Multiplexed protocol operations (`POST /graphql#gql:query:x`) keep their operation identity on the static route key.
    const pathTemplate = normalizeDiscoveryTemplate(route.path) + operationSuffixOf(route.path)
    const guards = (route.guards.length ? route.guards : globalGuards).filter(
      guard => !isVacuousGuardLabel(guard, vacuousGuards),
    ) // a vacuous body never guards
    const authClass = authClassFromGuards(guards)
    const authRequirement = authRequirementFromGuards(guards, authClass)
    const tenantGuards = guards.filter(guard => TENANT_CHAIN_RE.test(guard))
    const ownershipGuard = tenantGuards.length ? tenantGuards.join(',') : null
    const fileCode = filesByPath.get(route.file) ?? ''
    const sinkMeta = detectSinksAndGuards(fileCode)
    const resolved = resolveRouteOrigin(route.file, originMappings, origins)
    const key = `${route.method.toUpperCase()} ${pathTemplate}`
    if (
      !routeOrigins[key] ||
      routeOrigins[key]!.confidence === 'fallback' ||
      routeOrigins[key]!.confidence === 'unmapped'
    ) {
      routeOrigins[key] = resolved
    }
    routes.push({
      method: route.method.toUpperCase(),
      pathTemplate,
      framework: route.framework,
      authRequirement,
      ownershipGuard,
      sinkKinds: sinkMeta.sinkKinds,
      riskScore: scoreEndpointRisk(
        route.method,
        pathTemplate,
        sinkMeta.sinkKinds,
        authClass === 'unguarded' ? 'none' : null,
      ),
      params: routeParamsFromGraph(route),
      codeLocation: {
        // repo-relative file: `${repo}/${file}` never doubles the opaque `local/<hash>/` mount prefix
        ...repoRelativeCodeLocation(route.file, inputs.mountedRepos),
        startLine: Math.max(1, route.handlerLine ?? route.line),
        endLine: Math.max(1, route.handlerLine ?? route.line) + 3,
      },
      extraction: 'ast',
      authClass,
      guards: [...guards],
      middleware: [...route.middleware],
      mountedFrom: [...route.mountedFrom],
      ...(resolved.service ? { service: resolved.service } : {}),
      ...(resolved.origin ? { origin: resolved.origin } : {}),
      originConfidence: resolved.confidence,
      routeId: route.id,
    })
  }
  const baseHypotheses = deriveCodeToRuntimeHypotheses(graph, {
    ...(recentDiffSignals?.length ? { recentDiffSignals } : {}),
    vacuousGuards,
  })
  const hypotheses: CodeToRuntimeHypothesis[] = [...baseHypotheses]
  // When mounted repos have extracted AST routes that did not trigger the narrow intra-file sink
  // rules in `deriveCodeToRuntimeHypotheses` (common in multi-repo workspaces with external SDK
  // sinks or Next.js/Express route handlers), seed grounded route-bound hypotheses for unguarded
  // sink-bearing or high-risk routes so `phase0.code_slices` attaches real bounded slices.
  if (graph.routes.length > 0 && hypotheses.length === 0) {
    const coveredRouteIds = new Set(
      hypotheses.map(h => h.routeId).filter((id): id is string => Boolean(id)),
    )
    const graphRouteById = new Map(graph.routes.map(r => [r.id, r]))
    const rankedRoutes = capRankedRepoRoutes(
      [...routes]
        .filter(r => r.routeId && graphRouteById.has(r.routeId) && !coveredRouteIds.has(r.routeId))
        .sort(
          (a, b) =>
            (b.sinkKinds.length > 0 ? 1 : 0) - (a.sinkKinds.length > 0 ? 1 : 0) ||
            (a.authClass === 'unguarded' ? 0 : 1) - (b.authClass === 'unguarded' ? 0 : 1) ||
            b.riskScore - a.riskScore ||
            a.pathTemplate.localeCompare(b.pathTemplate),
        ),
    )
    for (const r of rankedRoutes) {
      const gr = graphRouteById.get(r.routeId!)!
      const primarySink = r.sinkKinds[0]
      const mappedSink =
        primarySink === 'db_query'
          ? ('db_query' as const)
          : primarySink === 'command_exec'
            ? ('command' as const)
            : primarySink === 'outbound_fetch'
              ? ('outbound_fetch' as const)
              : primarySink === 'file_io'
                ? ('file' as const)
                : primarySink === 'redirect'
                  ? ('redirect' as const)
                  : undefined
      hypotheses.push({
        id: `hyp:route:${gr.id}`,
        kind: 'unauthenticated_sink',
        severity: mappedSink === 'db_query' || mappedSink === 'command' ? 'high' : 'medium',
        confidence: mappedSink ? 0.62 : 0.52,
        framework: gr.framework,
        method: gr.method,
        path: gr.path,
        file: gr.file,
        line: gr.line,
        ...(mappedSink ? { sinkKind: mappedSink } : {}),
        routeId: gr.id,
        rationale: mappedSink
          ? `Mounted route ${gr.method} ${gr.path} (${gr.file}:${gr.line}) contains ${mappedSink} sink evidence (${r.authClass ?? 'unguarded'}).`
          : `Mounted route ${gr.method} ${gr.path} (${gr.file}:${gr.line}) extracted from workspace Program Graph (${r.authClass ?? 'unguarded'}).`,
        evidence: [
          `repo=${r.codeLocation.repo}`,
          `guards=[${gr.guards.join(', ')}]`,
          ...(r.sinkKinds.length ? [`sinks=[${r.sinkKinds.join(', ')}]`] : []),
        ],
        probeClass:
          mappedSink === 'outbound_fetch'
            ? 'ssrf'
            : mappedSink === 'db_query' || mappedSink === 'command'
              ? 'injection'
              : r.authClass === 'unguarded'
                ? 'auth_bypass'
                : 'bola_bfla',
      })
    }
  }
  return {
    graph,
    routes,
    frameworks: [...new Set(graph.routes.map(route => route.framework))],
    hypotheses,
    originMappings,
    routeOrigins,
    warnings: [...graph.warnings],
    truncations: [...inputs.truncations],
  }
}

/**
 * AST-primary route extraction for a mounted/synced repo. Returns `null` when no repository
 * source is present so callers fall back to the regex scanner unchanged.
 */
export function buildRepoProgramGraphExtraction(input: {
  reposDir?: string
  origins: readonly string[]
  maxFiles?: number
  /** Security-relevant commit signals (from the graph producer) folded into hypotheses. */
  recentDiffSignals?: readonly CommitDiffSignal[]
  /** Optional Phase A StaticWorkspaceSnapshot (reuses cached files + ProgramGraph without walking disk). */
  staticSnapshot?: StaticWorkspaceSnapshot
}): RepoProgramGraphExtraction | null {
  const prepared = collectGraphExtractionInputs(input)
  if (!prepared) return null
  const graph =
    prepared.precomputedGraph ??
    extractProgramGraph({
      files: prepared.inputs.sourceFiles,
      repo: prepared.inputs.mountedRepos.join(',') || undefined,
    })
  return finalizeRepoProgramGraphExtraction(
    prepared.inputs,
    graph,
    input.origins,
    input.recentDiffSignals,
  )
}

/**
 * Worker-isolated async variant of `extractRepoProgramGraph` offloading untrusted source
 * scanning into `UntrustedComputePool` so large/hostile repos cannot stall the event loop.
 * Uses a generous bounded worker timeout and falls back to per-repo partitioning if a giant
 * multi-repo workspace overflows a single worker isolate so `phase0.code_slices` stays populated.
 */
export async function extractRepoProgramGraphInWorker(input: {
  reposDir?: string
  origins: readonly string[]
  maxFiles?: number
  recentDiffSignals?: readonly CommitDiffSignal[]
  staticSnapshot?: StaticWorkspaceSnapshot
  signal?: AbortSignal
}): Promise<RepoProgramGraphExtraction | null> {
  const prepared = collectGraphExtractionInputs(input)
  if (!prepared) return null
  const usePrecomputed =
    prepared.precomputedGraph &&
    (prepared.precomputedGraph.routes.length > 0 || prepared.inputs.sourceFiles.length === 0)
  let graph: ProgramGraph
  if (usePrecomputed) {
    graph = prepared.precomputedGraph!
  } else if (
    estimateSourceFilesPayloadBytes(prepared.inputs.sourceFiles) >
    PROGRAM_GRAPH_WORKER_PAYLOAD_BUDGET_BYTES
  ) {
    // Over the inline worker IPC budget: byte-budgeted chunked handoff instead of a hard failure.
    const chunked = await extractProgramGraphInPayloadChunks({
      files: prepared.inputs.sourceFiles,
      mountedRepos: prepared.inputs.mountedRepos,
      repoLabel: prepared.inputs.mountedRepos.join(',') || undefined,
      timeoutMs: MULTI_REPO_GRAPH_WORKER_TIMEOUT_MS,
      signal: input.signal,
    })
    graph = chunked.graph
  } else {
    const repoLabel = prepared.inputs.mountedRepos.join(',') || undefined
    let combined: ProgramGraph | null = null
    let combinedError: string | null = null
    try {
      combined = await extractProgramGraphInWorker(
        { files: prepared.inputs.sourceFiles, repo: repoLabel },
        { timeoutMs: MULTI_REPO_GRAPH_WORKER_TIMEOUT_MS, signal: input.signal },
      )
    } catch (err) {
      if (input.signal?.aborted || err instanceof UntrustedComputeAbortedError) throw err
      combinedError = err instanceof Error ? err.message : String(err)
    }
    const buckets = partitionSourceFilesByRepo(
      prepared.inputs.sourceFiles,
      prepared.inputs.mountedRepos,
    )
    if (combined && (combined.routes.length > 0 || buckets.length <= 1)) {
      graph = combined
    } else if (buckets.length > 1) {
      const parts: ProgramGraph[] = []
      const bucketWarnings: string[] = combinedError
        ? [
            `Combined ProgramGraph worker failed (${combinedError}); partitioned across ${buckets.length} repos.`,
          ]
        : []
      await runBoundedPool(
        buckets,
        2,
        async bucket => {
          if (input.signal?.aborted) return
          try {
            const part = await extractProgramGraphInWorker(
              { files: bucket.files, repo: bucket.repo },
              { timeoutMs: MULTI_REPO_GRAPH_WORKER_TIMEOUT_MS, signal: input.signal },
            )
            parts.push(part)
          } catch (err) {
            if (input.signal?.aborted || err instanceof UntrustedComputeAbortedError) throw err
            const msg = err instanceof Error ? err.message : String(err)
            bucketWarnings.push(`ProgramGraph worker skipped repo "${bucket.repo}": ${msg}`)
          }
        },
        () => Boolean(input.signal?.aborted),
      )
      graph = mergeProgramGraphs(parts, repoLabel)
      if (bucketWarnings.length > 0) {
        graph = { ...graph, warnings: [...graph.warnings, ...bucketWarnings] }
      }
    } else if (combined) {
      graph = combined
    } else {
      throw new Error(combinedError ?? 'ProgramGraph worker extraction failed')
    }
  }
  const services = discoverGraphServices(prepared.inputs)
  const originMappings = services.length
    ? await mapServicesToOriginsInWorker(
        monorepoOriginInput(services, input.origins, prepared.inputs),
        { timeoutMs: MULTI_REPO_GRAPH_WORKER_TIMEOUT_MS, signal: input.signal },
      )
    : []
  return finalizeRepoProgramGraphExtraction(
    prepared.inputs,
    graph,
    input.origins,
    input.recentDiffSignals,
    originMappings,
  )
}
