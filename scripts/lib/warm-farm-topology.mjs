#!/usr/bin/env node
/**
 * warm-farm-topology: the ONE source of truth for which headless pool node is each warm-farm app's home.
 *
 * File: `KOVO_WARM_FARM_TOPOLOGY`, else `${KOVO_STATE_DIR:-~/.config/kovo}/warm-farm-topology.json`
 * (schema `warm-farm-topology/v1`: `nodes.<name>.{apps, role, maxStandingContainers}` + optional `appToNode`).
 * A missing file resolves to `DEFAULT_TOPOLOGY` (deterministic 4 + 4 + 0 fallback over all 3 headless
 * workers); a malformed file throws `TopologyError` (fail closed, never a silent fallback). Under the
 * `node --test` runner the operator's real file is ignored unless `KOVO_WARM_FARM_TOPOLOGY` points at a test
 * fixture (hermetic, like pool-leases).
 *
 * Routing is per-node SSH: the node name is the ssh host every caller targets. A remote `DOCKER_HOST`
 * (ssh:// / tcp:// / http(s)://) is refused by `assertNoRemoteDockerHost` so no caller drives a
 * remote Docker daemon from this box.
 *
 * CLI (used by scripts/sync-warm-farm.sh): `node scripts/lib/warm-farm-topology.mjs nodes` prints the
 * headless nodes one per line; `... home <app>` prints that app's home node. Exit 1 malformed, 2 usage.
 * Zero dependencies.
 */
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export const TOPOLOGY_SCHEMA = 'warm-farm-topology/v1'
const NODE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const APP_RE = /^[a-z0-9][a-z0-9-]{0,62}$/
const TWIN_SUFFIX_RE = /-(?:twin|clean)$/
const ROLES = new Set(['headless', 'interactive'])
const REMOTE_DOCKER_RE = /^(?:ssh|tcp|https?):\/\//i

export class TopologyError extends Error {}

/** Every headless pool worker (pool-profiles DEFAULT_POOL); kovo-worker-3 homes no app yet (slot + sync capacity). */
const FALLBACK_NODES = Object.freeze({
  'kovo-worker-1': ['formbricks', 'documenso', 'directus', 'twenty'],
  'kovo-worker-2': ['chatwoot', 'label-studio', 'xwiki', 'grafana'],
  'kovo-worker-3': [],
})

/** Standing warm-container cap per headless node when no operator topology file sets one. */
const DEFAULT_MAX_STANDING_CONTAINERS = 25

const deepFreeze = obj => {
  for (const v of Object.values(obj)) if (v && typeof v === 'object') deepFreeze(v)
  return Object.freeze(obj)
}

/** Deterministic fallback when no topology file exists. */
export const DEFAULT_TOPOLOGY = deepFreeze(
  parseTopology({
    schema: TOPOLOGY_SCHEMA,
    nodes: Object.fromEntries(
      Object.entries(FALLBACK_NODES).map(([n, apps]) => [
        n,
        { apps, role: 'headless', maxStandingContainers: DEFAULT_MAX_STANDING_CONTAINERS },
      ]),
    ),
  }),
)

/** Strip the clean-twin suffix: `grafana-twin` / `grafana-clean` -> `grafana`. */
export const baseApp = target => String(target).replace(TWIN_SUFFIX_RE, '')

export function topologyPath(env = process.env) {
  if (env.KOVO_WARM_FARM_TOPOLOGY) return resolve(env.KOVO_WARM_FARM_TOPOLOGY)
  const stateDir = env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo')
  return join(stateDir, 'warm-farm-topology.json')
}

function parseNode(name, raw, where) {
  if (!NODE_RE.test(name)) throw new TopologyError(`${where}: invalid node name`)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    throw new TopologyError(`${where}: node ${name} must be an object`)
  const role = raw.role ?? 'headless'
  if (!ROLES.has(role)) throw new TopologyError(`${where}: node ${name} has an unknown role`)
  const apps = raw.apps ?? []
  if (!Array.isArray(apps) || apps.some(a => typeof a !== 'string' || !APP_RE.test(a)))
    throw new TopologyError(`${where}: node ${name} apps must be app names`)
  const cap = raw.maxStandingContainers ?? null
  if (cap !== null && !(Number.isInteger(cap) && cap > 0))
    throw new TopologyError(
      `${where}: node ${name} maxStandingContainers must be a positive integer`,
    )
  return { apps: [...apps], role, maxStandingContainers: cap }
}

/**
 * Validate + normalize. Every app has exactly one home node; an `appToNode` entry must agree with the
 * node's `apps` list (an entry only in `appToNode` is folded into that node's apps).
 */
export function parseTopology(raw, where = 'warm-farm-topology') {
  if (!raw || typeof raw !== 'object' || raw.schema !== TOPOLOGY_SCHEMA)
    throw new TopologyError(`${where}: expected schema ${TOPOLOGY_SCHEMA}`)
  const entries = Object.entries(raw.nodes ?? {})
  if (entries.length === 0) throw new TopologyError(`${where}: nodes must not be empty`)
  const nodes = Object.fromEntries(entries.map(([n, v]) => [n, parseNode(n, v, where)]))
  const appToNode = {}
  for (const [name, node] of Object.entries(nodes))
    for (const app of node.apps) {
      if (appToNode[app]) throw new TopologyError(`${where}: app ${app} has two home nodes`)
      appToNode[app] = name
    }
  for (const [app, name] of Object.entries(raw.appToNode ?? {})) {
    if (!APP_RE.test(app) || !nodes[name])
      throw new TopologyError(`${where}: appToNode entry for ${app} names an unknown node`)
    if (appToNode[app] && appToNode[app] !== name)
      throw new TopologyError(`${where}: appToNode disagrees with nodes for ${app}`)
    if (!appToNode[app]) nodes[name].apps.push(app)
    appToNode[app] = name
  }
  return { schema: TOPOLOGY_SCHEMA, nodes, appToNode }
}

/** Resolve the active topology: `{ ...topology, source: 'file' | 'fallback', path }`. */
export function loadWarmFarmTopology({
  env = process.env,
  readFile = p => readFileSync(p, 'utf8'),
} = {}) {
  const path = topologyPath(env)
  const underTest = env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT
  const hermetic = Boolean(underTest) && !env.KOVO_WARM_FARM_TOPOLOGY
  if (hermetic) return { ...DEFAULT_TOPOLOGY, source: 'fallback', path }
  let text
  try {
    text = readFile(path)
  } catch (err) {
    if (err?.code === 'ENOENT') return { ...DEFAULT_TOPOLOGY, source: 'fallback', path }
    throw new TopologyError(`${path}: unreadable (${err?.code ?? 'error'})`)
  }
  let raw
  try {
    raw = JSON.parse(text)
  } catch {
    throw new TopologyError(`${path}: not valid JSON`)
  }
  return { ...parseTopology(raw, path), source: 'file', path }
}

/** Every headless node, in topology order (the only nodes warm-farm work may be routed to). */
export function headlessNodes(topology) {
  return Object.entries(topology.nodes)
    .filter(([, n]) => n.role === 'headless')
    .map(([name]) => name)
}

/** `{ [node]: maxStandingContainers }` for every headless node that sets a standing-container cap. */
export function standingContainerCaps(topology) {
  const caps = {}
  for (const name of headlessNodes(topology)) {
    const cap = topology.nodes[name].maxStandingContainers
    if (cap !== null && cap !== undefined) caps[name] = cap
  }
  return caps
}

/** Every pinned app, grouped by home node in topology order. */
export function topologyApps(topology) {
  return headlessNodes(topology).flatMap(n => topology.nodes[n].apps)
}

/** Home node of a target (`<app>`, `<app>-twin`, `<app>-clean`), or null when the app is unpinned. */
export function homeNodeFor(topology, target) {
  return topology.appToNode[baseApp(target)] ?? null
}

/** Fail closed when DOCKER_HOST points at a remote daemon: warm-farm work routes per node over SSH only. */
export function assertNoRemoteDockerHost(env = process.env) {
  if (REMOTE_DOCKER_RE.test(String(env.DOCKER_HOST ?? '').trim()))
    throw new TopologyError('remote DOCKER_HOST is refused: route warm-farm work per node over ssh')
}

function main(argv) {
  const [cmd, arg] = argv
  try {
    const topology = loadWarmFarmTopology()
    if (cmd === 'nodes' && arg === undefined)
      return void process.stdout.write(`${headlessNodes(topology).join('\n')}\n`)
    if (cmd === 'home' && arg && APP_RE.test(baseApp(arg))) {
      const node = homeNodeFor(topology, arg)
      if (!node) throw new TopologyError(`app ${baseApp(arg)} has no home node`)
      return void process.stdout.write(`${node}\n`)
    }
    process.stderr.write('usage: node scripts/lib/warm-farm-topology.mjs nodes | home <app>\n')
    process.exitCode = 2
  } catch (err) {
    if (!(err instanceof TopologyError)) throw err
    process.stderr.write(`warm-farm-topology: ${err.message}\n`)
    process.exitCode = 1
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url)
  main(process.argv.slice(2))
