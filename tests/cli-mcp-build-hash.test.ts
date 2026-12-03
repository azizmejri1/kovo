/**
 * CLI / MCP server-function hash drift contract.
 *
 * `packages/cli` (the `kovo` CLI and its MCP server) calls the web app's TanStack Start server functions
 * over `/_serverFn/<id>` using ids it computes itself (`serverFnId`: SHA-256 of
 * `<module>--<name>_createServerFn_handler`). If a handler is renamed or moved to another module, the
 * production build mints a new id and every CLI/MCP call 404s at runtime. This test pins every id the
 * CLI references (`SERVER_FN_MODULES` + `EXTRA_SERVER_FNS`) against the real production bundle.
 *
 * Needs `build/server/server.js` (`npm run build`; worker-gate and CI build before the fast suites).
 * On a fresh checkout without a build it skips with a note instead of failing.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const SERVER_BUNDLE = join(ROOT, 'build/server/server.js')
const SKIP = existsSync(SERVER_BUNDLE) ? false : 'build/server/server.js not built (run `npm run build`); skipping bundle hash contract'

type PinnedFn = { name: string; module: string; id: string }

// Dynamic file-URL import: the zero-dependency .mjs CLI package ships no type declarations.
const loadCliModule = (rel: string): Promise<unknown> => import(pathToFileURL(join(ROOT, 'packages/cli/src', rel)).href)

async function pinnedServerFns(): Promise<PinnedFn[]> {
  const wire = await loadCliModule('wire.mjs') as {
    SERVER_FN_MODULES: Readonly<Record<string, string>>
    serverFnId: (name: string, module?: string) => string
  }
  const rpc = await loadCliModule('rpc.mjs') as {
    EXTRA_SERVER_FNS: Readonly<Record<string, { module: string; method: string }>>
    resolveServerFn: (name: string) => { id: string; module: string } | null
  }
  const pinned: PinnedFn[] = [
    ...Object.entries(wire.SERVER_FN_MODULES).map(([name, module]) => ({ name, module, id: wire.serverFnId(name) })),
    ...Object.entries(rpc.EXTRA_SERVER_FNS).map(([name, extra]) => ({ name, module: extra.module, id: wire.serverFnId(name, extra.module) })),
  ]
  // The resolver the CLI/MCP actually calls must agree with the pinned tables.
  for (const fn of pinned) assert.equal(rpc.resolveServerFn(fn.name)?.id, fn.id, `resolveServerFn(${fn.name}) matches its pinned id`)
  return pinned
}

/** Parse the production server-function manifest: `"<sha256>": { functionName: "<name>_createServerFn_handler", importer: () => import("./assets/<chunk>.js") }`. */
function bundleManifest(source: string): Map<string, { functionName: string; chunk: string | null }> {
  const manifest = new Map<string, { functionName: string; chunk: string | null }>()
  const entry = /"([0-9a-f]{64})":\s*\{\s*functionName:\s*"([A-Za-z0-9_$]+)"\s*,\s*importer:\s*\(\)\s*=>\s*import\(\s*"([^"]+)"\s*\)/g
  for (const m of source.matchAll(entry)) manifest.set(m[1]!, { functionName: m[2]!, chunk: m[3] ?? null })
  return manifest
}

test('every CLI/MCP pinned server-function id exists in the production bundle with the same handler', { skip: SKIP }, async () => {
  const pinned = await pinnedServerFns()
  assert.ok(pinned.length >= 10, `expected the full CLI server-function table, got ${pinned.length}`)
  const source = readFileSync(SERVER_BUNDLE, 'utf8')
  const manifest = bundleManifest(source)
  assert.ok(manifest.size > 0, 'server-function manifest parsed from build/server/server.js (bundle format changed?)')

  const drift: string[] = []
  for (const fn of pinned) {
    const entry = manifest.get(fn.id)
    if (!entry) {
      drift.push(`${fn.name} (${fn.module}) id ${fn.id.slice(0, 12)}… missing from build/server/server.js`)
      continue
    }
    if (entry.functionName !== `${fn.name}_createServerFn_handler`) {
      drift.push(`${fn.name} id maps to ${entry.functionName} in the bundle`)
      continue
    }
    // The handler chunk must register the same id from the same source module.
    const chunkPath = entry.chunk ? join(dirname(SERVER_BUNDLE), entry.chunk) : null
    const chunk = chunkPath && existsSync(chunkPath) ? readFileSync(chunkPath, 'utf8') : ''
    const registration = new RegExp(`id:\\s*"${fn.id}",\\s*name:\\s*"([^"]+)",\\s*filename:\\s*"([^"]+)"`).exec(chunk)
    if (!registration) drift.push(`${fn.name} handler registration not found in ${entry.chunk ?? '<no chunk>'}`)
    else if (registration[1] !== fn.name || registration[2] !== fn.module) {
      drift.push(`${fn.name} registered as ${registration[1]} in ${registration[2]} (CLI pins ${fn.module})`)
    }
  }
  assert.deepEqual(drift, [], `CLI/MCP server-function ids drifted from the production build:\n${drift.join('\n')}\nUpdate packages/cli/src/{wire,rpc}.mjs.`)
})
