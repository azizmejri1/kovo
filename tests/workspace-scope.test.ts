/**
 * Deployed-app workspace scope: a single live origin receives only the deployed monorepo app + its workspace deps,
 * never the routes of undeployed sibling apps; single-app repos and non-discriminated monorepos fail open with full
 * route parity; the route-IR walker prunes out-of-scope app trees before they consume the `maxFiles` budget.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, describe } from 'node:test'
import { codeRoutesProviders } from '../src/server/discovery/providers/code-routes.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import {
  DEFAULT_ROUTE_IR_BUDGET,
  isPathInRelRoots,
  walkRouteIRFiles,
} from '../src/server/discovery/route-ir/walker.ts'
import type { DiscoveryEnv, SurfaceDelta } from '../src/server/discovery/spi.ts'
import {
  resolveDeployedWorkspaceScope,
  resolveWorkspaceRootScope,
} from '../src/server/discovery/workspace-scope.ts'
import { correlateRepoOrigins, detectRepoLayout } from '../src/server/engine/multirepo-layout.ts'
import { extractStaticTenantHeaders } from '../src/server/engine/matrix-sweep-tenant-headers.ts'

const ORIGIN = 'https://app.example.test'
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function fixture(files: Record<string, string>, base?: string): string {
  const root = base ?? mkdtempSync(join(tmpdir(), 'kovo-ws-scope-'))
  if (!base) roots.push(root)
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const pkg = (name: string, dependencies: Record<string, string> = {}): string =>
  JSON.stringify({ name, dependencies })

/** Deployed Remix + tRPC + Express app, undeployed Hono aux app, undeployed Next docs app, shared `packages/lib`. */
const MONOREPO: Record<string, string> = {
  'package.json': JSON.stringify({
    name: 'fx',
    private: true,
    workspaces: ['apps/*', 'packages/*'],
  }),
  Dockerfile:
    'FROM node:22\nCOPY apps/web ./apps/web\nCOPY packages ./packages\nCMD ["node","apps/web/server.js"]\n',
  'apps/web/package.json': pkg('@fx/web', {
    '@remix-run/node': '2',
    '@trpc/server': '11',
    express: '4',
    '@fx/lib': 'workspace:*',
  }),
  'apps/web/app/routes/projects.$id.tsx':
    'export async function loader() { return null }\nexport default function P() { return null }\n',
  'apps/web/server.ts':
    "import express from 'express'\nconst app = express()\n" +
    "app.get('/api/projects/:id', (req, res) => res.json({}))\napp.post('/api/projects', (req, res) => res.json({}))\napp.listen(3000)\n",
  'apps/web/src/tenant.ts':
    "export const h = (req: { headers: Record<string, string> }) => req.headers['x-org-id']\n",
  'apps/aux/package.json': pkg('@fx/aux', { hono: '4' }),
  'apps/aux/src/index.ts':
    "import { Hono } from 'hono'\nconst app = new Hono()\napp.get('/aux/jobs', c => c.json({}))\nexport default app\n",
  'apps/aux/src/tenant.ts':
    "export const h = (req: { headers: Record<string, string> }) => req.headers['x-workspace-id']\n",
  'apps/docs/package.json': pkg('@fx/docs', { next: '15', react: '19' }),
  'apps/docs/app/guides/page.tsx': 'export default function G() { return null }\n',
  'apps/docs/app/api/search/route.ts': 'export async function GET() { return Response.json({}) }\n',
  'packages/lib/package.json': pkg('@fx/lib'),
  'packages/lib/src/auth.ts':
    "import jwt from 'jsonwebtoken'\nexport const check = (t: string) => jwt.verify(t, 'k')\n",
}

async function codeRoutes(root: string, origins: readonly string[]): Promise<SurfaceDelta> {
  const [provider] = codeRoutesProviders({ root })
  assert.ok(provider)
  return provider.discover({ runId: 'ws-scope', origins: [...origins] }, {
    signal: new AbortController().signal,
  } as DiscoveryEnv)
}

describe('resolveDeployedWorkspaceScope', () => {
  test('single-origin monorepo keeps the deployed app + workspace dep closure and quarantines sibling apps', () => {
    const root = fixture(MONOREPO)
    const scope = resolveDeployedWorkspaceScope({
      repoDir: root,
      allowedOrigins: [ORIGIN],
      liveRoutes: ['/projects/7'],
    })
    assert.equal(scope.reason, 'scoped')
    assert.deepEqual(scope.allowedRelRoots, ['apps/web', 'packages/lib'])
    assert.deepEqual(scope.quarantined, ['apps/aux', 'apps/docs'])
    assert.deepEqual(scope.counts, { deployedApps: 1, quarantinedApps: 2, allowedRelRoots: 2 })
    assert.ok(scope.deployed[0]!.signals.some(s => s.startsWith('root-deploy-ref:')))
  })

  test('multi-origin targets, single-app repos and non-discriminated monorepos fail open', () => {
    const root = fixture(MONOREPO)
    assert.equal(
      resolveDeployedWorkspaceScope({
        repoDir: root,
        allowedOrigins: [ORIGIN, 'https://docs.example.test'],
      }).allowedRelRoots,
      null,
    )
    const twin = fixture({ ...MONOREPO, Dockerfile: 'FROM node:22\nCMD ["node","server.js"]\n' })
    const open = resolveDeployedWorkspaceScope({ repoDir: twin, allowedOrigins: [ORIGIN] })
    assert.equal(open.allowedRelRoots, null)
    assert.equal(open.reason, 'no_discriminating_signal')
  })
})

describe('code-routes provider workspace scope', () => {
  test('zero routes from undeployed sibling apps are stamped onto the single origin', async () => {
    const root = fixture(MONOREPO)
    const delta = await codeRoutes(root, [ORIGIN])
    const files = delta.endpoints.map(e => e.code?.file ?? '')
    assert.ok(files.length > 0 && files.every(f => f.startsWith('apps/web/')), files.join(','))
    assert.ok(delta.endpoints.every(e => e.origin === ORIGIN))
    assert.ok(!delta.endpoints.some(e => e.path.startsWith('/aux') || e.path === '/api/search'))
    const scopeTrunc = delta.truncations.find(t => t.budget === 'workspaceScope')
    assert.equal(scopeTrunc?.dropped, 2)
  })

  test('repos-dir layout re-roots the scope under each <owner>/<repo> mount', () => {
    const reposDir = mkdtempSync(join(tmpdir(), 'kovo-ws-repos-'))
    roots.push(reposDir)
    fixture(
      Object.fromEntries(Object.entries(MONOREPO).map(([k, v]) => [`acme/mono/${k}`, v])),
      reposDir,
    )
    const scope = resolveWorkspaceRootScope({ root: reposDir, allowedOrigins: [ORIGIN] })
    assert.deepEqual(scope.allowedRelRoots, ['acme/mono/apps/web', 'acme/mono/packages/lib'])
    assert.equal(scope.counts.quarantinedApps, 2)
  })

  test('single-app repo keeps 100% route parity (allowedRelRoots === null)', async () => {
    const root = fixture({
      'package.json': pkg('solo', { express: '4' }),
      'src/server.ts':
        "import express from 'express'\nconst app = express()\napp.get('/a', (q, s) => s.end())\n" +
        "app.put('/b/:id', (q, s) => s.end())\napp.delete('/c/:id', (q, s) => s.end())\napp.listen(1)\n",
    })
    assert.equal(
      resolveDeployedWorkspaceScope({ repoDir: root, allowedOrigins: [ORIGIN] }).allowedRelRoots,
      null,
    )
    assert.equal(
      resolveWorkspaceRootScope({ root, allowedOrigins: [ORIGIN] }).allowedRelRoots,
      null,
    )
    const unscoped = extractRouteGuardIR({ root }).records.filter(r => r.protocol === 'http')
    const delta = await codeRoutes(root, [ORIGIN])
    assert.equal(unscoped.length, 3)
    assert.equal(delta.endpoints.length, unscoped.length)
    assert.ok(!delta.truncations.some(t => t.budget === 'workspaceScope'))
  })
})

describe('route-IR walker allowedRelRoots', () => {
  test('excluded sibling app trees never consume the maxFiles budget', () => {
    const files: Record<string, string> = {
      'tsconfig.json': '{}',
      'apps/web/a.ts': 'export const a = 1\n',
      'apps/web/b.ts': 'export const b = 1\n',
    }
    for (let i = 0; i < 40; i++) files[`apps/aaa-sibling/f${i}.ts`] = 'export const x = 1\n'
    const root = fixture(files)
    const budget = { ...DEFAULT_ROUTE_IR_BUDGET, maxFiles: 2 }
    const unscoped = walkRouteIRFiles(root, budget)
    assert.ok(unscoped.truncated.some(t => t.budget === 'maxFiles'))
    assert.ok(!unscoped.files.some(f => f.path.startsWith('apps/web/')))
    const scoped = walkRouteIRFiles(root, budget, undefined, ['apps/web'])
    assert.deepEqual(
      scoped.files.map(f => f.path),
      ['apps/web/a.ts', 'apps/web/b.ts'],
    )
    assert.deepEqual(scoped.truncated, [])
    assert.deepEqual(
      scoped.configs.map(c => c.path),
      ['tsconfig.json'],
    )
  })

  test('isPathInRelRoots admits scoped trees + ancestor-level config, rejects sibling apps', () => {
    const r = ['apps/web', 'packages/lib']
    assert.equal(isPathInRelRoots('apps/web/src/x.ts', r, false), true)
    assert.equal(isPathInRelRoots('apps', r, true), true)
    assert.equal(isPathInRelRoots('tsconfig.json', r, false), true)
    assert.equal(isPathInRelRoots('apps/webhooks', r, true), false)
    assert.equal(isPathInRelRoots('apps/docs/page.tsx', r, false), false)
    assert.equal(isPathInRelRoots('scripts', r, true), false)
    assert.equal(isPathInRelRoots('anything/at/all.ts', null, false), true)
  })
})

describe('engine consumers', () => {
  test('single-layout single-origin monorepo correlation binds the deployed app instead of returning []', () => {
    const root = fixture(MONOREPO)
    const bindings = correlateRepoOrigins({
      rootDir: root,
      layout: detectRepoLayout(root),
      allowedOrigins: [ORIGIN],
    })
    assert.deepEqual(
      bindings.map(b => b.relRoot),
      ['apps/web', 'packages/lib'],
    )
    assert.ok(bindings.every(b => b.origins.length === 1 && b.origins[0] === ORIGIN))
  })

  test('tenant-header scan honours allowedRelRoots', () => {
    const root = fixture(MONOREPO)
    assert.deepEqual([...extractStaticTenantHeaders(root).headers].sort(), [
      'x-org-id',
      'x-workspace-id',
    ])
    assert.deepEqual(extractStaticTenantHeaders(root, ['apps/web', 'packages/lib']).headers, [
      'x-org-id',
    ])
  })
})
