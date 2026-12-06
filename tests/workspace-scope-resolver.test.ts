/**
 * Server + frontend monorepo workspace scope: a backend server package (NestJS + GraphQL + ORM) is never quarantined
 * just because a Next.js marketing / website sibling out-scores it on route overlap; live API / GraphQL evidence
 * retains the server next to the matched web unit, and ambiguous server-vs-frontend discrimination fails open.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, describe } from 'node:test'
import { resolveDeployedWorkspaceScope } from '../src/server/discovery/workspace-scope.ts'

const ORIGIN = 'https://app.example.test'
const SERVER = 'packages/app-server'
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function fixture(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ws-server-'))
  roots.push(root)
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const pkg = (name: string, dependencies: Record<string, string> = {}): string =>
  JSON.stringify({ name, dependencies })

/** NestJS+GraphQL+TypeORM server, Vite/React front, Next.js website, Storybook UI kit (no app names in the resolver). */
const MONOREPO: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'mono', private: true, workspaces: ['packages/*'] }),
  [`${SERVER}/package.json`]: pkg('app-server', {
    '@nestjs/core': '10',
    '@nestjs/graphql': '12',
    graphql: '16',
    typeorm: '0.3',
    'app-shared': 'workspace:*',
  }),
  [`${SERVER}/src/engine/workspace.resolver.ts`]:
    "import { Resolver, Query } from '@nestjs/graphql'\n@Resolver()\nexport class W { @Query() w() { return 1 } }\n",
  [`${SERVER}/src/main.ts`]:
    "import { NestFactory } from '@nestjs/core'\nexport const boot = () => NestFactory.create({} as never)\n",
  'packages/app-front/package.json': pkg('app-front', {
    react: '18',
    'react-dom': '18',
    vite: '5',
    '@apollo/client': '3',
    graphql: '16',
  }),
  'packages/app-front/index.html': '<div id="root"></div>\n',
  'packages/app-front/src/main.tsx': 'export const App = () => null\n',
  'packages/app-website/package.json': pkg('app-website', { next: '14', react: '18' }),
  'packages/app-website/src/app/api/enterprise/checkout/route.ts':
    'export async function POST() { return Response.json({}) }\n',
  'packages/app-website/src/app/pricing/page.tsx': 'export default function P() { return null }\n',
  'packages/app-website/src/app/releases/page.tsx': 'export default function R() { return null }\n',
  'packages/app-ui/package.json': pkg('app-ui', { storybook: '8', react: '18' }),
  'packages/app-ui/src/button.tsx': 'export const Button = () => null\n',
  'packages/app-shared/package.json': pkg('app-shared'),
  'packages/app-shared/src/index.ts': 'export const x = 1\n',
}

/** Live surface the website matches on route overlap (its `/api/*` tree), plus the server's GraphQL endpoints. */
const LIVE = ['/api/enterprise/checkout', '/pricing', '/releases', '/graphql', '/metadata']
const HINTS = ['nestjs', 'nextjs', 'graphql']

function assertServerKept(scope: ReturnType<typeof resolveDeployedWorkspaceScope>): void {
  if (scope.allowedRelRoots === null) return
  assert.ok(scope.allowedRelRoots.includes(SERVER), `server root kept: ${scope.allowedRelRoots}`)
}

describe('resolveDeployedWorkspaceScope server + frontend monorepo', () => {
  test('live GraphQL target with a GraphQL-client front fails open (server never dropped)', () => {
    const scope = resolveDeployedWorkspaceScope({
      repoDir: fixture(MONOREPO),
      allowedOrigins: [ORIGIN],
      liveRoutes: LIVE,
      frameworkHints: HINTS,
    })
    assertServerKept(scope)
  })

  test('live GraphQL target scopes to the NestJS server + matched website and quarantines the docs sibling', () => {
    const scope = resolveDeployedWorkspaceScope({
      repoDir: fixture({
        ...MONOREPO,
        'packages/app-front/package.json': pkg('app-front', {
          react: '18',
          'react-dom': '18',
          vite: '5',
        }),
        'packages/app-docs/package.json': pkg('app-docs', { next: '14', react: '18' }),
        'packages/app-docs/src/app/guides/page.tsx':
          'export default function G() { return null }\n',
      }),
      allowedOrigins: [ORIGIN],
      liveRoutes: LIVE,
      frameworkHints: HINTS,
    })
    assert.equal(scope.reason, 'scoped')
    assert.deepEqual(scope.allowedRelRoots, [SERVER, 'packages/app-shared', 'packages/app-website'])
    assert.equal(scope.counts.quarantinedApps, 1)
    const server = scope.deployed.find(d => d.relRoot === SERVER)
    assert.ok(server?.signals.some(s => s.startsWith('live-backend:')))
  })

  test('website-only route overlap still retains the server when live GraphQL is observed', () => {
    const scope = resolveDeployedWorkspaceScope({
      repoDir: fixture(MONOREPO),
      allowedOrigins: [ORIGIN],
      liveRoutes: [...LIVE.slice(0, 3), '/graphql'],
    })
    assertServerKept(scope)
    assert.ok(
      scope.allowedRelRoots === null || scope.allowedRelRoots.includes('packages/app-website'),
    )
  })

  test('NestJS framework hint alone retains the server root', () => {
    const scope = resolveDeployedWorkspaceScope({
      repoDir: fixture(MONOREPO),
      allowedOrigins: [ORIGIN],
      liveRoutes: LIVE.slice(1, 3),
      frameworkHints: ['nestjs'],
    })
    assertServerKept(scope)
  })

  test('ambiguous frontend-only evidence fails open instead of dropping the server', () => {
    const scope = resolveDeployedWorkspaceScope({
      repoDir: fixture(MONOREPO),
      allowedOrigins: [ORIGIN],
      liveRoutes: ['/pricing', '/releases'],
    })
    assert.equal(scope.allowedRelRoots, null)
    assert.equal(scope.reason, 'ambiguous_server_frontend')
  })

  test('server is never quarantined across every live-evidence permutation', () => {
    const root = fixture(MONOREPO)
    for (let mask = 0; mask < 1 << LIVE.length; mask++) {
      for (const frameworkHints of [[], HINTS, ['nextjs']]) {
        const scope = resolveDeployedWorkspaceScope({
          repoDir: root,
          allowedOrigins: [ORIGIN],
          liveRoutes: LIVE.filter((_, i) => mask & (1 << i)),
          frameworkHints,
        })
        assertServerKept(scope)
      }
    }
  })

  test('a single unambiguous root deploy reference to the website still excludes the server', () => {
    const scope = resolveDeployedWorkspaceScope({
      repoDir: fixture({
        ...MONOREPO,
        Dockerfile: 'FROM node:22\nCOPY packages/app-website ./w\nCMD ["node","w/server.js"]\n',
      }),
      allowedOrigins: [ORIGIN],
      liveRoutes: ['/pricing', '/releases'],
    })
    assert.equal(scope.reason, 'scoped')
    assert.deepEqual(scope.allowedRelRoots, ['packages/app-website'])
  })
})
