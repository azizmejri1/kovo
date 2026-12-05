/**
 * Clone / workspace stage split of `github-repo-sync.ts`: the facade re-exports the moved stages by
 * identity, binds its repo-content policy (path classification, dependency parsing, spec windows, env
 * and raw-`fetch` fallbacks) into the host port at load, and the moved clone + REST sync pipelines
 * still compose that policy end to end.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import * as facade from '../src/server/remediation/github-repo-sync.ts'
import * as clone from '../src/server/remediation/github-repo-sync-clone.ts'
import { githubRepoSyncHost } from '../src/server/remediation/github-repo-sync-host.ts'
import * as workspace from '../src/server/remediation/github-repo-sync-workspace.ts'

function makeTempDir(t: test.TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeTestPat(dir: string): string {
  const patPath = join(dir, 'test-github.pat')
  writeFileSync(patPath, 'github_pat_11TEST_MODULE_SPLIT_0123456789\n', { mode: 0o600 })
  chmodSync(patPath, 0o600)
  return patPath
}

function createBareOrigin(work: string, owner: string, repo: string): string {
  const originRoot = join(work, 'git-origin')
  const source = join(work, `src-${repo}`)
  mkdirSync(source, { recursive: true })
  mkdirSync(join(originRoot, owner), { recursive: true })
  const git = (args: string[]) => execFileSync('git', ['-C', source, ...args], { stdio: 'ignore' })
  execFileSync('git', ['init', '-b', 'main', source], { stdio: 'ignore' })
  git(['config', 'user.email', 'qa@example.test'])
  git(['config', 'user.name', 'QA Bot'])
  writeFileSync(join(source, 'package.json'), JSON.stringify({ dependencies: { left: '^1.2.3' } }))
  writeFileSync(join(source, 'openapi.json'), '{"openapi":"3.0.0","paths":{}}')
  mkdirSync(join(source, 'node_modules', 'left'), { recursive: true })
  writeFileSync(
    join(source, 'node_modules', 'left', 'package.json'),
    '{"dependencies":{"x":"1.0.0"}}',
  )
  symlinkSync('../../outside.txt', join(source, 'linked.json'))
  git(['add', '-A'])
  git(['commit', '-m', 'init'])
  execFileSync('git', ['clone', '--bare', source, join(originRoot, owner, `${repo}.git`)], {
    stdio: 'ignore',
  })
  return originRoot
}

test('facade re-exports the moved clone and workspace stages by identity', () => {
  assert.strictEqual(facade.cloneGithubRepos, clone.cloneGithubRepos)
  assert.strictEqual(facade.syncGithubRepos, workspace.syncGithubRepos)
  assert.strictEqual(facade.RepoWorkspaceManager, workspace.RepoWorkspaceManager)
  assert.ok(facade.getSharedRepoWorkspaceManager() instanceof workspace.RepoWorkspaceManager)
  assert.strictEqual(facade.getSharedRepoWorkspaceManager(), facade.getSharedRepoWorkspaceManager())
})

test('loading the facade binds its repo-content policy into the host port', () => {
  const host = githubRepoSyncHost()
  assert.strictEqual(host.parseDependenciesFromFile, facade.parseDependenciesFromFile)
  assert.deepEqual(host.classifyRepoPath('src/app/api/users/route.ts'), {
    category: 'route',
    priority: 78,
  })
  assert.equal(host.classifyRepoPath('dist/bundle.min.js'), null)
  assert.equal(host.skippedDirNames.has('node_modules'), true)
  assert.equal(host.lockfileNames.has('pnpm-lock.yaml'), true)
  assert.deepEqual(Object.keys(host.gitProcessEnv()), ['PATH', 'HOME'])
  assert.strictEqual(host.resolveFetch(undefined), globalThis.fetch)
  const injected = (async () => new Response('{}')) as typeof fetch
  assert.strictEqual(host.resolveFetch(injected), injected)
  assert.equal(host.isTestRuntime(), true)
})

test('moved clone pipeline still composes walk, dependency, spec, and history policy', async t => {
  const work = makeTempDir(t, 'kovo-repo-sync-module-split-')
  const originRoot = createBareOrigin(work, 'acme', 'shop')
  const reposDir = join(work, 'repos')
  const [synced] = await facade.cloneGithubRepos(['acme/shop'], reposDir, undefined, {
    patPath: writeTestPat(work),
    gitBaseUrl: `file://${originRoot}`,
    allowLocalFileProtocol: true,
    historyDepth: 2,
  })

  assert.ok(synced)
  assert.equal(synced.defaultBranch, 'main')
  assert.equal(synced.mountPath, '/repos/acme/shop')
  assert.deepEqual(
    synced.dependencies.map(d => `${d.ecosystem}:${d.package}@${d.version}`),
    ['npm:left@1.2.3'],
    'node_modules stays unscanned and dependencies dedupe through the host port',
  )
  assert.deepEqual(
    synced.specs.map(s => s.kind),
    ['notes', 'openapi', 'notes'],
  )
  assert.ok(synced.warnings.some(w => w.includes('symlink') && w.includes('linked.json')))
  assert.equal(existsSync(join(synced.localPath!, 'linked.json')), false)
  assert.equal(synced.gitHistory?.depth, 2)
  assert.equal(synced.gitHistory?.metadataPreserved, true)
  assert.deepEqual(
    readdirSync(join(reposDir, 'acme')).filter(n => n.startsWith('.')),
    [],
    'staging and backup directories are swept after the swap',
  )
})

test('moved clone pipeline keeps continue-on-error and fail-closed protocol checks', async t => {
  const work = makeTempDir(t, 'kovo-repo-sync-module-split-err-')
  const originRoot = createBareOrigin(work, 'acme', 'shop')
  const errors: string[] = []
  const synced = await facade.cloneGithubRepos(
    ['acme/missing', 'acme/shop'],
    join(work, 'repos'),
    undefined,
    {
      patPath: writeTestPat(work),
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
      continueOnError: true,
      onRepoError: name => errors.push(name),
    },
  )
  assert.deepEqual(
    synced.map(r => r.fullName),
    ['acme/shop'],
  )
  assert.deepEqual(errors, ['acme/missing'])

  await assert.rejects(
    facade.cloneGithubRepos(['acme/shop'], join(work, 'repos'), undefined, {
      gitBaseUrl: 'ftp://example.test',
    }),
    /Unsupported Git base protocol/,
  )
  await assert.rejects(
    facade.cloneGithubRepos(['acme/shop'], join(work, 'repos'), undefined, {
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: false,
    }),
    /file:\/\/ protocol is disabled/,
  )
})

test('moved REST sync path classifies, parses, and builds specs through the host port', async t => {
  const work = makeTempDir(t, 'kovo-repo-sync-module-split-rest-')
  const blobs: Record<string, string> = {
    'sha-pkg': JSON.stringify({ dependencies: { left: '^1.2.3' } }),
    'sha-route': 'export const handler = () => null\n',
  }
  const fetchImpl = (async (input: string | URL | Request) => {
    const url = new URL(String(input))
    const body = url.pathname.endsWith('/repos/acme/shop')
      ? { default_branch: 'trunk', private: true, description: 'Shop', language: 'TypeScript' }
      : url.pathname.includes('/git/trees/')
        ? {
            tree: [
              { path: 'package.json', type: 'blob', sha: 'sha-pkg', size: 40 },
              { path: 'src/routes/orders.ts', type: 'blob', sha: 'sha-route', size: 30 },
              { path: 'dist/app.min.js', type: 'blob', sha: 'sha-skip', size: 10 },
            ],
          }
        : {
            content: Buffer.from(blobs[url.pathname.split('/').pop()!]!).toString('base64'),
            encoding: 'base64',
          }
    return new Response(JSON.stringify(body), { status: 200 })
  }) as typeof fetch

  const [synced] = await facade.syncGithubRepos(['acme/shop'], undefined, {
    patPath: writeTestPat(work),
    apiBaseUrl: 'https://api.example.test',
    fetchImpl,
  })
  assert.ok(synced)
  assert.equal(synced.defaultBranch, 'trunk')
  assert.deepEqual(
    synced.files.map(f => `${f.category}:${f.path}`),
    ['manifest:package.json', 'route:src/routes/orders.ts'],
  )
  assert.deepEqual(
    synced.dependencies.map(d => `${d.package}@${d.version}`),
    ['left@1.2.3'],
  )
  assert.deepEqual(
    synced.specs.map(s => s.kind),
    ['routes', 'notes'],
  )
})
