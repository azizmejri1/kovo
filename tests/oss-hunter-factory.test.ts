/**
 * Fresh-OSS hunter factory (Council 27 W0F): 2-phase build vs. `--internal` runtime argv, verified air gap, multi-port
 * endpoint discovery, 12-service Compose cap + `.env.example` synthesis, 256-bit out-of-root FS sentinels, persona
 * provisioning provenance, `SECURITY.md` / PVR preflight + `(repo, sha)` ledger dedupe, and the factory `--dry-run`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { parseComposeDocument, synthesizeComposeEnv } from '../src/server/compose-parse.ts'
import { LabRunner, type DockerRunner } from '../src/server/lab-runner.ts'
import {
  planLabPersonas,
  provisionLabPersonasAndCustody,
  readLabProvisioning,
  seedCommandWithPersonaPlan,
} from '../src/server/runtime/lab/lab-persona-provisioner.ts'
import {
  buildLabFsSentinelMountArgs,
  checkLabFsSentinels,
  mintLabFsSentinel,
  removeLabFsSentinel,
} from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  appendOssFactoryLedgerEntry,
  loadOssFactoryLedger,
  loadOssCohortManifest,
  planOssCohort,
} from '../src/server/runtime/lab/oss-target-catalog.ts'
import { runFactory } from '../scripts/lib/oss-hunter-factory.ts'
import { withEnv } from './helpers/with-env.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const SHA_A = '0123456789abcdef0123456789abcdef01234567'
const SHA_B = '1123456789abcdef0123456789abcdef01234567'

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Write a cohort manifest into `dir` and load it through the catalog's file loader. */
function loadManifest(
  dir: string,
  body: unknown,
  name = 'cohort.json',
): ReturnType<typeof loadOssCohortManifest> {
  writeFileSync(join(dir, name), JSON.stringify(body))
  return loadOssCohortManifest(join(dir, name))
}

/** Docker CLI emulator: the fake proxy answers 200 only when the proxy target file points at `healthyPort`. */
function fakeDocker(
  healthyPort: number,
  exposed: string,
): { runner: DockerRunner; calls: string[][]; close: () => void } {
  const calls: string[][] = []
  const servers: Server[] = []
  const live = new Set<string>()
  let network = ''
  const runner: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'network' && args[1] === 'create') network = args[args.length - 1]
    if (args[0] === 'network' && args[1] === 'inspect') return 'true'
    if (args[0] === 'image' && args[1] === 'inspect') return exposed
    if (args[0] === 'run') {
      const name = args[args.indexOf('--name') + 1]
      live.add(name)
      if (name.includes('-proxy-')) {
        const mount = args.find(a => a.startsWith('type=bind,source=')) ?? ''
        const dir = mount.slice('type=bind,source='.length, mount.indexOf(',target='))
        const server = createServer(socket => {
          socket.once('data', () => {
            const ok = readFileSync(join(dir, 'target'), 'utf8').trim().endsWith(`:${healthyPort}`)
            socket.end(
              `HTTP/1.1 ${ok ? '200 OK' : '502 Bad Gateway'}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`,
            )
          })
          socket.on('error', () => undefined)
        })
        await new Promise<void>(res => server.listen(join(dir, 'proxy.sock'), res))
        servers.push(server)
      }
      return ''
    }
    if (args[0] === 'inspect') {
      const format = args[2] ?? ''
      const name = args[args.length - 1]
      if (!live.has(name)) throw new Error(`No such container: ${name}`)
      if (format === '{{.Id}}') return 'c0123456789ab'
      if (format.includes('json .NetworkSettings.Networks'))
        return JSON.stringify({ [network]: {} })
      if (format.includes('NetworkSettings')) return '172.18.0.2'
      return ''
    }
    if (args[0] === 'container' && args[1] === 'rm') live.delete(args[args.length - 1])
    return ''
  }
  return {
    runner,
    calls,
    close: () => {
      for (const s of servers) s.close()
    },
  }
}

test('LabRunner: networked Phase-A build, verified --internal Phase-B runtime, sentinels, EXPOSE port discovery', async t => {
  const work = scratch(t, 'kovo-ossf-lab-')
  const repoDir = join(work, 'repo')
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'Dockerfile'), 'FROM scratch\n')
  const sentinel = mintLabFsSentinel({ baseDir: work })
  const fake = fakeDocker(3000, '{"3000/tcp":{}}')
  t.after(() => fake.close())
  const runner = new LabRunner({ docker: fake.runner, stateDir: join(work, 'state') })
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const runId = 'ossf-lab-run-1'
  const plan = planLabPersonas({ tenants: 2, roles: ['owner'] })
  const handle = await runner.startLabTarget({
    runId,
    environment: 'local-lab',
    repoDir,
    labConfig: {
      enabled: true,
      dockerfile: 'Dockerfile',
      healthPath: '/health',
      healthTimeoutMs: 8_000,
    },
    buildNetworkMode: 'default',
    runtimeInternalOnly: true,
    fsSentinelMount: sentinel,
    personaPlan: plan,
    signal: AbortSignal.timeout(20_000),
  })
  try {
    const build = fake.calls.find(a => a[0] === 'build') ?? []
    assert.deepEqual(
      build.slice(0, 4),
      ['build', '--pull=false', '--network', 'default'],
      'Phase A may pull layers',
    )
    const net = fake.calls.find(a => a[0] === 'network' && a[1] === 'create') ?? []
    assert.ok(net.includes('--internal'), 'Phase B network is --internal')
    const primaryRun =
      fake.calls.find(a => a[0] === 'run' && !a[a.indexOf('--name') + 1].includes('-proxy-')) ?? []
    assert.equal(
      primaryRun[primaryRun.indexOf('--network') + 1],
      net[net.length - 1],
      'runtime joins the internal bridge',
    )
    assert.ok(
      primaryRun.some(a => a.endsWith(`target=${sentinel.readPath},readonly`)),
      'read sentinel mounted readonly',
    )
    assert.ok(
      primaryRun.some(a => a.endsWith(`target=${sentinel.writeDir}`)),
      'write sentinel mounted',
    )
    assert.deepEqual(handle.airgap, {
      ok: true,
      internal: true,
      containersChecked: 2,
      strayNetworks: 0,
    })
    assert.equal(handle.internalPort, 3000, 'EXPOSE port discovered past the PORT=8080 default')
    assert.equal(readLabProvisioning(runId)?.fsCustodySentinels, 2)
  } finally {
    await runner.stopLabTarget(runId)
  }
  assert.equal(readLabProvisioning(runId), undefined, 'provisioning metadata dropped on stop')

  const fakeDefault = fakeDocker(8080, '')
  t.after(() => fakeDefault.close())
  const air = new LabRunner({ docker: fakeDefault.runner, stateDir: join(work, 'state2') })
  await assert.rejects(
    air.startLabTarget({
      runId: 'ossf-lab-run-2',
      environment: 'local-lab',
      repoDir,
      runtimeInternalOnly: false,
    }),
    /zero-egress/,
  )
  const h2 = await air.startLabTarget({
    runId: 'ossf-lab-run-3',
    environment: 'local-lab',
    repoDir,
    labConfig: { enabled: true, dockerfile: 'Dockerfile', healthTimeoutMs: 8_000 },
  })
  await air.stopLabTarget('ossf-lab-run-3')
  const build2 = fakeDefault.calls.find(a => a[0] === 'build') ?? []
  assert.equal(
    build2[build2.indexOf('--network') + 1],
    'none',
    'builds stay air-gapped unless the run opts in',
  )
  assert.equal(h2.healthPath, '/health')
  assert.equal(h2.airgap, undefined)
  removeLabFsSentinel(sentinel)
  assert.equal(existsSync(sentinel.hostDir), false)
})

test('compose: 12-service cap and deterministic .env.example synthesis for required vars only', () => {
  const services = (n: number) =>
    'services:\n' + Array.from({ length: n }, (_, i) => `  s${i}:\n    image: node:24`).join('\n')
  assert.equal(parseComposeDocument(services(12), { env: {} }).services.length, 12)
  assert.throws(() => parseComposeDocument(services(13), { env: {} }), /limit is 12/)

  const yaml = [
    'services:',
    '  app:',
    '    image: node:24',
    '    environment:',
    '      SIGNING_KEY: ${SIGNING_KEY}',
    '      DB_URL: ${DB_URL:?set it}',
    '      MODE: ${MODE:-dev}',
    '      LITERAL: $$NOT_A_VAR',
  ].join('\n')
  assert.throws(() => parseComposeDocument(yaml, { env: {} }), /SIGNING_KEY/)
  const a = synthesizeComposeEnv({
    composeYaml: yaml,
    envExample: 'DB_URL=postgres://db/app\nSIGNING_KEY=\n',
    seed: 's1',
  })
  const b = synthesizeComposeEnv({
    composeYaml: yaml,
    envExample: 'DB_URL=postgres://db/app\nSIGNING_KEY=\n',
    seed: 's1',
  })
  assert.deepEqual(a, b, 'same seed => same env')
  assert.deepEqual(a.fromExample, ['DB_URL'])
  assert.deepEqual(a.synthesized, ['SIGNING_KEY'])
  assert.match(a.env.SIGNING_KEY, /^[0-9a-f]{64}$/)
  assert.equal(a.env.MODE, undefined, 'defaulted vars are never overridden')
  assert.equal(a.env.NOT_A_VAR, undefined)
  const env = parseComposeDocument(yaml, { env: a.env }).services[0].normalized.environment ?? {}
  assert.equal(env.MODE, 'dev')
  assert.equal(env.DB_URL, 'postgres://db/app')
})

test('FS sentinels: 256-bit read secret, out-of-root paths, write trip + read leak detection', t => {
  const base = scratch(t, 'kovo-ossf-sent-')
  const s = mintLabFsSentinel({ baseDir: base })
  assert.match(s.readSecret, /^[0-9a-f]{64}$/)
  assert.equal(readFileSync(join(s.hostDir, 'read'), 'utf8').trim(), s.readSecret)
  assert.ok(!s.readPath.startsWith('/app') && !s.writeDir.startsWith('/app'))
  assert.notEqual(mintLabFsSentinel({ baseDir: base }).readSecret, s.readSecret)
  assert.equal(buildLabFsSentinelMountArgs(s).length, 4)
  assert.throws(
    () => buildLabFsSentinelMountArgs({ ...s, readPath: '/app/secret' }),
    /outside the app root/,
  )
  assert.throws(() => buildLabFsSentinelMountArgs({ ...s, writeDir: '/var/../etc' }), /Unsafe/)
  assert.deepEqual(checkLabFsSentinels(s, 'nothing'), {
    writeTripped: false,
    writeEntries: 0,
    readLeaked: false,
  })
  writeFileSync(join(s.hostDir, 'write', 'x'), '1')
  assert.deepEqual(checkLabFsSentinels(s, `body ${s.readSecret}`), {
    writeTripped: true,
    writeEntries: 1,
    readLeaked: true,
  })
})

test('persona provisioner: generic plan, seed-hook export, counts-only provenance event', () => {
  const plan = planLabPersonas({ tenants: 2, roles: ['owner', 'member'] })
  assert.deepEqual(
    plan.personas.map(p => p.handle),
    ['t1-owner', 't1-member', 't2-owner', 't2-member'],
  )
  assert.ok(plan.personas.every(p => /^[0-9a-f]{32}$/.test(p.canaryMarker)))
  assert.match(
    seedCommandWithPersonaPlan('./seed.sh', plan),
    /^export KOVO_LAB_PERSONA_PLAN='\{.*\}'; \.\/seed\.sh$/,
  )
  assert.throws(() => planLabPersonas({ tenants: 1, roles: ['Bad Role'] }), /Unsafe/)
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const seeded = plan.personas.map(p => ({
    handle: p.handle,
    roleLabel: p.roleLabel,
    authKind: 'cookie' as const,
  }))
  const meta = provisionLabPersonasAndCustody({
    runId: 'ossf-prov-1',
    seeded,
    plan,
    emit: (kind, _m, detail) => events.push({ kind, detail }),
  })
  assert.equal(meta.planCoverage, 4)
  assert.equal(meta.tenants, 2)
  assert.equal(meta.crossTenantPairs, 2)
  assert.equal(meta.intraTenantRolePairs, 2)
  assert.equal(events[0].kind, 'lab.oss_onboard.personas_and_custody_seeded')
  assert.ok(
    !JSON.stringify(events).includes(plan.personas[0].canaryMarker),
    'no canary leaves the provisioner',
  )
})

test('catalog: strict manifest + policy guard, SECURITY.md / PVR preflight, (repo, sha) ledger dedupe', t => {
  const dir = scratch(t, 'kovo-ossf-cat-')
  mkdirSync(join(dir, 'a', '.github'), { recursive: true })
  mkdirSync(join(dir, 'b'))
  writeFileSync(join(dir, 'a', '.github', 'SECURITY.md'), 'Report privately.\n')
  const manifest = loadManifest(dir, {
    cohort: 'demo',
    targets: [
      { repo: 'acme/alpha', sha: SHA_A, checkout: 'a' },
      { repo: 'acme/beta', sha: SHA_B, checkout: 'b' },
      { repo: 'acme/gamma', sha: SHA_B, checkout: 'b', githubPvr: true },
    ],
  })
  assert.throws(
    () => loadManifest(dir, { cohort: 'x', targets: [], policy: { autoSubmit: true } }),
    /refuses/,
  )
  assert.throws(
    () =>
      loadManifest(dir, {
        cohort: 'x',
        targets: [{ repo: 'acme/a', sha: SHA_A, checkout: 'a', submitTo: 'x' }],
      }),
    /unsupported key "submitTo"/,
  )
  const ledgerPath = join(dir, 'state', 'oss-factory-ledger.json')
  let plans = planOssCohort(manifest, loadOssFactoryLedger(ledgerPath))
  assert.deepEqual(
    plans.map(p => [p.decision, p.disclosure.channel]),
    [
      ['scan', 'security_md'],
      ['skip_no_disclosure_channel', 'none'],
      ['scan', 'github_pvr'],
    ],
  )
  appendOssFactoryLedgerEntry(ledgerPath, {
    repo: 'ACME/alpha',
    sha: SHA_A,
    cohort: 'demo',
    status: 'scanned',
    at: 'now',
  })
  appendOssFactoryLedgerEntry(ledgerPath, {
    repo: 'acme/gamma',
    sha: SHA_B,
    cohort: 'demo',
    status: 'failed',
    at: 'now',
  })
  plans = planOssCohort(manifest, loadOssFactoryLedger(ledgerPath))
  assert.deepEqual(
    plans.map(p => p.decision),
    ['skip_ledgered', 'skip_no_disclosure_channel', 'scan'],
    'failed runs retry',
  )
})

test('oss-hunter-factory.mjs --dry-run: plan, placement, air-gap phase argv, refuses submit flags', t => {
  const dir = scratch(t, 'kovo-ossf-cli-')
  mkdirSync(join(dir, 'a'))
  writeFileSync(join(dir, 'a', 'SECURITY.md'), 'Report privately.\n')
  writeFileSync(
    join(dir, 'm.json'),
    JSON.stringify({
      cohort: 'demo',
      targets: [
        { repo: 'acme/alpha', sha: SHA_A, checkout: 'a' },
        { repo: 'acme/beta', sha: SHA_B, checkout: 'nope' },
      ],
    }),
  )
  const cli = join(REPO_ROOT, 'scripts', 'oss-hunter-factory.mjs')
  const ledger = join(dir, 'ledger.json')
  const run = (...extra: string[]) =>
    spawnSync(
      process.execPath,
      [cli, '--cohort', join(dir, 'm.json'), '--ledger', ledger, ...extra],
      {
        encoding: 'utf8',
        env: { ...process.env, KOVO_COMPUTE_POOL: 'local', KOVO_POOL_LEASES_OFF: '1' },
        timeout: 20_000,
      },
    )
  const res = run('--dry-run', '--json')
  assert.equal(res.status, 0, res.stderr)
  const report = JSON.parse(res.stdout)
  assert.deepEqual(report.policy, { localOnly: true, autoSubmit: false })
  assert.deepEqual(
    report.targets.map((r: { decision: string }) => r.decision),
    ['scan', 'skip_missing_checkout'],
  )
  const alpha = report.targets[0]
  assert.ok(['place', 'wait'].includes(alpha.placement.action))
  assert.deepEqual(alpha.airgapPlan.build.slice(2, 4), ['--network', 'default'])
  assert.ok(alpha.airgapPlan.runtimeNetwork.includes('--internal'))
  assert.equal(existsSync(ledger), false, 'dry-run never writes the ledger')
  const text = run('--dry-run')
  assert.equal(text.status, 0, text.stderr)
  assert.match(text.stdout, /phase-a: docker build --pull=false --network default/)
  assert.match(text.stdout, /phase-b: docker network create .*--internal/)
  assert.equal(run('--dry-run', '--auto-submit').status, 2)
})

test('runFactory live: onboard -> scan -> post-scan air gap -> FS sentinel check -> stop + ledger', async t => {
  const dir = scratch(t, 'kovo-ossf-live-')
  mkdirSync(join(dir, 'a'))
  writeFileSync(join(dir, 'a', 'SECURITY.md'), 'Report privately.\n')
  writeFileSync(join(dir, 'a', 'Dockerfile'), 'FROM scratch\n')
  writeFileSync(
    join(dir, 'm.json'),
    JSON.stringify({
      cohort: 'demo',
      targets: [{ repo: 'acme/alpha', sha: SHA_A, checkout: 'a', healthPath: '/health' }],
    }),
  )
  const fake = fakeDocker(8080, '')
  t.after(() => fake.close())
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const ledger = join(dir, 'ledger.json')
  const lines: string[] = []
  const code = await runFactory(
    {
      cohort: join(dir, 'm.json'),
      ledger,
      dryRun: false,
      verifyAirgap: false,
      json: true,
      place: false,
      scanCmd: 'test -n "$KOVO_LAB_ORIGIN" && echo scanned {runId}',
    },
    line => lines.push(line),
    {
      createLabRunner: async () =>
        new LabRunner({ docker: fake.runner, stateDir: join(dir, 'state') }),
    },
  )
  const report = JSON.parse(lines.join('\n'))
  const row = report.targets[0]
  assert.equal(code, 0, JSON.stringify(row.error ?? row.status))
  assert.equal(row.status, 'scanned')
  assert.equal(row.scanExitCode, 0)
  assert.equal(row.airgap.ok, true, 'Phase-B air gap verified at onboarding')
  assert.equal(row.postScanAirgap.ok, true, 'zero egress re-proven after the scan')
  assert.deepEqual(row.sentinels, { writeTripped: false, writeEntries: 0, readLeaked: false })
  assert.ok(
    row.events.some((e: { kind: string }) => e.kind === 'oss_factory.sentinel.mounted'),
    'sentinels minted + mounted',
  )
  assert.ok(
    fake.calls.some(a => a[0] === 'container' && a[1] === 'rm'),
    'lab containers stopped after the scan',
  )
  const mount = fake.calls
    .flat()
    .find(a => a.startsWith('type=bind,source=') && a.includes('kovo-lab-sentinel-'))
  assert.ok(mount, 'sentinel bind mount passed to the runtime container')
  const source = mount.slice('type=bind,source='.length, mount.indexOf(',target='))
  assert.equal(existsSync(dirname(source)), false, 'sentinel host dir removed after the scan')
  assert.deepEqual(
    loadOssFactoryLedger(ledger).entries.map(e => [e.repo, e.status]),
    [['acme/alpha', 'scanned']],
  )
})
