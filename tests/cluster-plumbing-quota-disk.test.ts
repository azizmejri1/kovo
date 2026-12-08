/**
 * Cluster plumbing contracts: pool job profiles (flash-scan / code-audit / lab-witness, 3-node default pool),
 * disk + container Docker admission, the 3-tier Claude usage-quota lane gate (Flash scans never gated),
 * verified artifact pull (SQLite WAL checkpoint + SHA-256), shared read-only OSS mirrors, idle Docker GC,
 * and kovo-dispatch `--target-mirror` / research handoff relay. Hermetic: no ssh, no docker, no network.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DatabaseSync } from 'node:sqlite'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const profiles = await load('scripts/lib/pool-profiles.mjs')
const dq = await load('scripts/lib/pool-disk-quota.mjs')
const gc = await load('scripts/lib/docker-node-gc.mjs')
const mirror = await load('scripts/lib/oss-mirror-cache.mjs')
const art = await load('scripts/lib/pool-artifact-pull.mjs')
const pool = await load('scripts/pool-scheduler.mjs')
const pexec = await load('scripts/pool-exec.mjs')
const dispatch = await load('scripts/kovo-dispatch.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-cluster-plumbing-'))
  roots.push(d)
  return d
}
const GB_KB = 1024 * 1024
const SHA40 = 'c'.repeat(40)

type AnyNode = Record<string, unknown>
const worker = (name: string, o: AnyNode = {}): AnyNode => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 92 * GB_KB,
  memAvailKb: 80 * GB_KB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  ...o,
})

/** A SQLite file whose last writes live only in its WAL (the writer died before any checkpoint). */
function walDb(path: string, rows: number): void {
  const script =
    `const{DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(${JSON.stringify(path)});` +
    `d.exec('PRAGMA journal_mode=WAL;create table t(x)');for(let i=0;i<${rows};i++)d.exec('insert into t values(1)');` +
    "process.kill(process.pid,'SIGKILL')"
  spawnSync(process.execPath, ['-e', script])
  assert.ok(existsSync(`${path}-wal`), 'fixture keeps an un-checkpointed WAL')
}
const rowCount = (path: string) => {
  const d = new DatabaseSync(path, { readOnly: true })
  try {
    return Number((d.prepare('select count(*) c from t').get() as { c: number }).c)
  } finally {
    d.close()
  }
}

describe('pool profiles', () => {
  it('adds flash-scan / code-audit / lab-witness kinds, their lease TTLs and the 3-node default pool', () => {
    const p = profiles.JOB_PROFILES
    assert.deepEqual(
      [
        p['flash-scan'].cores,
        p['flash-scan'].ramGb,
        p['flash-scan'].requiresDocker,
        p['flash-scan'].requiresClaude,
      ],
      [6, 10, true, false],
    )
    assert.deepEqual(
      [p['code-audit'].cores, p['code-audit'].ramGb, p['code-audit'].requiresClaude],
      [1, 3, true],
    )
    assert.deepEqual(
      [p['lab-witness'].cores, p['lab-witness'].ramGb, p['lab-witness'].requiresDocker],
      [4, 6, true],
    )
    const ttlMin = (k: string) => profiles.leaseTtlMs(k) / 60_000
    assert.deepEqual(
      ['flash-scan', 'code-audit', 'lab-witness', 'docker-build', 'generic'].map(ttlMin),
      [45, 20, 30, 20, 10],
    )
    assert.deepEqual(
      profiles.DEFAULT_POOL.map((n: AnyNode) => n.name),
      ['local', 'kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3'],
    )
    assert.equal(
      pool.JOB_PROFILES,
      profiles.JOB_PROFILES,
      'pool-scheduler re-exports the single profile table',
    )
    assert.deepEqual(dispatch.DISPATCH_JOB_KINDS, ['coding-worker', 'code-audit'])
  })
})

describe('disk + container Docker admission', () => {
  it('refuses Docker kinds below 25 GiB free disk or at the container ceiling; other kinds and unknowns pass', () => {
    const low = worker('kovo-worker-1', { diskAvailGb: 20, activeContainers: 2 })
    const ok = worker('kovo-worker-2', { diskAvailGb: 300, activeContainers: 2, load1: 10 })
    const d = pool.selectNode([low, ok], 'flash-scan')
    assert.equal(d.node, 'kovo-worker-2')
    assert.deepEqual(d.rejected, [{ node: 'kovo-worker-1', reason: 'disk_low' }])
    assert.equal(pool.selectNode([low], 'docker-build').reason, 'no_eligible_node')
    assert.equal(
      pool.selectNode([low], 'coding-worker').node,
      'kovo-worker-1',
      'non-Docker kinds ignore disk',
    )
    assert.equal(dq.maxActiveContainersFor({ nproc: 32 }), 48)
    assert.equal(dq.maxActiveContainersFor({ nproc: 2 }), 8, 'floored for tiny nodes')
    assert.equal(dq.maxActiveContainersFor({ nproc: 256 }), 48, 'hard-capped')
    assert.equal(
      dq.dockerAdmission(worker('w', { diskAvailGb: 300, activeContainers: 48 })),
      'containers_saturated',
    )
    assert.equal(
      dq.dockerAdmission(worker('w', { diskAvailGb: null, activeContainers: null })),
      null,
      'unknown never refuses',
    )
  })

  it('parses the extended remote probe line and keeps the legacy 9-field form unchanged', () => {
    const p = pool.parseRemoteProbe(
      `0.5 0.4 32 96000000 70000000 1 1 1 3 ${30 * GB_KB} 5 ${2 * GB_KB}\n`,
    )
    assert.deepEqual([p.diskAvailGb, p.activeContainers, p.containerRssGb], [30, 5, 2])
    assert.deepEqual(
      pool.parseRemoteProbe('0.5 0.4 32 96000000 70000000 1 1 1 3 -1 -1 -1').diskAvailGb,
      null,
    )
    assert.equal(
      'diskAvailGb' in pool.parseRemoteProbe('0.5 0.4 32 96000000 70000000 1 1 1 3'),
      false,
    )
    const r = spawnSync('/bin/sh', ['-c', pool.REMOTE_PROBE_SCRIPT], {
      encoding: 'utf8',
      env: { HOME: tmp(), PATH: '/usr/bin:/bin' },
    })
    assert.equal(r.status, 0, r.stderr)
    const live = pool.parseRemoteProbe(r.stdout)
    assert.ok(live && Number.isFinite(live.diskAvailGb), `probe line carries disk: ${r.stdout}`)
  })

  it('probes local disk (min of $HOME and docker root) and cgroup v2 container scopes without the docker socket', () => {
    const id = 'a'.repeat(64)
    const fs: Record<string, string[]> = {
      '/sys/fs/cgroup': ['system.slice'],
      '/sys/fs/cgroup/system.slice': [
        `docker-${id}.scope`,
        `docker-${'b'.repeat(64)}.scope`,
        'sshd.service',
      ],
    }
    const s = dq.probeLocalDiskAndContainers({
      env: { HOME: '/h' },
      statfs: (p: string) => ({ bsize: 4096, bavail: (p === '/h' ? 100 : 30) * 262144 }),
      readdir: (p: string) => {
        if (!fs[p]) throw Object.assign(new Error('nope'), { code: 'ENOENT' })
        return fs[p]
      },
      readFile: (p: string) => (p.includes(id) ? String(3 * 1024 ** 3) : String(1024 ** 3)),
    })
    assert.deepEqual(s, { diskAvailGb: 30, activeContainers: 2, containerRssGb: 4 })
  })
})

describe('usage-quota lane gate', () => {
  const snapshot = (weekly: number, fiveHour: number, resetAt = '2999-01-01T00:00:00Z') => ({
    available: true,
    groups: [
      { name: 'Gemini Models', buckets: [{ window: 'weekly', remainingPct: 1 }] },
      {
        name: 'Claude & GPT Models',
        buckets: [
          { window: 'weekly', remainingPct: weekly, resetAt },
          { window: 'five_hour', remainingPct: fiveHour, resetAt: '2999-01-01T00:00:00Z' },
        ],
      },
    ],
  })
  const quotaFor = (doc: unknown) => {
    const dir = tmp()
    writeFileSync(join(dir, 'usage-quota.json'), JSON.stringify(doc))
    return dq.readUsageQuota({
      env: { KOVO_STATE_DIR: dir },
      now: Date.parse('2026-12-07T00:00:00Z'),
    })
  }

  it('classifies the 3 tiers from the Claude group only; a passed reset reads as refreshed; missing -> full', () => {
    assert.equal(quotaFor(snapshot(60, 80)).tier, 'full')
    assert.equal(
      quotaFor(snapshot(60, 15)).tier,
      'priority_and_r305',
      '5-hour window <= 20% throttles',
    )
    assert.equal(quotaFor(snapshot(20, 90)).tier, 'priority_and_r305')
    assert.equal(quotaFor(snapshot(9.36, 100)).tier, 'r305_only')
    assert.equal(
      quotaFor(snapshot(5, 100, '2026-12-01T00:00:00Z')).tier,
      'full',
      'weekly window already reset',
    )
    assert.deepEqual(dq.readUsageQuota({ env: { KOVO_STATE_DIR: tmp() } }).source, 'missing')
    assert.equal(dq.readUsageQuota({ env: { KOVO_STATE_DIR: tmp() } }).tier, 'full')
  })

  it('reserves lane 0 (r305-review) under every tier and never gates OpenRouter Flash scans', () => {
    const at = (tier: string, jobKind: string, lane: string) =>
      dq.quotaAdmission({ jobKind, lane, quota: { tier } }).ok
    assert.equal(at('r305_only', 'coding-worker', 'r305-review'), true)
    assert.equal(at('r305_only', 'coding-worker', 'priority'), false)
    assert.equal(at('r305_only', 'code-audit', 'standard'), false)
    assert.equal(at('priority_and_r305', 'coding-worker', 'priority'), true)
    assert.equal(at('priority_and_r305', 'coding-worker', 'standard'), false)
    assert.equal(at('full', 'coding-worker', 'standard'), true)
    for (const tier of dq.QUOTA_TIERS)
      assert.equal(at(tier, 'flash-scan', 'standard'), true, `flash-scan @ ${tier}`)
    assert.equal(dq.defaultQuotaLane('review'), 'r305-review')
    assert.equal(dq.defaultQuotaLane('implement'), 'standard')
  })

  it('kovo-dispatch spawns only admitted jobs; gated jobs surface as quota-gated rows with exit 3', () => {
    const job = (stream: string, kind: string, lane: string) => ({
      stream,
      mode: 'implement',
      model: 'opus',
      branch: `agents/${stream}`,
      kind,
      lane,
    })
    const plan = {
      jobs: [job('rev', 'coding-worker', 'r305-review'), job('feat', 'coding-worker', 'standard')],
    }
    const opts = { jobs: [{ stream: 'rev' }, { stream: 'feat' }] }
    const said: string[] = []
    const replanned: unknown[] = []
    const gate = dispatch.applyQuotaGate(plan, opts, {
      env: {},
      say: (l: string) => said.push(l),
      planFor: (o: { jobs: Array<{ stream: string }> }) => (
        replanned.push(o.jobs.map(j => j.stream)),
        { jobs: o.jobs }
      ),
      readQuota: () => ({ tier: 'r305_only', weeklyPct: 9.36 }),
    })
    assert.deepEqual(replanned, [['rev']])
    assert.deepEqual(
      gate.rows.map((r: AnyNode) => [r.stream, r.exit, r.detail]),
      [['feat', 3, 'quota-gated:r305_only']],
    )
    assert.match(
      said.join('\n'),
      /QUOTA_GATED job=feat kind=coding-worker lane=standard tier=r305_only weekly=9.36%/,
    )
    const open = dispatch.applyQuotaGate(plan, opts, {
      env: {},
      say: () => {},
      planFor: () => assert.fail('no replan'),
      readQuota: () => ({ tier: 'full' }),
    })
    assert.equal(open.plan, plan)
  })
})

describe('verified artifact pull (SQLite WAL checkpoint + SHA-256)', () => {
  it('parses --pull-artifact / --oss-mirror and rejects unsafe specs as usage errors', () => {
    const o = pexec.parseCliArgs([
      '--pull-artifact',
      'run/kovo.sqlite:out/k.sqlite',
      '--oss-mirror',
      `https://github.com/acme/app.git@${SHA40}`,
      '--',
      'true',
    ])
    assert.equal(o.pullArtifacts[0].remoteRel, 'run/kovo.sqlite')
    assert.equal(o.pullArtifacts[0].localPath, resolve('out/k.sqlite'))
    assert.deepEqual([o.ossMirror.slug, o.ossMirror.sha], ['acme-app', SHA40])
    for (const bad of [
      ['--pull-artifact', '../x:y'],
      ['--pull-artifact', '/abs:y'],
      ['--pull-artifact', 'x:'],
      ['--oss-mirror', 'http://h/r@abc'],
    ]) {
      assert.throws(
        () => pexec.parseCliArgs([...bad, '--', 'true']),
        pool.PoolConfigError,
        JSON.stringify(bad),
      )
    }
  })

  it('remote script keeps $REMOTE_TMP for staged artifacts, checkpoints the WAL, and records SHA-256', () => {
    const artifacts = [
      { remoteRel: 'run/kovo.sqlite', localPath: '/l/k' },
      { remoteRel: 'gone.json', localPath: '/l/g' },
    ]
    const script = pexec.buildRemoteExecScript({
      remoteTmp: '/tmp/kovo-remote-x',
      runId: 'r',
      sha: SHA40,
      commandShell: 'true',
      artifacts,
    })
    assert.ok(
      !script.includes('rm -rf "$REMOTE_TMP"'),
      'remote temp dir survives until the local SHA-256 check',
    )
    assert.ok(
      pexec
        .buildRemoteExecScript({
          remoteTmp: '/tmp/k',
          runId: 'r',
          sha: SHA40,
          commandShell: 'true',
        })
        .includes('rm -rf "$REMOTE_TMP"'),
    )
    const root = tmp()
    const wt = join(root, 'wt')
    mkdirSync(join(wt, 'run'), { recursive: true })
    walDb(join(wt, 'run', 'kovo.sqlite'), 3)
    const stage = ['set -eu', ...art.buildArtifactStageScript(artifacts)].join('\n')
    const r = spawnSync('sh', ['-c', stage], {
      encoding: 'utf8',
      env: { ...process.env, WT: wt, REMOTE_TMP: root },
    })
    assert.equal(r.status, 0, r.stderr)
    const manifest = art.parseArtifactManifest(
      readFileSync(join(root, 'artifacts', 'manifest'), 'utf8'),
    )
    assert.equal(manifest.get(1).status, 'missing')
    const staged = join(root, 'artifacts', '0')
    assert.equal(manifest.get(0).status, 'ok')
    assert.equal(rowCount(staged), 3, 'every WAL-only row reached the staged main file')
    return art.sha256File(staged).then((sha: string) => assert.equal(manifest.get(0).sha256, sha))
  })

  it('pulls remote artifacts with SHA-256 verification and always removes the remote temp dir', async () => {
    const root = tmp()
    const src = join(root, 'staged')
    writeFileSync(src, 'payload')
    const sha = await art.sha256File(src)
    const ssh: string[] = []
    const run = (manifestText: string, corrupt = false) =>
      art.pullRemoteArtifacts(
        {
          host: 'kovo-worker-2',
          remoteTmp: '/tmp/kovo-remote-x',
          connectSec: '3',
          artifacts: [{ remoteRel: 'a', localPath: join(root, 'out', 'a') }],
        },
        {
          sshProbe: async (_h: string, script: string) => (
            ssh.push(script),
            { code: 0, stdout: manifestText }
          ),
          execCmd: async (_bin: string, args: string[]) => {
            copyFileSync(src, args.at(-1)!)
            if (corrupt) writeFileSync(args.at(-1)!, 'tampered')
            return { code: 0 }
          },
          scpBin: 'scp',
          sshTimeoutMs: 1000,
          env: {},
        },
      )
    assert.deepEqual(
      (await run(`0 ok ${sha}\n`)).map((x: AnyNode) => x.status),
      ['ok'],
    )
    assert.equal(readFileSync(join(root, 'out', 'a'), 'utf8'), 'payload')
    assert.deepEqual(
      (await run(`0 ok ${sha}\n`, true)).map((x: AnyNode) => x.status),
      ['sha_mismatch'],
    )
    assert.deepEqual(
      (await run('0 checkpoint_failed\n')).map((x: AnyNode) => x.status),
      ['checkpoint_failed'],
    )
    assert.equal(ssh.filter(s => s.startsWith('rm -rf')).length, 3, 'cleanup after every pull')
    assert.deepEqual(
      art.artifactExit(0, [{ status: 'sha_mismatch' }]).exitCode,
      1,
      'a green command with a bad artifact fails',
    )
    assert.equal(art.artifactExit(7, [{ status: 'ok' }]).exitCode, 7)
  })

  it('local placement checkpoints and copies a WAL-mode database', async () => {
    const repo = tmp()
    walDb(join(repo, 'k.sqlite'), 4)
    const [res] = await art.pullLocalArtifacts(repo, [
      { remoteRel: 'k.sqlite', localPath: join(repo, 'out', 'k.sqlite') },
    ])
    assert.equal(res.status, 'ok')
    assert.equal(rowCount(join(repo, 'out', 'k.sqlite')), 4)
  })
})

describe('shared OSS mirrors, idle Docker GC, kovo-dispatch target mirror + research handoff', () => {
  it('content-addresses mirrors (https + full sha only) and hydrates through one locked script', async () => {
    const spec = mirror.parseMirrorSpec(
      `https://github.com/Acme/Web.App.git@${SHA40.toUpperCase()}`,
    )
    assert.deepEqual([spec.slug, spec.sha], ['acme-web.app', SHA40])
    for (const bad of [
      'git@github.com:a/b@x',
      `https://h/a/../b@${SHA40}`,
      'https://h/a/b@abc1234',
    ]) {
      assert.throws(() => mirror.parseMirrorSpec(bad), mirror.MirrorSpecError, bad)
    }
    const script = mirror.buildMirrorHydrateScript(spec)
    assert.ok(script.includes('flock -w') && script.includes('chmod -R a-w'), 'locked + read-only')
    assert.equal(spawnSync('sh', ['-n', '-c', script]).status, 0, 'valid POSIX sh')
    const ok = await mirror.ensureMirror(spec, {
      env: { HOME: '/h' },
      run: async () => ({ code: 0, stdout: `${mirror.MIRROR_MARKER}/h/m\n` }),
    })
    assert.deepEqual([ok.ok, ok.dir], [true, '/h/m'])
    const fail = await mirror.ensureMirror(spec, {
      env: { HOME: '/h' },
      run: async () => ({ code: 75, stdout: '', stderr: 'lock' }),
    })
    assert.equal(fail.ok, false)
  })

  it('GCs only idle Docker nodes below 45 GiB free and reports per-prune status', async () => {
    const state = [
      worker('kovo-worker-1', { diskAvailGb: 30 }),
      worker('kovo-worker-2', { diskAvailGb: 30 }),
      worker('w3', { diskAvailGb: 500 }),
      { ...worker('local', { diskAvailGb: 10 }), local: true },
    ]
    const leases = [
      { node: 'kovo-worker-2', jobKind: 'flash-scan' },
      { node: 'local', jobKind: 'coding-worker' },
    ]
    const ran: string[] = []
    const res = await gc.gcPool(state, leases, {
      exec: async (host: string) => (
        ran.push(host),
        { code: 0, stdout: `${gc.GC_MARKER}builder=0 network=0 volume=0 diskKb=${80 * GB_KB}\n` }
      ),
      runLocal: async () => (
        ran.push('local'),
        { code: 0, stdout: `${gc.GC_MARKER}builder=0 network=1 volume=0 diskKb=-1\n` }
      ),
    })
    assert.deepEqual(
      res.map((r: AnyNode) => [r.node, r.action, r.reason]),
      [
        ['kovo-worker-1', 'gc', 'disk_below_gc_floor'],
        ['kovo-worker-2', 'skip', 'busy'],
        ['w3', 'skip', 'disk_ok'],
        ['local', 'gc', 'disk_below_gc_floor'],
      ],
    )
    assert.deepEqual(ran, ['kovo-worker-1', 'local'])
    assert.deepEqual([res[0].result.ok, res[0].result.diskAfterGb], [true, 80])
    assert.equal(res[3].result.ok, false, 'a failed prune is reported, never thrown')
    assert.ok(gc.DOCKER_GC_SCRIPT.includes('label=dev.kovo.lab=1'))
  })

  it('--target-mirror runs read-only audits inside the mirror (local pin, code-audit kind) and rejects implement', () => {
    const mirrorDir = tmp()
    const prompt = join(mirrorDir, 'brief.md')
    writeFileSync(prompt, 'audit')
    const opts = dispatch.parseDispatchArgs([
      '--stream',
      'aud',
      '--prompt-file',
      prompt,
      '--mode',
      'research',
      '--target-mirror',
      mirrorDir,
    ])
    assert.equal(opts.jobs[0].targetMirror, mirrorDir)
    assert.throws(
      () =>
        dispatch.parseDispatchArgs([
          '--stream',
          'x',
          '--prompt-file',
          prompt,
          '--target-mirror',
          mirrorDir,
        ]),
      dispatch.KovoDispatchUsageError,
    )
    assert.throws(
      () =>
        dispatch.parseDispatchArgs([
          '--stream',
          'x',
          '--prompt-file',
          prompt,
          '--job-kind',
          'flash-scan',
        ]),
      dispatch.KovoDispatchUsageError,
    )
    assert.throws(
      () => dispatch.parseDispatchArgs(['--stream', 'x', '--prompt-file', prompt, '--lane', 'vip']),
      dispatch.KovoDispatchUsageError,
    )
    const ctx = {
      repoRoot: '/repo',
      worktreesDir: '/wts',
      headSha: 'a'.repeat(40),
      selfInHead: true,
      mergeLockDir: '/l',
      worktreeByBranch: new Map(),
      branchExists: () => false,
      branchTip: () => null,
      worktreeDirty: () => false,
    }
    const plan = dispatch.buildJobPlan(opts.jobs[0], ctx, { prompt: 'audit' })
    assert.deepEqual(
      [plan.kind, plan.lane, plan.runBatchJob.kind, plan.local.worktree],
      ['code-audit', 'standard', 'code-audit', mirrorDir],
    )
    assert.deepEqual(plan.placement.candidates, ['local'])
    assert.ok(plan.runBatchJob.cmd.includes(`'--target-mirror' '${mirrorDir}'`))
  })

  it('relays a research handoff record through the job log so research keeps its <synthetic> retry path', () => {
    const dir = tmp()
    const record = {
      reason: 'model-mismatch:assistant:<synthetic>',
      safetyStops: 0,
      createdAt: new Date().toISOString(),
    }
    const log = join(dir, 'job.log')
    const b64 = Buffer.from(JSON.stringify(record)).toString('base64')
    writeFileSync(
      log,
      `noise\n${dispatch.RESEARCH_HANDOFF_MARKER}${b64}\n[kovo-dispatch] DONE status=handoff exit=42\n`,
    )
    const job = { stream: 'r1', mode: 'research', local: { worktree: '/repo' } }
    const path = dispatch.handoffPathFor(job, { log }, { HOME: dir, KOVO_TMPDIR: dir, TMPDIR: dir })
    assert.ok(path, 'research no longer drops its handoff path')
    assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), record)
    assert.equal(dispatch.handoffPathFor(job, { log: join(dir, 'none.log') }, { HOME: dir }), null)
    assert.equal(
      dispatch.handoffPathFor({ ...job, mode: 'review' }, null),
      join('/repo', '.kovo-handoff.json'),
    )
  })
})

describe('pool heavy-process census: executable-only, idle daemons excluded, one per pgid', () => {
  const DOCKER_PROXY = (i: number) =>
    `${300 + i} Sl /usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port ${5000 + i} ` +
    `-container-ip 172.18.0.${i + 2} -container-port ${5000 + i} -use-listen-fd`
  /** kovo-worker-1 live snapshot (load1 1.25, 32 cores, 60.3 GiB free); used to read 18 heavy procs = 36 burst cores. */
  const WORKER1_PS = [
    '1 Ss /sbin/init',
    '210 Ssl /usr/bin/containerd',
    '250 Ssl /usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock --data-root /var/lib/docker',
    ...Array.from({ length: 14 }, (_, i) => DOCKER_PROXY(i)),
    '410 Sl /usr/bin/containerd-shim-runc-v2 -namespace moby -id abc -address /run/containerd/containerd.sock',
    '420 Ssl grafana server --homepath=/usr/share/grafana --config=/etc/grafana/grafana.ini --packaging=docker',
    '421 Ssl grafana server --homepath=/usr/share/grafana --config=/etc/grafana/grafana.ini --packaging=docker',
    '430 Sl /home/u/repo/node_modules/@esbuild/linux-x64/bin/esbuild --service=0.25.0 --ping',
    '500 Ssl /usr/sbin/tailscaled --state=/var/lib/tailscale/tailscaled.state',
    '600 Ss sshd: u@notty',
  ].join('\n')
  /** kovo-worker-2: ONE worker-gate (ssh wrapper + 60 subshells + test/tsc children) used to read 66 heavy procs. */
  const WORKER2_PS = [
    '500 Ssl /usr/sbin/tailscaled --state=/var/lib/tailscale/tailscaled.state',
    '4100 Ss tailscaled be-child ssh --uid=1000 --cmd=bash -c cd ~/guardian-lab/repo && bash scripts/worker-gate.sh claude',
    '4105 Ss bash -c cd ~/guardian-lab/repo && bash scripts/worker-gate.sh',
    ...Array.from({ length: 60 }, () => '4105 S bash scripts/worker-gate.sh'),
    '4105 S node scripts/run-fast-tests.mjs --jobs 4',
    '4105 R node --test --test-concurrency=4 tests/a.test.ts',
    '4105 R node /home/u/repo/node_modules/typescript/bin/tsc --noEmit',
    '4105 Z [node] <defunct>',
    '4105 S /home/u/repo/node_modules/@esbuild/linux-x64/bin/esbuild --service=0.25.0 --ping',
  ].join('\n')
  const awkTotal = (ps: string) => {
    const r = spawnSync('awk', [pool.REMOTE_HEAVY_PROC_AWK], { input: `${ps}\n`, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return Number(r.stdout.trim())
  }
  /** Run the real REMOTE_PROBE_SCRIPT with `ps` shadowed by a snapshot printer ($HOME/.local/bin leads PATH). */
  const remoteProbe = (ps: string) => {
    const home = tmp()
    mkdirSync(join(home, '.local', 'bin'), { recursive: true })
    writeFileSync(join(home, 'ps.txt'), `${ps}\n`)
    writeFileSync(join(home, '.local', 'bin', 'ps'), `#!/bin/sh\ncat "${join(home, 'ps.txt')}"\n`, {
      mode: 0o755,
    })
    const r = spawnSync('/bin/sh', ['-c', pool.REMOTE_PROBE_SCRIPT], {
      encoding: 'utf8',
      env: { HOME: home, PATH: '/usr/bin:/bin' },
    })
    assert.equal(r.status, 0, r.stderr)
    return pool.parseRemoteProbe(r.stdout)
  }
  const w1 = (heavyProcs: AnyNode) =>
    worker('kovo-worker-1', {
      load1: 1.25,
      load5: 1.1,
      memTotalKb: 62.7 * GB_KB,
      memAvailKb: 60.3 * GB_KB,
      heavyProcs,
    })

  it('kovo-worker-1: idle docker-proxy / dockerd / grafana --packaging=docker / esbuild --service count 0 -> >70% headroom', async () => {
    assert.equal(pool.countHeavyProcesses(WORKER1_PS).total, 0)
    assert.equal(awkTotal(WORKER1_PS), 0)
    assert.equal(remoteProbe(WORKER1_PS)?.heavyProcs?.total, 0)
    const local = await pool.probeLocal(
      { name: 'local', local: true, interactive: false },
      {
        env: { PATH: '' },
        loadavg: () => [1.25, 1.1, 1],
        cpuCount: 32,
        readFile: () => '',
        exists: () => true,
        totalmem: () => 62.7 * GB_KB * 1024,
        freemem: () => 60.3 * GB_KB * 1024,
        ps: async () => WORKER1_PS,
        disk: () => ({}),
      },
    )
    assert.equal(local.heavyProcs.total, 0)
    const fixed = pool.computeHeadroom(w1(local.heavyProcs))
    assert.ok(fixed.effectiveFreeRatio > 0.7, `headroom ${fixed.effectiveFreeRatio}`)
    assert.equal(fixed.freeCores, 25.95)
    const phantom = pool.computeHeadroom(w1({ total: 18 }))
    assert.deepEqual(
      [phantom.freeCores, phantom.effectiveFreeRatio],
      [-8.8, 0],
      'the pre-fix phantom 0% reading',
    )
  })

  it('kovo-worker-2: an ssh-wrapped worker-gate with 60 subshells + test/tsc children counts as ONE gate group', () => {
    const c = pool.countHeavyProcesses(WORKER2_PS)
    assert.deepEqual([c.gate, c.total], [1, 1])
    assert.equal(awkTotal(WORKER2_PS), 1)
    assert.equal(remoteProbe(WORKER2_PS)?.heavyProcs?.total, 1)
    const h = pool.computeHeadroom(worker('kovo-worker-2', { load1: 9, heavyProcs: c }))
    assert.equal(h.heavyBurstCores, pool.HEAVY_PROC_BURST_CORES)
    assert.equal(h.freeCores, 32 * 0.85 - 9)
  })

  it('classifies the executable / launcher operand only; distinct process groups still count separately', () => {
    const ps = [
      '700 Sl claude',
      '701 Sl /home/u/.local/bin/claude -p hi',
      '702 S env FOO=1 npx tsx scripts/foo.ts',
      '703 S node --import tsx scripts/bar.ts',
      '704 S node -e require("x").worker-gate',
      '705 S vim scripts/worker-gate.sh',
      '706 T node --test tests/stopped.test.ts',
      '707 S /usr/bin/docker compose up',
      '708 S /usr/lib/chromium/chromium --type=renderer',
      '709 S /usr/bin/buildkitd --debug',
    ].join('\n')
    const c = pool.countHeavyProcesses(ps)
    assert.deepEqual([c.claude, c.tooling, c.docker, c.total], [2, 1, 1, 4])
    assert.equal(awkTotal(ps), 4)
    assert.equal(pool.classifyHeavyArgs(['bash', '-lc', 'bash scripts/worker-gate.sh']), null)
    assert.equal(pool.classifyHeavyArgs(['node', '--test-concurrency', '4', '--test']), 'nodeTest')
  })
})
