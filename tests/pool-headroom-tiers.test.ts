/**
 * Pool headroom tiers (scripts/lib/pool-headroom.mjs + pool-heavy-procs.mjs + pool-disk-quota.mjs):
 * per-kind active-CPU heavy weights with a 180s ramp (local census == remote awk breakdown), the phantom local 0%
 * lockout, PSI ceilings, standing-vs-ephemeral container admission, the `headlessOnly` tier, right-sized gates,
 * distinct insufficient_cores / insufficient_ram / pool_saturated waits, and the all-kinds disk floor.
 * Hermetic: injected node state, ps snapshots, and temp cgroup/proc trees.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', f)).href
const pool = await import(lib('pool-scheduler.mjs'))
const dq = await import(lib('lib/pool-disk-quota.mjs'))
const hr = await import(lib('lib/pool-headroom.mjs'))

const GB = 1024 * 1024
type AnyNode = Record<string, unknown>
const node = (name: string, o: AnyNode = {}): AnyNode => {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: 32,
    memTotalKb: 92 * GB,
    memAvailKb: 80 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    heavyProcs: { total: 0 },
    ...o,
  }
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-headroom-tiers-'))
  roots.push(d)
  return d
}
const awk = (args: string[], input: string) => {
  const r = spawnSync('awk', [...args, pool.REMOTE_HEAVY_PROC_AWK], {
    input: `${input}\n`,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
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

/** The desktop that read 0%: 5 settled `claude` rooms + 1 headless chromium (+ its helpers) at load1 < 3. */
const ROOMS_PS = [
  ...[101, 102, 103, 104, 105].map(g => `${g} Sl 7200 /home/u/.local/bin/claude --resume`),
  '200 Sl 5400 /usr/lib/chromium/chromium --headless --remote-debugging-port=0',
  '200 Sl 5400 /usr/lib/chromium/chromium --type=renderer',
  '200 Sl 5400 /usr/lib/chromium/chromium --type=gpu-process',
  '300 Ssl 9000 /usr/bin/dockerd -H fd://',
].join('\n')

describe('heavy-process active-CPU weights (phantom local 0% lockout)', () => {
  it('5 idle claude rooms + 1 chromium at load1 < 3 keep > 50% CPU headroom where the flat burst read 0%', () => {
    const census = pool.countHeavyProcesses(ROOMS_PS)
    assert.deepEqual([census.claude, census.chromium, census.total], [5, 1, 6])
    assert.deepEqual(census.kindCores, {
      tsc: 0,
      nodeTest: 0,
      docker: 0,
      chromium: 1,
      claude: 2.5,
      tooling: 0,
      gate: 0,
    })
    for (const nproc of [16, 32]) {
      const fixed = pool.computeHeadroom(node('local', { nproc, load1: 2.6, heavyProcs: census }))
      assert.ok(fixed.freeCpuRatio > 0.5, `${nproc} cores: cpu headroom ${fixed.freeCpuRatio}`)
      assert.equal(fixed.heavyBurstCores, 3.5)
    }
    const phantom = pool.computeHeadroom(
      node('local', { nproc: 16, load1: 2.6, heavyProcs: { total: 6 } }),
    )
    assert.equal(phantom.freeCpuRatio, 0, 'the flat 2-cores-per-group legacy reading')
  })

  it('a group reserves its fresh weight at launch and fades linearly to settled over the 180s ramp', () => {
    assert.equal(pool.HEAVY_RAMP_MS, 180_000)
    assert.deepEqual(
      [0, 90, 180, 3600, NaN].map(age => pool.heavyGroupCores('claude', age)),
      [2, 1.25, 0.5, 0.5, 0.5],
    )
    assert.equal(pool.heavyGroupCores('gate', 0), pool.JOB_PROFILES['worker-gate'].cores)
    const ps = [
      '10 Sl 0 claude',
      '11 Sl 90 claude',
      '12 S 45 bash scripts/worker-gate.sh',
      '12 R 40 node --test a.ts',
    ]
    const c = pool.countHeavyProcesses(ps.join('\n'))
    assert.deepEqual([c.kindCores.claude, c.kindCores.gate, c.total], [3.25, 6.5, 3])
  })

  it('remote awk breakdown matches the local census (counts + ramped cores) through REMOTE_PROBE_SCRIPT', () => {
    const ps = [
      ROOMS_PS,
      '400 Sl 30 claude -p x',
      '401 S 120 npx tsx a.ts',
      '402 Z 1 [node] <defunct>',
    ].join('\n')
    const local = pool.countHeavyProcesses(ps)
    assert.equal(awk([], ps), String(local.total), 'default mode still prints the bare total')
    assert.deepEqual(pool.parseHeavyField(awk(['-v', 'by=1'], ps)), local)
    const remote = remoteProbe(ps)
    assert.deepEqual(remote?.heavyProcs, local)
    assert.deepEqual(
      pool.computeHeadroom(node('kovo-worker-1', { heavyProcs: remote?.heavyProcs })),
      pool.computeHeadroom(node('kovo-worker-1', { heavyProcs: local })),
    )
    assert.deepEqual(
      pool.parseHeavyField('3'),
      { total: 3 },
      'legacy probes keep the flat fallback',
    )
    for (const bad of ['', 'x', '3:1,2:1.0', '-1'])
      assert.equal(pool.parseHeavyField(bad), null, bad)
  })

  it('tracked in-flight jobs absorb the lightest groups first (conservative), legacy totals stay flat', () => {
    const census = pool.countHeavyProcesses(
      ['1 S 9000 claude', '2 S 9000 claude', '3 S 9000 tsc -b'].join('\n'),
    )
    assert.equal(pool.untrackedHeavyCores(census, 0), 3)
    assert.equal(pool.untrackedHeavyCores(census, 2), 2)
    assert.equal(pool.untrackedHeavyCores(census, 5), 0)
    assert.equal(pool.untrackedHeavyCores({ total: 4 }, 1), 3 * pool.HEAVY_PROC_BURST_CORES)
  })
})

describe('PSI ceilings', () => {
  const PSI_CPU =
    'some avg10=12.00 avg60=40.00 avg300=5.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
  const PSI_MEM =
    'some avg10=0.00 avg60=10.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=2.00 avg300=0.00 total=0\n'

  it('caps cpu at 1 - cpu% and ram at 1 - 4 x mem%; unknown PSI never caps', () => {
    assert.deepEqual([hr.parsePsiSomeAvg60(PSI_CPU), hr.parsePsiSomeAvg60(PSI_MEM)], [40, 10])
    const h = pool.computeHeadroom(node('kovo-worker-1', { psiCpuSome60: 40, psiMemSome60: 10 }))
    assert.deepEqual(
      [h.psiCpuCeiling, h.freeCpuRatio, h.psiMemCeiling, h.freeRamRatio],
      [0.6, 0.6, 0.6, 0.6],
    )
    const none = pool.computeHeadroom(node('kovo-worker-1', { psiCpuSome60: null }))
    assert.deepEqual([none.freeCpuRatio, none.psiCpuCeiling], [1, 1])
    const stalled = node('kovo-worker-1', { psiMemSome60: 30 })
    assert.equal(
      pool.selectNode([stalled, node('kovo-worker-2', { load1: 12 })], 'coding-worker').node,
      'kovo-worker-2',
    )
  })

  it('local probe reads /proc/pressure; the remote line carries pc/pm after the container fields', async () => {
    const files: Record<string, string> = {
      '/proc/pressure/cpu': PSI_CPU,
      '/proc/pressure/memory': PSI_MEM,
    }
    const s = await pool.probeLocal(pool.DEFAULT_POOL[0], {
      env: { PATH: '' },
      loadavg: () => [1, 1, 1],
      cpuCount: 8,
      readFile: (p: string) => files[p] ?? 'MemTotal: 16777216 kB\nMemAvailable: 8388608 kB\n',
      exists: () => false,
      ps: async () => '',
      disk: () => ({}),
      containers: () => ({}),
    })
    assert.deepEqual([s.psiCpuSome60, s.psiMemSome60], [40, 10])
    const p = pool.parseRemoteProbe(
      `0.5 0.4 32 96000000 70000000 1 1 1 0:0,0,0,0,0,0,0:0,0,0,0,0,0,0 ${30 * GB} 5 ${GB} 3 7.5 -1\n`,
    )
    assert.deepEqual(
      [
        p.psiCpuSome60,
        p.psiMemSome60,
        p.standingWarmContainers,
        p.activeEphemeralContainers,
        p.heavyProcs.total,
      ],
      [7.5, null, 3, 2, 0],
    )
    const live = remoteProbe('')
    assert.ok(
      live && 'psiCpuSome60' in live && 'standingWarmContainers' in live,
      JSON.stringify(live),
    )
  })
})

describe('standing warm vs active ephemeral containers', () => {
  const HEX = (c: string) => c.repeat(64)
  const UPTIME_S = 10_000
  const statLine = (pid: number, startSec: number) =>
    `${pid} (my app) S ${Array(18).fill(0).join(' ')} ${startSec * 100} 0 0`
  /** [id, pid, startSec, cpuSec] -> standing iff age >= 600s and lifetime avg < 0.1 cores. */
  const CONTAINERS: [string, number, number, number][] = [
    [HEX('a'), 11, 1, 5], // resting warm-farm container: ~3h old, 5 CPU-seconds
    [HEX('b'), 12, UPTIME_S - 60, 30], // fresh scan container
    [HEX('c'), 13, 1, 5000], // old but busy (long-running scan)
  ]

  it('local probe and remote awk agree; unreadable containers count as active', () => {
    const root = tmp()
    const scopes = [...CONTAINERS.map(([id]) => id), HEX('d')].map(id =>
      join(root, 'cg', `docker-${id}.scope`),
    )
    const files: Record<string, string> = { '/proc/uptime': `${UPTIME_S}.00 1.00` }
    CONTAINERS.forEach(([, pid, start, cpu], i) => {
      mkdirSync(join(root, 'proc', String(pid)), { recursive: true })
      files[join(scopes[i], 'cgroup.procs')] = `${pid}\n${pid + 100}\n`
      files[join(scopes[i], 'cpu.stat')] = `usage_usec ${cpu * 1e6}\nuser_usec 1\n`
      files[join(scopes[i], 'memory.current')] = String(GB * 1024)
      files[`/proc/${pid}/stat`] = statLine(pid, start)
      writeFileSync(join(root, 'proc', String(pid), 'stat'), `${statLine(pid, start)}\n`)
    })
    files[join(scopes[3], 'memory.current')] = '0'
    for (const s of scopes) mkdirSync(s, { recursive: true })
    for (const [p, body] of Object.entries(files)) if (p.startsWith(root)) writeFileSync(p, body)
    const local = dq.probeLocalContainerActivity({
      readdir: (p: string) => {
        if (p === '/sys/fs/cgroup') return ['system.slice']
        if (p === '/sys/fs/cgroup/system.slice')
          return scopes.map(s => s.slice(s.lastIndexOf('/') + 1))
        throw Object.assign(new Error('absent'), { code: 'ENOENT' })
      },
      readFile: (p: string) => {
        const key = p.replace('/sys/fs/cgroup/system.slice', join(root, 'cg'))
        if (files[key] === undefined) throw Object.assign(new Error('absent'), { code: 'ENOENT' })
        return files[key]
      },
    })
    assert.deepEqual(local, { standingWarmContainers: 1, activeEphemeralContainers: 3 })
    const r = spawnSync(
      'awk',
      ['-v', `up=${UPTIME_S}`, '-v', `pr=${join(root, 'proc')}`, dq.REMOTE_CONTAINER_AWK],
      {
        input: `${scopes.join('\n')}\n`,
        encoding: 'utf8',
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), `4 ${3 * GB} 1`, 'count rssKb standing')
    assert.deepEqual(
      dq.parseRemoteDiskFields([300 * GB, 4, 3 * GB, 1]).activeEphemeralContainers,
      3,
    )
  })

  it('the container ceiling counts active ephemeral containers only; without the split it counts all', () => {
    const farm = node('kovo-worker-1', {
      diskAvailGb: 300,
      activeContainers: 60,
      standingWarmContainers: 50,
      activeEphemeralContainers: 10,
    })
    assert.equal(dq.dockerAdmission(farm), null)
    assert.equal(pool.selectNode([farm], 'flash-scan').node, 'kovo-worker-1')
    assert.equal(
      dq.dockerAdmission({ ...farm, activeEphemeralContainers: 48 }),
      'containers_saturated',
    )
    const legacy = node('kovo-worker-1', { diskAvailGb: 300, activeContainers: 60 })
    assert.equal(dq.dockerAdmission(legacy), 'containers_saturated')
  })
})

describe('headlessOnly tier, right-sized gates, and wait reasons', () => {
  const HEADLESS_ONLY = [
    'warm-farm',
    'flash-scan',
    'bench-scan',
    'kvm-cert',
    'docker-build',
    'lab-witness',
  ]

  it('the desktop receives 0 headlessOnly jobs, even when it is the freest node', () => {
    assert.deepEqual(
      Object.keys(pool.JOB_PROFILES)
        .filter(k => pool.JOB_PROFILES[k].headlessOnly)
        .sort(),
      [...HEADLESS_ONLY].sort(),
    )
    for (const kind of HEADLESS_ONLY) {
      const busyWorker = node('kovo-worker-1', { load1: 12 })
      const d = pool.selectNode([node('local'), busyWorker], kind)
      assert.equal(d.node, 'kovo-worker-1', kind)
      assert.deepEqual(d.rejected, [{ node: 'local', reason: 'headless_only' }], kind)
      const alone = pool.selectNode([node('local')], kind)
      assert.deepEqual([alone.action, alone.reason], ['wait', 'no_eligible_node'], kind)
    }
    const headlessLocal = node('local', { interactive: false })
    assert.equal(
      pool.selectNode([headlessLocal], 'warm-farm').node,
      'local',
      'a local marked headless is eligible',
    )
    assert.equal(pool.selectNode([node('local')], 'coding-worker').node, 'local')
  })

  it('merge-gate / worker-gate reserve 8 cores: worker-gate fits a 49% headroom desktop', () => {
    assert.deepEqual(
      ['merge-gate', 'worker-gate'].map(k => pool.JOB_PROFILES[k].cores),
      [8, 8],
    )
    const usable = 32 * 0.6
    const desktop = node('local', { load1: usable * 0.51 })
    assert.equal(pool.computeHeadroom(desktop).effectiveFreeRatio, 0.49)
    const d = pool.selectNode([desktop], 'worker-gate')
    assert.deepEqual([d.action, d.node], ['place', 'local'])
  })

  it('insufficient_cores / insufficient_ram are distinct from pool_saturated', () => {
    assert.deepEqual(pool.CAPACITY_WAIT_REASONS, [
      'pool_saturated',
      'insufficient_cores',
      'insufficient_ram',
    ])
    const small = node('kovo-worker-1', { nproc: 8, load1: 3 }) // 6.8 usable, 3.8 free (56%)
    const cores = pool.selectNode([small], 'kvm-cert')
    assert.deepEqual(
      [cores.action, cores.reason, cores.bestNode],
      ['wait', 'insufficient_cores', 'kovo-worker-1'],
    )
    const lowRam = node('kovo-worker-1', { memTotalKb: 40 * GB, memAvailKb: 20 * GB }) // 14 free of 34 (41%)
    assert.equal(pool.selectNode([lowRam], 'kvm-cert').reason, 'insufficient_ram')
    const saturated = node('kovo-worker-1', { load1: 25 })
    assert.equal(pool.selectNode([saturated], 'generic').reason, 'pool_saturated')
    // 26% headroom (7.2 free cores) is below the healthy bar but above the 15% / 4-core headless gate floor.
    const nearly = node('kovo-worker-1', { load1: 20 })
    assert.equal(pool.selectNode([nearly], 'kvm-cert').action, 'place')
    assert.equal(pool.selectNode([saturated], 'kvm-cert').reason, 'pool_saturated')
  })

  it('every kind honours the disk floor: 8 GiB for any job, 25 GiB for Docker kinds', () => {
    const tight = node('kovo-worker-1', { diskAvailGb: 5 })
    assert.equal(pool.admissionRefusal(tight, pool.JOB_PROFILES['worker-gate']), 'disk_low')
    assert.equal(dq.diskAdmission(node('w', { diskAvailGb: 20 }), pool.JOB_PROFILES.tsc), null)
    assert.equal(
      dq.diskAdmission(node('w', { diskAvailGb: 20 }), pool.JOB_PROFILES['bench-scan']),
      'disk_low',
    )
    assert.equal(
      dq.diskAdmission(node('w', { diskAvailGb: null }), pool.JOB_PROFILES['bench-scan']),
      null,
    )
  })
})
