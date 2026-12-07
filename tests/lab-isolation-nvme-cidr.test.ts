import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statfsSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, sep } from 'node:path'
import { test } from 'node:test'
import {
  LabRunner,
  labStateDir,
  resolveLabServiceResourceLimits,
} from '../src/server/lab-runner.ts'
import type { DockerRunner } from '../src/server/lab-runner.ts'
import {
  createLabNetworkOnSubnetSlot,
  releaseLabNetworkSubnet,
} from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import {
  copyTreeCow,
  resolveKovoTmpDir,
  stageSanitizedRepo,
} from '../src/server/runtime/lab/lab-runner-repo-sandbox.ts'

const TMPFS_FS_TYPE = 0x01021994
const SUBNET_RE = /^10\.220\.(\d{1,3})\.(\d{1,3})\/28$/

/** RAM-backed scratch: the literal `/tmp` tree or any tmpfs mount. */
function isRamTmp(path: string): boolean {
  if (path === '/tmp' || path.startsWith('/tmp/')) return true
  return existsSync(path) && statfsSync(path).type === TMPFS_FS_TYPE
}

function scratchFixture(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeRepoFixture(root: string): void {
  mkdirSync(join(root, 'src', 'nested'), { recursive: true })
  mkdirSync(join(root, '.git'), { recursive: true })
  writeFileSync(join(root, 'src', 'index.js'), 'module.exports = 1\n')
  writeFileSync(join(root, 'src', 'nested', 'blob.bin'), Buffer.from([0, 1, 2, 254, 255, 0, 7]))
  writeFileSync(join(root, 'run.sh'), '#!/bin/sh\necho ok\n')
  chmodSync(join(root, 'run.sh'), 0o700)
  writeFileSync(join(root, '.env'), 'TOKEN=fixture-not-a-secret\n')
  writeFileSync(join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n')
  symlinkSync(join(root, 'src', 'index.js'), join(root, 'link.js'))
}

/** Pairs every `/28` base to its 32-bit integer so overlap is a plain range check. */
function subnetBase(subnet: string): number {
  const match = SUBNET_RE.exec(subnet)
  assert.ok(match, `subnet ${subnet} is a 10.220.x.y/28 pool slot`)
  return (Number(match[1]) << 8) | Number(match[2])
}

function subnetDocker(options: { overlapSubnets?: Set<string>; failWith?: string } = {}): {
  runner: DockerRunner
  subnets: string[]
} {
  const subnets: string[] = []
  const runner: DockerRunner = async args => {
    const subnet = args[args.indexOf('--subnet') + 1]
    if (options.failWith) throw new Error(options.failWith)
    if (options.overlapSubnets?.has(subnet)) {
      throw new Error(
        'Error response from daemon: invalid pool request: Pool overlaps with other one on this address space',
      )
    }
    subnets.push(subnet)
    return 'net-id\n'
  }
  return { runner, subnets }
}

test('kovo scratch root is disk-backed under ~/.cache/kovo/tmp, owner-only, and hosts the lab state dir', t => {
  const fakeHome = mkdtempSync(join(tmpdir(), 'kovo-home-fixture-'))
  t.after(() => rmSync(fakeHome, { recursive: true, force: true }))
  const dir = resolveKovoTmpDir(fakeHome)
  assert.equal(dir, join(fakeHome, '.cache', 'kovo', 'tmp'))
  assert.equal(statSync(dir).mode & 0o777, 0o700)

  const real = resolveKovoTmpDir()
  assert.equal(real, join(homedir(), '.cache', 'kovo', 'tmp'))
  if (!isRamTmp(homedir()))
    assert.equal(isRamTmp(real), false, 'scratch root never lands on /tmp tmpfs')
  assert.equal(
    labStateDir({}),
    join(real, 'kovo-lab-state'),
    'crash-recovery records left os.tmpdir()',
  )
  assert.equal(labStateDir({ KOVO_LAB_STATE_DIR: '/srv/kovo-state' }), '/srv/kovo-state')
})

test('sanitized repo staging is a faithful CoW copy that skips secrets, VCS dirs, and symlinks', t => {
  const src = scratchFixture(t, 'kovo-stage-src-')
  writeRepoFixture(src)
  const staged = stageSanitizedRepo(src, 'kovo-lab-repo-')
  t.after(() => rmSync(staged.dir, { recursive: true, force: true }))

  assert.ok(staged.dir.startsWith(`${resolveKovoTmpDir()}${sep}`))
  if (!isRamTmp(homedir())) assert.equal(isRamTmp(staged.dir), false)
  assert.equal(readFileSync(join(staged.dir, 'src', 'index.js'), 'utf8'), 'module.exports = 1\n')
  assert.deepEqual(
    readFileSync(join(staged.dir, 'src', 'nested', 'blob.bin')),
    Buffer.from([0, 1, 2, 254, 255, 0, 7]),
  )
  assert.equal(
    statSync(join(staged.dir, 'run.sh')).mode & 0o777,
    0o755,
    'exec bit normalized for cap-drop containers',
  )
  assert.equal(statSync(join(staged.dir, 'src', 'index.js')).mode & 0o777, 0o644)
  assert.equal(existsSync(join(staged.dir, '.env')), false)
  assert.equal(existsSync(join(staged.dir, '.git')), false)
  assert.equal(existsSync(join(staged.dir, 'link.js')), false)

  const detail = staged.detail as Record<string, number | string | undefined>
  assert.equal(detail.files, 3)
  assert.equal(detail.bytes, 'module.exports = 1\n'.length + 7 + '#!/bin/sh\necho ok\n'.length)
  assert.equal(
    Number(detail.reflinked) + Number(detail.copied),
    3,
    'every file is reflinked or counted as a fallback copy',
  )
  const onTmpfs = statfsSync(staged.dir).type === TMPFS_FS_TYPE
  assert.equal(detail.tmpfsBytes, onTmpfs ? detail.bytes : 0)

  // CoW independence: writes to the staged copy never reach the source tree.
  writeFileSync(join(staged.dir, 'src', 'index.js'), 'module.exports = 2\n')
  assert.equal(readFileSync(join(src, 'src', 'index.js'), 'utf8'), 'module.exports = 1\n')
})

test('gate-6 work/backup trees keep non-secret repo content but still never stage symlinks', t => {
  const src = scratchFixture(t, 'kovo-gate6-src-')
  writeRepoFixture(src)
  const dest = join(scratchFixture(t, 'kovo-gate6-dst-'), 'backup')
  const stats = copyTreeCow(src, dest, { sanitize: false })
  assert.equal(existsSync(join(dest, '.env')), true)
  assert.equal(existsSync(join(dest, '.git', 'HEAD')), true)
  assert.equal(existsSync(join(dest, 'link.js')), false)
  assert.equal(stats.files, 5)
  assert.equal(stats.reflinked + stats.copied, 5)
  assert.equal(lstatSync(dest).isDirectory(), true)
})

test('64 concurrent labs get collision-free, non-overlapping /28 slots that release back to the pool', async () => {
  const docker = subnetDocker()
  const names = Array.from({ length: 64 }, (_, i) => `kovo-lab-cidr-${i}`)
  const allocations = await Promise.all(
    names.map(networkName =>
      createLabNetworkOnSubnetSlot({ docker: docker.runner, runId: 'run-cidr', networkName }),
    ),
  )

  const bases = allocations.map(a => subnetBase(a.subnet))
  assert.equal(new Set(bases).size, 64, 'every lab owns a distinct /28')
  for (const base of bases) {
    assert.equal(base % 16, 0, '/28 aligned')
    assert.ok(base >= 0 && base < 64 * 256, 'inside 10.220.0.0/18')
  }
  assert.deepEqual(
    [...docker.subnets].sort(),
    allocations.map(a => a.subnet).sort(),
    'argv carries the allocated --subnet',
  )
  assert.ok(allocations.every(a => a.attempts === 1 && a.slotCapacity === 1024))
  assert.equal(Math.max(...allocations.map(a => a.slotsInUse)), 64)

  for (const name of names) assert.equal(releaseLabNetworkSubnet(name), true)
  assert.equal(releaseLabNetworkSubnet(names[0]), false, 'double release is a no-op')
  const again = await createLabNetworkOnSubnetSlot({
    docker: docker.runner,
    runId: 'run-cidr',
    networkName: names[0],
  })
  assert.equal(again.subnet, allocations[0].subnet, 'slot choice is deterministic per network name')
  assert.equal(again.slotsInUse, 1)
  releaseLabNetworkSubnet(names[0])
})

test('daemon overlap rejections probe onward; other docker failures release the slot and propagate', async () => {
  const probe = subnetDocker()
  const first = await createLabNetworkOnSubnetSlot({
    docker: probe.runner,
    runId: 'run-ov',
    networkName: 'kovo-lab-overlap',
  })
  releaseLabNetworkSubnet('kovo-lab-overlap')

  const overlapping = subnetDocker({ overlapSubnets: new Set([first.subnet]) })
  const moved = await createLabNetworkOnSubnetSlot({
    docker: overlapping.runner,
    runId: 'run-ov',
    networkName: 'kovo-lab-overlap',
  })
  assert.equal(moved.attempts, 2)
  assert.notEqual(moved.subnet, first.subnet)
  releaseLabNetworkSubnet('kovo-lab-overlap')

  const down = subnetDocker({ failWith: 'Cannot connect to the Docker daemon' })
  await assert.rejects(
    createLabNetworkOnSubnetSlot({
      docker: down.runner,
      runId: 'run-ov',
      networkName: 'kovo-lab-down',
    }),
    /Cannot connect to the Docker daemon/,
  )
  assert.equal(
    releaseLabNetworkSubnet('kovo-lab-down'),
    false,
    'failed create already released its slot',
  )
})

test('a full 1,024-slot pool fails fast with an actionable error until a slot is released', async () => {
  const docker = subnetDocker()
  const names = Array.from({ length: 1024 }, (_, i) => `kovo-lab-full-${i}`)
  for (const networkName of names)
    await createLabNetworkOnSubnetSlot({ docker: docker.runner, runId: 'run-full', networkName })
  assert.equal(new Set(docker.subnets).size, 1024)
  await assert.rejects(
    createLabNetworkOnSubnetSlot({
      docker: docker.runner,
      runId: 'run-full',
      networkName: 'kovo-lab-full-extra',
    }),
    /subnet pool 10\.220\.0\.0\/18 exhausted \(1024\/1024/,
  )
  releaseLabNetworkSubnet(names[7])
  const reused = await createLabNetworkOnSubnetSlot({
    docker: docker.runner,
    runId: 'run-full',
    networkName: 'kovo-lab-full-extra',
  })
  assert.equal(reused.subnet, docker.subnets[7])
  for (const name of [...names, 'kovo-lab-full-extra']) releaseLabNetworkSubnet(name)
})

test('LabRunner stages off tmpfs, pins the bridge to a /28 slot, and reclaims both on a failed boot', async t => {
  const repoDir = scratchFixture(t, 'kovo-runner-src-')
  writeFileSync(join(repoDir, 'server.js'), 'module.exports = 1\n')
  const stateDir = scratchFixture(t, 'kovo-runner-state-')
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'run') throw new Error('simulated container start failure')
    return ''
  }
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => {
      events.push({ kind, detail })
    },
  }
  const previous = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (previous === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = previous
  })
  const runner = new LabRunner({ docker, stateDir })
  await assert.rejects(
    runner.startLabTarget({
      runId: 'run-nvme-cidr',
      environment: 'local-lab',
      repoDir,
      storage: storage as never,
      labConfig: {
        enabled: true,
        image: 'node:24-bookworm-slim',
        startCommand: 'node /app/server.js',
        internalPort: 8080,
      },
    }),
    /simulated container start failure/,
  )

  const staged = events.find(e => e.kind === 'lab.sandbox_staged')
  assert.ok(staged, 'lab.sandbox_staged emitted')
  assert.equal(staged.detail.files, 1)
  assert.equal(typeof staged.detail.tmpfsBytes, 'number')
  if (!isRamTmp(homedir())) assert.equal(staged.detail.tmpfsBytes, 0)

  const allocated = events.find(e => e.kind === 'lab.network.subnet_allocated')
  assert.ok(allocated, 'lab.network.subnet_allocated emitted')
  const create = calls.find(args => args[0] === 'network' && args[1] === 'create')
  assert.ok(create?.includes('--internal'))
  assert.equal(create?.[create.indexOf('--subnet') + 1], allocated.detail.subnet)
  const networkName = create![create!.length - 1]
  assert.ok(
    calls.some(args => args[0] === 'network' && args[1] === 'rm' && args[2] === networkName),
  )
  assert.equal(
    releaseLabNetworkSubnet(networkName),
    false,
    'failed boot already returned the /28 slot',
  )

  const mountedRepo = calls
    .flat()
    .find(arg => arg.startsWith('type=bind,source=') && arg.includes('kovo-lab-repo-'))
  if (mountedRepo && !isRamTmp(homedir()))
    assert.equal(isRamTmp(mountedRepo.slice('type=bind,source='.length)), false)
})

test('OSS stack pids ceiling is operator-configurable and clamped', () => {
  assert.equal(resolveLabServiceResourceLimits({ pidsLimit: 2000 }, {}, {}).pidsLimit, 512)
  assert.equal(
    resolveLabServiceResourceLimits({ pidsLimit: 2000 }, {}, { KOVO_LAB_MAX_PIDS_LIMIT: '1500' })
      .pidsLimit,
    1500,
  )
  assert.equal(
    resolveLabServiceResourceLimits({ pidsLimit: 99_999 }, {}, { KOVO_LAB_MAX_PIDS_LIMIT: '99999' })
      .pidsLimit,
    4096,
  )
  assert.equal(
    resolveLabServiceResourceLimits({ pidsLimit: 300 }, {}, { KOVO_LAB_MAX_PIDS_LIMIT: 'lots' })
      .pidsLimit,
    300,
  )
  assert.equal(
    resolveLabServiceResourceLimits({ memoryLimit: '6g' }, {}, { KOVO_LAB_MAX_MEMORY_LIMIT: '8g' })
      .memoryLimit,
    '6144m',
  )
})
