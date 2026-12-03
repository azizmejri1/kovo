import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { FAILOVER_ENABLED_ORDER, FAILOVER_SECRETS, seedFailoverDataDir } from './helpers/failover-profiles-data-dir.ts'

// Hermetic: zero network. Remote execution goes through a fake `ssh` (KOVO_LAB_SSH) that runs the remote command
// locally under a separate fake remote $HOME, so the git-bundle sync and the key-over-stdin path run end to end.

const ROOT = resolve(import.meta.dirname, '..')
const LAB_SCRIPT = join(ROOT, 'scripts', 'remote-lab-exec.sh')
const OSS_SCRIPT = join(ROOT, 'scripts', 'oss-dogfood-vm.sh')
const DOC = join(ROOT, 'docs', 'remote-lab-box.md')
const HOST = 'lab-box-2'
// Clearly fake sentinel shaped like an OpenRouter key: it must never surface on argv, stdout, stderr, or plans.
const SENTINEL_KEY = 'sk-or-v1-' + 'e'.repeat(8) + 'kovolabexecsentinel' + '0'.repeat(20)

const scratch: string[] = []
function tempDir(prefix = 'kovo-remote-lab-test-'): string {
  // Canonicalize: merge-stream.sh points TMPDIR at a /tmp/kt-* symlink, and the script realpath's --out-dir.
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  scratch.push(dir)
  return dir
}
test.after(() => {
  for (const dir of scratch) rmSync(dir, { recursive: true, force: true })
})

function hermeticEnv(home: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    HOME: home,
    TMPDIR: home,
    KOVO_RELEASE_VM_CACHE: join(home, 'vm-cache'),
    KOVO_DATA_DIR: join(home, 'no-data-dir'),
    ...extra,
  }
}

function run(script: string, args: string[], env: Record<string, string>, input?: string) {
  return spawnSync('bash', [script, ...args], { cwd: ROOT, encoding: 'utf8', timeout: 60_000, env, input })
}

function keyFile(dir: string): string {
  const path = join(dir, 'openrouter.key')
  writeFileSync(path, SENTINEL_KEY + '\n', { mode: 0o600 })
  chmodSync(path, 0o600)
  return path
}

const FAKE_SSH = `#!/usr/bin/env bash
set -euo pipefail
printf '%s\\0' "$@" >> "$FAKE_SSH_LOG"
while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done
shift
host="$1"; shift
[[ "$host" == "${HOST}" ]] || { echo "fake ssh: unexpected host" >&2; exit 255; }
export HOME="$FAKE_REMOTE_HOME" XDG_RUNTIME_DIR="$FAKE_REMOTE_RUNTIME"
exec sh -c "$*"
`

interface Lab {
  local: string
  remoteHome: string
  runtime: string
  sshLog: string
  env: Record<string, string>
}

function fakeLab(extra: Record<string, string> = {}): Lab {
  const base = tempDir()
  const local = join(base, 'local')
  const remoteHome = join(base, 'remote-home')
  const runtime = join(base, 'remote-runtime')
  for (const d of [local, remoteHome, runtime]) mkdirSync(d, { recursive: true, mode: 0o700 })
  const ssh = join(base, 'fake-ssh')
  writeFileSync(ssh, FAKE_SSH, { mode: 0o755 })
  const sshLog = join(base, 'ssh-argv.log')
  const env = hermeticEnv(local, { KOVO_LAB_SSH: ssh, FAKE_SSH_LOG: sshLog, FAKE_REMOTE_HOME: remoteHome, FAKE_REMOTE_RUNTIME: runtime, ...extra })
  return { local, remoteHome, runtime, sshLog, env }
}

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', ...args], {
    cwd,
    encoding: 'utf8',
    env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: cwd, GIT_CONFIG_NOSYSTEM: '1' },
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** Minimal local checkout holding the real harness scripts (remote-lab-exec.sh sources them from its own dir). */
function miniRepo(): string {
  const repo = tempDir('kovo-remote-lab-repo-')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  for (const f of ['remote-lab-exec.sh', 'oss-dogfood-vm.sh', 'release-smoke-vm.sh']) cpSync(join(ROOT, 'scripts', f), join(repo, 'scripts', f))
  cpSync(join(ROOT, 'scripts', 'oss-dogfood'), join(repo, 'scripts', 'oss-dogfood'), { recursive: true })
  writeFileSync(join(repo, 'package-lock.json'), '{"lockfileVersion":3}\n')
  git(repo, 'init', '-q')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'mini')
  return repo
}

function sshArgv(lab: Lab): string {
  return existsSync(lab.sshLog) ? readFileSync(lab.sshLog, 'utf8') : ''
}

/** Every base64 remote script decoded, so secrets can be checked in what actually ran remotely too. */
function decodedRemoteScripts(lab: Lab): string {
  return sshArgv(lab)
    .split('\0')
    .flatMap(a => [...a.matchAll(/base64 -d\)"' ([A-Za-z0-9+/=]+)$/g)].map(m => Buffer.from(m[1], 'base64').toString('utf8')))
    .join('\n')
}

function dryRunPlan(args: string[], env: Record<string, string>) {
  const res = run(LAB_SCRIPT, ['--host', HOST, ...args, '--dry-run'], env)
  assert.equal(res.status, 0, res.stderr)
  return JSON.parse(res.stdout) as Record<string, unknown>
}

test('remote-lab-exec.sh is executable, strict, passes bash -n, and oss-dogfood-vm.sh documents --host', () => {
  assert.ok((statSync(LAB_SCRIPT).mode & 0o111) !== 0, 'remote-lab-exec.sh must be chmod +x')
  for (const p of [LAB_SCRIPT, OSS_SCRIPT]) {
    const res = spawnSync('bash', ['-n', p], { encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
  }
  assert.match(readFileSync(LAB_SCRIPT, 'utf8'), /^set -euo pipefail$/m)
  const help = run(OSS_SCRIPT, ['--help'], hermeticEnv(tempDir()))
  assert.equal(help.status, 0)
  assert.ok(help.stdout.includes('--host <alias>'))
  assert.ok(help.stdout.includes('remote-lab-exec.sh --run-oss'))
  const labHelp = run(LAB_SCRIPT, ['--help'], hermeticEnv(tempDir()))
  assert.equal(labHelp.status, 0)
  for (const mode of ['--check', '--sync-repo', '--run-oss', '--run-bench', '--remote-dir', '--dry-run']) assert.ok(labHelp.stdout.includes(mode), mode)
})

test('--dry-run prints a structured JSON plan for --check, --sync-repo, --run-oss, --run-bench without SSH or disk writes', () => {
  const lab = fakeLab()
  const head = git(ROOT, 'rev-parse', 'HEAD')

  const check = dryRunPlan(['--check'], lab.env)
  assert.equal(check.host, HOST)
  assert.equal(check.mode, 'check')
  assert.equal(check.remoteDir, '~/guardian-lab')
  assert.equal(check.commit, head)
  assert.equal(check.keyTransfer, 'none')
  assert.equal(check.sync, 'none')
  const checkCmds = (check.commands as string[]).join('\n')
  for (const probe of ['/dev/kvm', 'docker', 'qemu-system-x86_64', 'xorriso', 'MemAvailable', 'df ~/.cache', 'ubuntu-24.04-docker-ready-*.qcow2 (0444)']) {
    assert.ok(checkCmds.includes(probe), `check plan must probe ${probe}`)
  }

  const sync = dryRunPlan(['--sync-repo', '--remote-dir', '/srv/kovo-lab'], lab.env)
  assert.equal(sync.mode, 'sync-repo')
  assert.equal(sync.remoteDir, '/srv/kovo-lab')
  assert.equal(sync.sync, 'git-bundle-stdin')
  assert.ok((sync.commands as string[]).some(c => c.startsWith('git bundle create - HEAD') && c.includes(`checkout --force --detach ${head}`)))

  const oss = dryRunPlan(['--run-oss', '--target', 'formbricks', '--budget-usd', '3', '--policy-leads'], lab.env)
  assert.equal(oss.mode, 'run-oss')
  assert.equal(oss.keyTransfer, 'ssh-stdin-0600-ephemeral')
  assert.deepEqual(oss.forwardedArgs, ['--target', 'formbricks', '--budget-usd', '3', '--policy-leads'])
  assert.deepEqual(oss.pull, ['scorecard.json'])
  assert.match(String(oss.remoteRunDir), /^~\/guardian-lab\/runs\/\d{8}T\d{6}Z-oss-formbricks-[0-9a-f]{12}-[0-9a-f]{4}$/)
  const ossRun = (oss.commands as string[]).find(c => c.includes('oss-dogfood-vm.sh')) ?? ''
  assert.ok(ossRun.includes('TMPDIR="$HOME/.cache/kovo/vm-tmp" bash scripts/oss-dogfood-vm.sh --target formbricks --budget-usd 3 --policy-leads'))
  assert.ok(ossRun.includes('--key-file "$REMOTE_KEY_FILE"'))
  assert.ok(String(oss.outDir).startsWith(join(lab.local, '.config', 'kovo', 'remote-lab', HOST)))

  const bench = dryRunPlan(['--run-bench', '--suite', 'mechanism-kit', '--mode', 'agentic', '--target', 'edgekit'], lab.env)
  assert.equal(bench.mode, 'run-bench')
  assert.equal(bench.keyTransfer, 'ssh-stdin-0600-ephemeral')
  assert.deepEqual(bench.pull, ['out/report.json', 'out/findings.json'])
  assert.ok((bench.commands as string[]).some(c => c.includes('node scripts/kovo-bench.ts run --suite mechanism-kit --mode agentic --target edgekit')))
  const noLlm = dryRunPlan(['--run-bench', '--suite', 'mechanism-kit', '--mode', 'no-llm', '--no-sync'], lab.env)
  assert.equal(noLlm.keyTransfer, 'none', 'no-llm bench never streams a key')
  assert.equal(noLlm.sync, 'none')

  assert.equal(existsSync(lab.sshLog), false, '--dry-run must never invoke ssh')
  assert.equal(existsSync(join(lab.local, '.config')), false, '--dry-run must not create the out dir')
  assert.deepEqual(readdirSync(lab.remoteHome), [], '--dry-run must not touch the remote')
})

test('--host validation rejects malformed and flag-injection aliases before any SSH', () => {
  const lab = fakeLab()
  const bad = ['-oProxyCommand=touch /tmp/kovo-pwned', '-oProxyCommand=x', '-v', 'lab box', 'box;id', 'box$(id)', 'box`id`', 'box|nc',
    'box&', 'box>out', "box'x", 'box"x', 'box\nx', '.hidden', 'a..b', 'box/../x', 'box:22', '']
  for (const host of bad) {
    for (const mode of [['--check'], ['--run-oss', '--target', 'formbricks', '--dry-run']]) {
      const res = run(LAB_SCRIPT, ['--host', host, ...mode], lab.env)
      assert.equal(res.status, 2, `host ${JSON.stringify(host)} must exit 2 (got ${res.status}): ${res.stderr}`)
      assert.equal(res.stdout.includes('"host"'), false)
    }
  }
  assert.equal(existsSync(lab.sshLog), false, 'no SSH for rejected aliases')
  for (const host of ['lab-box-2', 'user@lab-box-2', 'lab.example.internal', '100.64.0.2']) {
    const res = run(LAB_SCRIPT, ['--host', host, '--check', '--dry-run'], lab.env)
    assert.equal(res.status, 0, `${host}: ${res.stderr}`)
  }
})

test('rejects bad modes, remote dirs, and injected or non-allowlisted forwarded flags', () => {
  const lab = fakeLab()
  for (const args of [
    ['--check', '--sync-repo'],
    [],
    ['--check', '--remote-dir', '../escape'],
    ['--check', '--remote-dir', '~/a/../b'],
    ['--check', '--remote-dir', '/tmp/x;id'],
    ['--check', '--remote-dir', '$HOME/x'],
    ['--check', '--key-file', '/tmp/k'],
    ['--run-oss'],
    ['--run-oss', '--target', 'formbricks;id'],
    ['--run-oss', '--target', 'formbricks', '--ref', '$(id)'],
    ['--run-oss', '--target', 'formbricks', '--ref', '-x'],
    ['--run-oss', '--target', 'formbricks', '--local-tarball', '/tmp/images.tar'],
    ['--run-oss', '--target', 'formbricks', '--check-prereqs'],
    ['--run-oss', '--target', 'formbricks', '--suite', 'x'],
    ['--run-bench'],
    ['--run-bench', '--suite', 'mechanism-kit', '--data-dir', '/tmp/d'],
    ['--run-bench', '--suite', 'mechanism-kit', '--checkout-root', '/tmp/d'],
    ['--run-bench', '--suite', 'mechanism-kit', '--mode', 'agentic', '--record-cassettes', '../x'],
    ['--run-bench', '--suite', 'mechanism-kit', '--record-cassettes', 'tapes'],
    ['--run-bench', '--suite', 'mechanism-kit', '--out-dir', join(ROOT, 'leak')],
  ]) {
    const res = run(LAB_SCRIPT, ['--host', HOST, ...args, '--dry-run'], lab.env)
    assert.equal(res.status, 2, `expected exit 2 for ${args.join(' ')} (got ${res.status}): ${res.stderr}`)
    assert.equal(res.stdout, '')
  }
  const bin = run(LAB_SCRIPT, ['--host', HOST, '--check', '--dry-run'], { ...lab.env, KOVO_LAB_SSH: 'ssh -oProxyCommand=x' })
  assert.equal(bin.status, 2)
})

test('the OpenRouter key value never appears in --dry-run output or argv (explicit file, env var, auto-discovery)', () => {
  const lab = fakeLab()
  const key = keyFile(lab.local)
  const cases: Array<[string[], Record<string, string>]> = [
    [['--key-file', key], {}],
    [[], { KOVO_OPENROUTER_KEY_FILE: key }],
    [[], {}],
  ]
  for (const [extra, env] of cases) {
    for (const mode of [['--run-oss', '--target', 'formbricks'], ['--run-bench', '--suite', 'mechanism-kit', '--mode', 'agentic']]) {
      const res = run(LAB_SCRIPT, ['--host', HOST, ...mode, ...extra, '--dry-run'], { ...lab.env, ...env })
      assert.equal(res.status, 0, res.stderr)
      for (const text of [res.stdout, res.stderr]) {
        assert.ok(!text.includes(SENTINEL_KEY), 'key value leaked')
        assert.doesNotMatch(text, /sk-or-v1-[A-Za-z0-9]{16,}/)
      }
      assert.equal(JSON.parse(res.stdout).keyTransfer, 'ssh-stdin-0600-ephemeral')
    }
  }
  assert.equal(existsSync(lab.sshLog), false)
})

test('oss-dogfood-vm.sh --target formbricks --host lab-box-2 --dry-run delegates to remote-lab-exec.sh --run-oss', () => {
  const lab = fakeLab()
  const key = keyFile(lab.local)
  const res = run(OSS_SCRIPT, ['--target', 'formbricks', '--host', HOST, '--duration-min', '30', '--matrix-sweep', '--key-file', key, '--dry-run'], lab.env)
  assert.equal(res.status, 0, res.stderr)
  assert.equal(res.stdout.includes('OSS dogfood plan'), false, 'delegated runs never print the local VM plan')
  const plan = JSON.parse(res.stdout)
  assert.equal(plan.host, HOST)
  assert.equal(plan.mode, 'run-oss')
  assert.equal(plan.keyTransfer, 'ssh-stdin-0600-ephemeral')
  assert.equal(plan.keySource, '--key-file')
  assert.deepEqual(plan.forwardedArgs, ['--target', 'formbricks', '--duration-min', '30', '--matrix-sweep'])
  assert.ok(!res.stdout.includes(SENTINEL_KEY) && !res.stderr.includes(SENTINEL_KEY))

  const check = run(OSS_SCRIPT, ['--check-prereqs', '--host', HOST, '--dry-run'], lab.env)
  assert.equal(check.status, 0, check.stderr)
  assert.equal(JSON.parse(check.stdout).mode, 'check')
  for (const args of [
    ['--target', 'formbricks', '--host', '-oProxyCommand=x', '--dry-run'],
    ['--target', 'formbricks', '--host', 'box;id', '--dry-run'],
    ['--target', 'formbricks', '--host', HOST, '--local-tarball', key, '--dry-run'],
    ['--target', 'formbricks', '--host'],
  ]) {
    const bad = run(OSS_SCRIPT, args, lab.env)
    assert.equal(bad.status, 2, `${args.join(' ')}: ${bad.stderr}`)
  }
  // Without --host the local path is unchanged.
  const local = run(OSS_SCRIPT, ['--target', 'formbricks', '--dry-run'], lab.env)
  assert.equal(local.status, 0, local.stderr)
  assert.ok(local.stdout.includes('OSS dogfood plan (redacted):'))
  assert.equal(existsSync(lab.sshLog), false)
})

test('--sync-repo ships only committed HEAD as a git bundle (full, then incremental) and pins the exact SHA', () => {
  const lab = fakeLab()
  const repo = miniRepo()
  const script = join(repo, 'scripts', 'remote-lab-exec.sh')
  const first = run(script, ['--host', HOST, '--sync-repo'], lab.env)
  assert.equal(first.status, 0, first.stderr)
  const remoteRepo = join(lab.remoteHome, 'guardian-lab', 'repo')
  assert.equal(git(remoteRepo, 'rev-parse', 'HEAD'), git(repo, 'rev-parse', 'HEAD'))
  assert.match(first.stderr, /full git bundle/)
  assert.equal(statSync(join(lab.remoteHome, 'guardian-lab')).mode & 0o777, 0o700)

  writeFileSync(join(repo, 'next.txt'), 'committed\n')
  git(repo, 'add', 'next.txt')
  git(repo, 'commit', '-q', '-m', 'next')
  writeFileSync(join(repo, 'untracked-secret.env'), `OPENROUTER=${SENTINEL_KEY}\n`)
  writeFileSync(join(repo, 'next.txt'), 'uncommitted edit\n')
  writeFileSync(join(remoteRepo, 'stray.txt'), 'stray remote file\n')
  const second = run(script, ['--host', HOST, '--sync-repo'], lab.env)
  assert.equal(second.status, 0, second.stderr)
  assert.match(second.stderr, /incremental git bundle/)
  assert.match(second.stderr, /uncommitted changes are NOT synced/)
  assert.equal(git(remoteRepo, 'rev-parse', 'HEAD'), git(repo, 'rev-parse', 'HEAD'))
  assert.equal(readFileSync(join(remoteRepo, 'next.txt'), 'utf8'), 'committed\n')
  assert.equal(existsSync(join(remoteRepo, 'untracked-secret.env')), false, 'untracked files never leave the host')
  assert.equal(existsSync(join(remoteRepo, 'stray.txt')), false, 'the lab checkout is cleaned to the exact commit')
  assert.equal(readdirSync(join(lab.remoteHome, 'guardian-lab')).filter(f => f.startsWith('.sync.')).length, 0, 'bundle temp file removed')

  const third = run(script, ['--host', HOST, '--sync-repo'], lab.env)
  assert.equal(third.status, 0, third.stderr)
  assert.match(third.stderr, /already holds/)
  assert.ok(!sshArgv(lab).includes(SENTINEL_KEY) && !decodedRemoteScripts(lab).includes(SENTINEL_KEY))
})

test('--run-oss streams the key over stdin into a remote 0600 ephemeral file, runs oss-dogfood-vm.sh, pulls only scorecard.json', () => {
  const lab = fakeLab()
  const repo = miniRepo()
  const script = join(repo, 'scripts', 'remote-lab-exec.sh')
  assert.equal(run(script, ['--host', HOST, '--sync-repo'], lab.env).status, 0)
  // Stub the lab box's harness (working-tree edit; --no-sync keeps it) to record what the real one would receive.
  const remoteRepo = join(lab.remoteHome, 'guardian-lab', 'repo')
  writeFileSync(join(remoteRepo, 'scripts', 'oss-dogfood-vm.sh'), `#!/usr/bin/env bash
set -euo pipefail
args=("$@"); out=""; key=""
while [[ $# -gt 0 ]]; do case "$1" in --out-dir) out="$2"; shift 2 ;; --key-file) key="$2"; shift 2 ;; *) shift ;; esac; done
mkdir -p "$out"
jq -n --arg mode "$(stat -c %a "$key")" --arg dirmode "$(stat -c %a "$(dirname "$key")")" --arg sha "$(sha256sum < "$key" | cut -d' ' -f1)" \\
  --arg tmpdir "$TMPDIR" --arg keyPath "$key" --argjson argv "$(printf '%s\\n' "\${args[@]}" | jq -R . | jq -sc .)" \\
  '{status: "completed", keyMode: $mode, keyDirMode: $dirmode, keySha: $sha, tmpdir: $tmpdir, keyPath: $keyPath, argv: $argv}' > "$out/scorecard.json"
printf 'private-run-artifact\\n' > "$out/raw-debug.log"
`)
  const key = keyFile(lab.local)
  const outDir = join(lab.local, 'results')
  const res = run(script, ['--host', HOST, '--run-oss', '--no-sync', '--target', 'formbricks', '--budget-usd', '2', '--lead-market', '--key-file', key, '--out-dir', outDir], lab.env)
  assert.equal(res.status, 0, res.stderr + res.stdout)
  assert.match(res.stdout, /REMOTE RUN: COMPLETE/)
  assert.deepEqual(readdirSync(outDir), ['scorecard.json'], 'only the secret-free scorecard comes back')
  assert.equal(statSync(outDir).mode & 0o777, 0o700)
  assert.equal(statSync(join(outDir, 'scorecard.json')).mode & 0o777, 0o600)
  const card = JSON.parse(readFileSync(join(outDir, 'scorecard.json'), 'utf8'))
  const sha = spawnSync('sha256sum', { input: SENTINEL_KEY + '\n', encoding: 'utf8' }).stdout.split(' ')[0]
  assert.equal(card.keySha, sha, 'key bytes arrive intact over stdin')
  assert.equal(card.keyMode, '600')
  assert.equal(card.keyDirMode, '700')
  assert.ok(String(card.keyPath).startsWith(join(lab.runtime, 'kovo-lab-key.')))
  assert.equal(card.tmpdir, join(lab.remoteHome, '.cache', 'kovo', 'vm-tmp'))
  assert.deepEqual(card.argv.slice(0, 5), ['--target', 'formbricks', '--budget-usd', '2', '--lead-market'])
  assert.equal(card.argv[5], '--out-dir')
  assert.deepEqual(readdirSync(lab.runtime), [], 'remote trap removed the ephemeral key dir')
  for (const text of [res.stdout, res.stderr, sshArgv(lab), decodedRemoteScripts(lab)]) assert.ok(!text.includes(SENTINEL_KEY), 'key leaked')
  assert.ok(decodedRemoteScripts(lab).includes('trap \'rm -rf -- "$LAB_KEY_DIR"\' EXIT'))
})

test('--run-bench seeds an ephemeral data dir from the streamed key (agentic only) and pulls report.json + findings.json', () => {
  const lab = fakeLab()
  const repo = miniRepo()
  const script = join(repo, 'scripts', 'remote-lab-exec.sh')
  assert.equal(run(script, ['--host', HOST, '--sync-repo'], lab.env).status, 0)
  const remoteRepo = join(lab.remoteHome, 'guardian-lab', 'repo')
  mkdirSync(join(remoteRepo, 'node_modules'), { recursive: true })
  const lockSha = spawnSync('sha256sum', [join(remoteRepo, 'package-lock.json')], { encoding: 'utf8' }).stdout.split(' ')[0]
  writeFileSync(join(remoteRepo, 'node_modules', '.kovo-lab-lock.sha256'), lockSha + '\n')
  mkdirSync(join(remoteRepo, 'src', 'server', 'runtime', 'llm'), { recursive: true })
  writeFileSync(join(remoteRepo, 'src', 'server', 'store.ts'), 'export class Store { constructor(dir, _o) { this.dir = dir } close() {} }\n')
  writeFileSync(join(remoteRepo, 'src', 'server', 'runtime', 'llm', 'model-settings.ts'), `import { mkdirSync, writeFileSync } from 'node:fs'
export async function saveModelProfile(input, storage) {
  mkdirSync(storage.dir + '/credentials', { recursive: true, mode: 0o700 })
  writeFileSync(storage.dir + '/credentials/p1', input.key, { mode: 0o600 })
  return { ok: true, id: 'p1' }
}
`)
  writeFileSync(join(remoteRepo, 'scripts', 'kovo-bench.ts'), `import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
const argv = process.argv.slice(2)
const at = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined }
const out = at('--out-dir'); const data = at('--data-dir')
mkdirSync(out, { recursive: true })
const cred = data ? join(data, 'credentials', 'p1') : undefined
writeFileSync(join(out, 'report.json'), JSON.stringify({ argv, kovoDataDirEnv: process.env.KOVO_DATA_DIR ?? null,
  credSha: cred ? createHash('sha256').update(readFileSync(cred, 'utf8')).digest('hex') : null,
  plainKeyFileLeft: data ? existsSync(join(dirname(data), 'openrouter.key')) : null }))
writeFileSync(join(out, 'findings.json'), JSON.stringify({ suite: at('--suite'), runs: [] }))
writeFileSync(join(out, 'cell.sqlite'), 'not pulled')
`)
  const key = keyFile(lab.local)
  const outDir = join(lab.local, 'bench-results')
  const res = run(script, ['--host', HOST, '--run-bench', '--no-sync', '--suite', 'mechanism-kit', '--mode', 'agentic', '--target', 'edgekit',
    '--record-cassettes', 'tapes', '--key-file', key, '--out-dir', outDir], { ...lab.env, KOVO_DATA_DIR: '/nonexistent-host-data' })
  assert.equal(res.status, 0, res.stderr + res.stdout)
  assert.deepEqual(readdirSync(outDir).sort(), ['findings.json', 'report.json'])
  for (const f of ['findings.json', 'report.json']) assert.equal(statSync(join(outDir, f)).mode & 0o777, 0o600)
  const report = JSON.parse(readFileSync(join(outDir, 'report.json'), 'utf8'))
  assert.equal(report.credSha, createSha(SENTINEL_KEY), 'seeded credential holds the streamed key (trimmed)')
  assert.equal(report.plainKeyFileLeft, false, 'the plain key file is removed right after seeding')
  assert.equal(report.kovoDataDirEnv, null)
  assert.deepEqual(report.argv.slice(0, 7), ['run', '--suite', 'mechanism-kit', '--mode', 'agentic', '--target', 'edgekit'])
  assert.ok(report.argv.includes('--data-dir'))
  assert.ok(report.argv[report.argv.indexOf('--record-cassettes') + 1].endsWith('/tapes'))
  assert.deepEqual(readdirSync(lab.runtime), [], 'ephemeral key + data dir removed')
  for (const text of [res.stdout, res.stderr, sshArgv(lab), decodedRemoteScripts(lab)]) assert.ok(!text.includes(SENTINEL_KEY), 'key leaked')

  // no-llm: no key is read or streamed, and no --data-dir is passed.
  const noLlmOut = join(lab.local, 'bench-no-llm')
  const plain = run(script, ['--host', HOST, '--run-bench', '--no-sync', '--suite', 'mechanism-kit', '--out-dir', noLlmOut], lab.env)
  assert.equal(plain.status, 0, plain.stderr)
  const plainReport = JSON.parse(readFileSync(join(noLlmOut, 'report.json'), 'utf8'))
  assert.equal(plainReport.argv.includes('--data-dir'), false)
  assert.equal(plainReport.credSha, null)
})

function createSha(text: string): string {
  return spawnSync('sha256sum', { input: text, encoding: 'utf8' }).stdout.split(' ')[0]
}

test('--check reports structured probes and fails closed (exit 3) when the lab box is unreachable', () => {
  const lab = fakeLab()
  const repo = miniRepo()
  const res = run(join(repo, 'scripts', 'remote-lab-exec.sh'), ['--host', HOST, '--check'], lab.env)
  assert.ok(res.status === 0 || res.status === 3, res.stderr)
  for (const probe of ['kvm', 'qemu-system-x86_64', 'xorriso', 'docker', 'ram', 'disk', 'golden-base', 'repo']) {
    assert.match(res.stdout, new RegExp(`^  (ok|warn|fail)\\s+${probe}\\s`, 'm'), probe)
  }
  assert.match(res.stdout, /^CHECK: (OK|FAIL)/m)
  const down = run(LAB_SCRIPT, ['--host', HOST, '--check'], { ...lab.env, KOVO_LAB_SSH: '/bin/false' })
  assert.equal(down.status, 3)
})

test('new remote-lab files carry no secrets, private hostnames, tailnet URLs, or host-specific paths', () => {
  for (const path of [LAB_SCRIPT, DOC]) {
    const text = readFileSync(path, 'utf8')
    for (const re of [/sk-or-v1-[A-Za-z0-9]{40,}/, /ghp_[A-Za-z0-9]{20,}/, /github_pat_[A-Za-z0-9_]{20,}/, /-----BEGIN [A-Z ]*PRIVATE KEY-----/]) {
      assert.doesNotMatch(text, re, `${path} matches ${re}`)
    }
    assert.doesNotMatch(text, /dyad|omarchy|\/home\/[a-z]|guardian-fixtures|\.ts\.net|tailscale\.com\/[a-z]/i, `${path} must not embed private strings`)
  }
  const doc = readFileSync(DOC, 'utf8')
  for (const needle of ['tailscale', 'kvm', 'docker', 'qemu-system-x86_64', 'xorriso', '0444', '--check', '--host']) assert.ok(doc.toLowerCase().includes(needle.toLowerCase()), needle)
})

// ---------------------------------------------------------------------------------------------
// Multi-profile failover seeding over SSH stdin
// ---------------------------------------------------------------------------------------------

const CHAIN = ['OpenScale (350)', 'Azure (250)', 'OpenRouter (100)']

function assertNoFixtureSecrets(texts: string[], what: string): void {
  for (const text of texts) {
    for (const secret of FAILOVER_SECRETS) assert.ok(!text.includes(secret), `${what}: dummy secret leaked`)
    assert.doesNotMatch(text, /kovo-dummy-[a-z]+-q{12}/, `${what}: dummy secret prefix leaked`)
  }
}

/** Local PATH shim logging every `node` argv, so secrets provably never ride on argv. */
function nodeShim(lab: Lab): string {
  const dir = join(lab.local, 'shim-bin')
  mkdirSync(dir, { recursive: true })
  const log = join(lab.local, 'node-argv.log')
  writeFileSync(join(dir, 'node'), `#!/usr/bin/env bash\nprintf '%s\\0' "$@" >> ${JSON.stringify(log)}\nexec ${JSON.stringify(process.execPath)} "$@"\n`, { mode: 0o755 })
  lab.env.PATH = `${dir}:${lab.env.PATH}`
  return log
}

async function failoverLab(): Promise<{ lab: Lab; dataDir: string }> {
  const lab = fakeLab()
  const dataDir = join(lab.local, 'kovo-data')
  await seedFailoverDataDir(dataDir)
  lab.env.KOVO_DATA_DIR = dataDir
  return { lab, dataDir }
}

test('multi-profile --dry-run plans the $KOVO_DATA_DIR failover chain (priority DESC, disabled excluded) with zero secrets', async () => {
  const { lab, dataDir } = await failoverLab()
  for (const mode of [['--run-oss', '--target', 'formbricks'], ['--run-bench', '--suite', 'mechanism-kit', '--mode', 'agentic']]) {
    const res = run(LAB_SCRIPT, ['--host', HOST, ...mode, '--dry-run'], lab.env)
    assert.equal(res.status, 0, res.stderr)
    const plan = JSON.parse(res.stdout)
    assert.equal(plan.profileSeedMode, 'multi-profile')
    assert.equal(plan.keyTransfer, 'ssh-stdin-0600-ephemeral')
    assert.match(plan.keySource, /multi-profile bundle, priority DESC/)
    assert.deepEqual(plan.profiles.map((p: { name: string; priority: number }) => `${p.name} (${p.priority})`), CHAIN)
    assert.deepEqual(plan.profilesSkipped, [])
    const cmds = (plan.commands as string[]).join('\n')
    assert.ok(cmds.includes('< <in-memory model-profile bundle (priority DESC)>'))
    if (mode[0] === '--run-oss') assert.ok(cmds.includes('--profiles-bundle "$REMOTE_PROFILES_BUNDLE"') && !cmds.includes('--key-file'))
    assertNoFixtureSecrets([res.stdout, res.stderr], mode[0])
    assert.ok(!res.stdout.includes('Disabled'))
  }
  // Explicit single-profile signals keep the legacy key path; --profiles-from-data-dir forces multi-profile.
  const key = keyFile(lab.local)
  const single = dryRunPlan(['--run-oss', '--target', 'formbricks', '--key-file', key], lab.env)
  assert.equal(single.profileSeedMode, 'single-openrouter')
  assert.equal(single.keySource, '--key-file')
  assert.ok((single.commands as string[]).some(c => c.includes('--key-file "$REMOTE_KEY_FILE"')))
  for (const extra of [['--single-openrouter'], ['--model', 'example/model-1']]) {
    assert.equal(dryRunPlan(['--run-oss', '--target', 'formbricks', ...extra], lab.env).profileSeedMode, 'single-openrouter', extra.join(' '))
  }
  const forced = dryRunPlan(['--run-bench', '--suite', 'mechanism-kit', '--mode', 'agentic', '--profiles-from-data-dir', dataDir],
    { ...lab.env, KOVO_DATA_DIR: join(lab.local, 'none') })
  assert.equal(forced.profileSeedMode, 'multi-profile')
  assert.equal(dryRunPlan(['--run-bench', '--suite', 'mechanism-kit'], lab.env).profileSeedMode, 'none', 'no-llm never seeds profiles')
  for (const args of [
    ['--run-oss', '--target', 'formbricks', '--profiles-bundle', key],
    ['--run-oss', '--target', 'formbricks', '--profiles-from-data-dir', dataDir, '--key-file', key],
    ['--check', '--single-openrouter'],
    ['--run-bench', '--suite', 'mechanism-kit', '--profiles-from-data-dir', dataDir],
  ]) {
    const bad = run(LAB_SCRIPT, ['--host', HOST, ...args, '--dry-run'], lab.env)
    assert.equal(bad.status, 2, `${args.join(' ')}: ${bad.stderr}`)
  }
  assert.equal(existsSync(lab.sshLog), false)
})

test('multi-profile --run-oss streams the bundle over SSH stdin into a remote 0600 file, forwards --profiles-bundle, and the trap removes it', async () => {
  const { lab, dataDir } = await failoverLab()
  const nodeLog = nodeShim(lab)
  const repo = miniRepo()
  const script = join(repo, 'scripts', 'remote-lab-exec.sh')
  assert.equal(run(script, ['--host', HOST, '--sync-repo'], lab.env).status, 0)
  const remoteRepo = join(lab.remoteHome, 'guardian-lab', 'repo')
  writeFileSync(join(remoteRepo, 'scripts', 'oss-dogfood-vm.sh'), `#!/usr/bin/env bash
set -euo pipefail
args=("$@"); out=""; bundle=""
while [[ $# -gt 0 ]]; do case "$1" in --out-dir) out="$2"; shift 2 ;; --profiles-bundle) bundle="$2"; shift 2 ;; *) shift ;; esac; done
mkdir -p "$out"
jq -n --arg mode "$(stat -c %a "$bundle")" --arg dirmode "$(stat -c %a "$(dirname "$bundle")")" --arg bundlePath "$bundle" \\
  --argjson names "$(jq -c '[.profiles[] | "\\(.name) (\\(.priority))"]' "$bundle")" \\
  --arg keysSha "$(jq -j '[.profiles[].key] | join(",")' "$bundle" | sha256sum | cut -d' ' -f1)" \\
  --argjson argv "$(printf '%s\\n' "\${args[@]}" | jq -R . | jq -sc .)" \\
  '{status: "completed", bundleMode: $mode, bundleDirMode: $dirmode, bundlePath: $bundlePath, names: $names, keysSha: $keysSha, argv: $argv}' > "$out/scorecard.json"
`)
  const outDir = join(lab.local, 'results')
  const res = run(script, ['--host', HOST, '--run-oss', '--no-sync', '--target', 'formbricks', '--budget-usd', '2', '--out-dir', outDir], lab.env)
  assert.equal(res.status, 0, res.stderr + res.stdout)
  assert.match(res.stdout, /REMOTE RUN: COMPLETE/)
  assert.ok(res.stderr.includes(`model profiles: multi-profile seeding from ${dataDir}, 3 enabled (priority DESC): ${CHAIN.join(', ')}`))
  const card = JSON.parse(readFileSync(join(outDir, 'scorecard.json'), 'utf8'))
  assert.deepEqual(card.names, CHAIN, 'enabled profiles only, priority DESC')
  assert.equal(card.keysSha, createSha(FAILOVER_ENABLED_ORDER.map(p => p.secret).join(',')), 'trimmed secrets arrive intact over stdin')
  assert.equal(card.bundleMode, '600')
  assert.equal(card.bundleDirMode, '700')
  assert.ok(String(card.bundlePath).startsWith(join(lab.runtime, 'kovo-lab-key.')))
  assert.deepEqual(card.argv.slice(0, 4), ['--target', 'formbricks', '--budget-usd', '2'])
  assert.deepEqual(card.argv.slice(-2), ['--profiles-bundle', card.bundlePath])
  assert.ok(!card.argv.includes('--key-file'))
  assert.deepEqual(readdirSync(lab.runtime), [], 'remote trap removed the ephemeral bundle dir')
  assertNoFixtureSecrets([res.stdout, res.stderr, sshArgv(lab), decodedRemoteScripts(lab), readFileSync(nodeLog, 'utf8')], 'run-oss')
})

test('multi-profile --run-bench --mode agentic seeds every profile into the ephemeral data dir and removes the bundle', async () => {
  const { lab } = await failoverLab()
  const repo = miniRepo()
  const script = join(repo, 'scripts', 'remote-lab-exec.sh')
  assert.equal(run(script, ['--host', HOST, '--sync-repo'], lab.env).status, 0)
  const remoteRepo = join(lab.remoteHome, 'guardian-lab', 'repo')
  mkdirSync(join(remoteRepo, 'node_modules'), { recursive: true })
  const lockSha = spawnSync('sha256sum', [join(remoteRepo, 'package-lock.json')], { encoding: 'utf8' }).stdout.split(' ')[0]
  writeFileSync(join(remoteRepo, 'node_modules', '.kovo-lab-lock.sha256'), lockSha + '\n')
  mkdirSync(join(remoteRepo, 'src', 'server', 'runtime', 'llm'), { recursive: true })
  writeFileSync(join(remoteRepo, 'src', 'server', 'store.ts'), 'export class Store { constructor(dir, _o) { this.dir = dir } close() {} }\n')
  writeFileSync(join(remoteRepo, 'src', 'server', 'runtime', 'llm', 'model-settings.ts'), `import { appendFileSync, mkdirSync } from 'node:fs'
import { createHash } from 'node:crypto'
export async function saveModelProfile(input, storage, options) {
  mkdirSync(storage.dir, { recursive: true, mode: 0o700 })
  const { key, ...rest } = input
  appendFileSync(storage.dir + '/saved.jsonl', JSON.stringify({ ...rest, keySha: createHash('sha256').update(key).digest('hex'), options }) + '\\n')
  return { ok: true, id: 'id-' + input.name }
}
`)
  writeFileSync(join(remoteRepo, 'scripts', 'kovo-bench.ts'), `import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
const argv = process.argv.slice(2)
const at = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined }
const out = at('--out-dir'); const data = at('--data-dir')
mkdirSync(out, { recursive: true })
writeFileSync(join(out, 'report.json'), JSON.stringify({ argv,
  saved: readFileSync(join(data, 'saved.jsonl'), 'utf8').trim().split('\\n').map(l => JSON.parse(l)),
  bundleLeft: existsSync(join(dirname(data), 'profiles.bundle.json')), keyFileLeft: existsSync(join(dirname(data), 'openrouter.key')) }))
writeFileSync(join(out, 'findings.json'), JSON.stringify({ runs: [] }))
`)
  const outDir = join(lab.local, 'bench-results')
  const res = run(script, ['--host', HOST, '--run-bench', '--no-sync', '--suite', 'mechanism-kit', '--mode', 'agentic', '--out-dir', outDir], lab.env)
  assert.equal(res.status, 0, res.stderr + res.stdout)
  assert.ok(res.stderr.includes(`[lab] seeded 3 model profile(s) (priority DESC): ${CHAIN.join(', ')}`))
  const report = JSON.parse(readFileSync(join(outDir, 'report.json'), 'utf8'))
  assert.deepEqual(report.saved.map((p: { name: string; priority: number }) => `${p.name} (${p.priority})`), CHAIN)
  for (const [i, want] of FAILOVER_ENABLED_ORDER.entries()) {
    const { secret, ...fields } = want
    const { keySha, options, ...got } = report.saved[i]
    assert.deepEqual(got, fields, `${want.name}: every field forwarded to saveModelProfile`)
    assert.equal(keySha, createSha(secret), `${want.name}: trimmed secret`)
    assert.deepEqual(options, { skipConnectionCheck: true })
  }
  assert.equal(report.bundleLeft, false, 'the bundle is removed right after seeding')
  assert.equal(report.keyFileLeft, false)
  assert.ok(report.argv.includes('--data-dir'))
  assert.deepEqual(readdirSync(lab.runtime), [], 'ephemeral bundle + data dir removed')
  assertNoFixtureSecrets([res.stdout, res.stderr, sshArgv(lab), decodedRemoteScripts(lab)], 'run-bench')
})
