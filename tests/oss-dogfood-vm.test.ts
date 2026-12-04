import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import {
  FAILOVER_ENABLED_ORDER, FAILOVER_FIXTURE_PROFILES, FAILOVER_SECRETS, seedFailoverDataDir,
} from './helpers/failover-profiles-data-dir.ts'
import { COMPOSITE_FAILURE_STAGES, compositeRejectStage } from '../scripts/lib/composite-stage-telemetry.ts'
import type { CompositeFailureStage as KernelCompositeFailureStage } from '../src/server/composite-receipt.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT_PATH = join(ROOT, 'scripts', 'oss-dogfood-vm.sh')
const TARGETS_DIR = join(ROOT, 'scripts', 'oss-dogfood', 'targets')
const TARGETS = ['documenso', 'formbricks', 'twenty'] as const
const PLUGIN_PATHS = TARGETS.map(t => join(TARGETS_DIR, `${t}.sh`))
// Clearly fake sentinel shaped like an OpenRouter key: it must never surface anywhere.
const SENTINEL_KEY = 'sk-or-v1-' + 'f'.repeat(8) + 'kovodogfoodsentinel' + '0'.repeat(20)

const SECRET_PATTERNS: readonly RegExp[] = [
  /sk-or-v1-[A-Za-z0-9]{16,}/,
  /sk-[A-Za-z0-9_-]{32,}/,
  /ghp_[A-Za-z0-9]{20,}/,
  /github_pat_[A-Za-z0-9_]{20,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b[0-9a-f]{48}\b/,
]

const scratch: string[] = []
function tempDir(prefix = 'kovo-oss-dogfood-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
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
    ...extra,
  }
}

function runScript(args: string[], extraEnv: Record<string, string> = {}, home = tempDir()) {
  const res = spawnSync('bash', [SCRIPT_PATH, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 30_000,
    env: hermeticEnv(home, extraEnv),
  })
  return { ...res, home }
}

/** Sources the harness (main does not run) and evaluates `body` in a hermetic env. */
function sourceAndRun(body: string, home = tempDir(), extraEnv: Record<string, string> = {}) {
  return spawnSync('bash', ['-c', `set -euo pipefail; source "$1"; ${body}`, 'harness', SCRIPT_PATH], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 30_000,
    env: hermeticEnv(home, extraEnv),
  })
}

function readScript(): string {
  return readFileSync(SCRIPT_PATH, 'utf8')
}

function fnBody(source: string, name: string): string {
  return new RegExp(`^${name}\\(\\) \\{([\\s\\S]*?)^\\}`, 'm').exec(source)?.[1] ?? ''
}

test('oss-dogfood-vm.sh and every target plugin are executable and pass bash -n', () => {
  for (const path of [SCRIPT_PATH, ...PLUGIN_PATHS]) {
    assert.ok((statSync(path).mode & 0o111) !== 0, `${path} must be chmod +x`)
    const res = spawnSync('bash', ['-n', path], { encoding: 'utf8' })
    assert.equal(res.status, 0, `${path}: ${res.stderr}`)
  }
  assert.match(readScript(), /^set -euo pipefail$/m)
  assert.match(readScript(), /^umask 077$/m)
})

test('--list-targets lists formbricks, documenso, and twenty with their default refs', () => {
  const res = runScript(['--list-targets'])
  assert.equal(res.status, 0, res.stderr)
  for (const t of TARGETS) assert.match(res.stdout, new RegExp(`^${t}\\s`, 'm'), `missing target ${t}`)
  assert.match(res.stdout, /^formbricks\s.*\s4\.9\.7$/m)
  assert.match(res.stdout, /^documenso\s.*\sv2\.22\.0$/m)
  assert.match(res.stdout, /^twenty\s.*\stwenty\/v2\.66\.2$/m)
  assert.equal(readdirSync(res.home).length, 0, '--list-targets must not create files')
})

for (const target of TARGETS) {
  test(`--dry-run --target ${target} prints a redacted plan with every isolation invariant and has no side effects`, () => {
    const res = runScript(['--dry-run', '--target', target])
    assert.equal(res.status, 0, res.stderr)
    const out = res.stdout
    for (const needle of [
      'OSS dogfood plan (redacted):', `target:           ${target}`, 'ghcr.io/kovo-sh/kovo:v0.0.6',
      'ghcr.io/kovo-sh/kovo-worker:v0.0.6', 'deepseek/deepseek-v4.1-flash-1017', '$5.00 USD', '25 min',
      '-enable-kvm -m 12288 -smp 8, overlay 40G', 'read-only (0444)', 'SHA256-verified',
      'qemu-img create -f qcow2 -F qcow2 -b <0444 base>', 'ephemeral SSH public key ONLY',
      'streamed over SSH stdin into a 0600 VM temp file', 'never on argv, never in cloud-init, never logged',
      'git clone --depth 1', 'every .git removed from', 'blind white-box', 'user-a (Org A) + user-b (Org B)',
      'VM-local 0600 files', 'VM-internal only; never forwarded to the host', 'EXEC: "0"', 'chromium-seccomp.json',
      'trap cleanup EXIT INT TERM', 'teardown: vm=destroyed workdir=removed', 'created 0700 at run time',
      'outside any git working tree', 'scorecard.json 0600', '--local-lab --origin http://oss-target:',
      '--timeout-sec 1500', 'static_routes_count', 'wb_hypotheses_count', 'durable_transcript_turns',
      'has_replay_spec', 'DRY RUN: no VM booted, no keys read, no out-dir created.',
    ]) {
      assert.ok(out.includes(needle), `dry-run plan must mention: ${needle}`)
    }
    assert.match(out, /out dir:\s+\S+\/\.config\/kovo\/oss-audit\/[a-z]+\/\d{8}T\d{6}Z /)
    assert.match(out, /redacted/i)
    // Side-effect free: no out-dir, no cache dir, no workdir, nothing written under HOME.
    assert.deepEqual(readdirSync(res.home), [], 'dry-run must not create any file or directory')
  })
}

test('--dry-run honours overrides (ref, images, budget, duration, model, VM sizing, out-dir)', () => {
  const home = tempDir()
  const outDir = join(home, 'audits', 'run-1')
  const res = runScript([
    '--dry-run', '--target', 'documenso', '--ref', 'v2.21.1', '--kovo-image', 'ghcr.io/example-org/kovo:v1.2.3',
    '--worker-image', 'ghcr.io/example-org/kovo-worker:v1.2.3', '--budget-usd', '2.5', '--duration-min', '10',
    '--budget-requests', '2000', '--model', 'example/model-1', '--ram-mb', '8192', '--cpus', '4', '--disk-gb', '30',
    '--out-dir', outDir,
  ], {}, home)
  assert.equal(res.status, 0, res.stderr)
  // The harness canonicalizes --out-dir (`realpath -m`) before its outside-git check, so a
  // symlinked TMPDIR (run-fast-tests bridges via /tmp/kt-* symlinks) prints the resolved path.
  const canonicalOutDir = join(realpathSync(home), 'audits', 'run-1')
  for (const needle of [
    '@ v2.21.1 (default ref: v2.22.0)', 'ghcr.io/example-org/kovo:v1.2.3', 'ghcr.io/example-org/kovo-worker:v1.2.3',
    'raw.githubusercontent.com/kovo-sh/kovo/v1.2.3/', '$2.5 USD, 2000 requests, 10 min', 'OpenRouter example/model-1',
    '-enable-kvm -m 8192 -smp 4, overlay 30G', `out dir:          ${canonicalOutDir} `, '--timeout-sec 600',
  ]) {
    assert.ok(res.stdout.includes(needle), `dry-run plan must mention: ${needle}`)
  }
  assert.equal(existsSync(outDir), false, 'dry-run must not create --out-dir')
})

test('--dry-run never reads or prints the OpenRouter key (explicit file, env var, or auto-discovery)', () => {
  const home = tempDir()
  const keyFile = join(home, 'openrouter.key')
  writeFileSync(keyFile, SENTINEL_KEY + '\n', { mode: 0o600 })
  const cases: Array<{ args: string[]; env: Record<string, string>; explicit: boolean }> = [
    { args: ['--dry-run', '--target', 'twenty', '--key-file', keyFile], env: {}, explicit: true },
    { args: ['--dry-run', '--target', 'formbricks'], env: { KOVO_OPENROUTER_KEY_FILE: keyFile }, explicit: true },
    { args: ['--dry-run', '--target', 'documenso'], env: { KOVO_DATA_DIR: join(home, 'kovo-data') }, explicit: false },
  ]
  for (const { args, env, explicit } of cases) {
    const res = runScript(args, env, home)
    assert.equal(res.status, 0, res.stderr)
    const all = res.stdout + res.stderr
    assert.ok(!all.includes(SENTINEL_KEY), 'key value must never be printed')
    for (const re of SECRET_PATTERNS) assert.doesNotMatch(all, re)
    if (explicit) {
      assert.ok(res.stdout.includes(`${keyFile} (value redacted; never read in dry-run)`))
    }
  }
})

test('invalid targets and bad flags exit non-zero cleanly without printing a plan', () => {
  const home = tempDir()
  for (const args of [
    ['--dry-run'],
    ['--dry-run', '--target', 'nope'],
    ['--dry-run', '--target', 'Bad!'],
    ['--dry-run', '--target', '../formbricks'],
    ['--dry-run', '--target'],
    ['--bogus'],
    ['--dry-run', '--target', 'twenty', 'extra-positional'],
    ['--dry-run', '--target', 'twenty', '--ref', '../../etc'],
    ['--dry-run', '--target', 'twenty', '--ref', '-x'],
    ['--dry-run', '--target', 'twenty', '--kovo-image', 'UPPER/Case:bad tag'],
    ['--dry-run', '--target', 'twenty', '--worker-image', 'x;rm'],
    ['--dry-run', '--target', 'twenty', '--budget-usd', '0'],
    ['--dry-run', '--target', 'twenty', '--budget-usd', '100'],
    ['--dry-run', '--target', 'twenty', '--budget-usd', 'lots'],
    ['--dry-run', '--target', 'twenty', '--duration-min', '0'],
    ['--dry-run', '--target', 'twenty', '--duration-min', '500'],
    ['--dry-run', '--target', 'twenty', '--budget-requests', '0'],
    ['--dry-run', '--target', 'twenty', '--model', 'no-slash'],
    ['--dry-run', '--target', 'twenty', '--ram-mb', '1024'],
    ['--dry-run', '--target', 'twenty', '--cpus', '64'],
    ['--dry-run', '--target', 'twenty', '--disk-gb', '5'],
    ['--dry-run', '--target', 'twenty', '--source-repo', 'a/../b'],
    ['--dry-run', '--target', 'twenty', '--local-tarball', join(home, 'missing.tar')],
  ]) {
    const res = runScript(args, {}, home)
    assert.ok(res.status === 2 || res.status === 1, `expected exit 1/2 for: ${args.join(' ')} (got ${res.status})`)
    assert.equal(res.stdout.includes('OSS dogfood plan'), false, `must not print a plan for: ${args.join(' ')}`)
  }
})

test('--out-dir must stay outside any git working tree (this repo or any other)', () => {
  const inside = runScript(['--dry-run', '--target', 'formbricks', '--out-dir', join(ROOT, 'oss-audit-leak')])
  assert.equal(inside.status, 2)
  assert.match(inside.stderr, /inside this repository/)
  assert.equal(existsSync(join(ROOT, 'oss-audit-leak')), false)

  const other = tempDir()
  assert.equal(spawnSync('git', ['init', '-q', other]).status, 0)
  const res = runScript(['--dry-run', '--target', 'formbricks', '--out-dir', join(other, 'nested', 'audit')])
  assert.equal(res.status, 2)
  assert.match(res.stderr, /inside the git working tree/)
})

test('--check-prereqs reports every tool (exit 0 or 3)', () => {
  const res = runScript(['--check-prereqs'])
  assert.ok(res.status === 0 || res.status === 3, `unexpected exit ${res.status}: ${res.stderr}`)
  for (const tool of ['/dev/kvm', 'qemu-system-x86_64', 'qemu-img', 'ssh', 'ssh-keygen', 'seed ISO builder']) {
    assert.ok(res.stdout.includes(tool), `prereq output must mention ${tool}`)
  }
})

test('reuses the release-smoke-vm.sh golden base (same cache dir, bake hash, 0444 verification) and boots a CoW overlay', () => {
  const script = readScript()
  assert.match(script, /^source "\$OSS_SCRIPT_DIR\/release-smoke-vm\.sh"$/m, 'must source the single authoritative KVM primitives')
  // Same bake hash as release-smoke-vm.sh for the same upstream base => the same cached golden image.
  const home = tempDir()
  const sha = 'a'.repeat(64)
  const mine = sourceAndRun(`docker_base_bake_hash ${sha}`, home)
  const theirs = spawnSync('bash', ['-c', `set -euo pipefail; source "$1"; docker_base_bake_hash ${sha}`, 'h',
    join(ROOT, 'scripts', 'release-smoke-vm.sh')], { encoding: 'utf8', env: hermeticEnv(home) })
  assert.equal(mine.status, 0, mine.stderr)
  assert.match(mine.stdout.trim(), /^[0-9a-f]{16}$/)
  assert.equal(mine.stdout, theirs.stdout)
  const cache = sourceAndRun('printf "%s" "$CACHE_DIR"', home, { KOVO_RELEASE_VM_CACHE: '' })
  assert.equal(cache.stdout, join(home, '.cache', 'kovo-release-vm'))
  const main = fnBody(script, 'main')
  assert.match(main, /ensure_base_image\n\s+ensure_docker_base_image\n\s+BOOT_BASE_IMG="\$DOCKER_BASE_IMG"/)
  const boot = fnBody(script, 'boot_vm')
  assert.match(boot, /qemu-img create -q -f qcow2 -F qcow2 -b "\$BOOT_BASE_IMG" "\$WORKDIR\/overlay\.qcow2"/)
  assert.match(boot, /-enable-kvm -cpu host -m "\$OSS_RAM_MB" -smp "\$OSS_CPUS"/)
  assert.match(boot, /hostfwd=tcp:127\.0\.0\.1:\$\{SSH_PORT\}-:22/)
  assert.equal((boot.match(/hostfwd=/g) ?? []).length, 1, 'only SSH is forwarded; the target is never exposed to the host')
  assert.match(boot, /ssh-keygen -q -t ed25519 -N ''/)
  assert.match(script, /^OSS_RAM_MB=12288$/m)
  assert.match(script, /^OSS_CPUS=8$/m)
  assert.match(script, /^OSS_DISK_GB=40$/m)
})

test('keeps the OpenRouter key out of cloud-init, argv, and logs', () => {
  const script = readScript()
  const seed = fnBody(script, 'build_seed_iso')
  assert.ok(seed, 'build_seed_iso() must exist')
  assert.match(seed, /user-data/)
  assert.doesNotMatch(seed, /KEY_FILE|openrouter\.key|OPENROUTER|api[_-]?key|persona/i, 'cloud-init seed must be secret-free')
  assert.match(script, /vm_ssh 'umask 077;[^']*cat > \/tmp\/oss-dogfood\/openrouter\.key[^']*' < "\$KEY_FILE"/)
  assert.match(script, /docker exec -i [\s\S]*?< "\$KEY_PATH"/)
  assert.match(script, /shred -u "\$KEY_PATH"/)
  assert.doesNotMatch(script, /\$\(\s*cat\s+[^)]*KEY_FILE/)
  assert.doesNotMatch(script, /cat\s+"?\$KEY_FILE"?\s*\|/)
  assert.doesNotMatch(script, /(echo|printf)[^\n]*\$\{?KEY_FILE\}?"?\s*\|/)
  // The driver's remote command line carries no key material.
  const run = fnBody(script, 'run_vm_dogfood')
  const remote = /remote_cmd="\$\(printf ([\s\S]*?)\)"\n/.exec(run)?.[1] ?? ''
  assert.ok(remote, 'remote_cmd must exist')
  assert.doesNotMatch(remote, /KEY|key/)
})

test('installs EXIT/INT/TERM cleanup traps before the out-dir, workdir, or QEMU exist', () => {
  const script = readScript()
  assert.match(script, /^\s*trap 'cleanup' EXIT$/m)
  assert.match(script, /^\s*trap 'cleanup 130' INT$/m)
  assert.match(script, /^\s*trap 'cleanup 143' TERM$/m)
  const cleanup = fnBody(script, 'cleanup')
  assert.match(cleanup, /kill -TERM "\$QEMU_PID"/)
  assert.match(cleanup, /kill -KILL "\$QEMU_PID"/)
  assert.match(cleanup, /rm -rf -- "\$WORKDIR"/)
  assert.match(cleanup, /write_scorecard/)
  const main = fnBody(script, 'main')
  const traps = main.indexOf('install_traps')
  assert.ok(traps > 0 && traps < main.indexOf('prepare_out_dir') && traps < main.indexOf('boot_vm'), 'traps must come first')
  assert.ok(main.indexOf('discover_key_file') < traps, 'key discovery happens before any VM resource exists')
})

test('cleanup() kills QEMU, removes the workdir, and writes a 0600 secret-free scorecard with teardown confirmation', () => {
  const home = tempDir()
  const workdir = join(home, 'kovo-oss-dogfood.work')
  mkdirSync(workdir, { mode: 0o700 })
  writeFileSync(join(workdir, 'overlay.qcow2'), 'x')
  writeFileSync(join(workdir, 'id_ed25519'), 'ephemeral', { mode: 0o600 })
  const outDir = join(home, 'out')
  mkdirSync(outDir, { mode: 0o700 })
  const scorecard = JSON.stringify({ target: 'twenty', ref: 'twenty/v2.66.2', status: 'complete', confirmed_findings: [] })
  // A stand-in "QEMU" started by the harness shell itself (as in the real run), so cleanup's
  // SIGTERM + wait reaps it.
  const res = sourceAndRun(
    `sleep 300 & QEMU_PID=$!; printf 'FAKE_QEMU_PID=%s\\n' "$QEMU_PID" >&2; ` +
    `WORKDIR=${JSON.stringify(workdir)}; OSS_OUT_DIR=${JSON.stringify(outDir)}; ` +
    `OSS_TARGET=twenty; OSS_REF=twenty/v2.66.2; OSS_SCORECARD_JSON='${scorecard}'; cleanup 0`,
    home,
  )
  assert.equal(res.status, 0, res.stderr)
  const pid = Number(/FAKE_QEMU_PID=(\d+)/.exec(res.stderr)?.[1])
  assert.ok(pid > 0)
  assert.throws(() => process.kill(pid, 0), 'QEMU stand-in must be terminated')
  assert.match(res.stderr, /teardown: stopping QEMU \(pid \d+\) with SIGTERM/)
  assert.equal(existsSync(workdir), false, 'workdir must be removed')
  assert.match(res.stderr, /teardown: vm=destroyed workdir=removed/)
  const path = join(outDir, 'scorecard.json')
  assert.equal(statSync(path).mode & 0o777, 0o600)
  const card = JSON.parse(readFileSync(path, 'utf8'))
  assert.equal(card.teardown.summary, 'teardown: vm=destroyed workdir=removed')
  assert.equal(card.target, 'twenty')
  assert.equal(typeof card.elapsed_s, 'number')
})

test('cleanup() writes a harness_error scorecard when the run fails before the VM driver reports', () => {
  const home = tempDir()
  const outDir = join(home, 'out')
  mkdirSync(outDir, { mode: 0o700 })
  const res = sourceAndRun(`WORKDIR=""; OSS_OUT_DIR=${JSON.stringify(outDir)}; OSS_TARGET=formbricks; OSS_REF=4.9.7; OSS_STEP=boot-vm; cleanup 1`, home)
  assert.equal(res.status, 1)
  const card = JSON.parse(readFileSync(join(outDir, 'scorecard.json'), 'utf8'))
  assert.equal(card.status, 'harness_error')
  assert.match(card.errors.harness, /boot-vm/)
  assert.equal(card.teardown.vm, 'destroyed')
})

const RELEASE_SMOKE_SCRIPT_PATH = join(ROOT, 'scripts', 'release-smoke-vm.sh')

test('VM workdirs honour ${TMPDIR:-/tmp} (creating a missing TMPDIR 0700) so qcow2 overlays stay off RAM tmpfs', () => {
  for (const [script, prefix] of [[SCRIPT_PATH, 'kovo-oss-dogfood.'], [RELEASE_SMOKE_SCRIPT_PATH, 'kovo-release-vm.']] as const) {
    const home = tempDir()
    // A not-yet-existing TMPDIR, as with a fresh `TMPDIR="$HOME/.cache/kovo/vm-tmp"`.
    const vmTmp = join(home, '.cache', 'kovo', 'vm-tmp')
    const res = spawnSync('bash', ['-c', 'set -euo pipefail; source "$1"; make_vm_workdir; printf "%s" "$WORKDIR"', 'harness', script], {
      cwd: ROOT, encoding: 'utf8', timeout: 30_000, env: hermeticEnv(home, { TMPDIR: vmTmp }),
    })
    assert.equal(res.status, 0, res.stderr)
    const workdir = res.stdout
    assert.ok(workdir.startsWith(`${vmTmp}/${prefix}`), `${script}: workdir ${workdir} must live under TMPDIR`)
    assert.equal(statSync(workdir).mode & 0o777, 0o700)
    assert.equal(statSync(vmTmp).mode & 0o777, 0o700, 'a missing TMPDIR root is created owner-only')
    // Unset/empty TMPDIR falls back to /tmp (resolved only; nothing is created).
    const fallback = spawnSync('bash', ['-c', 'source "$1"; vm_tmp_root', 'harness', script], {
      cwd: ROOT, encoding: 'utf8', timeout: 30_000, env: hermeticEnv(home, { TMPDIR: '' }),
    })
    assert.equal(fallback.status, 0, fallback.stderr)
    assert.equal(fallback.stdout, '/tmp')
    // Static guard: no hardcoded /tmp mktemp workdir anywhere in the runner, and boot_vm uses the helper.
    const source = readFileSync(script, 'utf8')
    assert.doesNotMatch(source, /mktemp\s+(?:-\w+\s+)*["']?\/tmp\//, `${script} must not hardcode a /tmp mktemp workdir`)
    assert.match(fnBody(source, 'boot_vm'), /^\s*make_vm_workdir$/m)
  }
})

test('--dry-run plans the workdir under $TMPDIR without creating it', () => {
  const home = tempDir()
  const vmTmp = join(home, 'vm-tmp')
  const res = runScript(['--dry-run', '--target', 'twenty'], { TMPDIR: vmTmp }, home)
  assert.equal(res.status, 0, res.stderr)
  assert.ok(res.stdout.includes(`vm workdir:       ${vmTmp}/kovo-oss-dogfood.XXXXXXXX (mktemp 0700 at run time; honours $TMPDIR)`))
  assert.equal(existsSync(vmTmp), false, 'dry-run must not create TMPDIR')
})

test('the in-VM driver strips .git, scopes Kovo to the VM-local origin, and gates the durable-transcript invariant', () => {
  for (const target of TARGETS) {
    const home = tempDir()
    const res = sourceAndRun(`OSS_TARGET=${target}; load_target_plugin; vm_driver_sh`, home)
    assert.equal(res.status, 0, res.stderr)
    const driver = res.stdout
    const file = join(home, 'driver.sh')
    writeFileSync(file, driver)
    const syntax = spawnSync('bash', ['-n', file], { encoding: 'utf8' })
    assert.equal(syntax.status, 0, `${target} driver: ${syntax.stderr}`)
    for (const fn of ['start_target_in_vm', 'wait_for_target_health', 'seed_two_org_personas', 'oss_write_persona', 'sanitize_boot_log']) {
      assert.match(driver, new RegExp(`^${fn} \\(\\)`, 'm'), `${target} driver must ship ${fn}()`)
    }
    assert.match(driver, /^declare -- TARGET_IMAGE=/m, 'plugin-private TARGET_* pins ship into the VM')
    assert.match(driver, /git clone -q --depth 1 --branch "\$REF" "\$TARGET_REPO_URL" "\$REPO_DIR"/)
    assert.match(driver, /find "\$REPO_DIR" -name \.git -prune -exec rm -rf \{\} \+/)
    assert.match(driver, /\.git still present after strip/)
    assert.match(driver, /scan --local-lab --origin "\$OSS_TARGET_ORIGIN" --repo "\$REPO_DIR"/)
    assert.equal((driver.match(/--origin /g) ?? []).length, 1, 'exactly one scan origin')
    assert.match(driver, /- \$\{REPO_DIR\}:\$\{REPO_DIR\}:ro/)
    assert.match(driver, /docker network connect --alias "\$OSS_TARGET_HOST"/)
    assert.match(driver, /turns_without_durable_transcript/)
    assert.match(driver, /install -d -m 0700 -o 10001 -g 10001 "\$OSS_PERSONA_DIR"/)
    assert.match(driver, /find "\$OSS_PERSONA_DIR" -maxdepth 1 -type f -name '\.\*' -delete/, 'seeding scratch is scrubbed before Kovo mounts personas')
    assert.match(driver, /KOVO_OSS_SCORECARD=/)
    for (const re of SECRET_PATTERNS) assert.doesNotMatch(driver, re)
  }
})

test('driver emit() always produces a valid scorecard, even for 000/empty HTTP codes on the failure path', () => {
  const home = tempDir()
  const gen = sourceAndRun('OSS_TARGET=twenty; load_target_plugin; vm_driver_sh', home)
  assert.equal(gen.status, 0, gen.stderr)
  const addError = /^add_error\(\)[^\n]*/m.exec(gen.stdout)?.[0] ?? ''
  const emit = /^emit\(\) \{[\s\S]*?^\}/m.exec(gen.stdout)?.[0] ?? ''
  assert.ok(addError && emit, 'driver must define add_error() and emit()')
  for (const [health, cli] of [['000', '-1'], ['', ''], ['200', '2']]) {
    const res = spawnSync('bash', ['-c', [
      'set -euo pipefail', addError, emit,
      'TARGET_NAME=twenty; TARGET_TENANCY_MODEL=x; REF=r; KOVO_IMAGE=i; BUDGET_USD=5.00; commit_sha=""; run_id=""',
      `cli_exit='${cli}'; target_health='${health}'; personas_ok=false; seed_meta='{}'; seed_ok=false`,
      `scan='{}'; wb='{"counter_errors":["static_routes: no such table"]}'; errors='[]'`,
      'add_error target_unhealthy; emit harness_error',
    ].join('\n')], { encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
    const card = JSON.parse(res.stdout)
    assert.equal(card.status, 'harness_error')
    assert.equal(card.target_health_http, health === '200' ? 200 : 0)
    assert.equal(card.cli_exit, cli === '' ? -1 : Number(cli))
    assert.deepEqual(card.errors, ['target_unhealthy'])
    assert.deepEqual(card.counter_errors, ['static_routes: no such table'])
  }
})

for (const target of TARGETS) {
  test(`target plugin ${target}: side-effect-free metadata contract + pinned, VM-local compose with email/password auth`, () => {
    const plugin = join(TARGETS_DIR, `${target}.sh`)
    const home = tempDir()
    // Sourcing a plugin prints nothing and defines the full contract.
    const meta = spawnSync('bash', ['-c', `set -euo pipefail; source "$1"; for v in TARGET_NAME TARGET_REPO_URL TARGET_STACK TARGET_SECURITY_URL TARGET_DEFAULT_REF TARGET_PORT TARGET_APP_SERVICE TARGET_TENANCY_MODEL TARGET_SEED_STRATEGY; do printf '%s=%s\\n' "$v" "\${!v}"; done; declare -F start_target_in_vm wait_for_target_health seed_two_org_personas >/dev/null && echo FUNCS_OK`, 'p', plugin], { encoding: 'utf8', env: hermeticEnv(home) })
    assert.equal(meta.status, 0, meta.stderr)
    assert.equal(meta.stderr, '')
    const kv = Object.fromEntries(meta.stdout.trim().split('\n').filter(l => l.includes('=')).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]))
    assert.ok(meta.stdout.includes('FUNCS_OK'))
    assert.equal(kv.TARGET_NAME, target)
    assert.match(kv.TARGET_REPO_URL, /^https:\/\/github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+\.git$/)
    assert.match(kv.TARGET_SECURITY_URL, /^https:\/\/github\.com\/.+\/security\/policy$/)
    assert.match(kv.TARGET_DEFAULT_REF, /^(twenty\/)?v?\d+\.\d+\.\d+$/, 'default ref pins a stable release tag')
    assert.match(kv.TARGET_PORT, /^\d+$/)
    for (const v of ['TARGET_STACK', 'TARGET_APP_SERVICE', 'TARGET_TENANCY_MODEL', 'TARGET_SEED_STRATEGY']) assert.ok(kv[v])
    assert.deepEqual(readdirSync(home), [], 'sourcing a plugin has no side effects')

    // Render the compose stack with docker stubbed out: no Docker, no network, no VM.
    const targetDir = join(home, 'target')
    mkdirSync(targetDir, { mode: 0o700 })
    const render = spawnSync('bash', ['-c', [
      'set -euo pipefail', 'source "$1"',
      'oss_say() { :; }', 'oss_compose() { :; }', 'oss_rand_hex() { od -An -N"${1:-16}" -tx1 /dev/urandom | tr -d " \\n"; }',
      'export OSS_TARGET_DIR="$2" OSS_TARGET_HOST=oss-target OSS_TARGET_PORT="$TARGET_PORT"',
      'export OSS_TARGET_ORIGIN="http://oss-target:$TARGET_PORT" REF="$TARGET_DEFAULT_REF"',
      'start_target_in_vm',
    ].join('\n'), 'p', plugin, targetDir], { encoding: 'utf8', env: hermeticEnv(home) })
    assert.equal(render.status, 0, render.stderr)
    const compose = readFileSync(join(targetDir, 'compose.yml'), 'utf8')
    const envFile = join(targetDir, '.env')
    assert.equal(statSync(envFile).mode & 0o777, 0o600, '.env holding generated secrets must be 0600')
    assert.match(readFileSync(envFile, 'utf8'), /^OSS_PG_PASSWORD=[0-9a-f]{32}$/m)
    // Secrets live only in the 0600 .env (compose references them); no secret literal in compose.yml.
    assert.match(compose, /\$\{OSS_PG_PASSWORD\}/)
    assert.doesNotMatch(compose.replace(/@sha256:[0-9a-f]{64}/g, '@sha256:<digest>'), /\b[0-9a-f]{32,}\b/)
    // Every published port binds to the VM loopback only.
    const ports = [...compose.matchAll(/^\s+- "([^"]+:\d+)"\s*$/gm)].map(m => m[1]).filter(p => /:\d+:\d+$/.test(p))
    assert.ok(ports.length >= 1, 'app port must be published inside the VM')
    for (const p of ports) assert.match(p, /^127\.0\.0\.1:\d+:\d+$/, `port ${p} must bind 127.0.0.1`)
    assert.ok(ports.some(p => p === `127.0.0.1:${kv.TARGET_PORT}:3000`))
    // Pinned images only: no :latest, every image has a tag or digest.
    const images = [...compose.matchAll(/^\s+image:\s*(\S+)\s*$/gm)].map(m => m[1])
    assert.ok(images.length >= 3)
    for (const img of images) {
      assert.doesNotMatch(img, /:latest$/)
      assert.match(img, /(:[A-Za-z0-9._-]+|@sha256:[0-9a-f]{64})$/, `image ${img} must be pinned`)
    }
    // Email/password auth only: no external OAuth credentials configured.
    assert.doesNotMatch(compose, /GOOGLE_CLIENT|MICROSOFT_CLIENT|GITHUB_(ID|SECRET)|OIDC_|AUTH_GOOGLE|AUTH_GITHUB/)
    assert.match(compose, new RegExp(`- "oss-target:127\\.0\\.0\\.1"`))
    assert.match(compose, /http:\/\/oss-target:3000/)
    assert.ok(compose.includes(`  ${kv.TARGET_APP_SERVICE}:\n`), 'TARGET_APP_SERVICE must be a compose service')
  })
}

test('target plugins keep persona credentials off argv/logs and seed two separate orgs + a private object', () => {
  for (const target of TARGETS) {
    const src = readFileSync(join(TARGETS_DIR, `${target}.sh`), 'utf8')
    assert.match(src, /user-a org-a/)
    assert.match(src, /user-b org-b/)
    assert.match(src, /private_seed_object/)
    assert.match(src, /oss_write_persona "\$handle"/)
    assert.match(src, /OSS_PERSONA_SECRET="\$[A-Za-z_]+" oss_write_persona/, 'persona secret must travel via env')
    // No credential is echoed: oss_say lines never interpolate secrets.
    for (const [, message] of src.matchAll(/oss_say "((?:[^"\\]|\\.)*)"/g)) {
      assert.doesNotMatch(message, /\$(\{)?(pw|OSS_PW|cookie|OSS_ACCESS|OSS_AGNOSTIC|OSS_LOGIN|csrf|token|OSS_PERSONA_SECRET)\b/i, `${target}: ${message}`)
    }
    // curl never receives a password or bearer token on argv.
    for (const line of src.split('\n').filter(l => /\bcurl\b/.test(l))) {
      assert.doesNotMatch(line, /Authorization: Bearer \$|password=\$|-u\s/, `${target}: ${line.trim()}`)
    }
    for (const re of SECRET_PATTERNS) assert.doesNotMatch(src, re)
  }
})

test('oss_write_persona writes a 0600 Kovo persona JSON from env and oss_cookie_header builds a Cookie header', () => {
  const home = tempDir()
  const personas = join(home, 'personas')
  mkdirSync(personas, { mode: 0o700 })
  const jar = join(home, 'jar.txt')
  writeFileSync(jar, [
    '# Netscape HTTP Cookie File', '',
    '#HttpOnly_oss-target\tFALSE\t/\tFALSE\t0\tsessionId\tabc123',
    'oss-target\tFALSE\t/\tFALSE\t0\tcsrfToken\tdef456', '',
  ].join('\n'))
  const res = sourceAndRun(
    `chown() { :; }; export OSS_PERSONA_DIR=${JSON.stringify(personas)} OSS_TARGET_ORIGIN=http://oss-target:3000; ` +
    `hdr="$(oss_cookie_header ${JSON.stringify(jar)})"; printf 'HDR=%s\\n' "$hdr"; ` +
    `OSS_PERSONA_SECRET="$hdr" oss_write_persona user-a cookie org-a "user-a (org-a owner)" kovo-canary-user-a-1`,
    home,
  )
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stdout, /^HDR=sessionId=abc123; csrfToken=def456$/m)
  assert.ok(!res.stderr.includes('abc123'), 'credential must not be logged')
  const file = join(personas, 'user-a.json')
  assert.equal(statSync(file).mode & 0o777, 0o600)
  const persona = JSON.parse(readFileSync(file, 'utf8'))
  assert.deepEqual(persona, {
    secret: 'sessionId=abc123; csrfToken=def456', authKind: 'cookie', tenantRef: 'org-a',
    roleLabel: 'user-a (org-a owner)', privilege: 'owner', originAllowlist: ['http://oss-target:3000'],
    canaryMarkers: ['kovo-canary-user-a-1'],
  })
  const empty = sourceAndRun(`chown() { :; }; export OSS_PERSONA_DIR=${JSON.stringify(personas)}; OSS_PERSONA_SECRET="" oss_write_persona user-b cookie org-b x`, home)
  assert.notEqual(empty.status, 0, 'an empty credential must fail closed')
})

test('findings_js exports confirmed findings without query strings, cookies, or bodies', () => {
  const home = tempDir()
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE endpoints (run_id TEXT, source TEXT, code_location TEXT);
    CREATE TABLE chain_steps (run_id TEXT, category TEXT, skills TEXT, title TEXT, hypothesis TEXT);
    CREATE TABLE facts (run_id TEXT, kind TEXT);
    CREATE TABLE findings (id TEXT, run_id TEXT, finding TEXT, replay_spec_id TEXT);
    CREATE TABLE replay_specs (id TEXT, spec TEXT, proof_kind TEXT);
  `)
  db.prepare('INSERT INTO endpoints VALUES (?, ?, ?)').run('run1', 'route_map', null)
  db.prepare('INSERT INTO endpoints VALUES (?, ?, ?)').run('run1', 'crawl', 'src/app/api/x.ts:10')
  db.prepare('INSERT INTO endpoints VALUES (?, ?, ?)').run('run1', 'crawl', null)
  db.prepare('INSERT INTO chain_steps VALUES (?, ?, ?, ?, ?)').run('run1', 'whitebox_planner', '[]', 'White-box IDOR check', 'h')
  db.prepare('INSERT INTO facts VALUES (?, ?)').run('run1', 'chain_hypothesis')
  const spec = JSON.stringify({ steps: [{ request: { method: 'post', url: 'http://oss-target:3000/api/docs/42?token=SECRETQUERY', headers: { cookie: 'sessionId=SECRETCOOKIE' }, body: 'SECRETBODY' } }] })
  db.prepare('INSERT INTO replay_specs VALUES (?, ?, ?)').run('rs1', spec, 'differential_cross_tenant')
  db.prepare('INSERT INTO findings VALUES (?, ?, ?, ?)').run('f1', 'run1', JSON.stringify({ status: 'confirmed', severity: 'high', cwe: 'CWE-639', title: 'Cross-tenant document read', origin: 'http://oss-target:3000' }), 'rs1')
  db.prepare('INSERT INTO findings VALUES (?, ?, ?, ?)').run('f2', 'run1', JSON.stringify({ status: 'candidate', severity: 'low', title: 'x' }), null)
  db.close()
  const js = sourceAndRun('findings_js', home)
  assert.equal(js.status, 0, js.stderr)
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', js.stdout], {
    encoding: 'utf8', env: { PATH: process.env.PATH ?? '', OSS_DATA_DIR: dataDir, OSS_RUN_ID: 'run1' },
  })
  assert.equal(res.status, 0, res.stderr)
  const out = JSON.parse(res.stdout.trim().split('\n').pop() ?? '{}')
  assert.equal(out.static_routes_count, 2)
  assert.equal(out.wb_hypotheses_count, 2)
  assert.equal(out.findings_total, 2)
  assert.deepEqual(out.confirmed_findings, [{
    id: 'f1', severity: 'high', cwe: 'CWE-639', title: 'Cross-tenant document read',
    endpoint: 'POST /api/docs/42', oracle: 'differential_cross_tenant', has_replay_spec: true,
  }])
  assert.doesNotMatch(res.stdout, /SECRETQUERY|SECRETCOOKIE|SECRETBODY/)
})

test('findings_js prefers v9 option7 events for hypotheses, static routes, tool mix, wave-2 turns, and wb mode', () => {
  const home = tempDir()
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE endpoints (run_id TEXT, source TEXT, code_location TEXT);
    CREATE TABLE chain_steps (run_id TEXT, category TEXT, skills TEXT, title TEXT, hypothesis TEXT);
    CREATE TABLE facts (run_id TEXT, kind TEXT);
    CREATE TABLE findings (id TEXT, run_id TEXT, finding TEXT, replay_spec_id TEXT);
    CREATE TABLE replay_specs (id TEXT, spec TEXT, proof_kind TEXT);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
  `)
  db.prepare('INSERT INTO endpoints VALUES (?, ?, ?)').run('run1', 'route_map', null)
  const ev = db.prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
  // Older plan event is superseded by the latest one; another run's events never leak in.
  ev.run('run1', 'v9.option7.wb_plan', 'old', JSON.stringify({ hypothesesCount: 3 }))
  ev.run('run1', 'v9.option7.wb_plan', 'SECRETMESSAGE', JSON.stringify({ hypothesesCount: 14, filesPacked: 90 }))
  ev.run('run1', 'v9.option7.wb_static_matrix', 'm', JSON.stringify({ staticRoutes: 212, mode: 'sharded_app' }))
  ev.run('run1', 'v9.option7.completed', 'c', JSON.stringify({
    codeAuditHypotheses: 9, wave2Turns: 41,
    toolCounts: {
      repo_bash: 12, read_source: 30, grep_source: 7, http_send: 150, verify_chain: 4, race_burst: 1, fork_branch: 2,
      code_graph: 5, submit_verify_script: 2, verify_corroborated: 1, mint_canary: 3, check_canary: 3, browser_verify: 1,
    },
  }))
  ev.run('run2', 'v9.option7.completed', 'c', JSON.stringify({ codeAuditHypotheses: 999, wave2Turns: 999 }))
  db.close()
  const js = sourceAndRun('findings_js', home)
  assert.equal(js.status, 0, js.stderr)
  const run = (runId: string) => {
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', js.stdout], {
      encoding: 'utf8', env: { PATH: process.env.PATH ?? '', OSS_DATA_DIR: dataDir, OSS_RUN_ID: runId },
    })
    assert.equal(res.status, 0, res.stderr)
    assert.doesNotMatch(res.stdout, /SECRETMESSAGE/)
    return JSON.parse(res.stdout.trim().split('\n').pop() ?? '{}')
  }
  const out = run('run1')
  assert.equal(out.wb_hypotheses_count, 14, 'wb_plan hypothesesCount wins over the legacy chain_steps/facts zero')
  assert.equal(out.wb_hypotheses_source, 'v9_wb_plan')
  assert.equal(out.static_routes_count, 212, 'static matrix routes beat the endpoints-table count')
  assert.deepEqual(out.v9_tool_counts, {
    repo_bash: 12, read_source: 30, grep_source: 7, http_send: 150, verify_chain: 4, race_burst: 1,
    code_graph: 5, submit_verify_script: 2, verify_corroborated: 1, mint_canary: 3, check_canary: 3, browser_verify: 1,
  })
  assert.equal(out.wave2_turns, 41)
  assert.equal(out.wb_mode, 'sharded_app')
  assert.equal(out.matrix_sweep, null)
  assert.equal(out.counter_errors, undefined)

  const fallback = run('run2')
  assert.equal(fallback.wb_hypotheses_count, 999, 'falls back to completed.codeAuditHypotheses without a wb_plan event')
  assert.equal(fallback.wb_hypotheses_source, 'v9_completed')
  assert.equal(fallback.wb_mode, null)
  assert.deepEqual(fallback.v9_tool_counts, {
    repo_bash: 0, read_source: 0, grep_source: 0, http_send: 0, verify_chain: 0, race_burst: 0,
    code_graph: 0, submit_verify_script: 0, verify_corroborated: 0, mint_canary: 0, check_canary: 0, browser_verify: 0,
  })
})

test('oss-dogfood-vm.sh --policy-leads forwards KOVO_V10_POLICY_LEADS=1 and findings_js projects v10.matrix_sweep.completed counts only', () => {
  const dry = runScript(['--dry-run', '--target', 'formbricks', '--policy-leads'])
  assert.equal(dry.status, 0, dry.stderr)
  assert.ok(dry.stdout.includes('feature flags:    KOVO_V10_POLICY_LEADS=1\n'))
  assert.ok(dry.stdout.includes('KOVO_V10_POLICY_LEADS=1 kovo scan --local-lab'))
  const help = runScript(['--help'])
  assert.equal(help.status, 0)
  assert.ok(help.stdout.includes('--policy-leads'))

  const home = tempDir()
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE endpoints (run_id TEXT, source TEXT, code_location TEXT);
    CREATE TABLE chain_steps (run_id TEXT, category TEXT, skills TEXT, title TEXT, hypothesis TEXT);
    CREATE TABLE facts (run_id TEXT, kind TEXT, summary TEXT, data TEXT);
    CREATE TABLE findings (id TEXT, run_id TEXT, finding TEXT, replay_spec_id TEXT);
    CREATE TABLE replay_specs (id TEXT, spec TEXT, proof_kind TEXT);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
  `)
  db.prepare('INSERT INTO facts VALUES (?, ?, ?, ?)').run(
    'run1',
    'note',
    'SECRETSUMMARY cookie=SECRETCOOKIE',
    JSON.stringify({
      event: 'v10.matrix_sweep.completed',
      subkind: 'v10.matrix_sweep.completed',
      sweepId: 'ms_secret_id',
      slotsPlanned: 18,
      slotsExecuted: 16,
      anomaliesFound: 3,
      leadsProduced: 2,
      elapsedMs: 1420,
      aborted: false,
      rawBody: 'SECRETRAWBODY',
    }),
  )
  db.close()
  const js = sourceAndRun('findings_js', home)
  assert.equal(js.status, 0, js.stderr)
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', js.stdout], {
    encoding: 'utf8', env: { PATH: process.env.PATH ?? '', OSS_DATA_DIR: dataDir, OSS_RUN_ID: 'run1' },
  })
  assert.equal(res.status, 0, res.stderr)
  assert.doesNotMatch(res.stdout, /SECRETSUMMARY|SECRETCOOKIE|SECRETRAWBODY|ms_secret_id/)
  const out = JSON.parse(res.stdout.trim().split('\n').pop() ?? '{}')
  assert.deepEqual(out.matrix_sweep, {
    slots_planned: 18,
    slots_executed: 16,
    anomalies_found: 3,
    leads_produced: 2,
    elapsed_ms: 1420,
    aborted: false,
  })
})

test('new dogfood files carry no secrets, private hostnames, or host-specific paths', () => {
  for (const path of [SCRIPT_PATH, ...PLUGIN_PATHS]) {
    const text = readFileSync(path, 'utf8')
    for (const re of SECRET_PATTERNS) assert.doesNotMatch(text, re, `${path} matches ${re}`)
    assert.doesNotMatch(text, /dyad|omarchy|\/home\/[a-z]|guardian-fixtures/i, `${path} must not embed private strings`)
  }
})

test('prepare_out_dir creates the out dir and the oss-audit root as 0700', () => {
  const home = tempDir()
  const out = join(home, '.config', 'kovo', 'oss-audit', 'twenty', '20260101T000000Z')
  const res = sourceAndRun(`OSS_OUT_DIR=${JSON.stringify(out)}; prepare_out_dir`, home)
  assert.equal(res.status, 0, res.stderr)
  assert.equal(statSync(out).mode & 0o777, 0o700)
  assert.equal(statSync(join(home, '.config', 'kovo', 'oss-audit')).mode & 0o777, 0o700)
})

test('documenso _ds_mail_token reads the href token when adjacent mail buttons glue labels onto plain-text links', () => {
  // v2.22.0 organisation invites render Accept/Decline as sibling <a> tags, so the plain-text part reads
  // `.../organisation/invite/<token>Decline ...`; a Text-first grep redeemed `<token>Decline` and got HTTP 404.
  const token = 'Ab' + 'c'.repeat(27) + '_-9'
  const message = JSON.stringify({
    Text: `Accept http://app/organisation/invite/${token}Decline http://app/organisation/decline/${token}`,
    HTML: `<a href="http://app/organisation/invite/${token}" style="x"><span>Accept</span></a><a href="http://app/organisation/decline/${token}">Decline</a>`,
  })
  const script = [
    'set -euo pipefail',
    `source ${JSON.stringify(join(TARGETS_DIR, 'documenso.sh'))}`,
    'sleep() { :; }',
    `curl() { case "$*" in *search*) printf '%s' '{"messages":[{"ID":"m1"}]}' ;; *message/m1*) printf '%s' ${JSON.stringify(message).replace(/'/g, '')} ;; esac; }`,
    '_ds_mail_token member@org-a.example.com organisation/invite',
  ].join('\n')
  const res = spawnSync('bash', ['-c', script], { encoding: 'utf8', timeout: 20_000 })
  assert.equal(res.status, 0, res.stderr)
  assert.equal(res.stdout.trim(), token)
})

// Strict shape every top_rejected_attempts metadata string must satisfy (or be null).
const FORENSIC_META_RE = /^[A-Za-z0-9_.:/\- ]{1,80}$/
const FORENSIC_KEYS = ['tool', 'oracle', 'method', 'pathTemplate', 'opId', 'failedStage', 'reasonCode', 'count']
function assertForensicEntryShape(entry: Record<string, unknown>): void {
  assert.deepEqual(Object.keys(entry), FORENSIC_KEYS)
  for (const key of FORENSIC_KEYS.slice(0, -1)) {
    const v = entry[key]
    assert.ok(v === null || (typeof v === 'string' && FORENSIC_META_RE.test(v)), `${key}=${JSON.stringify(v)} must be allowlisted or null`)
  }
  assert.ok(Number.isInteger(entry.count) && (entry.count as number) >= 0)
}

test('findings_js projects secret-free top_rejected_attempts and matrix_sweep_details from verify events', () => {
  const home = tempDir()
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE endpoints (run_id TEXT, source TEXT, code_location TEXT);
    CREATE TABLE chain_steps (run_id TEXT, category TEXT, skills TEXT, title TEXT, hypothesis TEXT);
    CREATE TABLE facts (run_id TEXT, kind TEXT);
    CREATE TABLE findings (id TEXT, run_id TEXT, finding TEXT, replay_spec_id TEXT);
    CREATE TABLE replay_specs (id TEXT, spec TEXT, proof_kind TEXT);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
    CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, run_id TEXT, method TEXT, path_and_query TEXT, req_headers TEXT, body_preview TEXT);
  `)
  const fakeJwt = 'eyJhbGciOiJIUzI1NiJ9.' + 'eyJzdWIiOiJTRUNSRVRKV1QifQ' + '.c2lnbmF0dXJlMTIzNDU2Nzg5'
  const exch = db.prepare('INSERT INTO broker_exchanges VALUES (?, ?, ?, ?, ?, ?)')
  const headers = JSON.stringify({ cookie: 'session=SECRETCOOKIE', authorization: `Bearer ${fakeJwt}` })
  exch.run('ex_trpc', 'run1', 'post', '/api/trpc/team.delete?batch=1&input=SECRETQUERY', headers, 'SECRETBODY')
  exch.run('ex_doc_a', 'run1', 'GET', '/api/v1/documents/42/shares/3f2a9c1e-8b7d-4e6f-9a0b-1c2d3e4f5a6b?token=SECRETTOKEN', headers, 'SECRETBODY')
  exch.run('ex_doc_b', 'run1', 'GET', '/api/v1/documents/7/shares/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d#frag', headers, 'SECRETBODY')
  exch.run('ex_leak', 'run1', 'DELETE', `/api/users/alice@example.com/kovo-canary-user-a-1/${fakeJwt}`, headers, 'SECRETBODY')
  exch.run('ex_other_run', 'run2', 'PUT', '/api/should/not/resolve', headers, 'SECRETBODY')
  const ev = db.prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
  const verify = (detail: Record<string, unknown>, times = 1) => {
    for (let i = 0; i < times; i += 1) {
      ev.run('run1', 'v9.option7.verify_result', 'v9 verify_chain rejected: SECRETMESSAGE', JSON.stringify({
        assetId: 'asset_x', verified: false, outcome: 'rejected', reason: `SECRETREASON Bearer ${fakeJwt}`, scriptReason: 'SECRETSCRIPT', ...detail,
      }))
    }
  }
  verify({ terminalExchangeId: 'ex_trpc', oracleId: 'intra_tenant_rbac_bfla', failedStage: 'missing_role_restriction_premise', rejectedBy: 'intra_tenant_rbac' }, 14)
  verify({ terminalExchangeId: 'ex_doc_a', oracleId: 'tenancy_canary', failedStage: 'oracle_failed', rejectedBy: 'confirmation_kernel' }, 3)
  verify({ terminalExchangeId: 'ex_doc_b', oracleId: 'tenancy_canary', failedStage: 'oracle_failed', rejectedBy: 'confirmation_kernel' }, 2)
  verify({ terminalExchangeId: 'ex_leak', oracleId: SENTINEL_KEY, failedStage: 'kernel_verdict_rejected', rejectedBy: 'confirmation_kernel' })
  verify({ terminalExchangeId: 'ex_other_run', failedStage: 'exchange_match_missing', rejectedBy: 'host_preflight' })
  for (let i = 0; i < 22; i += 1) {
    const tail = String.fromCharCode(97 + i)
    verify({ method: 'PATCH', path: `/api/filler_${tail}?q=SECRETQUERY`, failedStage: 'claims_missing', rejectedBy: 'confirmation_kernel' })
  }
  ev.run('run1', 'v9.option7.verify_result', 'confirmed', JSON.stringify({ terminalExchangeId: 'ex_trpc', verified: true, outcome: 'confirmed' }))
  for (let i = 0; i < 3; i += 1) {
    ev.run('run1', 'v9.option7.submit_verify_script', 'submit_verify_script rejected: SECRETMESSAGE', JSON.stringify({
      assignmentId: 'a1', leadId: 'lead_SECRETLEAD', vulnClass: 'idor', confirmed: false, composite: false,
      reason: 'SECRETREASON cookie=SECRETCOOKIE', failedStage: 'trace_compile_failed', rejectedBy: 'trace_compiler',
    }))
  }
  ev.run('run1', 'v9.option7.corroborated_verify', 'rejected: SECRETMESSAGE', JSON.stringify({
    oracleId: 'xff_ratelimit_bypass', confirmed: false, rejectedBy: 'host_rate_limit_not_observed', exchangeIds: ['ex_trpc'],
    params: { kind: 'xff_ratelimit_bypass', method: 'POST', path: '/api/auth/signin' },
  }))
  ev.run('run2', 'v9.option7.verify_result', 'x', JSON.stringify({ verified: false, failedStage: 'other_run_stage', terminalExchangeId: 'ex_other_run' }))
  ev.run('run1', 'v10.matrix_sweep.completed', 'SECRETNOTE', JSON.stringify({
    mode: 'no_llm', sweepId: 'ms_SECRETSWEEP', slotsPlanned: 40, slotsExecuted: 38, anomaliesFound: 4, confirmedPersisted: 2,
    seededObjectsCount: 6, enrichedRoutesCount: 11, rawBody: 'SECRETRAWBODY',
  }))
  db.close()
  const js = sourceAndRun('findings_js', home)
  assert.equal(js.status, 0, js.stderr)
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', js.stdout], {
    encoding: 'utf8', env: { PATH: process.env.PATH ?? '', OSS_DATA_DIR: dataDir, OSS_RUN_ID: 'run1' },
  })
  assert.equal(res.status, 0, res.stderr)
  assert.doesNotMatch(res.stdout, /SECRET|example\.com|alice|kovo-canary|eyJ|Bearer|cookie|sk-or-v1|lead_|asset_x|ex_trpc|ex_doc|should\/not/i)
  for (const pattern of SECRET_PATTERNS) assert.doesNotMatch(res.stdout, pattern)
  const out = JSON.parse(res.stdout.trim().split('\n').pop() ?? '{}')
  assert.equal(out.counter_errors, undefined)

  const top = out.top_rejected_attempts as Array<Record<string, unknown>>
  assert.equal(top.length, 20, 'capped at 20 entries')
  for (const entry of top) assertForensicEntryShape(entry)
  for (let i = 1; i < top.length; i += 1) assert.ok((top[i - 1].count as number) >= (top[i].count as number), 'sorted by count desc')
  assert.deepEqual(top.slice(0, 3), [
    {
      tool: 'verify_chain', oracle: 'intra_tenant_rbac_bfla', method: 'POST', pathTemplate: '/api/trpc/team.delete', opId: 'team.delete',
      failedStage: 'missing_role_restriction_premise', reasonCode: 'missing_role_restriction_premise', count: 14,
    },
    {
      tool: 'verify_chain', oracle: 'tenancy_canary', method: 'GET', pathTemplate: '/api/v1/documents/:id/shares/:id', opId: null,
      failedStage: 'oracle_failed', reasonCode: 'oracle_failed', count: 5,
    },
    {
      tool: 'submit_verify_script', oracle: 'idor', method: null, pathTemplate: null, opId: null,
      failedStage: 'trace_compile_failed', reasonCode: 'trace_compile_failed', count: 3,
    },
  ])
  assert.equal(new Set(top.map(e => JSON.stringify(e))).size, top.length)

  // Rerun without the 22 filler groups' cap pressure to check the single-count entries are fully projected.
  const all = spawnSync(process.execPath, ['--input-type=module', '-e', js.stdout.replace('const FORENSIC_TOP = 20', 'const FORENSIC_TOP = 100')], {
    encoding: 'utf8', env: { PATH: process.env.PATH ?? '', OSS_DATA_DIR: dataDir, OSS_RUN_ID: 'run1' },
  })
  assert.equal(all.status, 0, all.stderr)
  assert.doesNotMatch(all.stdout, /SECRET|example\.com|alice|kovo-canary|eyJ|Bearer|sk-or-v1|should\/not/i)
  const full = JSON.parse(all.stdout.trim().split('\n').pop() ?? '{}').top_rejected_attempts as Array<Record<string, unknown>>
  assert.equal(full.length, 28)
  for (const entry of full) assertForensicEntryShape(entry)
  assert.deepEqual(full.find(e => e.failedStage === 'kernel_verdict_rejected'), {
    tool: 'verify_chain', oracle: null, method: 'DELETE', pathTemplate: '/api/users/:id/:id/:id', opId: null,
    failedStage: 'kernel_verdict_rejected', reasonCode: 'kernel_verdict_rejected', count: 1,
  }, 'emails, canary markers, and token-shaped path segments collapse to :id; a key-shaped oracle id is dropped')
  assert.deepEqual(full.find(e => e.failedStage === 'exchange_match_missing'), {
    tool: 'verify_chain', oracle: null, method: null, pathTemplate: null, opId: null,
    failedStage: 'exchange_match_missing', reasonCode: 'exchange_match_missing', count: 1,
  }, 'another run\'s exchange never resolves')
  assert.deepEqual(full.find(e => e.tool === 'verify_corroborated'), {
    tool: 'verify_corroborated', oracle: 'xff_ratelimit_bypass', method: 'POST', pathTemplate: '/api/auth/signin', opId: null,
    failedStage: null, reasonCode: 'host_rate_limit_not_observed', count: 1,
  })
  assert.deepEqual(full.find(e => e.pathTemplate === '/api/filler_a'), {
    tool: 'verify_chain', oracle: null, method: 'PATCH', pathTemplate: '/api/filler_a', opId: null,
    failedStage: 'claims_missing', reasonCode: 'claims_missing', count: 1,
  })
  // Forensics reconcile with the aggregate tally.
  const byCode: Record<string, number> = {}
  for (const e of full) byCode[e.reasonCode as string] = (byCode[e.reasonCode as string] ?? 0) + (e.count as number)
  assert.deepEqual(byCode, out.verify_reject_counts)

  assert.deepEqual(out.matrix_sweep_details, {
    confirmedCount: 2, seededObjectsCount: 6, enrichedRoutesCount: 11, slotsPlanned: 40, slotsExecuted: 38, anomaliesFound: 4,
  })
})

test('findings_js leaves top_rejected_attempts empty and matrix_sweep_details null without verify or sweep events', () => {
  const home = tempDir()
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE endpoints (run_id TEXT, source TEXT, code_location TEXT);
    CREATE TABLE chain_steps (run_id TEXT, category TEXT, skills TEXT, title TEXT, hypothesis TEXT);
    CREATE TABLE facts (run_id TEXT, kind TEXT);
    CREATE TABLE findings (id TEXT, run_id TEXT, finding TEXT, replay_spec_id TEXT);
    CREATE TABLE replay_specs (id TEXT, spec TEXT, proof_kind TEXT);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
  `)
  db.close()
  const js = sourceAndRun('findings_js', home)
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', js.stdout], {
    encoding: 'utf8', env: { PATH: process.env.PATH ?? '', OSS_DATA_DIR: dataDir, OSS_RUN_ID: 'run1' },
  })
  assert.equal(res.status, 0, res.stderr)
  const out = JSON.parse(res.stdout.trim().split('\n').pop() ?? '{}')
  assert.deepEqual(out.top_rejected_attempts, [])
  assert.equal(out.matrix_sweep_details, null)
  assert.equal(out.counter_errors, undefined)
})

// Compile-time (tsc) two-way exhaustiveness between the telemetry stage table and the kernel's CompositeFailureStage.
type TelemetryStage = (typeof COMPOSITE_FAILURE_STAGES)[number]
const STAGE_TABLE_EXHAUSTIVE: [Exclude<KernelCompositeFailureStage, TelemetryStage> | Exclude<TelemetryStage, KernelCompositeFailureStage>] extends [never]
  ? true : never = true

test('findings_js keeps the exact CompositeFailureStage and an enum-only spend_stop_reason', () => {
  assert.equal(STAGE_TABLE_EXHAUSTIVE, true)
  const home = tempDir()
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE endpoints (run_id TEXT, source TEXT, code_location TEXT);
    CREATE TABLE chain_steps (run_id TEXT, category TEXT, skills TEXT, title TEXT, hypothesis TEXT);
    CREATE TABLE facts (run_id TEXT, kind TEXT);
    CREATE TABLE findings (id TEXT, run_id TEXT, finding TEXT, replay_spec_id TEXT);
    CREATE TABLE replay_specs (id TEXT, spec TEXT, proof_kind TEXT);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
  `)
  const ev = db.prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
  const add = (runId: string, kind: string, detail: Record<string, unknown>) => ev.run(runId, kind, 'SECRETMESSAGE', JSON.stringify(detail))
  const composite = { verified: false, failedStage: 'composite_stage_rejected', rejectedBy: 'composite_receipt' }
  // Every kernel stage survives via the structured field; the submit path recovers it from the kernel's stage marker.
  for (const stage of COMPOSITE_FAILURE_STAGES) add('run1', 'v9.option7.verify_result', { ...composite, compositeFailedStage: stage, reason: 'SECRETREASON' })
  add('run1', 'v9.option7.submit_verify_script', { ...composite, confirmed: false,
    reason: "CompositeProofReceipt rejected at stage 'attacker_provenance': SECRETREASON cookie=SECRETCOOKIE" })
  add('run1', 'v9.option7.verify_result', { ...composite, reason: "SECRETREASON rejected at stage 'SECRET_stage'" })
  add('run1', 'v9.option7.verify_result', { ...composite, reason: "rejected at stage 'not_a_stage'" })
  // A non-composite rejection never reads a stage out of reason text.
  add('run1', 'v9.option7.verify_result', { verified: false, failedStage: 'oracle_failed', reason: "rejected at stage 'edge_binding'" })
  add('run1', 'v9.option7.completed', { spendController: { stopReason: 'frontier_provably_empty' }, terminationReason: 'completed' })
  add('run2', 'v9.option7.completed', { spendController: { stopReason: null }, terminationReason: 'timed_out' })
  add('run3', 'v9.option7.failed', { terminationReason: 'aborted' })
  add('run4', 'v9.option7.completed', { spendController: { stopReason: 'SECRETSTOP' }, terminationReason: 'SECRET reason text' })
  db.close()
  const js = sourceAndRun('findings_js', home)
  assert.equal(js.status, 0, js.stderr)
  const runFor = (runId: string) => {
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', js.stdout.replace('const FORENSIC_TOP = 20', 'const FORENSIC_TOP = 100')], {
      encoding: 'utf8', env: { PATH: process.env.PATH ?? '', OSS_DATA_DIR: dataDir, OSS_RUN_ID: runId },
    })
    assert.equal(res.status, 0, res.stderr)
    assert.doesNotMatch(res.stdout, /SECRET|cookie/i)
    return JSON.parse(res.stdout.trim().split('\n').pop() ?? '{}')
  }
  const out = runFor('run1')
  const top = out.top_rejected_attempts as Array<Record<string, unknown>>
  for (const entry of top) assertForensicEntryShape(entry)
  const stageOf = (e: Record<string, unknown>) => `${String(e.failedStage)}|${String(e.reasonCode)}`
  const tally: Record<string, number> = {}
  for (const e of top) tally[stageOf(e)] = (tally[stageOf(e)] ?? 0) + (e.count as number)
  assert.deepEqual(top.find(e => e.tool === 'submit_verify_script')?.failedStage, 'attacker_provenance')
  const expected: Record<string, number> = Object.fromEntries(COMPOSITE_FAILURE_STAGES.map(s => [`${s}|composite_stage_rejected:${s}`, 1]))
  expected['attacker_provenance|composite_stage_rejected:attacker_provenance'] = 2
  expected['composite_stage_rejected|composite_stage_rejected'] = 2
  expected['oracle_failed|oracle_failed'] = 1
  assert.deepEqual(tally, expected)
  assert.equal(out.verify_reject_counts['composite_stage_rejected:edge_binding'], 1)
  assert.equal(out.verify_reject_counts.composite_stage_rejected, 2)
  // Parity with the kovo-bench funnel resolver (scripts/lib/composite-stage-telemetry.ts).
  assert.equal(compositeRejectStage({ ...composite, reason: "CompositeProofReceipt rejected at stage 'attacker_provenance': x" }), 'attacker_provenance')
  assert.equal(out.spend_stop_reason, 'frontier_provably_empty')
  assert.equal(runFor('run2').spend_stop_reason, 'timed_out')
  assert.equal(runFor('run3').spend_stop_reason, 'aborted')
  assert.equal(runFor('run4').spend_stop_reason, null)
})

test('driver emit() forwards forensics and write_scorecard re-sanitizes top_rejected_attempts / matrix_sweep_details', () => {
  const home = tempDir()
  const gen = sourceAndRun('OSS_TARGET=twenty; load_target_plugin; vm_driver_sh', home)
  assert.equal(gen.status, 0, gen.stderr)
  const addError = /^add_error\(\)[^\n]*/m.exec(gen.stdout)?.[0] ?? ''
  const emit = /^emit\(\) \{[\s\S]*?^\}/m.exec(gen.stdout)?.[0] ?? ''
  const entry = { tool: 'verify_chain', oracle: 'intra_tenant_rbac_bfla', method: 'POST', pathTemplate: '/api/trpc/team.delete',
    opId: 'team.delete', failedStage: 'missing_role_restriction_premise', reasonCode: 'missing_role_restriction_premise', count: 14 }
  const details = { confirmedCount: 1, seededObjectsCount: 2, enrichedRoutesCount: 3, slotsPlanned: 4, slotsExecuted: 5, anomaliesFound: 6 }
  const emitted = spawnSync('bash', ['-c', [
    'set -euo pipefail', addError, emit,
    'TARGET_NAME=twenty; TARGET_TENANCY_MODEL=x; REF=r; KOVO_IMAGE=i; BUDGET_USD=5.00; commit_sha=""; run_id=""',
    `cli_exit=0; target_health=200; personas_ok=false; seed_meta='{}'; seed_ok=false; scan='{}'; errors='[]'`,
    'wb="$WB"; emit complete',
  ].join('\n')], { encoding: 'utf8', env: { PATH: process.env.PATH ?? '', WB: JSON.stringify({ top_rejected_attempts: [entry], matrix_sweep_details: details, spend_stop_reason: 'budget_exhausted' }) } })
  assert.equal(emitted.status, 0, emitted.stderr)
  const card = JSON.parse(emitted.stdout)
  assert.deepEqual(card.top_rejected_attempts, [entry])
  assert.equal(card.spend_stop_reason, 'budget_exhausted')
  assert.deepEqual(card.matrix_sweep_details, details)
  const bare = spawnSync('bash', ['-c', [
    'set -euo pipefail', addError, emit,
    'TARGET_NAME=twenty; TARGET_TENANCY_MODEL=x; REF=r; KOVO_IMAGE=i; BUDGET_USD=5.00; commit_sha=""; run_id=""',
    `cli_exit=0; target_health=200; personas_ok=false; seed_meta='{}'; seed_ok=false; scan='{}'; wb='{}'; errors='[]'; emit complete`,
  ].join('\n')], { encoding: 'utf8' })
  assert.equal(bare.status, 0, bare.stderr)
  assert.deepEqual(JSON.parse(bare.stdout).top_rejected_attempts, [])
  assert.equal(JSON.parse(bare.stdout).matrix_sweep_details, null)
  assert.equal(JSON.parse(bare.stdout).spend_stop_reason, null)

  // A poisoned driver payload (e.g. a future regression inside the VM) is re-allowlisted on the host before it hits disk.
  const poisoned = [
    { ...entry, body: 'SECRETBODY', headers: { cookie: 'SECRETCOOKIE' } },
    { tool: 'verify_chain', oracle: 'alice@example.com', method: 'GET', pathTemplate: '/api/docs?token=SECRETTOKEN',
      opId: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJTRUNSRVQifQ', failedStage: SENTINEL_KEY, reasonCode: 'kovo-canary-user-a-1', count: '9' },
    // ALL-CAPS marker words (sentinels/secrets) pass the character allowlist but are refused in identifier/path slots.
    { tool: 'verify_chain', oracle: 'SECRETORACLE', method: 'POST', pathTemplate: '/api/SECRETPATH', opId: 'SECRETOP.run',
      failedStage: 'stage_x', reasonCode: 'code_y', count: 1 },
    ...Array.from({ length: 30 }, () => ({ ...entry, count: 1 })),
  ]
  const outDir = join(home, 'out')
  mkdirSync(outDir, { mode: 0o700 })
  const res = sourceAndRun(
    `WORKDIR=""; OSS_OUT_DIR=${JSON.stringify(outDir)}; OSS_TARGET=twenty; OSS_REF=r; OSS_SCORECARD_JSON="$POISON"; cleanup 0`,
    home,
    { POISON: JSON.stringify({ target: 'twenty', status: 'complete', top_rejected_attempts: poisoned,
      matrix_sweep_details: { ...details, slotsPlanned: 'SECRETSTRING', anomaliesFound: -3, extra: 'SECRETEXTRA' },
      spend_stop_reason: 'SECRETSTOP budget_exhausted' }) },
  )
  assert.equal(res.status, 0, res.stderr)
  const raw = readFileSync(join(outDir, 'scorecard.json'), 'utf8')
  assert.doesNotMatch(raw, /SECRET|example\.com|kovo-canary|eyJ|sk-or-v1|cookie|"body"|"headers"|"extra"/i)
  const written = JSON.parse(raw)
  assert.equal(written.top_rejected_attempts.length, 20)
  for (const e of written.top_rejected_attempts) assertForensicEntryShape(e)
  assert.deepEqual(written.top_rejected_attempts[0], entry)
  assert.deepEqual(written.top_rejected_attempts[1], {
    tool: 'verify_chain', oracle: null, method: 'GET', pathTemplate: null, opId: null, failedStage: null, reasonCode: null, count: 0,
  })
  assert.deepEqual(written.top_rejected_attempts[2], {
    tool: 'verify_chain', oracle: null, method: 'POST', pathTemplate: null, opId: null, failedStage: 'stage_x', reasonCode: 'code_y', count: 1,
  })
  assert.deepEqual(written.matrix_sweep_details, { ...details, slotsPlanned: null, anomaliesFound: null })
  assert.equal(written.spend_stop_reason, null)
})

// ---------------------------------------------------------------------------------------------
// Multi-profile failover seeding (host model_profiles chain, priority DESC)
// ---------------------------------------------------------------------------------------------

const CHAIN_SUMMARY = '3 enabled (priority DESC): OpenScale (350), Azure (250), OpenRouter (100)'

function assertNoFixtureSecrets(texts: string[], what: string): void {
  for (const text of texts) {
    for (const secret of FAILOVER_SECRETS) assert.ok(!text.includes(secret), `${what}: dummy secret leaked`)
    assert.doesNotMatch(text, /kovo-dummy-[a-z]+-q{12}/, `${what}: dummy secret prefix leaked`)
  }
}

/** PATH shim that logs every `node` argv (NUL-separated) before exec'ing the real node. */
function nodeArgvShim(home: string): { path: string; log: string } {
  const dir = join(home, 'shim-bin')
  mkdirSync(dir, { recursive: true })
  const log = join(home, 'node-argv.log')
  writeFileSync(join(dir, 'node'), `#!/usr/bin/env bash\nprintf '%s\\0' "$@" >> ${JSON.stringify(log)}\nexec ${JSON.stringify(process.execPath)} "$@"\n`, { mode: 0o755 })
  return { path: `${dir}:${process.env.PATH ?? '/usr/bin:/bin'}`, log }
}

test('multi-profile: --dry-run auto-detects $KOVO_DATA_DIR enabled profiles (priority DESC, disabled excluded) without reading or printing secrets', async () => {
  const home = tempDir()
  const dataDir = join(home, 'kovo-data')
  const creds = await seedFailoverDataDir(dataDir)
  const before = readdirSync(dataDir).sort()
  const shim = nodeArgvShim(home)
  const auto = runScript(['--dry-run', '--target', 'twenty'], { KOVO_DATA_DIR: dataDir, PATH: shim.path }, home)
  assert.equal(auto.status, 0, auto.stderr)
  for (const needle of ['profileSeedMode:  "multi-profile"', `model profiles:   ${CHAIN_SUMMARY}`, `KOVO_DATA_DIR auto-detect (${dataDir})`,
    'never read in dry-run', 'profiles.bundle.json', 'never on argv, never in env, never in cloud-init, never logged',
    'seed every enabled model profile (priority DESC) via stdin']) {
    assert.ok(auto.stdout.includes(needle), `multi-profile plan must mention: ${needle}`)
  }
  assert.ok(!auto.stdout.includes('Disabled'), 'disabled profiles are never selected')
  assert.ok(!auto.stdout.includes('openrouter key:'), 'multi-profile mode does not print the single-key line')
  assertNoFixtureSecrets([auto.stdout, auto.stderr, readFileSync(shim.log, 'utf8')], 'auto dry-run')
  assert.deepEqual(readdirSync(dataDir).sort(), before, 'dry-run must not write into the data dir')

  // Explicit --profiles-from-data-dir works without $KOVO_DATA_DIR pointing at it.
  const explicit = runScript(['--dry-run', '--target', 'formbricks', '--profiles-from-data-dir', dataDir], { KOVO_DATA_DIR: join(home, 'none') }, home)
  assert.equal(explicit.status, 0, explicit.stderr)
  assert.ok(explicit.stdout.includes(`model profiles:   ${CHAIN_SUMMARY}`))
  assert.ok(explicit.stdout.includes(`--profiles-from-data-dir ${dataDir}`))
  assertNoFixtureSecrets([explicit.stdout, explicit.stderr], 'explicit dry-run')

  // A group/world-readable credential is skipped (reported by name + reason code only).
  chmodSync(creds.Azure, 0o644)
  const loose = runScript(['--dry-run', '--target', 'twenty'], { KOVO_DATA_DIR: dataDir }, home)
  assert.equal(loose.status, 0, loose.stderr)
  assert.ok(loose.stdout.includes('2 enabled (priority DESC): OpenScale (350), OpenRouter (100); skipped: Azure (credential_not_owner_only)'))
  chmodSync(creds.Azure, 0o600)
})

test('multi-profile: explicit --key-file / $KOVO_OPENROUTER_KEY_FILE / --single-openrouter / --model keep the single-OpenRouter mode', async () => {
  const home = tempDir()
  const dataDir = join(home, 'kovo-data')
  await seedFailoverDataDir(dataDir)
  const keyFile = join(home, 'openrouter.key')
  writeFileSync(keyFile, SENTINEL_KEY + '\n', { mode: 0o600 })
  const env = { KOVO_DATA_DIR: dataDir }
  for (const [args, extra] of [
    [['--key-file', keyFile], {}],
    [[], { KOVO_OPENROUTER_KEY_FILE: keyFile }],
    [['--single-openrouter'], {}],
    [['--model', 'example/model-1'], {}],
  ] as Array<[string[], Record<string, string>]>) {
    const res = runScript(['--dry-run', '--target', 'twenty', ...args], { ...env, ...extra }, home)
    assert.equal(res.status, 0, res.stderr)
    assert.ok(res.stdout.includes('profileSeedMode:  "single-openrouter"'), `${args.join(' ')} must stay single-openrouter`)
    assert.ok(res.stdout.includes('openrouter key:   '))
    assert.match(res.stdout, /model:            OpenRouter \S+ \(responses @ https:\/\/openrouter\.ai\/api\/v1\)/)
    assert.ok(!res.stdout.includes('model profiles:'))
    assertNoFixtureSecrets([res.stdout, res.stderr], args.join(' ') || 'env key file')
    assert.ok(!(res.stdout + res.stderr).includes(SENTINEL_KEY))
  }
  // No data dir => the legacy single-OpenRouter mode (unchanged default for hosts without profiles).
  const bare = runScript(['--dry-run', '--target', 'twenty'], { KOVO_DATA_DIR: join(home, 'missing') }, home)
  assert.equal(bare.status, 0, bare.stderr)
  assert.ok(bare.stdout.includes('profileSeedMode:  "single-openrouter"'))
  // Contradictory selections fail fast (exit 2); a data dir without usable profiles fails closed (exit 3).
  for (const args of [
    ['--profiles-from-data-dir', dataDir, '--key-file', keyFile],
    ['--profiles-from-data-dir', dataDir, '--single-openrouter'],
    ['--profiles-from-data-dir', dataDir, '--model', 'example/model-1'],
    ['--profiles-bundle', keyFile, '--key-file', keyFile],
    ['--profiles-bundle', keyFile, '--profiles-from-data-dir', dataDir],
  ]) {
    const bad = runScript(['--dry-run', '--target', 'twenty', ...args], {}, home)
    assert.equal(bad.status, 2, `${args.join(' ')}: ${bad.stderr}`)
    assert.ok(!bad.stdout.includes('OSS dogfood plan'))
  }
  const empty = join(home, 'empty-data')
  mkdirSync(empty)
  const none = runScript(['--dry-run', '--target', 'twenty', '--profiles-from-data-dir', empty], {}, home)
  assert.equal(none.status, 3, none.stderr)
  assert.match(none.stderr, /no enabled model profile/)
})

test('multi-profile: the bundle is built in memory (priority DESC, trimmed secrets, all fields) and travels ONLY over vm_ssh stdin', async () => {
  const home = tempDir()
  const dataDir = join(home, 'kovo-data')
  await seedFailoverDataDir(dataDir)
  const shim = nodeArgvShim(home)
  const argvLog = join(home, 'vm-ssh-argv.log')
  const stdinCapture = join(home, 'vm-ssh-stdin.json')
  const res = sourceAndRun([
    'OSS_PROFILES_DATA_DIR="$DD"; OSS_PROFILE_MANIFEST_JSON="$(oss_profile_manifest "$DD")"',
    'vm_ssh() { printf "%s\\0" "$@" >> "$VM_SSH_ARGV"; cat > "$VM_SSH_STDIN"; }',
    'transfer_profiles_bundle',
  ].join('; '), home, { DD: dataDir, VM_SSH_ARGV: argvLog, VM_SSH_STDIN: stdinCapture, PATH: shim.path })
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stderr, /model profiles: 3-profile bundle transferred over SSH stdin into a 0600 VM temp file \(values not printed\)/)
  const remote = readFileSync(argvLog, 'utf8').split('\0').filter(Boolean)
  assert.equal(remote.length, 1)
  assert.match(remote[0], /^umask 077; .*cat > \/tmp\/oss-dogfood\/profiles\.bundle\.json && chmod 600 \/tmp\/oss-dogfood\/profiles\.bundle\.json$/)
  const bundle = JSON.parse(readFileSync(stdinCapture, 'utf8')) as { profiles: Array<Record<string, unknown>> }
  assert.deepEqual(bundle.profiles.map(p => p.name), FAILOVER_ENABLED_ORDER.map(p => p.name), 'enabled profiles only, priority DESC')
  for (const [i, want] of FAILOVER_ENABLED_ORDER.entries()) {
    const { secret, ...fields } = want
    assert.deepEqual(bundle.profiles[i], { ...fields, key: secret }, `${want.name}: every field + the trimmed secret`)
  }
  assertNoFixtureSecrets([res.stdout, res.stderr, readFileSync(argvLog, 'utf8'), readFileSync(shim.log, 'utf8')], 'bundle transfer')

  // Pre-built bundle (--profiles-bundle, remote-lab-exec): owner-only check + secret-free summary for the host log.
  const prebuilt = join(home, 'prebuilt.bundle.json')
  writeFileSync(prebuilt, readFileSync(stdinCapture, 'utf8'), { mode: 0o600 })
  const summary = sourceAndRun('OSS_PROFILES_BUNDLE="$B"; oss_prepare_profile_seed', home, { B: prebuilt })
  assert.equal(summary.status, 0, summary.stderr)
  assert.ok(summary.stderr.includes(`model profiles: multi-profile seeding, ${CHAIN_SUMMARY} (values redacted)`))
  assertNoFixtureSecrets([summary.stdout, summary.stderr], 'bundle summary')
  chmodSync(prebuilt, 0o644)
  assert.notEqual(sourceAndRun('OSS_PROFILES_BUNDLE="$B"; oss_prepare_profile_seed', home, { B: prebuilt }).status, 0, 'non-0600 bundle rejected')
})

test('multi-profile: the in-VM seeder saves every bundled profile through the real saveModelProfile and prints no secrets', async () => {
  const home = tempDir()
  const hostData = join(home, 'host-data')
  await seedFailoverDataDir(hostData)
  const vmData = join(home, 'vm-data')
  const res = sourceAndRun('oss_profiles_node bundle "$DD" | SMOKE_DATA_DIR="$VD" KOVO_SEED_APP_ROOT="$ROOT" node --input-type=module -e "$(oss_seed_profiles_js)"',
    home, { DD: hostData, VD: vmData, ROOT })
  assert.equal(res.status, 0, res.stderr)
  const out = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}')
  assert.equal(out.ok, true)
  assert.deepEqual(out.seeded.map((p: { name: string; priority: number }) => `${p.name} (${p.priority})`), ['OpenScale (350)', 'Azure (250)', 'OpenRouter (100)'])
  assert.deepEqual(out.failed, [])
  assertNoFixtureSecrets([res.stdout, res.stderr], 'seeder output')
  const db = new DatabaseSync(join(vmData, 'kovo.sqlite'), { readOnly: true })
  try {
    const rows = db.prepare(`SELECT name, endpoint, model, protocol, priority, enabled, context_window AS contextWindow, max_tokens AS maxTokens,
      thinking_level AS thinkingLevel, role_affinity AS roleAffinity, input_cost_per_mtok AS inputCostPerMtok,
      cached_input_cost_per_mtok AS cachedInputCostPerMtok, output_cost_per_mtok AS outputCostPerMtok, credential_id AS cred
      FROM model_profiles ORDER BY priority DESC`).all() as Array<Record<string, unknown>>
    assert.equal(rows.length, 3, 'the disabled host profile never reaches the VM')
    for (const [i, want] of FAILOVER_ENABLED_ORDER.entries()) {
      const { secret, enabled: _enabled, ...fields } = want
      const { cred, enabled, ...got } = rows[i]
      assert.deepEqual({ ...got }, fields, `${want.name}: fields preserved`)
      assert.equal(enabled, 1)
      const credPath = join(vmData, 'credentials', String(cred))
      assert.equal(readFileSync(credPath, 'utf8'), secret, `${want.name}: trimmed secret stored`)
      assert.equal(statSync(credPath).mode & 0o777, 0o600)
    }
  } finally {
    db.close()
  }
  assert.equal(FAILOVER_FIXTURE_PROFILES.length, 4)
})

test('multi-profile: the in-VM driver pipes the bundle via docker exec -i stdin, shreds it, and logs names + priorities only', () => {
  const home = tempDir()
  const gen = sourceAndRun('OSS_TARGET=twenty; load_target_plugin; vm_driver_sh', home)
  assert.equal(gen.status, 0, gen.stderr)
  const driver = gen.stdout
  assert.match(driver, /^PROFILE_SEED_MODE="\$\{10:-single-openrouter\}"$/m)
  assert.match(driver, /node --input-type=module -e "\$\(cat "\$OSS_DIR\/seed-profiles\.mjs"\)" < "\$BUNDLE_PATH"/)
  assert.match(driver, /\[\[ -f "\$BUNDLE_PATH" \]\] && \{ shred -u "\$BUNDLE_PATH"/, 'finish trap shreds the bundle on every exit path')
  assert.match(driver, /model_profile_seed: \$profileSeed/)
  const run = fnBody(readScript(), 'run_vm_dogfood')
  assert.match(run, /seed-profiles\.mjs' < <\(oss_seed_profiles_js\)/)
  assert.match(run, /"\$OSS_PERSONAS" "\$\{feature_flags:-none\}" "\$OSS_PROFILE_SEED_MODE"\)"/)

  // Execute the multi-profile seeding block with a stubbed `docker` (consumes the bundle on stdin).
  const block = /^if \[\[ "\$PROFILE_SEED_MODE" == multi-profile \]\]; then\n[\s\S]*?^else\n/m.exec(driver)?.[0]
  assert.ok(block, 'driver carries the multi-profile seeding block')
  const runBlock = (seedOut: string) => {
    const dir = tempDir()
    writeFileSync(join(dir, 'seed-profiles.mjs'), '')
    writeFileSync(join(dir, 'profiles.bundle.json'), '{"profiles":[]}', { mode: 0o600 })
    const script = [
      'set -euo pipefail', 'oss_say() { printf "[vm] %s\\n" "$*" >&2; }',
      `errors='[]'; add_error() { errors="$(jq -c --arg e "$1" '. + [$e]' <<<"$errors")"; }`,
      'docker() { cat > "$OSS_DIR/stdin.seen"; printf "%s\\n" "$FAKE_SEED_OUT"; }',
      'OSS_DIR="$1"; BUNDLE_PATH="$OSS_DIR/profiles.bundle.json"; DATA_DIR=/data; CONTAINER=c; PROFILE_SEED_MODE=multi-profile',
      "seed_ok=false; profile_seed='{}'",
      'trap \'printf "RESULT\\t%s\\t%s\\t%s\\t%s\\n" "$seed_ok" "$profile_seed" "$errors" "$([[ -e "$BUNDLE_PATH" ]] && echo left || echo gone)"\' EXIT',
      block.replace(/^else\n$/m, 'fi'),
    ].join('\n')
    return spawnSync('bash', ['-c', script, 'block', dir], { encoding: 'utf8', env: { PATH: process.env.PATH ?? '/usr/bin:/bin', FAKE_SEED_OUT: seedOut } })
  }
  const seeded = (names: Array<[string, number]>) => names.map(([name, priority]) => ({ name, priority, model: 'm/x', protocol: 'responses', profileId: 'p' }))
  const ok = runBlock(JSON.stringify({ ok: true, mode: 'multi-profile', seeded: seeded([['OpenScale', 350], ['Morph', 300], ['Azure', 250], ['OpenRouter', 100]]), failed: [] }))
  assert.equal(ok.status, 0, ok.stderr)
  assert.ok(ok.stderr.includes('[vm] seeded 4 model profiles (priority DESC): OpenScale (350), Morph (300), Azure (250), OpenRouter (100)\n'))
  const [, seedOk, profileSeed, errors, left] = /^RESULT\t(.*)\t(.*)\t(.*)\t(.*)$/m.exec(ok.stdout) ?? []
  assert.equal(seedOk, 'true')
  assert.deepEqual(JSON.parse(profileSeed).seeded.map((p: { name: string }) => p.name), ['OpenScale', 'Morph', 'Azure', 'OpenRouter'])
  assert.equal(errors, '[]')
  assert.equal(left, 'gone', 'the VM-local bundle is shredded right after seeding')

  const partial = runBlock(JSON.stringify({ ok: true, seeded: seeded([['OpenScale', 350]]), failed: [{ name: 'Azure', priority: 250, error: 'x' }] }))
  assert.equal(partial.status, 0, partial.stderr)
  assert.ok(partial.stderr.includes('[vm] seeded 1 model profile (priority DESC): OpenScale (350)\n'))
  assert.ok(partial.stderr.includes('[vm] model profiles NOT seeded: Azure (250)'))
  assert.match(partial.stdout, /"model_profile_partial_seed"/)

  const failed = runBlock(JSON.stringify({ ok: false, seeded: [], failed: [{ name: 'Azure', priority: 250, error: 'x' }] }))
  assert.equal(failed.status, 1)
  assert.match(failed.stdout, /^RESULT\tfalse\t\{\}\t\["model_profile_seed_failed"\]\tgone$/m)
})
