#!/usr/bin/env node
/**
 * remote-sharded-gate: 2-node parallel sharded fast gate for `scripts/worker-gate.sh`.
 *
 * Invoked by `worker-gate.sh --sharded-nodes` / `KOVO_GATE_SHARD_NODES=2` (never directly by a shard
 * child: `KOVO_GATE_SHARD_CHILD=1` stops recursion). When the resolved gate scope is FULL and >= 2
 * online pool nodes keep >= MIN_HEADROOM (headless first; the local node runs shard 1 whenever it is
 * picked, so trailer/contract checks see the authoritative refs), it:
 *   1. takes the authoritative fast-test inventory (`run-fast-tests.sh --check-only --json --shard k/N`)
 *      and proves the N shard lists are an exact disjoint cover of `--shard 1/1` (fail-closed);
 *   2. runs `worker-gate.sh --shard 1/N` (static checks + tsc + unwired + prod-deps + fast shard 1) on
 *      node A and `worker-gate.sh --shard k/N` (fast shard k only) on the other nodes IN PARALLEL over
 *      `pool-exec.mjs` (secret-free git bundle + dirty patch; remote build/ symlinked only when its
 *      `.kovo-build-sha` stamp has no UI/SSR build-input drift);
 *   3. aggregates fail-closed: every shard must exit 0, print `worker-gate: PASS`, carry its shard
 *      marker, and run exactly its planned file count with 0 unlisted failures / 0 stale quarantine.
 * Anything else (CI, narrow/graph scope, < 2 eligible nodes, inventory error) falls back transparently
 * to the single-node gate. Every planned test file runs exactly once; no check is skipped.
 *
 * Usage: node scripts/lib/remote-sharded-gate.mjs [worker-gate args]
 */
import { spawn, spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { probeRemoteNodeModules, runPoolExec } from '../pool-exec.mjs'
import {
  BUILD_SHA_STAMP,
  MIN_HEADROOM,
  REMOTE_UNREACHABLE_EXIT_CODE,
  computeHeadroom,
  loadPoolConfig,
  probePool,
  shellQuote,
} from '../pool-scheduler.mjs'
import { UI_BUILD_INPUT_RE_SRC } from '../sync-remote-main.mjs'

export const GATE_SHARD_TOTAL = 2
export const SHARD_CHILD_ENV = 'KOVO_GATE_SHARD_CHILD'
const SHA_RE = /^[0-9a-f]{40}$/
const SHARD_SPEC_RE = /^([1-9][0-9]*)\/([1-9][0-9]*)$/
const VERDICT_RE = /^worker-gate: (PASS|FAIL) \(\d+s\)\s*$/gm
const SHARD_MARK_RE = /^worker-gate shard: ([1-9][0-9]*\/[1-9][0-9]*)\b/m
const FAILED_PHASES_RE = /^worker-gate: FAILED_PHASES=(.*)$/m
const SUMMARY_RE =
  /Fast-test summary[^:\n]*: (\d+)\/(\d+) files passed, (\d+) failed \((\d+)\/(\d+) cases passed, (\d+) unlisted fail, (\d+) quarantined fail/g
const STALE_RE = /^Stale quarantine entries \((\d+)/gm

/** Parse `k/N` (1 <= k <= N); throws on anything else. */
export function parseShardSpec(spec) {
  const m = SHARD_SPEC_RE.exec(String(spec ?? '').trim())
  if (!m || Number(m[1]) > Number(m[2]))
    throw new Error(`invalid shard spec '${spec}' (expected k/N, 1<=k<=N)`)
  return { index: Number(m[1]), total: Number(m[2]) }
}

/** Exact disjoint cover check: union(shards) == all and every file lands in exactly one shard. */
export function verifyExactCover(allFiles, shardLists) {
  const all = new Set(allFiles)
  const seen = new Map()
  for (const list of shardLists) for (const f of list) seen.set(f, (seen.get(f) ?? 0) + 1)
  const missing = [...all].filter(f => !seen.has(f)).sort()
  const duplicated = [...seen]
    .filter(([, n]) => n > 1)
    .map(([f]) => f)
    .sort()
  const extraneous = [...seen.keys()].filter(f => !all.has(f)).sort()
  const ok = missing.length === 0 && duplicated.length === 0 && extraneous.length === 0
  return { ok, total: all.size, missing, duplicated, extraneous }
}

/**
 * Pick `want` shard nodes: online, headroom >= minHeadroom, headless before interactive, then by
 * headroom. A remote whose checkout lacks node_modules is skipped (`remoteReady`). The local node,
 * when picked, is moved first so it owns shard 1 (static + trailer checks need local refs).
 */
export async function selectShardNodes(
  nodes,
  { want = GATE_SHARD_TOTAL, minHeadroom = MIN_HEADROOM, remoteReady = async () => true } = {},
) {
  const ratio = n => Number(n.headroom?.effectiveFreeRatio ?? -1)
  const eligible = (nodes ?? [])
    .filter(n => n?.online && n.headroom && ratio(n) >= minHeadroom)
    .sort(
      (a, b) =>
        Number(Boolean(a.interactive)) - Number(Boolean(b.interactive)) ||
        ratio(b) - ratio(a) ||
        String(a.name).localeCompare(String(b.name)),
    )
  const picked = []
  const skipped = []
  for (const n of eligible) {
    if (picked.length >= want) break
    if (n.local || (await remoteReady(n))) picked.push(n)
    else skipped.push(n.name)
  }
  if (picked.length < want) {
    const why = `${picked.length} eligible node(s) with >= ${minHeadroom} headroom (need ${want})`
    return { ok: false, reason: skipped.length ? `${why}; not ready: ${skipped.join(', ')}` : why }
  }
  const primary = picked.find(n => n.local) ?? picked[0]
  return { ok: true, nodes: [primary, ...picked.filter(n => n !== primary)] }
}

function runCapture(cmd, args, { cwd, env }) {
  const r = spawnSync(cmd, args, { cwd, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  return {
    code: typeof r.status === 'number' ? r.status : 1,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? '',
  }
}

/** Authoritative inventory (+ quarantine/orphan validation) for 1/1 and every k/total shard. */
export function planGateShards({
  root,
  total = GATE_SHARD_TOTAL,
  env = process.env,
  exec = runCapture,
}) {
  const inventory = spec => {
    const args = ['scripts/run-fast-tests.sh', '--check-only', '--json', '--shard', spec]
    const r = exec('bash', [...args, '--quarantine', 'tests/QUARANTINE.json'], { cwd: root, env })
    let j = null
    try {
      j = JSON.parse(r.stdout)
    } catch (err) {
      return { error: `inventory ${spec}: unparseable JSON (${err?.message ?? err})` }
    }
    if (r.code !== 0 || j?.ok !== true || !Array.isArray(j.shardFiles)) {
      return { error: `inventory ${spec}: exit ${r.code} ok=${j?.ok}` }
    }
    return { files: j.shardFiles }
  }
  const whole = inventory('1/1')
  if (whole.error) return { ok: false, reason: whole.error }
  const shards = []
  for (let k = 1; k <= total; k++) {
    const s = inventory(`${k}/${total}`)
    if (s.error) return { ok: false, reason: s.error }
    shards.push(s.files)
  }
  return { ok: true, all: whole.files, shards, cover: verifyExactCover(whole.files, shards) }
}

/** Parse one shard child's combined worker-gate output into structured counts. */
export function parseGateShardOutput(text) {
  const out = String(text ?? '')
  const verdicts = [...out.matchAll(VERDICT_RE)]
  const fast = {
    files: 0,
    passedFiles: 0,
    failedFiles: 0,
    cases: 0,
    unlistedFail: 0,
    quarantinedFail: 0,
  }
  let summaries = 0
  for (const m of out.matchAll(SUMMARY_RE)) {
    summaries += 1
    fast.passedFiles += Number(m[1])
    fast.files += Number(m[2])
    fast.failedFiles += Number(m[3])
    fast.cases += Number(m[5])
    fast.unlistedFail += Number(m[6])
    fast.quarantinedFail += Number(m[7])
  }
  let staleQuarantine = 0
  for (const m of out.matchAll(STALE_RE)) staleQuarantine += Number(m[1])
  return {
    verdict: verdicts.length > 0 ? verdicts[verdicts.length - 1][1] : null,
    shard: SHARD_MARK_RE.exec(out)?.[1] ?? null,
    failedPhases: FAILED_PHASES_RE.exec(out)?.[1]?.trim() ?? '',
    summaries,
    fast,
    staleQuarantine,
  }
}

/**
 * Fail-closed merge of shard results `{ shard: 'k/N', node, exitCode, output }` against the planned
 * per-shard file counts `expected: { 'k/N': n }`.
 */
export function aggregateGateShards(results, { expected }) {
  const errors = []
  const totals = { files: 0, plannedFiles: 0, failedFiles: 0, unlistedFail: 0, quarantinedFail: 0 }
  totals.staleQuarantine = 0
  const specs = Object.keys(expected ?? {})
  if (results.length !== specs.length || specs.length === 0) {
    errors.push(`ran ${results.length} shard(s), planned ${specs.length}`)
  }
  const shards = results.map(r => {
    const p = parseGateShardOutput(r.output)
    const tag = `shard ${r.shard}@${r.node}`
    const want = expected?.[r.shard]
    if (want === undefined) errors.push(`${tag}: not in the shard plan`)
    if (r.exitCode !== 0) errors.push(`${tag}: exit ${r.exitCode}`)
    if (p.verdict !== 'PASS') errors.push(`${tag}: verdict ${p.verdict ?? 'missing'}`)
    if (p.shard !== r.shard) errors.push(`${tag}: shard marker ${p.shard ?? 'missing'}`)
    if (p.failedPhases) errors.push(`${tag}: FAILED_PHASES=${p.failedPhases}`)
    if (want !== undefined && p.fast.files !== want) {
      errors.push(`${tag}: ran ${p.fast.files} of ${want} planned fast-test file(s)`)
    }
    if (p.fast.failedFiles > 0 || p.fast.unlistedFail > 0) {
      errors.push(
        `${tag}: ${p.fast.failedFiles} failed file(s), ${p.fast.unlistedFail} unlisted fail`,
      )
    }
    if (p.staleQuarantine > 0)
      errors.push(`${tag}: ${p.staleQuarantine} stale quarantine entr(y/ies)`)
    totals.files += p.fast.files
    totals.plannedFiles += want ?? 0
    totals.failedFiles += p.fast.failedFiles
    totals.unlistedFail += p.fast.unlistedFail
    totals.quarantinedFail += p.fast.quarantinedFail
    totals.staleQuarantine += p.staleQuarantine
    return { ...r, parsed: p }
  })
  for (const spec of specs) {
    if (!results.some(r => r.shard === spec)) errors.push(`shard ${spec}: no result`)
  }
  return { ok: errors.length === 0, errors, totals, shards }
}

/**
 * Remote shard command: symlink the remote checkout's build/ only when its stamp commit exists and
 * neither tracked drift nor untracked files since it touch a UI/SSR build input; else worker-gate prebuilds.
 */
export function shardCommand(spec, { remote }) {
  const gate = `bash scripts/worker-gate.sh --shard ${spec}`
  if (!remote) return ['bash', 'scripts/worker-gate.sh', '--shard', spec]
  const reuse = [
    'R="$(cd "$(git rev-parse --git-common-dir)/.." && pwd)"',
    `S="$(head -n1 "$R/${BUILD_SHA_STAMP}" 2>/dev/null | tr -d '[:space:]')"`,
    'if [ ! -e build ] && [ ! -L build ] && [ -f "$R/build/server/server.js" ] && [ -d "$R/build/client" ]' +
      ' && [ -n "$S" ] && git cat-file -e "$S^{commit}" 2>/dev/null' +
      ` && ! { git diff --name-only "$S" --; git ls-files --others --exclude-standard; }` +
      ` | grep -Eq ${shellQuote(UI_BUILD_INPUT_RE_SRC)}; then ln -s "$R/build" build; fi`,
  ]
  return [`${reuse.join('; ')}; ${gate}`]
}

function captureSink() {
  const chunks = []
  return { write: c => (chunks.push(String(c)), true), text: () => chunks.join('') }
}

function spawnLocalCapture(cmd, args, { cwd, env }) {
  return new Promise(done => {
    const sink = captureSink()
    const child = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
    child.stdout.on('data', c => sink.write(c))
    child.stderr.on('data', c => sink.write(c))
    child.on('error', err =>
      done({ code: 127, output: `${sink.text()}\nspawn failed: ${err?.code ?? err}` }),
    )
    child.on('close', code =>
      done({ code: typeof code === 'number' ? code : 1, output: sink.text() }),
    )
  })
}

function gitSha(root, ref, env) {
  const r = spawnSync('git', ['rev-parse', '--verify', `${ref}^{commit}`], {
    cwd: root,
    env,
    encoding: 'utf8',
  })
  const sha = String(r.stdout ?? '').trim()
  return r.status === 0 && SHA_RE.test(sha) ? sha : ''
}

async function runShard({ node, spec, root, env, baseSha, contractSha, deps }) {
  const t0 = Date.now()
  const remote = !node.local
  const extraEnv = { [SHARD_CHILD_ENV]: '1', KOVO_GATE_SHARD_NODES: '0', KOVO_GATE_FULL: '1' }
  if (remote && baseSha) extraEnv.KOVO_GATE_BASE_REF = baseSha
  if (remote && contractSha) extraEnv.KOVO_CONTRACT_BASE = contractSha
  const sink = captureSink()
  const exec = deps.runPoolExec ?? runPoolExec
  const res = await exec(
    {
      job: 'worker-gate',
      repoDir: root,
      node: remote ? node.name : 'local',
      caller: 'remote-sharded-gate',
      waitSec: 0,
      extraEnv,
      env,
      stdout: sink,
      stderr: sink,
      ...(deps.poolExecDeps ? { deps: deps.poolExecDeps } : {}),
    },
    shardCommand(spec, { remote }),
  )
  const unplaced =
    res?.action === 'wait' || (res?.fallbackLocal && res.exitCode === REMOTE_UNREACHABLE_EXIT_CODE)
  if (!unplaced) {
    const wallSec = Number(((Date.now() - t0) / 1000).toFixed(1))
    return {
      shard: spec,
      node: node.name,
      exitCode: res?.exitCode ?? 1,
      output: sink.text(),
      wallSec,
    }
  }
  const why =
    res.action === 'wait'
      ? `lease wait (${res.reason ?? 'saturated'})`
      : (res.reason ?? 'unreachable')
  const local = await (deps.spawnLocal ?? spawnLocalCapture)(
    'bash',
    shardCommand(spec, { remote: false }).slice(1),
    {
      cwd: root,
      env: { ...env, ...extraEnv, KOVO_POOL_NODE: 'local', KOVO_POOL_REMOTE: '0' },
    },
  )
  const output = `[sharded-gate] ${node.name} not placed: ${why}; ran shard ${spec} locally\n${local.output}`
  const wallSec = Number(((Date.now() - t0) / 1000).toFixed(1))
  return { shard: spec, node: 'local', exitCode: local.code, output, wallSec, fallbackLocal: true }
}

async function probeNodes(env) {
  const state = await probePool({ nodes: loadPoolConfig({ env }) })
  return state.nodes.map(n => (n.online ? { ...n, headroom: computeHeadroom(n) } : n))
}

function runLocalGate(args, { root, env }) {
  const childEnv = { ...env, KOVO_GATE_SHARD_NODES: '0', [SHARD_CHILD_ENV]: '1' }
  const r = spawnSync('bash', ['scripts/worker-gate.sh', ...args], {
    cwd: root,
    env: childEnv,
    stdio: 'inherit',
  })
  return typeof r.status === 'number' ? r.status : 1
}

/** Orchestrate one sharded gate run; resolves to the process exit code. */
export async function runShardedGate({
  argv = [],
  root = process.cwd(),
  env = process.env,
  deps = {},
} = {}) {
  const t0 = Date.now()
  const out = deps.stdout ?? process.stdout
  const err = deps.stderr ?? process.stderr
  const passArgs = argv.filter(a => a !== '--sharded-nodes')
  const single = reason => {
    err.write(`[sharded-gate] single-node fallback: ${reason}\n`)
    return (deps.runLocalGate ?? runLocalGate)(passArgs, { root, env })
  }
  if (env.CI === 'true' || env.CI === '1') return single('CI=true')
  const planRun = (deps.exec ?? runCapture)(
    'bash',
    ['scripts/worker-gate.sh', '--print-plan', ...passArgs],
    {
      cwd: root,
      env: { ...env, [SHARD_CHILD_ENV]: '1' },
    },
  )
  let scope = null
  try {
    scope = JSON.parse(planRun.stdout)
  } catch (e) {
    return single(`gate plan unreadable (${e?.message ?? e})`)
  }
  if (scope?.mode !== 'full') return single(`gate scope '${scope?.mode}' is not full`)

  const nodes = await (deps.probeNodes ?? probeNodes)(env)
  const remoteReady =
    deps.remoteReady ??
    (async n =>
      (await probeRemoteNodeModules(n.host ?? n.name, { env }).catch(() => ({ ready: false })))
        .ready)
  const sel = await selectShardNodes(nodes, { want: GATE_SHARD_TOTAL, remoteReady })
  if (!sel.ok) return single(sel.reason)

  const plan = (deps.planShards ?? planGateShards)({ root, total: GATE_SHARD_TOTAL, env })
  if (!plan.ok) return single(plan.reason)
  if (!plan.cover.ok) {
    const c = plan.cover
    err.write(
      `[sharded-gate] FAIL: shard plan is not an exact disjoint cover (missing=${c.missing.length}, ` +
        `duplicated=${c.duplicated.length}, extraneous=${c.extraneous.length})\n`,
    )
    out.write(`\nworker-gate: FAIL (${Math.round((Date.now() - t0) / 1000)}s)\n`)
    return 1
  }
  const specs = sel.nodes.map((_, i) => `${i + 1}/${GATE_SHARD_TOTAL}`)
  const expected = Object.fromEntries(specs.map((s, i) => [s, plan.shards[i].length]))
  const mergeBase = () =>
    spawnSync('git', ['merge-base', 'main', 'HEAD'], { cwd: root, env, encoding: 'utf8' })
  const baseRef = env.KOVO_GATE_BASE_REF || scope.baseRef || String(mergeBase().stdout ?? '').trim()
  const baseSha = baseRef ? gitSha(root, baseRef, env) : ''
  const contractSha = env.KOVO_CONTRACT_BASE ? gitSha(root, env.KOVO_CONTRACT_BASE, env) : ''
  out.write(
    `[sharded-gate] ${plan.all.length} fast-test files -> ` +
      `${sel.nodes.map((n, i) => `${specs[i]}@${n.name}=${plan.shards[i].length}`).join(', ')}\n`,
  )
  const results = await Promise.all(
    sel.nodes.map((node, i) =>
      runShard({ node, spec: specs[i], root, env, baseSha, contractSha, deps }),
    ),
  )
  const agg = aggregateGateShards(results, { expected })
  for (const r of results) {
    const fb = r.fallbackLocal ? ', local fallback' : ''
    out.write(
      `\n==== shard ${r.shard} @ ${r.node} (${r.wallSec}s, exit ${r.exitCode}${fb})\n${r.output}\n`,
    )
  }
  const t = agg.totals
  out.write(
    `\n== sharded gate summary\n  files ${t.files}/${t.plannedFiles} (cover ${plan.all.length}), ` +
      `failed files ${t.failedFiles}, unlisted fail ${t.unlistedFail}, quarantined fail ${t.quarantinedFail}, ` +
      `stale quarantine ${t.staleQuarantine}\n`,
  )
  for (const e of agg.errors) err.write(`  FAIL ${e}\n`)
  const secs = Math.round((Date.now() - t0) / 1000)
  out.write(`\nworker-gate: ${agg.ok ? 'PASS' : 'FAIL'} (${secs}s)\n`)
  return agg.ok ? 0 : 1
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  runShardedGate({ argv: process.argv.slice(2) })
    .then(code => {
      process.exitCode = code
    })
    .catch(e => {
      process.stderr.write(`[sharded-gate] fatal: ${e?.stack ?? e}\n`)
      process.exitCode = 1
    })
}
