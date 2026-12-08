/**
 * Greening fan-out for `kovo-dispatch --dag` (C29-LATENCY S5) + the lease-glob algebra behind the DAG lease
 * guard (kovo-dispatch-dag.mjs): `*` / `?` match inside one path segment, a whole `**` segment matches zero
 * or more segments, `{a,b}` alternates, a trailing `/` means `/**`. `parseGateFailures` (worker-gate
 * `FAILED_PHASES=` + `-- FAIL <label>` tails) and `parseOpusP0` feed `buildGreeningDag`: directories one
 * failing line / finding names are union-found into disjoint clusters -> one `<dir>/*`-leased micro-repair
 * job each (oversized clusters chain as serialized slices), a lease-less triage job after them, a pre-round
 * `main-sync` cmd first, and a final serialized `ratchet` cmd (baseline / oxfmt / kernel-manifest refresh).
 */

import { normalizeOpusFinding, p0Findings } from './kovo-dispatch-velocity.mjs'

// --- 1. lease glob algebra -------------------------------------------------------------------------

export const MAX_LEASE_GLOBS = 64

function expandBraces(glob, out = []) {
  const open = glob.indexOf('{')
  const close = glob.indexOf('}', open)
  if (open < 0 && glob.includes('}')) throw new Error(`unbalanced '}' in lease glob ${glob}`)
  if (open < 0) out.push(glob)
  else if (close < 0 || glob.slice(open + 1, close).includes('{'))
    throw new Error(`unsupported brace nesting in lease glob ${glob}`)
  else
    for (const alt of glob.slice(open + 1, close).split(','))
      expandBraces(glob.slice(0, open) + alt + glob.slice(close + 1), out)
  if (out.length > MAX_LEASE_GLOBS) throw new Error(`lease expands to > ${MAX_LEASE_GLOBS} globs`)
  return out
}

/** Path -> segments: `'**'` for a globstar, else `{ star } | { any } | { ch }` tokens (`literal`: all ch). */
function compileSegments(glob, literal) {
  const path = glob.replace(/^\.\//, '').replace(/\/+$/, literal ? '' : '/**')
  const token = c =>
    literal || (c !== '*' && c !== '?') ? { ch: c } : c === '*' ? { star: true } : { any: true }
  const segs = path.split('/').filter(Boolean)
  return segs.map(seg => (!literal && seg === '**' ? '**' : [...seg].map(token)))
}

const compileGlob = glob => expandBraces(String(glob).trim()).map(g => compileSegments(g, false))

/** Can some sequence match both `a` and `b`? `isStar(x)` = x matches zero or more units of the other side. */
function sequencesIntersect(a, b, isStar, unitsMeet) {
  const memo = new Map()
  const f = (i, j) => {
    const key = i * (b.length + 1) + j
    if (memo.has(key)) return memo.get(key)
    let r
    if (i === a.length && j === b.length) r = true
    else if (i < a.length && isStar(a[i])) r = f(i + 1, j) || (j < b.length && f(i, j + 1))
    else if (j < b.length && isStar(b[j])) r = f(i, j + 1) || (i < a.length && f(i + 1, j))
    else if (i === a.length || j === b.length) r = false
    else r = unitsMeet(a[i], b[j]) && f(i + 1, j + 1)
    memo.set(key, r)
    return r
  }
  return f(0, 0)
}

const charsMeet = (x, y) => Boolean(x.any || y.any || x.ch === y.ch)
const segmentsMeet = (x, y) => sequencesIntersect(x, y, t => Boolean(t.star), charsMeet)
const pathsMeet = (x, y) => sequencesIntersect(x, y, s => s === '**', segmentsMeet)

/** True iff some repo path can match both lease globs (`{a,b}`, `*`, `?`, `**` aware). */
export function leaseGlobsOverlap(a, b) {
  const left = compileGlob(a)
  return compileGlob(b).some(y => left.some(x => pathsMeet(x, y)))
}

/** True iff the concrete repo-relative `file` matches at least one glob of `lease`. */
export function fileInLease(file, lease) {
  const path = compileSegments(String(file), true)
  return lease.some(g => compileGlob(g).some(x => pathsMeet(x, path)))
}

// --- 2. failure parsing ----------------------------------------------------------------------------

const FAILED_PHASES_RE = /^worker-gate: FAILED_PHASES=(.*)$/gm
const TAIL_HEAD_RE = /^-- (?:FAIL|ABORTED|KILLED) (.+) \(last \d+ log lines\)\s*$/
const TAIL_LINE_RE = /^ {3}\| ?(.*)$/
const PATH_RE =
  /(?<![\w./-])(?:src|scripts|tests|worker|packages|foundry|\.agents)\/[\w./-]*\w\.\w+/g
const pathsIn = line => [...new Set(String(line).match(PATH_RE) ?? [])]

/**
 * Serialized refreshes the final `ratchet` node owns: `[name, pure, re, cmd, matchTail]` (`re` tests the
 * phase label, or its tail when `matchTail`). `pure` phases (formatting, manifest regen) get no micro-repair
 * job; the others also fan out their file evidence. oxfmt (`cmd` null) always runs last in the ratchet node.
 */
export const RATCHET_RULES = Object.freeze([
  [
    'kernel-manifest',
    true,
    /kernel-manifest\.json is stale/,
    'gen-kernel-manifest.ts --write',
    true,
  ],
  ['unwired-baseline', false, /unwired-export ratchet/i, 'check-unwired.ts --write-baseline'],
  ['size-baseline', false, /file size baseline/i, 'check-function-growth.ts --write-baseline'],
  ['oxfmt', true, /\boxfmt\b/i, null],
])

/** worker-gate output -> `[{ label, tail, ratchet: name|null, pure }]` (the last FAILED_PHASES line wins). */
export function parseGateFailures(text) {
  const last = [...String(text ?? '').matchAll(FAILED_PHASES_RE)].at(-1)
  if (!last) return []
  const tails = new Map()
  let current = null
  for (const line of String(text).split('\n')) {
    const head = TAIL_HEAD_RE.exec(line)
    const body = TAIL_LINE_RE.exec(line)
    if (head) current = head[1].trim()
    else if (current && body) tails.set(current, [...(tails.get(current) ?? []), body[1]])
    else current = null
  }
  const labels = new Set(last[1].split(';').map(l => l.trim()))
  labels.delete('')
  return [...labels].map(label => {
    const tail = tails.get(label) ?? []
    const rule = RATCHET_RULES.find(r => r[2].test(r[4] ? tail.join('\n') : label))
    return { label, tail, ratchet: rule?.[0] ?? null, pure: Boolean(rule?.[1]) }
  })
}

/** Opus JSON (findings array, `{ findings }`, or merge-batch `{ opusFindings: [{ findings }] }`) -> P0s. */
export function parseOpusP0(json) {
  const sets = Array.isArray(json?.opusFindings)
    ? json.opusFindings.map(s => s?.findings)
    : [json?.findings ?? json]
  return p0Findings(sets.filter(Array.isArray).flat().map(normalizeOpusFinding).filter(Boolean))
}

// --- 3. clustering + DAG ---------------------------------------------------------------------------

/** Files per micro-repair slice: a bigger cluster becomes a serialized chain (each slice stays <= ~10 min). */
export const GREENING_FILES_PER_SLICE = 6
export const MAX_GREENING_JOBS = 32
const REF_RE = /^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/
const PREFIX_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/
const dirOf = f => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '.')
const pushTo = (map, key, v) => map.set(key, [...(map.get(key) ?? []), v])

/**
 * Repair items (`{ files, label, line }` per failing tail line, `{ files, finding }` per P0) -> disjoint
 * clusters `[{ dirs, files, items }]` (dirs one item names are merged) + the file-less `triage` remainder.
 */
export function clusterGreeningItems(failures, findings) {
  const items = []
  const triage = { phases: new Map(), findings: [] }
  for (const f of failures.filter(x => !x.pure)) {
    const withFiles = f.tail.filter(l => pathsIn(l).length)
    if (!withFiles.length) triage.phases.set(f.label, f.tail)
    for (const line of withFiles) items.push({ files: pathsIn(line), label: f.label, line })
  }
  for (const p of findings) {
    if (pathsIn(p.file).length) items.push({ files: pathsIn(p.file), finding: p })
    else triage.findings.push(p)
  }
  const parent = new Map()
  const find = d => (parent.get(d) === d ? d : find(parent.get(d)))
  for (const { files } of items) {
    for (const d of files.map(dirOf)) if (!parent.has(d)) parent.set(d, d)
    for (const f of files.slice(1)) parent.set(find(dirOf(f)), find(dirOf(files[0])))
  }
  const clusters = new Map()
  for (const it of items) {
    const root = find(dirOf(it.files[0]))
    const c = clusters.get(root) ?? { dirs: new Set(), files: new Set(), items: [] }
    clusters.set(root, c)
    it.files.forEach(f => c.files.add(f) && c.dirs.add(dirOf(f)))
    c.items.push(it)
  }
  const first = c => [...c.files].sort()[0]
  return {
    clusters: [...clusters.values()].sort((a, b) => first(a).localeCompare(first(b))),
    triage,
  }
}

/** <= GREENING_FILES_PER_SLICE-file slices of a cluster; an item goes to the slice of its first file. */
function sliceCluster(c) {
  const files = [...c.files].sort()
  const n = Math.ceil(files.length / GREENING_FILES_PER_SLICE)
  const slices = Array.from({ length: n }, () => ({ phases: new Map(), findings: [] }))
  for (const it of c.items) {
    const idx = Math.min(...it.files.map(f => files.indexOf(f)))
    const slice = slices[Math.floor(idx / GREENING_FILES_PER_SLICE)]
    if (it.finding) slice.findings.push(it.finding)
    else pushTo(slice.phases, it.label, it.line)
  }
  return slices
}

/** `<dir>/*` per directory (exact files at the repo root): single-level, so disjoint dirs never overlap. */
export const clusterLease = c =>
  [...c.dirs]
    .sort()
    .flatMap(d => (d === '.' ? [...c.files].filter(f => !f.includes('/')).sort() : [`${d}/*`]))

const LEASE_NOTE = `Edit ONLY files matching these globs. If the fix needs a file outside the lease, stop and
report it: the DAG post-run lease audit fails any out-of-lease commit (DAG_LEASE_VIOLATION).`
const DONE_NOTE = `## Done when (zero-bounce, never loop the full worker-gate.sh)
- targeted \`node --test <affected tests>\`, \`npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo\`
  and \`bash scripts/sim-gate.sh\` pass;
- leave baseline / oxfmt / kernel-manifest refreshes alone: the serialized \`ratchet\` node runs them last.`

function renderPrompt({ stream, title, lease, phases, findings, baseRef }) {
  const out = [`# Greening micro-repair: ${title} (stream ${stream}, <= 10 min)`, '']
  out.push(`Base: \`${baseRef}\`. Commit on \`agents/${stream}\`; do not push or merge.`, '')
  if (lease)
    out.push('## File lease (hard boundary)', ...lease.map(g => `- \`${g}\``), '', LEASE_NOTE, '')
  for (const [label, lines] of phases)
    out.push(`## Failing gate phase: ${label}`, '```', ...lines, '```', '')
  if (findings.length) out.push('## Opus P0 findings')
  for (const f of findings) {
    const edge = f.edge ? ` (edge: ${f.edge.slice(0, 160)})` : ''
    out.push(
      `- [${f.ruleId}] ${f.file}${f.line ? `:${f.line}` : ''} — ${f.proof.slice(0, 300)}${edge}`,
    )
  }
  return `${[...out, '', DONE_NOTE].join('\n')}\n`
}

const q = s => `'${String(s).replace(/'/g, `'\\''`)}'`
const fail = msg => `{ echo ${q(`greening: ${msg}`)} >&2; exit 1; }`

/** Pre-round sync: the dispatching checkout contains `baseRef` (and `baseRef` is still `baseSha`, if given). */
export function mainSyncCmd(baseRef, baseSha) {
  const ref = q(`${baseRef}^{commit}`)
  const behind = `git merge-base --is-ancestor ${ref} HEAD || ${fail(`HEAD is behind ${baseRef}`)}`
  const moved = `test "$(git rev-parse --verify -q ${ref})" = ${q(baseSha)} || ${fail(`${baseRef} moved`)}`
  return baseSha ? `${behind}\n${moved}` : behind
}

/** Final ratchet: refresh on a fresh `agents/<stream>` worktree from `baseRef`, commit if changed, land. */
export function ratchetCmd({ stream, baseRef, ratchets }) {
  const branch = `agents/${stream}`
  const rules = RATCHET_RULES.filter(([name, , , cmd]) => cmd && ratchets.includes(name))
  const ff = `git push -q . ${q(`${branch}:refs/heads/${baseRef}`)}`
  return [
    'set -euo pipefail',
    'root="$PWD"',
    'wt="$(mktemp -d "${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}/kovo-greening-ratchet-XXXXXX")"',
    `trap 'git -C "$root" worktree remove --force "$wt" >/dev/null 2>&1 || true' EXIT`,
    `bash scripts/wt-new.sh --no-tsc-seed ${q(branch)} "$wt" ${q(baseRef)}`,
    'cd "$wt"',
    ...rules.map(r => `node scripts/${r[3]}`),
    `node scripts/check-oxfmt-changed.mjs --write --base ${q(baseRef)}`,
    'git add -A',
    'if git diff --cached --quiet; then echo "greening: ratchet no-op"; exit 0; fi',
    'git commit -q -m "chore(ratchet): greening ratchet refresh"',
    'cd "$root"',
    baseRef === 'main' ? `bash scripts/merge-stream.sh ${q(branch)}` : ff,
  ].join('\n')
}

/**
 * -> `{ dag, prompts: [{ name, text }], summary }`: a `kovo-dispatch --dag` manifest whose jobs reference
 * `./<name>` prompts (write them beside the DAG JSON). Throws on nothing to repair or > MAX_GREENING_JOBS.
 */
export function buildGreeningDag(opts) {
  const { failures, findings = [], prefix, baseRef = 'main', baseSha = null, model = 'opus' } = opts
  if (!REF_RE.test(baseRef)) throw new Error(`invalid base ref ${JSON.stringify(baseRef)}`)
  if (baseSha !== null && !/^[0-9a-f]{7,64}$/.test(baseSha)) throw new Error('invalid --base-sha')
  if (!PREFIX_RE.test(prefix ?? '')) throw new Error(`invalid prefix ${JSON.stringify(prefix)}`)
  if (!failures.length && !findings.length) throw new Error('nothing to green (no failures / P0s)')
  const { clusters, triage } = clusterGreeningItems(failures, findings)
  const dag = [{ id: 'main-sync', cmd: mainSyncCmd(baseRef, baseSha) }]
  const prompts = []
  const ids = []
  const addJob = (title, lease, { phases, findings: fs }, dependsOn) => {
    const stream = `${prefix}-${ids.length + 1}-${title.replace(/[^\w.-]+/g, '-')}`.slice(0, 64)
    const text = renderPrompt({ stream, title, lease, phases, findings: fs, baseRef })
    prompts.push({ name: `${stream}.md`, text })
    const job = { id: stream, stream, promptFile: `./${stream}.md`, model, mode: 'implement' }
    dag.push({ ...job, ...(lease && { lease }), dependsOn })
    ids.push(stream)
    return stream
  }
  for (const c of clusters) {
    const slices = sliceCluster(c)
    const dir = [...c.dirs].sort()[0]
    let prev = 'main-sync'
    slices.forEach((sl, k) => {
      const title = slices.length > 1 ? `${dir} slice ${k + 1}/${slices.length}` : dir
      prev = addJob(title, clusterLease(c), sl, [prev])
    })
  }
  if (triage.phases.size || triage.findings.length)
    addJob('triage', null, triage, ids.length ? [...ids] : ['main-sync'])
  if (ids.length > MAX_GREENING_JOBS)
    throw new Error(`fan-out ${ids.length} > ${MAX_GREENING_JOBS} jobs`)
  const ratchets = [...new Set(failures.map(f => f.ratchet).filter(Boolean))]
  const cmd = ratchetCmd({ stream: `${prefix}-ratchet`, baseRef, ratchets })
  dag.push({ id: 'ratchet', cmd, dependsOn: ids.length ? ids : ['main-sync'] })
  return { dag, prompts, summary: { clusters: clusters.length, jobs: ids.length, ratchets } }
}
