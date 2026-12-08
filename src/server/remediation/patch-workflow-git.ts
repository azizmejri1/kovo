/**
 * Patch workflow repo plumbing: symlink-safe repo reads and tree copies, unified-diff construction and
 * workspace snapshot/rollback, plus the content-addressed composite retest proof artifacts (digests,
 * DAG construction, transcript producer analysis).
 *
 * Split from `patch-workflow.ts` (Council 15); public symbols are re-exported unchanged by the facade.
 */
import {
  closeSync,
  constants as fsConstants,
  cpSync,
  existsSync,
  lstatSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
} from 'node:fs'
import { join, relative } from 'node:path'
import type { ScopedRepoPath } from '../../shared/brands.ts'
import type {
  CausalEdgeBinding,
  CompositeProofReceipt,
  HopReceipt,
  HopSurface,
  HostAsyncPollRecord,
  HostBrowserTrace,
  HostOobEvent,
  HostSignableRecord,
  HostTranscriptEntry,
} from '../composite-receipt.ts'
import {
  mintScopedRepoPath,
  mintScopedScratchPath,
  type ScopedRepoReadPolicy,
} from '../core/fs/scoped-path.ts'
import { parseUnifiedDiff } from '../unified-diff.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../verify/inline/exec-verify.ts'
import {
  entryHasToken,
  sha256Hex,
  verifyHostRecordSignature,
  type CompositeHopReplaySummary,
  type CompositePatchRetestProof,
  type HopArt,
  type IndexedEdge,
  type PortableCompositePatchRetestRecord,
} from './patch-workflow-types.ts'

const NO_FOLLOW = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0

/** H-39 secret exclusion applied by the canonical repo jail to every patch-workflow repo read. */
const PATCH_REPO_READ_POLICY: ScopedRepoReadPolicy = { isSecretPath: isSensitiveRepoRelativePath }
/** Mounted repo roots are directories: also refuse a secret-classified DIRECTORY leaf (`.ssh`, `.git`, ...). */
const PATCH_REPO_DIR_POLICY: ScopedRepoReadPolicy = {
  isSecretPath: rel =>
    isSensitiveRepoRelativePath(rel) ||
    isSensitiveRepoEntry(rel, rel.split('/').pop() ?? rel, true),
}

export const SKIP_SCAN_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  'vendor',
])

export function isSymlink(path: string): boolean {
  try {
    return lstatSync(path).isSymbolicLink()
  } catch {
    return false
  }
}

export function readRegularFileNoFollow(path: string): string | null {
  let fd: number | undefined
  try {
    if (!lstatSync(path).isFile()) return null
    fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW)
    return readFileSync(fd, 'utf8')
  } catch {
    return null
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {
        /* ignore */
      }
    }
  }
}

export const normalizeRepoRelPath = (file: string): string =>
  file
    .replace(/^\/+/, '')
    .replace(/\\/g, '/')
    .replace(/^[ab]\//, '')

/**
 * Resolve a mounted repo dir through the canonical jail (`mintScopedRepoPath`): the name must stay inside the
 * real `reposDir`, contain no `..`/NUL, cross no symlink in any segment, avoid H-39 secret paths, and name an
 * existing directory. Any rejection throws (fail closed).
 */
export function validateRepoPath(reposDir: string, repo: string): ScopedRepoPath {
  const cleanRepo = repo.replace(/^\/+|\/+$/g, '')
  const repoRoot = cleanRepo ? mintScopedRepoPath(reposDir, cleanRepo, PATCH_REPO_DIR_POLICY) : null
  if (repoRoot === null || !lstatSync(repoRoot).isDirectory()) {
    throw new Error(
      `Mounted repository not found or not patchable (needs a symlink-free, non-secret directory inside the repos root): "${repo}"`,
    )
  }
  return repoRoot
}

/** Safely read a repo-relative regular file through the canonical jail (traversal, any-segment symlink, H-39 secret paths all refused). */
export function safeReadRepoFile(repoRoot: string, relFile: string): string | null {
  const clean = normalizeRepoRelPath(relFile)
  const file = clean ? mintScopedRepoPath(repoRoot, clean, PATCH_REPO_READ_POLICY) : null
  return file === null ? null : readRegularFileNoFollow(file)
}

/** Copy a repo into an isolated work dir without following links (optionally excluding H-39 sensitive entries). */
export function copyRepoTreeWithoutSymlinks(
  repoRoot: string,
  destRoot: string,
  options: { excludeSensitive?: boolean } = {},
): void {
  const excludeSensitive = options.excludeSensitive === true
  cpSync(repoRoot, destRoot, {
    recursive: true,
    dereference: false,
    verbatimSymlinks: false,
    filter: src => {
      if (isSymlink(src)) return false
      if (!excludeSensitive || src === repoRoot) return true
      const relPosix = relative(repoRoot, src).replace(/\\/g, '/')
      if (!relPosix || relPosix.startsWith('..')) return false
      const name = relPosix.split('/').pop() ?? relPosix
      try {
        return !isSensitiveRepoEntry(relPosix, name, lstatSync(src).isDirectory())
      } catch {
        return false
      }
    },
  })
  const stack: string[] = [destRoot]
  while (stack.length > 0) {
    const dir = stack.pop()!
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (isSymlink(full))
        throw new Error(`Refusing patch work copy containing a symlink: ${entry.name}`)
      if (entry.isDirectory()) stack.push(full)
    }
  }
}

/** Build a hunk-counted unified diff replacing `fixBefore` with `fixAfter` (disambiguating by `hintStartLine` and handling mid-line snippets). */
export function buildUnifiedDiffFromSnippet(
  relFile: string,
  originalContent: string,
  fixBefore: string,
  fixAfter: string,
  hintStartLine?: number,
): { diff: string; startLine: number; endLine: number } {
  const normOrig = originalContent.replace(/\r\n/g, '\n')
  const normBefore = fixBefore.replace(/\r\n/g, '\n')
  const normAfter = fixAfter.replace(/\r\n/g, '\n')
  if (!normBefore) throw new Error(`fixBefore snippet cannot be empty for ${relFile}.`)

  let idx = -1
  if (hintStartLine && hintStartLine > 0) {
    let bestDist = Number.POSITIVE_INFINITY
    for (let pos = 0; pos <= normOrig.length;) {
      const found = normOrig.indexOf(normBefore, pos)
      if (found === -1) break
      const dist = Math.abs(normOrig.slice(0, found).split('\n').length - hintStartLine)
      if (dist < bestDist) {
        bestDist = dist
        idx = found
      }
      pos = found + 1
    }
  } else {
    idx = normOrig.indexOf(normBefore)
  }
  if (idx === -1) throw new Error(`fixBefore snippet not found verbatim in ${relFile}.`)

  const updated = normOrig.slice(0, idx) + normAfter + normOrig.slice(idx + normBefore.length)
  const splitLines = (s: string) =>
    s === '' ? [] : s.endsWith('\n') ? s.slice(0, -1).split('\n') : s.split('\n')
  const origLines = splitLines(normOrig),
    newLines = splitLines(updated)
  const startLine = normOrig.slice(0, idx).split('\n').length
  const matchEnd = idx + normBefore.length
  const endProbe = matchEnd > idx && normBefore.endsWith('\n') ? matchEnd - 1 : matchEnd
  const endLine = Math.min(
    origLines.length,
    Math.max(startLine, normOrig.slice(0, endProbe).split('\n').length),
  )
  const newEndLine = Math.max(startLine - 1, endLine + (newLines.length - origLines.length))

  const ctxStart = Math.max(0, startLine - 3)
  const oldCtxEnd = Math.min(origLines.length, endLine + 2)
  const preCtx = origLines.slice(ctxStart, startLine - 1).map(l => ' ' + l)
  const removed = origLines.slice(startLine - 1, endLine).map(l => '-' + l)
  const added = newLines.slice(startLine - 1, newEndLine).map(l => '+' + l)
  const postCtx = origLines.slice(endLine, oldCtxEnd).map(l => ' ' + l)
  const cleanRel = normalizeRepoRelPath(relFile)
  return {
    diff:
      [
        `--- a/${cleanRel}`,
        `+++ b/${cleanRel}`,
        `@@ -${ctxStart + 1},${preCtx.length + removed.length + postCtx.length} +${ctxStart + 1},${preCtx.length + added.length + postCtx.length} @@`,
        ...preCtx,
        ...removed,
        ...added,
        ...postCtx,
      ].join('\n') + '\n',
    startLine,
    endLine,
  }
}

export function isFixAfterInChangedHunks(
  parsedPatches: ReturnType<typeof parseUnifiedDiff>,
  primaryRelFile: string,
  normPatched: string,
  normFixBefore: string,
  normFixAfter: string,
): boolean {
  const matching = parsedPatches.filter(
    fp => normalizeRepoRelPath(fp.normalizedPath) === primaryRelFile,
  )
  if (!matching.length) return false
  if (normFixAfter.trim() === '') {
    const removed = matching.flatMap(fp =>
      fp.hunks.flatMap(h => h.entries.filter(e => e.kind === 'remove').map(e => e.text)),
    )
    const beforeNonEmpty = normFixBefore
      .replace(/\n$/, '')
      .split('\n')
      .filter(l => l.trim() !== '')
    const ok =
      beforeNonEmpty.length === 0
        ? removed.length > 0
        : beforeNonEmpty.every(line => removed.some(r => r.includes(line) || line.includes(r)))
    return ok && !normPatched.includes(normFixBefore)
  }
  const targetAfter = normFixAfter.replace(/\n$/, '')
  const targetLines = targetAfter.split('\n').filter(l => l.trim() !== '')
  const beforeSet = new Set(normFixBefore.replace(/\n$/, '').split('\n'))
  const changed = targetLines.filter(l => !beforeSet.has(l))
  const required = changed.length > 0 ? changed : targetLines
  for (const fp of matching) {
    for (const h of fp.hunks) {
      const added = h.entries.filter(e => e.kind === 'add').map(e => e.text)
      if (added.join('\n').includes(targetAfter)) return true
      const newBlock = h.entries
        .filter(e => e.kind === 'add' || e.kind === 'context')
        .map(e => e.text)
        .join('\n')
      if (
        newBlock.includes(targetAfter) &&
        required.length > 0 &&
        required.every(line => added.some(a => a === line || a.includes(line)))
      )
        return true
    }
  }
  return false
}

export function restoreWorkspaceSnapshot(targetDir: string, backupDir: string): void {
  if (!existsSync(targetDir) || !existsSync(backupDir)) return
  for (const entry of readdirSync(targetDir))
    rmSync(join(targetDir, entry), { recursive: true, force: true })
  copyRepoTreeWithoutSymlinks(backupDir, targetDir)
}

export function workspaceMatchesBackupForPaths(
  targetDir: string,
  backupDir: string,
  touchedPaths: readonly string[],
): boolean {
  for (const rel of touchedPaths) {
    const clean = normalizeRepoRelPath(rel)
    if (!clean) continue
    // Scratch jail: an escaping, traversing, or symlinked touched path can never prove a clean workspace.
    const tPath = mintScopedScratchPath(targetDir, clean),
      bPath = mintScopedScratchPath(backupDir, clean)
    if (tPath === null || bPath === null) return false
    const tExists = existsSync(tPath),
      bExists = existsSync(bPath)
    if (tExists !== bExists) return false
    if (tExists && bExists && readRegularFileNoFollow(tPath) !== readRegularFileNoFollow(bPath))
      return false
  }
  return true
}

export function buildIdentityDiffForDir(
  rootDir: string,
  preferredRelFiles: readonly string[],
): string | null {
  const tryFile = (rel: string): string | null => {
    const clean = normalizeRepoRelPath(rel)
    const file = clean ? mintScopedRepoPath(rootDir, clean, PATCH_REPO_READ_POLICY) : null
    const content = file === null ? null : readRegularFileNoFollow(file)
    if (!content) return null
    const firstLine = content.replace(/\r\n/g, '\n').split('\n')[0] ?? ''
    return [
      `--- a/${clean}`,
      `+++ b/${clean}`,
      '@@ -1,1 +1,1 @@',
      `-${firstLine}`,
      `+${firstLine}`,
      '',
    ].join('\n')
  }
  for (const rel of preferredRelFiles) {
    const d = tryFile(rel)
    if (d) return d
  }
  const stack: string[] = ['']
  while (stack.length > 0) {
    const relDir = stack.pop()!,
      absDir = relDir ? join(rootDir, relDir) : rootDir
    let entries
    try {
      entries = readdirSync(absDir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      const relPosix = relDir ? `${relDir}/${entry.name}` : entry.name
      if (isSymlink(join(absDir, entry.name))) continue
      if (entry.isDirectory()) {
        if (!SKIP_SCAN_DIRS.has(entry.name)) stack.push(relPosix)
      } else if (entry.isFile()) {
        const d = tryFile(relPosix)
        if (d) return d
      }
    }
  }
  return null
}

export const TRANSPORT_ERR_RE =
  /^(?:ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|EPIPE|EHOSTUNREACH|ENETUNREACH|UND_ERR_[A-Z_]+|TIMEOUT|ABORTED|ABORT_ERR|TLS_ERROR|AUTH_SETUP_FAILED)$/i
export const is2xx = (st: number | null | undefined) =>
  typeof st === 'number' && st >= 200 && st < 300
const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
export const isTransportOr5xx = (st: number | null | undefined) =>
  st == null || !Number.isFinite(st) || st === 0 || st === 408 || st === 429 || st >= 500
export const isSecurity4xx = (st: number | null | undefined) =>
  typeof st === 'number' && st >= 400 && st < 500 && st !== 408 && st !== 429

function canonicalProofJson(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v)
  if (Array.isArray(v)) return `[${v.map(canonicalProofJson).join(',')}]`
  return `{${Object.entries(v as Record<string, unknown>)
    .filter(([k, val]) => k !== 'proofSha256' && val !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, val]) => `${JSON.stringify(k)}:${canonicalProofJson(val)}`)
    .join(',')}}`
}

export const computeCompositeRetestProofDigest = (
  proof: Omit<CompositePatchRetestProof, 'proofSha256'> & { proofSha256?: string },
): string => sha256Hex(canonicalProofJson(proof))

export const hasValidCompositeProofDigest = (proof: CompositePatchRetestProof): boolean =>
  Boolean(
    proof &&
    typeof proof.proofSha256 === 'string' &&
    /^[0-9a-f]{64}$/i.test(proof.proofSha256) &&
    proof.proofSha256.toLowerCase() === computeCompositeRetestProofDigest(proof),
  )

export const toPortablePatchRetestProof = (
  p: CompositePatchRetestProof,
): PortableCompositePatchRetestRecord => ({
  retestId: p.retestId,
  verdict:
    p.verdict === 'fixed'
      ? 'fixed'
      : p.verdict === 'still_vulnerable'
        ? 'reproduced'
        : 'inconclusive',
  compositeVerdict: p.verdict,
  chainId: p.chainId,
  terminalVulnClass: p.terminalVulnClass,
  patchClosed: p.patchClosed,
  patchBrokeHopId: p.patchBrokeHopId,
  brokeCausalEdge: p.brokeCausalEdge,
  brokeReason: p.brokeReason,
  benignPrefixHops: [...p.benignPrefixHops],
  summary: p.summary,
  exchangeIds: [...p.exchangeIds],
  testedAt: p.testedAt,
  proofSha256: p.proofSha256,
})

export function buildCompositeDag(receipt: CompositeProofReceipt) {
  const hopsById = new Map<string, HopReceipt>()
  for (const h of receipt.hops) {
    if (hopsById.has(h.hopId))
      return { ok: false as const, reason: `Duplicate hopId "${h.hopId}".` }
    hopsById.set(h.hopId, h)
  }
  if (!hopsById.has(receipt.terminalImpact.terminalHopId))
    return {
      ok: false as const,
      reason: `terminalHopId "${receipt.terminalImpact.terminalHopId}" not in hops.`,
    }
  if (receipt.hops.length === 1 && receipt.causalEdges.length > 0)
    return { ok: false as const, reason: 'A 1-hop receipt cannot declare causalEdges.' }
  const inDeg = new Map(receipt.hops.map(h => [h.hopId, 0])),
    outAdj = new Map(receipt.hops.map(h => [h.hopId, [] as string[]])),
    revAdj = new Map(receipt.hops.map(h => [h.hopId, [] as string[]]))
  const incomingByHop = new Map(receipt.hops.map(h => [h.hopId, [] as IndexedEdge[]])),
    outgoingByHop = new Map(receipt.hops.map(h => [h.hopId, [] as IndexedEdge[]]))
  const seen = new Set<string>()
  for (let i = 0; i < receipt.causalEdges.length; i += 1) {
    const e = receipt.causalEdges[i]!,
      key = `${e.fromHopId}->${e.toHopId}:${e.kind}`
    if (!hopsById.has(e.fromHopId) || !hopsById.has(e.toHopId))
      return { ok: false as const, reason: `Edge #${i} references unknown hop.` }
    if (e.fromHopId === e.toHopId)
      return { ok: false as const, reason: `Edge #${i} forms a self-loop on "${e.fromHopId}".` }
    if (seen.has(key)) return { ok: false as const, reason: `Duplicate causal edge "${key}".` }
    seen.add(key)
    outAdj.get(e.fromHopId)!.push(e.toHopId)
    revAdj.get(e.toHopId)!.push(e.fromHopId)
    inDeg.set(e.toHopId, (inDeg.get(e.toHopId) ?? 0) + 1)
    incomingByHop.get(e.toHopId)!.push({ edgeIndex: i, edge: e })
    outgoingByHop.get(e.fromHopId)!.push({ edgeIndex: i, edge: e })
  }
  const q = receipt.hops.filter(h => inDeg.get(h.hopId) === 0).map(h => h.hopId),
    rem = new Map(inDeg),
    topoOrder: string[] = []
  while (q.length) {
    const id = q.shift()!
    topoOrder.push(id)
    for (const next of outAdj.get(id) ?? []) {
      const d = (rem.get(next) ?? 0) - 1
      rem.set(next, d)
      if (d === 0) q.push(next)
    }
  }
  if (topoOrder.length !== receipt.hops.length)
    return { ok: false as const, reason: 'Causal DAG contains a cycle.' }
  const reaches = new Set([receipt.terminalImpact.terminalHopId]),
    rq = [receipt.terminalImpact.terminalHopId]
  while (rq.length)
    for (const prev of revAdj.get(rq.shift()!) ?? [])
      if (!reaches.has(prev)) {
        reaches.add(prev)
        rq.push(prev)
      }
  const orphan = receipt.hops.find(h => !reaches.has(h.hopId))
  return orphan
    ? { ok: false as const, reason: `Hop "${orphan.hopId}" does not reach terminalHopId.` }
    : { ok: true as const, dag: { hopsById, topoOrder, incomingByHop, outgoingByHop } }
}

export function collectLeafTokens(v: unknown, out: Set<string>, d = 0): void {
  if (d > 5 || out.size > 256 || v == null) return
  if (typeof v === 'string') {
    const t = v.trim()
    if (t.length > 0 && t.length <= 2048) out.add(t)
  } else if (typeof v === 'number' || typeof v === 'boolean') out.add(String(v))
  else if (Array.isArray(v)) for (const x of v) collectLeafTokens(x, out, d + 1)
  else if (typeof v === 'object')
    for (const x of Object.values(v as Record<string, unknown>)) collectLeafTokens(x, out, d + 1)
}
export function collectHdrTokens(
  headers: Record<string, string> | null | undefined,
  out: Set<string>,
): void {
  if (!headers) return
  for (const raw of Object.values(headers)) {
    const t = raw.trim()
    if (!t) continue
    out.add(t)
    const m = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(t)
    if (m?.[1]) out.add(m[1].trim())
    if (t.includes('='))
      for (const p of t.split(';')) {
        const eq = p.indexOf('=')
        if (eq > 0 && p.slice(eq + 1).trim()) out.add(p.slice(eq + 1).trim())
      }
  }
}

export function inspectRecordsForError(
  rec: {
    entries?: readonly HostTranscriptEntry[]
    oobEvents?: readonly HostOobEvent[]
    browserTraces?: readonly HostBrowserTrace[]
    asyncPollRecords?: readonly HostAsyncPollRecord[]
  },
  signingKey?: string,
): { failed: false } | { failed: true; reason: string; errorCode: string } {
  for (const e of rec.entries ?? []) {
    if (isTransportOr5xx(e.step.status)) {
      const st = e.step.status
      return {
        failed: true,
        reason: `Exchange "${e.exchangeId}" returned ${st == null ? 'no HTTP status' : `HTTP ${st}`} (transport/server failure; failing closed).`,
        errorCode: typeof st === 'number' && st > 0 ? `HTTP_${st}` : 'TRANSPORT_NO_STATUS',
      }
    }
  }
  if (signingKey) {
    const checks: Array<
      [readonly HostSignableRecord[] | undefined, string, (r: HostSignableRecord) => string]
    > = [
      [rec.entries, 'exchange', r => (r as HostTranscriptEntry).exchangeId],
      [rec.oobEvents, 'OOB event', r => (r as HostOobEvent).id],
      [rec.browserTraces, 'browser trace', r => (r as HostBrowserTrace).id],
      [rec.asyncPollRecords, 'async poll record', r => (r as HostAsyncPollRecord).id],
    ]
    for (const [list, label, idOf] of checks) {
      for (const item of list ?? [])
        if (!verifyHostRecordSignature(item, signingKey))
          return {
            failed: true,
            reason: `Host transcript signature verification failed on ${label} "${idOf(item)}" (failing closed).`,
            errorCode: 'HOST_SIGNATURE_INVALID',
          }
    }
  }
  return { failed: false }
}

export function collectEmitted(
  entries: readonly HostTranscriptEntry[],
  oob: readonly HostOobEvent[],
  traces: readonly HostBrowserTrace[],
  polls: readonly HostAsyncPollRecord[],
  requireTs = false,
) {
  const caps = new Set<string>(),
    digests = new Set<string>()
  let hasTs = false
  for (const e of entries) {
    if (requireTs && !isFiniteTs(e.timestampMs)) continue
    hasTs = true
    for (const c of e.emittedCapabilities ?? []) caps.add(c)
    for (const a of e.cryptoAttestations ?? [])
      if (a.derivedCapabilityId) caps.add(a.derivedCapabilityId)
    for (const d of [...(e.observedResponseDigests ?? []), ...(e.step.secretMatches ?? [])])
      digests.add(d.toLowerCase())
    const l = new Set<string>()
    collectLeafTokens(e.step.json, l)
    collectHdrTokens(e.step.responseHeaders, l)
    for (const v of l) digests.add(sha256Hex(v))
  }
  for (const o of oob) {
    if (requireTs && (!o.delivered || !isFiniteTs(o.receivedAtMs))) continue
    hasTs = true
    for (const c of o.emittedCapabilities ?? []) caps.add(c)
    for (const d of o.observedValueDigests ?? []) digests.add(d.toLowerCase())
    if (o.token) digests.add(sha256Hex(o.token))
  }
  for (const t of traces) {
    if (requireTs && !isFiniteTs(t.timestampMs)) continue
    hasTs = true
    for (const c of t.emittedCapabilities ?? []) caps.add(c)
    for (const d of t.observedValueDigests ?? []) digests.add(d.toLowerCase())
  }
  for (const p of polls) for (const c of p.emittedCapabilities ?? []) caps.add(c)
  return { caps, digests, hasTs }
}

export function checkProducerEdge(
  edge: CausalEdgeBinding,
  fromHop: HopReceipt,
  art: HopArt,
  reboundValueDigests?: ReadonlyMap<string, string>,
): { ok: true } | { ok: false; reason: string } {
  const he = art.entries.filter(e => art.exchangeIds.includes(e.exchangeId)),
    ho = art.oobEvents.filter(o => art.oobEventIds.includes(o.id)),
    ht = art.browserTraces.filter(t => art.browserTraceIds.includes(t.id))
  const { caps, digests, hasTs } = collectEmitted(he, ho, ht, [], true)
  if (edge.kind === 'value_binding') {
    if (!hasTs)
      return {
        ok: false,
        reason: `Hop "${fromHop.hopId}" produced no host-timestamped output for value_binding to "${edge.toHopId}".`,
      }
    if (edge.capabilityHandle && !caps.has(edge.capabilityHandle))
      return {
        ok: false,
        reason: `Hop "${fromHop.hopId}" no longer emits required capability "${edge.capabilityHandle}" for "${edge.toHopId}".`,
      }
    const edgeKey = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
    const expectedDigest = reboundValueDigests?.get(edgeKey) ?? edge.valueDigest?.toLowerCase()
    if (expectedDigest && !digests.has(expectedDigest))
      return {
        ok: false,
        reason: `Hop "${fromHop.hopId}" no longer emits required value digest for "${edge.toHopId}".`,
      }
    return { ok: true }
  }
  if (edge.kind === 'derived_crypto_binding')
    return caps.has(edge.sourceCapabilityId)
      ? { ok: true }
      : {
          ok: false,
          reason: `Hop "${fromHop.hopId}" no longer emits signing material "${edge.sourceCapabilityId}" for derived_crypto_binding to "${edge.toHopId}".`,
        }
  if (edge.kind === 'state_transition_binding')
    return he.some(
      e =>
        is2xx(e.step.status) && isFiniteTs(e.timestampMs) && entryHasToken(e, edge.entityId, false),
    )
      ? { ok: true }
      : {
          ok: false,
          reason: `Hop "${fromHop.hopId}" no longer succeeds on shared entity "${edge.entityId}" for state_transition_binding to "${edge.toHopId}".`,
        }
  return he.some(
    e =>
      is2xx(e.step.status) &&
      isFiniteTs(e.timestampMs) &&
      entryHasToken(e, edge.correlationId, true),
  ) ||
    ht.some(
      t => isFiniteTs(t.timestampMs) && (t.correlationIds?.includes(edge.correlationId) ?? false),
    )
    ? { ok: true }
    : {
        ok: false,
        reason: `Hop "${fromHop.hopId}" no longer produces async trigger "${edge.correlationId}" for "${edge.toHopId}".`,
      }
}

export const errCodeOf = (err: unknown): string | undefined => {
  if (!err || typeof err !== 'object') return undefined
  const r = err as { code?: unknown; name?: unknown; cause?: { code?: unknown } }
  return typeof r.code === 'string' && r.code.trim()
    ? r.code.trim()
    : typeof r.cause?.code === 'string' && r.cause.code.trim()
      ? r.cause.code.trim()
      : typeof r.name === 'string' && r.name.trim() && r.name !== 'Error'
        ? r.name.trim()
        : undefined
}
export const emptyHopSummary = (
  hopId: string,
  surface: HopSurface,
  outcome: CompositeHopReplaySummary['outcome'],
  reason?: string,
  errorCode?: string,
): CompositeHopReplaySummary => ({
  hopId,
  surface,
  outcome,
  httpStatuses: [],
  exchangeIds: [],
  oobEventIds: [],
  browserTraceIds: [],
  emittedCapabilities: [],
  consumedCapabilities: [],
  ...(reason ? { reason } : {}),
  ...(errorCode ? { errorCode } : {}),
})
