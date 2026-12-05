/**
 * Patch workflow repo plumbing: symlink-safe repo reads and tree copies, unified-diff construction and
 * workspace snapshot/rollback, plus the content-addressed composite retest proof artifacts (digests,
 * transcript producer analysis, health, persistence).
 *
 * Split from `patch-workflow.ts` (Council 15); public symbols are re-exported unchanged by the facade.
 */
import {
  closeSync, constants as fsConstants, cpSync, existsSync, lstatSync, openSync, readFileSync, readdirSync, realpathSync, rmSync,
  statSync,
} from 'node:fs'
import { join, relative, resolve } from 'node:path'
import type { Finding } from '../../domain.ts'
import type {
  CausalEdgeBinding, CompositeProofReceipt, HopReceipt, HopSurface, HostAsyncPollRecord, HostBrowserTrace, HostOobEvent,
  HostSignableRecord, HostTranscriptEntry,
} from '../composite-receipt.ts'
import type { NamedSecret } from '../redact.ts'
import type { RetestArmObservation } from '../retest-health.ts'
import { parseUnifiedDiff } from '../unified-diff.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../verify/inline/exec-verify.ts'
import {
  compositeProofReceiptSchema, entryHasToken, patchWorkflowHost, sha256Hex, verifyHostRecordSignature,
  type BrokerCompositeReplayContext, type CompositeHopReplaySummary, type CompositePatchClosureSummary,
  type CompositePatchRetestProof, type DynamicRetestVerdict, type HopArt, type IndexedEdge, type PatchLabRetestContext,
  type PatchStatus, type PortableCompositePatchRetestRecord,
} from './patch-workflow-types.ts'

const NO_FOLLOW = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0

export const SKIP_SCAN_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.venv', 'venv', '__pycache__', 'target', 'vendor'])

export function isSymlink(path: string): boolean {
  try { return lstatSync(path).isSymbolicLink() } catch { return false }
}

export function readRegularFileNoFollow(path: string): string | null {
  let fd: number | undefined
  try {
    if (!lstatSync(path).isFile()) return null
    fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW)
    return readFileSync(fd, 'utf8')
  } catch { return null } finally {
    if (fd !== undefined) { try { closeSync(fd) } catch { /* ignore */ } }
  }
}

export const normalizeRepoRelPath = (file: string): string => file.replace(/^\/+/, '').replace(/\\/g, '/').replace(/^[ab]\//, '')

export function validateRepoPath(reposDir: string, repo: string): string {
  const cleanRepo = repo.replace(/^\/+|\/+$/g, '')
  if (!cleanRepo || cleanRepo.includes('\0') || cleanRepo.split('/').some(seg => seg === '..' || seg === '.')) {
    throw new Error(`Invalid repository name for patch workflow: "${repo}"`)
  }
  const baseReal = realpathSync(reposDir)
  const target = resolve(baseReal, cleanRepo)
  if (relative(baseReal, target).startsWith('..') || !existsSync(target) || !statSync(target).isDirectory()) {
    throw new Error(`Mounted repository not found: ${cleanRepo}`)
  }
  if (isSymlink(target)) throw new Error(`Mounted repository is a symlink and cannot be patched: ${cleanRepo}`)
  return realpathSync(target)
}

/** Safely read a repo-relative regular file; refuses traversal, symlinks in any segment, and H-39 sensitive paths. */
export function safeReadRepoFile(repoRoot: string, relFile: string): string | null {
  const clean = normalizeRepoRelPath(relFile)
  if (!clean || clean.includes('\0') || clean.split('/').some(seg => !seg || seg === '.' || seg === '..')) return null
  if (isSensitiveRepoRelativePath(clean)) return null
  const full = resolve(repoRoot, clean)
  if (relative(repoRoot, full).startsWith('..') || !existsSync(full)) return null
  let cur = repoRoot
  for (const seg of clean.split('/')) {
    cur = join(cur, seg)
    if (isSymlink(cur)) return null
  }
  return readRegularFileNoFollow(full)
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
      try { return !isSensitiveRepoEntry(relPosix, name, lstatSync(src).isDirectory()) } catch { return false }
    },
  })
  const stack: string[] = [destRoot]
  while (stack.length > 0) {
    const dir = stack.pop()!
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (isSymlink(full)) throw new Error(`Refusing patch work copy containing a symlink: ${entry.name}`)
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
      if (dist < bestDist) { bestDist = dist; idx = found }
      pos = found + 1
    }
  } else {
    idx = normOrig.indexOf(normBefore)
  }
  if (idx === -1) throw new Error(`fixBefore snippet not found verbatim in ${relFile}.`)

  const updated = normOrig.slice(0, idx) + normAfter + normOrig.slice(idx + normBefore.length)
  const splitLines = (s: string) => s === '' ? [] : (s.endsWith('\n') ? s.slice(0, -1).split('\n') : s.split('\n'))
  const origLines = splitLines(normOrig), newLines = splitLines(updated)
  const startLine = normOrig.slice(0, idx).split('\n').length
  const matchEnd = idx + normBefore.length
  const endProbe = matchEnd > idx && normBefore.endsWith('\n') ? matchEnd - 1 : matchEnd
  const endLine = Math.min(origLines.length, Math.max(startLine, normOrig.slice(0, endProbe).split('\n').length))
  const newEndLine = Math.max(startLine - 1, endLine + (newLines.length - origLines.length))

  const ctxStart = Math.max(0, startLine - 3)
  const oldCtxEnd = Math.min(origLines.length, endLine + 2)
  const preCtx = origLines.slice(ctxStart, startLine - 1).map(l => ' ' + l)
  const removed = origLines.slice(startLine - 1, endLine).map(l => '-' + l)
  const added = newLines.slice(startLine - 1, newEndLine).map(l => '+' + l)
  const postCtx = origLines.slice(endLine, oldCtxEnd).map(l => ' ' + l)
  const cleanRel = normalizeRepoRelPath(relFile)
  return {
    diff: [
      `--- a/${cleanRel}`, `+++ b/${cleanRel}`,
      `@@ -${ctxStart + 1},${preCtx.length + removed.length + postCtx.length} +${ctxStart + 1},${preCtx.length + added.length + postCtx.length} @@`,
      ...preCtx, ...removed, ...added, ...postCtx,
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
  const matching = parsedPatches.filter(fp => normalizeRepoRelPath(fp.normalizedPath) === primaryRelFile)
  if (!matching.length) return false
  if (normFixAfter.trim() === '') {
    const removed = matching.flatMap(fp => fp.hunks.flatMap(h => h.entries.filter(e => e.kind === 'remove').map(e => e.text)))
    const beforeNonEmpty = normFixBefore.replace(/\n$/, '').split('\n').filter(l => l.trim() !== '')
    const ok = beforeNonEmpty.length === 0 ? removed.length > 0 : beforeNonEmpty.every(line => removed.some(r => r.includes(line) || line.includes(r)))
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
      const newBlock = h.entries.filter(e => e.kind === 'add' || e.kind === 'context').map(e => e.text).join('\n')
      if (newBlock.includes(targetAfter) && required.length > 0 && required.every(line => added.some(a => a === line || a.includes(line)))) return true
    }
  }
  return false
}

export function restoreWorkspaceSnapshot(targetDir: string, backupDir: string): void {
  if (!existsSync(targetDir) || !existsSync(backupDir)) return
  for (const entry of readdirSync(targetDir)) rmSync(join(targetDir, entry), { recursive: true, force: true })
  copyRepoTreeWithoutSymlinks(backupDir, targetDir)
}

export function workspaceMatchesBackupForPaths(targetDir: string, backupDir: string, touchedPaths: readonly string[]): boolean {
  for (const rel of touchedPaths) {
    const clean = normalizeRepoRelPath(rel)
    if (!clean) continue
    const tPath = join(targetDir, clean), bPath = join(backupDir, clean)
    const tExists = existsSync(tPath), bExists = existsSync(bPath)
    if (tExists !== bExists) return false
    if (tExists && bExists && readRegularFileNoFollow(tPath) !== readRegularFileNoFollow(bPath)) return false
  }
  return true
}

export function buildIdentityDiffForDir(rootDir: string, preferredRelFiles: readonly string[]): string | null {
  const tryFile = (rel: string): string | null => {
    const clean = normalizeRepoRelPath(rel)
    if (!clean || isSensitiveRepoRelativePath(clean)) return null
    const content = readRegularFileNoFollow(join(rootDir, clean))
    if (!content) return null
    const firstLine = content.replace(/\r\n/g, '\n').split('\n')[0] ?? ''
    return [`--- a/${clean}`, `+++ b/${clean}`, '@@ -1,1 +1,1 @@', `-${firstLine}`, `+${firstLine}`, ''].join('\n')
  }
  for (const rel of preferredRelFiles) { const d = tryFile(rel); if (d) return d }
  const stack: string[] = ['']
  while (stack.length > 0) {
    const relDir = stack.pop()!, absDir = relDir ? join(rootDir, relDir) : rootDir
    let entries
    try { entries = readdirSync(absDir, { withFileTypes: true }) } catch { continue }
    for (const entry of entries) {
      const relPosix = relDir ? `${relDir}/${entry.name}` : entry.name
      if (isSymlink(join(absDir, entry.name))) continue
      if (entry.isDirectory()) { if (!SKIP_SCAN_DIRS.has(entry.name)) stack.push(relPosix) }
      else if (entry.isFile()) { const d = tryFile(relPosix); if (d) return d }
    }
  }
  return null
}

export const TRANSPORT_ERR_RE = /^(?:ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|EPIPE|EHOSTUNREACH|ENETUNREACH|UND_ERR_[A-Z_]+|TIMEOUT|ABORTED|ABORT_ERR|TLS_ERROR|AUTH_SETUP_FAILED)$/i
export const is2xx = (st: number | null | undefined) => typeof st === 'number' && st >= 200 && st < 300
const isFiniteTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
export const isTransportOr5xx = (st: number | null | undefined) => st == null || !Number.isFinite(st) || st === 0 || st === 408 || st === 429 || st >= 500
export const isSecurity4xx = (st: number | null | undefined) => typeof st === 'number' && st >= 400 && st < 500 && st !== 408 && st !== 429

function canonicalProofJson(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v)
  if (Array.isArray(v)) return `[${v.map(canonicalProofJson).join(',')}]`
  return `{${Object.entries(v as Record<string, unknown>).filter(([k, val]) => k !== 'proofSha256' && val !== undefined).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, val]) => `${JSON.stringify(k)}:${canonicalProofJson(val)}`).join(',')}}`
}

export const computeCompositeRetestProofDigest = (proof: Omit<CompositePatchRetestProof, 'proofSha256'> & { proofSha256?: string }): string =>
  sha256Hex(canonicalProofJson(proof))

export const hasValidCompositeProofDigest = (proof: CompositePatchRetestProof): boolean =>
  Boolean(proof && typeof proof.proofSha256 === 'string' && /^[0-9a-f]{64}$/i.test(proof.proofSha256) && proof.proofSha256.toLowerCase() === computeCompositeRetestProofDigest(proof))

export const toPortablePatchRetestProof = (p: CompositePatchRetestProof): PortableCompositePatchRetestRecord => ({
  retestId: p.retestId, verdict: p.verdict === 'fixed' ? 'fixed' : p.verdict === 'still_vulnerable' ? 'reproduced' : 'inconclusive',
  compositeVerdict: p.verdict, chainId: p.chainId, terminalVulnClass: p.terminalVulnClass, patchClosed: p.patchClosed,
  patchBrokeHopId: p.patchBrokeHopId, brokeCausalEdge: p.brokeCausalEdge, brokeReason: p.brokeReason,
  benignPrefixHops: [...p.benignPrefixHops], summary: p.summary, exchangeIds: [...p.exchangeIds], testedAt: p.testedAt, proofSha256: p.proofSha256,
})

export function buildCompositeDag(receipt: CompositeProofReceipt) {
  const hopsById = new Map<string, HopReceipt>()
  for (const h of receipt.hops) { if (hopsById.has(h.hopId)) return { ok: false as const, reason: `Duplicate hopId "${h.hopId}".` }; hopsById.set(h.hopId, h) }
  if (!hopsById.has(receipt.terminalImpact.terminalHopId)) return { ok: false as const, reason: `terminalHopId "${receipt.terminalImpact.terminalHopId}" not in hops.` }
  if (receipt.hops.length === 1 && receipt.causalEdges.length > 0) return { ok: false as const, reason: 'A 1-hop receipt cannot declare causalEdges.' }
  const inDeg = new Map(receipt.hops.map(h => [h.hopId, 0])), outAdj = new Map(receipt.hops.map(h => [h.hopId, [] as string[]])), revAdj = new Map(receipt.hops.map(h => [h.hopId, [] as string[]]))
  const incomingByHop = new Map(receipt.hops.map(h => [h.hopId, [] as IndexedEdge[]])), outgoingByHop = new Map(receipt.hops.map(h => [h.hopId, [] as IndexedEdge[]]))
  const seen = new Set<string>()
  for (let i = 0; i < receipt.causalEdges.length; i += 1) {
    const e = receipt.causalEdges[i]!, key = `${e.fromHopId}->${e.toHopId}:${e.kind}`
    if (!hopsById.has(e.fromHopId) || !hopsById.has(e.toHopId)) return { ok: false as const, reason: `Edge #${i} references unknown hop.` }
    if (e.fromHopId === e.toHopId) return { ok: false as const, reason: `Edge #${i} forms a self-loop on "${e.fromHopId}".` }
    if (seen.has(key)) return { ok: false as const, reason: `Duplicate causal edge "${key}".` }
    seen.add(key); outAdj.get(e.fromHopId)!.push(e.toHopId); revAdj.get(e.toHopId)!.push(e.fromHopId)
    inDeg.set(e.toHopId, (inDeg.get(e.toHopId) ?? 0) + 1); incomingByHop.get(e.toHopId)!.push({ edgeIndex: i, edge: e }); outgoingByHop.get(e.fromHopId)!.push({ edgeIndex: i, edge: e })
  }
  const q = receipt.hops.filter(h => inDeg.get(h.hopId) === 0).map(h => h.hopId), rem = new Map(inDeg), topoOrder: string[] = []
  while (q.length) {
    const id = q.shift()!; topoOrder.push(id)
    for (const next of outAdj.get(id) ?? []) { const d = (rem.get(next) ?? 0) - 1; rem.set(next, d); if (d === 0) q.push(next) }
  }
  if (topoOrder.length !== receipt.hops.length) return { ok: false as const, reason: 'Causal DAG contains a cycle.' }
  const reaches = new Set([receipt.terminalImpact.terminalHopId]), rq = [receipt.terminalImpact.terminalHopId]
  while (rq.length) for (const prev of revAdj.get(rq.shift()!) ?? []) if (!reaches.has(prev)) { reaches.add(prev); rq.push(prev) }
  const orphan = receipt.hops.find(h => !reaches.has(h.hopId))
  return orphan ? { ok: false as const, reason: `Hop "${orphan.hopId}" does not reach terminalHopId.` } : { ok: true as const, dag: { hopsById, topoOrder, incomingByHop, outgoingByHop } }
}

export function collectLeafTokens(v: unknown, out: Set<string>, d = 0): void {
  if (d > 5 || out.size > 256 || v == null) return
  if (typeof v === 'string') { const t = v.trim(); if (t.length > 0 && t.length <= 2048) out.add(t) }
  else if (typeof v === 'number' || typeof v === 'boolean') out.add(String(v))
  else if (Array.isArray(v)) for (const x of v) collectLeafTokens(x, out, d + 1)
  else if (typeof v === 'object') for (const x of Object.values(v as Record<string, unknown>)) collectLeafTokens(x, out, d + 1)
}
export function collectHdrTokens(headers: Record<string, string> | null | undefined, out: Set<string>): void {
  if (!headers) return
  for (const raw of Object.values(headers)) {
    const t = raw.trim(); if (!t) continue; out.add(t)
    const m = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(t); if (m?.[1]) out.add(m[1].trim())
    if (t.includes('=')) for (const p of t.split(';')) { const eq = p.indexOf('='); if (eq > 0 && p.slice(eq + 1).trim()) out.add(p.slice(eq + 1).trim()) }
  }
}

export function inspectRecordsForError(
  rec: { entries?: readonly HostTranscriptEntry[]; oobEvents?: readonly HostOobEvent[]; browserTraces?: readonly HostBrowserTrace[]; asyncPollRecords?: readonly HostAsyncPollRecord[] },
  signingKey?: string,
): { failed: false } | { failed: true; reason: string; errorCode: string } {
  for (const e of rec.entries ?? []) {
    if (isTransportOr5xx(e.step.status)) {
      const st = e.step.status
      return { failed: true, reason: `Exchange "${e.exchangeId}" returned ${st == null ? 'no HTTP status' : `HTTP ${st}`} (transport/server failure; failing closed).`, errorCode: typeof st === 'number' && st > 0 ? `HTTP_${st}` : 'TRANSPORT_NO_STATUS' }
    }
  }
  if (signingKey) {
    const checks: Array<[readonly HostSignableRecord[] | undefined, string, (r: HostSignableRecord) => string]> = [
      [rec.entries, 'exchange', r => (r as HostTranscriptEntry).exchangeId], [rec.oobEvents, 'OOB event', r => (r as HostOobEvent).id],
      [rec.browserTraces, 'browser trace', r => (r as HostBrowserTrace).id], [rec.asyncPollRecords, 'async poll record', r => (r as HostAsyncPollRecord).id],
    ]
    for (const [list, label, idOf] of checks) {
      for (const item of list ?? []) if (!verifyHostRecordSignature(item, signingKey)) return { failed: true, reason: `Host transcript signature verification failed on ${label} "${idOf(item)}" (failing closed).`, errorCode: 'HOST_SIGNATURE_INVALID' }
    }
  }
  return { failed: false }
}

export function collectEmitted(entries: readonly HostTranscriptEntry[], oob: readonly HostOobEvent[], traces: readonly HostBrowserTrace[], polls: readonly HostAsyncPollRecord[], requireTs = false) {
  const caps = new Set<string>(), digests = new Set<string>()
  let hasTs = false
  for (const e of entries) {
    if (requireTs && !isFiniteTs(e.timestampMs)) continue
    hasTs = true
    for (const c of e.emittedCapabilities ?? []) caps.add(c)
    for (const a of e.cryptoAttestations ?? []) if (a.derivedCapabilityId) caps.add(a.derivedCapabilityId)
    for (const d of [...(e.observedResponseDigests ?? []), ...(e.step.secretMatches ?? [])]) digests.add(d.toLowerCase())
    const l = new Set<string>(); collectLeafTokens(e.step.json, l); collectHdrTokens(e.step.responseHeaders, l); for (const v of l) digests.add(sha256Hex(v))
  }
  for (const o of oob) {
    if (requireTs && (!o.delivered || !isFiniteTs(o.receivedAtMs))) continue
    hasTs = true; for (const c of o.emittedCapabilities ?? []) caps.add(c); for (const d of o.observedValueDigests ?? []) digests.add(d.toLowerCase()); if (o.token) digests.add(sha256Hex(o.token))
  }
  for (const t of traces) {
    if (requireTs && !isFiniteTs(t.timestampMs)) continue
    hasTs = true; for (const c of t.emittedCapabilities ?? []) caps.add(c); for (const d of t.observedValueDigests ?? []) digests.add(d.toLowerCase())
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
  const he = art.entries.filter(e => art.exchangeIds.includes(e.exchangeId)), ho = art.oobEvents.filter(o => art.oobEventIds.includes(o.id)), ht = art.browserTraces.filter(t => art.browserTraceIds.includes(t.id))
  const { caps, digests, hasTs } = collectEmitted(he, ho, ht, [], true)
  if (edge.kind === 'value_binding') {
    if (!hasTs) return { ok: false, reason: `Hop "${fromHop.hopId}" produced no host-timestamped output for value_binding to "${edge.toHopId}".` }
    if (edge.capabilityHandle && !caps.has(edge.capabilityHandle)) return { ok: false, reason: `Hop "${fromHop.hopId}" no longer emits required capability "${edge.capabilityHandle}" for "${edge.toHopId}".` }
    const edgeKey = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
    const expectedDigest = reboundValueDigests?.get(edgeKey) ?? edge.valueDigest?.toLowerCase()
    if (expectedDigest && !digests.has(expectedDigest)) return { ok: false, reason: `Hop "${fromHop.hopId}" no longer emits required value digest for "${edge.toHopId}".` }
    return { ok: true }
  }
  if (edge.kind === 'derived_crypto_binding') return caps.has(edge.sourceCapabilityId) ? { ok: true } : { ok: false, reason: `Hop "${fromHop.hopId}" no longer emits signing material "${edge.sourceCapabilityId}" for derived_crypto_binding to "${edge.toHopId}".` }
  if (edge.kind === 'state_transition_binding') return he.some(e => is2xx(e.step.status) && isFiniteTs(e.timestampMs) && entryHasToken(e, edge.entityId, false))
    ? { ok: true }
    : { ok: false, reason: `Hop "${fromHop.hopId}" no longer succeeds on shared entity "${edge.entityId}" for state_transition_binding to "${edge.toHopId}".` }
  return (he.some(e => is2xx(e.step.status) && isFiniteTs(e.timestampMs) && entryHasToken(e, edge.correlationId, true)) || ht.some(t => isFiniteTs(t.timestampMs) && (t.correlationIds?.includes(edge.correlationId) ?? false)))
    ? { ok: true } : { ok: false, reason: `Hop "${fromHop.hopId}" no longer produces async trigger "${edge.correlationId}" for "${edge.toHopId}".` }
}

export const errCodeOf = (err: unknown): string | undefined => {
  if (!err || typeof err !== 'object') return undefined
  const r = err as { code?: unknown; name?: unknown; cause?: { code?: unknown } }
  return typeof r.code === 'string' && r.code.trim() ? r.code.trim() : typeof r.cause?.code === 'string' && r.cause.code.trim() ? r.cause.code.trim() : typeof r.name === 'string' && r.name.trim() && r.name !== 'Error' ? r.name.trim() : undefined
}
export const emptyHopSummary = (hopId: string, surface: HopSurface, outcome: CompositeHopReplaySummary['outcome'], reason?: string, errorCode?: string): CompositeHopReplaySummary =>
  ({ hopId, surface, outcome, httpStatuses: [], exchangeIds: [], oobEventIds: [], browserTraceIds: [], emittedCapabilities: [], consumedCapabilities: [], ...(reason ? { reason } : {}), ...(errorCode ? { errorCode } : {}) })

export function resolvePersistedCompositeProofForGate6(
  lr: PatchLabRetestContext,
  finding: Pick<Finding, 'id' | 'replaySpecId'>,
): { receipt: CompositeProofReceipt; replaySpecId?: string; hopActors?: Record<string, string | null> } | null {
  if (lr.compositeReceipt) {
    const parsed = compositeProofReceiptSchema.safeParse(lr.compositeReceipt)
    if (parsed.success) {
      return {
        receipt: parsed.data,
        replaySpecId: lr.replaySpecId ?? finding.replaySpecId ?? undefined,
        ...(lr.hopActors ? { hopActors: { ...lr.hopActors } } : {}),
      }
    }
  }
  if (!lr.storage) return null
  const tryRow = (specRow: { id: string; proofReceipt: unknown } | null | undefined) => {
    const rawProof = specRow?.proofReceipt
    if (!rawProof || typeof rawProof !== 'object') return null
    const obj = rawProof as Record<string, unknown>
    const candidate = obj.compositeReceipt ?? (Array.isArray(obj.hops) && typeof obj.chainId === 'string' ? obj : undefined)
    if (!candidate) return null
    const parsed = compositeProofReceiptSchema.safeParse(candidate)
    if (!parsed.success) return null
    const storedHopActors = obj.hopActors && typeof obj.hopActors === 'object'
      ? obj.hopActors as Record<string, string | null>
      : undefined
    return {
      receipt: parsed.data,
      replaySpecId: specRow.id,
      ...(lr.hopActors ? { hopActors: { ...lr.hopActors } } : storedHopActors ? { hopActors: storedHopActors } : {}),
    }
  }
  const claimedSpecId = lr.replaySpecId ?? finding.replaySpecId ?? undefined
  if (claimedSpecId) {
    try {
      const hit = tryRow(lr.storage.getReplaySpec(lr.runId, claimedSpecId))
      if (hit) return hit
    } catch { /* fall through to finding lookup */ }
  }
  try {
    for (const row of lr.storage.listReplaySpecsForFinding(lr.runId, finding.id)) {
      const hit = tryRow(row)
      if (hit) return hit
    }
  } catch { /* no persisted composite proof */ }
  return null
}

export function remapOracleInputIds(value: unknown, remapEx: (id: string) => string, depth = 0): unknown {
  if (depth > 6 || value == null) return value
  if (typeof value === 'string') return remapEx(value)
  if (Array.isArray(value)) return value.map(item => remapOracleInputIds(item, remapEx, depth + 1))
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = remapOracleInputIds(v, remapEx, depth + 1)
    }
    return out
  }
  return value
}

export function persistProposalGate6CompositeArtifact(
  lr: PatchLabRetestContext,
  input: {
    patchId: string
    findingId: string
    replaySpecId?: string
    labRevision: string
    status: PatchStatus
    dynamicRetestVerdict: DynamicRetestVerdict
    proof: CompositePatchRetestProof
    secrets?: readonly NamedSecret[]
  },
): void {
  // R4-H-10: Persist Gate-6 candidate-patch composite metadata ONLY as a proposal-scoped
  // `patch` artifact tagged with `patchId` and `labRevision` — NEVER into finding-level
  // `retest_runs` or `replay_specs.proof_receipt`.
  if (!lr.storage) return
  try {
    const run = lr.storage.run(lr.runId)
    const assignment = (lr.assignmentId
      ? lr.storage.workerList(run.id).find(w => w.id === lr.assignmentId)
      : undefined) ?? lr.storage.workerList(run.id).at(-1)
    if (!assignment) return
    const portable = toPortablePatchRetestProof(input.proof)
    lr.storage.addArtifact(
      run,
      assignment,
      'patch',
      `Patch proposal Gate-6 composite retest · ${input.patchId.slice(0, 8)} (${input.proof.verdict})`,
      JSON.stringify({
        kind: 'patch_proposal_gate6_retest',
        patchId: input.patchId,
        labRevision: input.labRevision,
        findingId: input.findingId,
        ...(input.replaySpecId ? { replaySpecId: input.replaySpecId } : {}),
        proposalStatus: input.status,
        dynamicRetestVerdict: input.dynamicRetestVerdict,
        ...portable,
      }, null, 2),
      `patch-gate6-composite:${input.patchId}`,
      input.secrets,
    )
  } catch {
    // Non-fatal if caller supplied a partial/ephemeral mock store.
  }
}

export function persistCompositeRetestMetadata(
  ctx: BrokerCompositeReplayContext | undefined,
  proof: CompositePatchRetestProof,
  secrets?: readonly NamedSecret[],
): void {
  // R4-H-10: Candidate-patch trials (carrying `patchId`) and default broker calls MUST NEVER
  // write finding-level `retest_runs` or overwrite `replay_specs.proof_receipt`.
  // Only an explicit authoritative finding-level Verify Fix call (`persistRetest === true` with NO `patchId`)
  // records a finding-level `retest_runs` row + its linked structured artifact.
  if (!ctx || ctx.persistRetest !== true || proof.patchId || !ctx.storage || !ctx.runId || !ctx.findingId || !ctx.replaySpecId) return
  try {
    const storage = ctx.storage
    const run = storage.run(ctx.runId)
    const portable = toPortablePatchRetestProof(proof)
    const evidenceIds: string[] = []

    const assignment = (ctx.assignmentId
      ? storage.workerList(run.id).find(w => w.id === ctx.assignmentId)
      : undefined) ?? storage.workerList(run.id).at(-1)
    if (assignment) {
      const artifact = storage.addArtifact(
        run,
        assignment,
        'replay',
        `Composite Verify Fix retest · ${proof.chainId} (${proof.verdict})`,
        JSON.stringify({
          kind: 'composite_patch_retest',
          findingId: ctx.findingId,
          replaySpecId: ctx.replaySpecId,
          ...portable,
        }, null, 2),
        `composite-retest:${proof.retestId}`,
        secrets,
      )
      evidenceIds.push(artifact.id)
    }

    storage.recordRetestRun(
      run,
      ctx.findingId,
      ctx.replaySpecId,
      portable.verdict,
      proof.summary,
      evidenceIds,
      proof.exchangeIds,
    )
  } catch {
    // Non-fatal if caller supplied a partial/ephemeral mock store without a persisted run/spec row.
  }
}

export const UNBUILDABLE_TERMINAL_REASON_RE = /\b(?:absent from host transcript|missing|missing_denied_control\w*|missing_pivot_control\w*|missing_v8_oracle_input|clean_denied_control\w*|no terminal exchange|browser trace|oob event|unbuildable|cannot be rebuilt|requires .* evidence)\b/i

export function checkCompositeRetestHealth(
  entries: readonly HostTranscriptEntry[],
): { healthy: boolean; reason: string | null } {
  const controlArms: RetestArmObservation[] = []
  const probeArms: RetestArmObservation[] = []
  for (const e of entries) {
    const authenticated = Boolean(e.actorPersona && e.actorPersona.trim())
    const arm: RetestArmObservation = {
      role: e.step.evidenceRole ?? e.step.arm,
      status: typeof e.step.status === 'number' ? e.step.status : null,
      authenticated,
      allowDenied: e.step.arm === 'control' || e.replayAttempt === 'ablation_control',
      method: e.step.method,
    }
    if (e.step.arm === 'control' || e.replayAttempt === 'ablation_control') controlArms.push(arm)
    else if (e.step.arm === 'probe') probeArms.push(arm)
  }
  const health = patchWorkflowHost().assessRetestHealth(
    { controlArms, requireControlArm: false },
    { arms: probeArms, requireProbeArm: false, allowRedirect: true, requireDefinitiveDenial: false },
    { confirmed: false, failureReason: 'claim_not_reproduced' },
  )
  return { healthy: health.healthy, reason: health.reason }
}
