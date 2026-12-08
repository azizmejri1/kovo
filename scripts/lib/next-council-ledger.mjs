/**
 * Next-council ledger + `priorities.md` council-state primitives (`scripts/next-council-gate.mjs`). The
 * ledger is an atomic JSON file; councils split into *coding* (own file leases: unfinished `## Plan C<N>`
 * sections + `launched` ledger entries) and *deliberating* (read-only councils, no leases).
 */
import { existsSync, readFileSync } from 'node:fs'
import { atomicWriteFile, fail, isObj } from './fingerprint-ledger.mjs'
import { baseApp } from './warm-farm-topology.mjs'

export const LEDGER_SCHEMA = 'kovo.next-council-ledger/v1'
export const PROPOSAL_STATUSES = Object.freeze([
  ...['proposed', 'deliberating', 'launched'],
  ...['snoozed', 'completed'],
])
/** A `deliberating` ledger entry untouched for this long no longer occupies a deliberation slot. */
export const DELIBERATION_WINDOW_HOURS = 48
const MAX_PROPOSALS = 200
const MAX_SNOOZES = 200
export const TOPIC_RE = /^[A-Za-z0-9_.:/-]{1,120}$/
export const HOUR_MS = 3_600_000

export const finiteOrNull = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)
export const round1 = x => Math.round(x * 10) / 10
export const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0)
export const isoMs = v =>
  typeof v === 'string' && Number.isFinite(Date.parse(v)) ? Date.parse(v) : null

// ---------------------------------------------------------------------------------------------
// Ledger
// ---------------------------------------------------------------------------------------------

export function emptyLedger() {
  return {
    schema: LEDGER_SCHEMA,
    proposals: [],
    snoozedTopics: {},
    lastSweepAt: null,
    lastSweepSha: null,
    appsCovered: [],
    recallPct: null,
    cleanTwinFp: null,
    camCompletionPct: null,
    confirmationConversionPct: null,
    confirmedByVulnClass: null,
  }
}

/** Missing ledger -> empty; unparseable / non-object ledger fails closed (exit 2, never overwritten). */
export function loadLedger(path) {
  if (!existsSync(path)) return emptyLedger()
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`corrupt ledger ${path}: ${err.message} (fix or delete it)`, 2)
  }
  if (!isObj(raw)) throw fail(`corrupt ledger ${path}: top level must be an object`, 2)
  const base = emptyLedger()
  return {
    ...base,
    ...raw,
    schema: LEDGER_SCHEMA,
    proposals: Array.isArray(raw.proposals) ? raw.proposals.filter(isObj) : [],
    snoozedTopics: isObj(raw.snoozedTopics) ? raw.snoozedTopics : {},
    appsCovered: Array.isArray(raw.appsCovered)
      ? raw.appsCovered.filter(a => typeof a === 'string')
      : [],
  }
}

const saveLedger = (path, ledger) => atomicWriteFile(path, `${JSON.stringify(ledger, null, 2)}\n`)

export function nowIso(now) {
  const ms = isoMs(now)
  if (now !== undefined && ms === null) throw fail(`--now: invalid ISO timestamp`)
  return new Date(ms ?? Date.now()).toISOString()
}

/** Keep only unexpired snoozes (bounded), so the ledger never grows without limit. */
export function pruneSnoozes(snoozed, nowMs) {
  const live = Object.entries(snoozed).filter(([, until]) => (isoMs(until) ?? 0) > nowMs)
  return Object.fromEntries(live.sort((a, b) => cmpStr(b[1], a[1])).slice(0, MAX_SNOOZES))
}

export function recordProposal({ ledgerPath, proposal, now }) {
  const at = nowIso(now)
  const id =
    typeof proposal.id === 'string' && proposal.id.trim() ? proposal.id.trim() : proposal.slug
  if (typeof id !== 'string' || !id.trim())
    throw fail('--record-proposal: needs a non-empty `id` or `slug`')
  if (typeof proposal.topic !== 'string' || !TOPIC_RE.test(proposal.topic))
    throw fail('--record-proposal: `topic` must match [A-Za-z0-9_.:/-]{1,120}')
  const status = proposal.status ?? 'proposed'
  if (!PROPOSAL_STATUSES.includes(status))
    throw fail(`--record-proposal: status must be ${PROPOSAL_STATUSES.join('|')}`)
  const snoozeUntilIso = proposal.snoozeUntilIso ?? null
  if (snoozeUntilIso !== null && isoMs(snoozeUntilIso) === null)
    throw fail('--record-proposal: `snoozeUntilIso` must be an ISO timestamp')
  const ledger = loadLedger(ledgerPath)
  const prev = ledger.proposals.find(p => p.id === id) ?? {}
  const entry = {
    ...prev,
    ...proposal,
    id,
    status,
    triggerReasons: Array.isArray(proposal.triggerReasons)
      ? proposal.triggerReasons
      : (prev.triggerReasons ?? []),
    createdAt: proposal.createdAt ?? prev.createdAt ?? at,
    updatedAt: at,
    snoozeUntilIso,
  }
  ledger.proposals = [...ledger.proposals.filter(p => p.id !== id), entry].slice(-MAX_PROPOSALS)
  if (status === 'snoozed' && snoozeUntilIso) ledger.snoozedTopics[entry.topic] = snoozeUntilIso
  ledger.snoozedTopics = pruneSnoozes(ledger.snoozedTopics, Date.parse(at))
  saveLedger(ledgerPath, ledger)
  return { action: 'RECORDED_PROPOSAL', proposal: entry, ledger: ledgerPath }
}

export function snoozeTopic({ ledgerPath, topic, hours = 24, now }) {
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic))
    throw fail('--snooze: topic must match [A-Za-z0-9_.:/-]{1,120}')
  if (!Number.isFinite(hours) || hours <= 0) throw fail('--hours must be a positive number')
  const at = Date.parse(nowIso(now))
  const until = new Date(at + hours * HOUR_MS).toISOString()
  const ledger = loadLedger(ledgerPath)
  ledger.snoozedTopics = pruneSnoozes({ ...ledger.snoozedTopics, [topic]: until }, at)
  saveLedger(ledgerPath, ledger)
  return { action: 'SNOOZED', topic, snoozeUntilIso: until, ledger: ledgerPath }
}

export function markSweep({ ledgerPath, sweep, now }) {
  const at = sweep.lastSweepAt ?? nowIso(now)
  if (isoMs(at) === null) throw fail('--mark-sweep: `lastSweepAt` must be an ISO timestamp')
  const apps = sweep.appsCovered
  if (!Array.isArray(apps) || !apps.every(a => typeof a === 'string'))
    throw fail('--mark-sweep: `appsCovered` must be an array of app names')
  for (const k of ['recallPct', 'cleanTwinFp', 'camCompletionPct', 'confirmationConversionPct']) {
    if (sweep[k] !== undefined && sweep[k] !== null && finiteOrNull(sweep[k]) === null)
      throw fail(`--mark-sweep: \`${k}\` must be a number`)
  }
  if (sweep.confirmedByVulnClass !== undefined && !isObj(sweep.confirmedByVulnClass))
    throw fail('--mark-sweep: `confirmedByVulnClass` must be an object')
  const ledger = loadLedger(ledgerPath)
  const pick = k => (sweep[k] === undefined ? null : sweep[k])
  Object.assign(ledger, {
    lastSweepAt: new Date(isoMs(at)).toISOString(),
    lastSweepSha: typeof sweep.lastSweepSha === 'string' ? sweep.lastSweepSha : null,
    appsCovered: [...new Set(apps.map(a => baseApp(a.toLowerCase())))].sort(),
    recallPct: pick('recallPct'),
    cleanTwinFp: pick('cleanTwinFp'),
    camCompletionPct: pick('camCompletionPct'),
    confirmationConversionPct: pick('confirmationConversionPct'),
    confirmedByVulnClass: pick('confirmedByVulnClass'),
  })
  saveLedger(ledgerPath, ledger)
  return {
    action: 'MARKED_SWEEP',
    lastSweepAt: ledger.lastSweepAt,
    appsCovered: ledger.appsCovered,
    ledger: ledgerPath,
  }
}

// ---------------------------------------------------------------------------------------------
// priorities.md council state
// ---------------------------------------------------------------------------------------------

const CLOSED_RE =
  /^\s*status\s*:\s*\**\s*(done|closed|complete|completed|superseded|abandoned|cancell?ed)\b/i

/**
 * Parse `## Plan C<N>: <Title>` council sections (room-manager Proactive Reflex #7 format): top-level
 * `- [ ]` items are waves, nested items their streams, `Exit Gate` closes the plan.
 */
export function parsePrioritiesCouncilState(text) {
  const plans = []
  let cur = null
  let fence = false
  for (const line of String(text ?? '').split(/\r?\n/)) {
    if (/^\s*(```|~~~)/.test(line)) {
      fence = !fence
      continue
    }
    if (fence) continue
    const h = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line)
    if (h && h[1].length <= 2) {
      const m = /^plan\s+(c\d+)\b[\s:—–-]*(.*)$/i.exec(h[2])
      cur = m
        ? { id: m[1].toUpperCase(), title: m[2].trim().slice(0, 160), closed: false, items: [] }
        : null
      if (cur) plans.push(cur)
      continue
    }
    if (!cur) continue
    if (CLOSED_RE.test(line)) cur.closed = true
    const it = /^(\s*)[-*+]\s+\[([ xX])\]\s+(.*)$/.exec(line)
    if (it)
      cur.items.push({
        indent: it[1].replace(/\t/g, '  ').length,
        checked: it[2] !== ' ',
        text: it[3].trim(),
      })
  }
  const out = plans.map(p => {
    const top = p.items.length ? Math.min(...p.items.map(i => i.indent)) : 0
    const stages = []
    for (const it of p.items) {
      if (it.indent <= top || !stages.length) stages.push({ head: it, children: [] })
      else stages[stages.length - 1].children.push(it)
    }
    // A checked wave head ticks all of its streams; otherwise each leaf reports its own box.
    const leavesOf = st =>
      (st.children.length ? st.children : [st.head]).map(l => st.head.checked || l.checked)
    const leaves = stages.flatMap(leavesOf)
    const done = leaves.filter(Boolean).length
    const plain = st => st.head.text.replace(/[`*_]/g, '')
    const exitChecked = stages.some(st => /^exit\s+gate\b/i.test(plain(st)) && st.head.checked)
    const wave0 = stages.find(st => /^wave\s*0\b/i.test(plain(st)))
    const w0 = wave0 ? leavesOf(wave0) : null
    const complete = p.closed || exitChecked || (leaves.length > 0 && done === leaves.length)
    return {
      id: p.id,
      title: p.title,
      done,
      total: leaves.length,
      complete,
      queued: !complete && done === 0,
      wave0Pct: w0 ? round1((100 * w0.filter(Boolean).length) / w0.length) : null,
    }
  })
  const active = out.filter(p => !p.complete)
  const w0s = active.map(p => p.wave0Pct).filter(v => v !== null)
  return {
    plans: out,
    activePlanIds: active.map(p => p.id),
    activeWave0Pct: w0s.length ? Math.max(...w0s) : null,
    queuedBlueprints: active.filter(p => p.queued).length,
  }
}

const isDeliberating = p =>
  p.status === 'deliberating' ||
  (p.phase === 'deliberating' && (p.status === 'proposed' || p.status === 'launched'))

/**
 * Split council load. Coding = unfinished priorities councils + ledger `launched` councils (phase not
 * `deliberating`) not yet written into priorities. Deliberating = read-only councils: `deliberating`
 * entries, or `proposed`/`launched` entries in `phase: "deliberating"`, touched within the window.
 */
export function countCouncils(prioritiesState, ledger, nowMs = Date.now()) {
  const known = new Set(prioritiesState.plans.map(p => p.id))
  const launched = ledger.proposals.filter(
    p =>
      p.status === 'launched' &&
      p.phase !== 'deliberating' &&
      !known.has(String(p.planId ?? p.id).toUpperCase()),
  )
  const windowMs = DELIBERATION_WINDOW_HOURS * HOUR_MS
  const deliberating = ledger.proposals.filter(
    p =>
      isDeliberating(p) && nowMs - (isoMs(p.updatedAt) ?? isoMs(p.createdAt) ?? nowMs) <= windowMs,
  )
  const codingCouncils = prioritiesState.activePlanIds.length + launched.length
  return { codingCouncils, deliberatingCouncils: deliberating.length }
}
