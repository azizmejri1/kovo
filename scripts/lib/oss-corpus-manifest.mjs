#!/usr/bin/env node
/**
 * OSS coverage-loop corpus manifest + cohort firewall (`~/.config/kovo/oss-corpus-manifest.json`,
 * `--manifest` / `KOVO_STATE_DIR` override; owner-only mode 600, atomic writes).
 *
 * Cohorts: `train | clean_twin | held_out_cve | held_out_sealed | graduated_eval`. Unpinned repos are
 * split by HMAC-SHA256(`KOVO_RB_HELDOUT_SALT`, repo slug): the salted bucket decides train vs held-out,
 * so nobody can steer a repo into `train` without the salt. The salt is read from the env only and is
 * never printed, stored, or hashed into the manifest.
 *
 * Firewall (fail-closed): offline code-review audits (gap-analysis / fix-diff authoring) refuse any
 * `held_out_*` repo and any repo not yet in the manifest; a held-out repo can only be promoted to
 * `graduated_eval`, never re-pinned into `train` / `clean_twin`. Held-out provenance is permanent: any
 * repo ever assigned/pinned held-out carries `wasHeldOut: true` across every later pin, and neither it
 * nor any `graduated_eval` repo can be demoted into `train` / `clean_twin`.
 *
 * Standalone Flash scan budget (documented pool config): `$8.00/repo` default, `$10.00/repo` ceiling,
 * 30m default / 45m ceiling. Requests above a ceiling fail fast; they are never silently clamped.
 *
 *   node scripts/lib/oss-corpus-manifest.mjs [--manifest p] --assign <slug> [--cve] [--clean-twin-of <slug>]
 *     | --pin <slug> --cohort <cohort> | --check-audit <slug> | --budget [--usd n] [--minutes n] | --list
 */
import { createHmac } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { atomicWriteFile, fail, isObj } from './fingerprint-ledger.mjs'

const MANIFEST_SCHEMA = 'kovo.oss-corpus-manifest/v1'
const COHORTS = Object.freeze([
  ...['train', 'clean_twin', 'held_out_cve', 'held_out_sealed', 'graduated_eval'],
])
const HELD_OUT_COHORTS = new Set(['held_out_cve', 'held_out_sealed'])
/** Documented pool config for standalone Flash per-repo scans (USD / minutes). */
const FLASH_SCAN_BUDGET = Object.freeze({
  ...{ defaultUsdPerRepo: 8, maxUsdPerRepo: 10 },
  ...{ defaultMinutes: 30, maxMinutes: 45 },
})
const DEFAULT_HELD_OUT_PCT = 20
const MIN_SALT_CHARS = 16
const SLUG_RE = /^[a-z0-9][a-z0-9_.-]{0,99}(?:\/[a-z0-9][a-z0-9_.-]{0,99})?$/

const STATE_DIR = process.env.KOVO_STATE_DIR || join(homedir(), '.config', 'kovo')
const DEFAULT_MANIFEST = join(STATE_DIR, 'oss-corpus-manifest.json')

export const isHeldOut = cohort => HELD_OUT_COHORTS.has(cohort)
/** Cohorts a held-out (or graduated) repo must never be (re-)pinned into. */
const TRAINING_COHORTS = new Set(['train', 'clean_twin'])
/** Permanent held-out provenance: currently held-out, or marked as ever held-out. */
const hasHeldOutProvenance = entry => isHeldOut(entry?.cohort) || entry?.wasHeldOut === true

/** Canonical lower-case `owner/name` (or bare `name`) slug; anything else fails fast. */
export function normalizeSlug(raw) {
  const s = String(raw ?? '')
    .trim()
    .toLowerCase()
  if (!SLUG_RE.test(s)) throw fail(`invalid repo slug (expected owner/name)`)
  return s
}

/** Exact join keys for a run label: the full slug and its repo-name segment (no substring matching). */
export function repoLabelKeys(slug) {
  const s = normalizeSlug(slug)
  const name = s.split('/').pop()
  return name === s ? [s] : [s, name]
}

const emptyManifest = () => ({
  schema: MANIFEST_SCHEMA,
  heldOutPct: DEFAULT_HELD_OUT_PCT,
  repos: {},
})

export function loadManifest(path) {
  if (!existsSync(path)) return emptyManifest()
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`corrupt corpus manifest: ${err.message} (fix or delete it)`, 2)
  }
  if (!isObj(raw) || raw.schema !== MANIFEST_SCHEMA || !isObj(raw.repos))
    throw fail(`corrupt corpus manifest: expected schema ${MANIFEST_SCHEMA}`, 2)
  for (const [slug, entry] of Object.entries(raw.repos)) {
    if (!isObj(entry) || !COHORTS.includes(entry.cohort))
      throw fail(`corrupt corpus manifest: repo ${normalizeSlug(slug)} has no valid cohort`, 2)
    if ('wasHeldOut' in entry && entry.wasHeldOut !== true)
      throw fail(`corrupt corpus manifest: repo ${normalizeSlug(slug)} has invalid wasHeldOut`, 2)
    if (isHeldOut(entry.cohort)) entry.wasHeldOut = true
  }
  const pct = raw.heldOutPct
  const heldOutPct = Number.isInteger(pct) && pct >= 0 && pct <= 100 ? pct : DEFAULT_HELD_OUT_PCT
  return { schema: MANIFEST_SCHEMA, heldOutPct, repos: raw.repos }
}

function saveManifest(path, manifest) {
  atomicWriteFile(path, `${JSON.stringify(manifest, null, 2)}\n`)
}

function requireSalt(env) {
  const salt = env.KOVO_RB_HELDOUT_SALT ?? ''
  if (salt.length < MIN_SALT_CHARS)
    throw fail(`cohort split requires KOVO_RB_HELDOUT_SALT (>= ${MIN_SALT_CHARS} chars)`)
  return salt
}

/** Salted bucket in [0, 100): first 32 bits of HMAC-SHA256(salt, slug). */
function saltedBucket(slug, salt) {
  return createHmac('sha256', salt).update(normalizeSlug(slug)).digest().readUInt32BE(0) % 100
}

/** Idempotent: an already-assigned repo keeps its cohort (the split never reshuffles). */
export function assignRepo(
  manifest,
  rawSlug,
  { cve = false, cleanTwinOf = null, env = process.env } = {},
) {
  const slug = normalizeSlug(rawSlug)
  const existing = manifest.repos[slug]
  if (existing) return { slug, ...existing, created: false }
  let cohort
  if (cleanTwinOf) {
    const twin = manifest.repos[normalizeSlug(cleanTwinOf)]
    if (!twin) throw fail('--clean-twin-of: the vulnerable twin must be assigned first')
    cohort = 'clean_twin'
  } else {
    const heldOut = saltedBucket(slug, requireSalt(env)) < manifest.heldOutPct
    cohort = heldOut ? (cve ? 'held_out_cve' : 'held_out_sealed') : 'train'
  }
  const entry = { cohort, assignedAt: new Date().toISOString() }
  if (isHeldOut(cohort)) entry.wasHeldOut = true
  if (cleanTwinOf) entry.cleanTwinOf = normalizeSlug(cleanTwinOf)
  manifest.repos[slug] = entry
  return { slug, ...entry, created: true }
}

/**
 * Explicit cohort pin; held-out repos may only graduate to `graduated_eval`, and a repo with held-out
 * provenance (`wasHeldOut`) or in `graduated_eval` can never be demoted into `train` / `clean_twin`.
 */
export function pinCohort(manifest, rawSlug, cohort) {
  const slug = normalizeSlug(rawSlug)
  if (!COHORTS.includes(cohort)) throw fail(`--cohort must be ${COHORTS.join('|')}`)
  const prev = manifest.repos[slug]
  if (prev && isHeldOut(prev.cohort) && !isHeldOut(cohort) && cohort !== 'graduated_eval')
    throw fail(`cohort firewall: a held-out repo can only graduate to graduated_eval`)
  const sealedProvenance = hasHeldOutProvenance(prev) || prev?.cohort === 'graduated_eval'
  if (sealedProvenance && TRAINING_COHORTS.has(cohort))
    throw fail(`cohort firewall: a held-out or graduated repo can never re-enter ${cohort}`)
  const entry = { ...prev, cohort, pinned: true, assignedAt: new Date().toISOString() }
  if (hasHeldOutProvenance(prev) || isHeldOut(cohort)) entry.wasHeldOut = true
  manifest.repos[slug] = entry
  return { slug, ...entry }
}

/** Cohort of a run label via exact slug / repo-name join; `null` when unmanaged or ambiguous. */
export function cohortForLabel(manifest, label) {
  const key = String(label).toLowerCase()
  const hits = Object.entries(manifest.repos).filter(([slug]) => repoLabelKeys(slug).includes(key))
  return hits.length === 1 ? hits[0][1].cohort : null
}

/** Fail-closed guard for offline code-review audits: unknown or held-out repos are refused. */
export function assertOfflineAuditAllowed(manifest, rawSlug) {
  const slug = normalizeSlug(rawSlug)
  const entry = manifest.repos[slug]
  if (!entry) throw fail(`cohort firewall: repo is not in the corpus manifest (assign it first)`)
  if (isHeldOut(entry.cohort))
    throw fail(`cohort firewall: offline audit refused for ${entry.cohort} repos`)
  return { slug, cohort: entry.cohort }
}

/** Standalone Flash scan budget: defaults $8.00 / 30m; above-ceiling requests fail fast. */
export function resolveFlashBudget({ usd, minutes } = {}) {
  const b = FLASH_SCAN_BUDGET
  const usdPerRepo = usd ?? b.defaultUsdPerRepo
  const mins = minutes ?? b.defaultMinutes
  if (!(usdPerRepo > 0 && usdPerRepo <= b.maxUsdPerRepo))
    throw fail(`--usd must be in (0, ${b.maxUsdPerRepo}] per repo`)
  if (!(Number.isInteger(mins) && mins > 0 && mins <= b.maxMinutes))
    throw fail(`--minutes must be an integer in [1, ${b.maxMinutes}]`)
  return {
    usdPerRepo,
    minutes: mins,
    ceiling: { usdPerRepo: b.maxUsdPerRepo, minutes: b.maxMinutes },
  }
}

/**
 * Target-identity tokens (repo owner + name, lower-case, >= 3 chars) that must never be hardcoded
 * into Kovo source (R4). Used to reject fix diffs that special-case a corpus repo by name.
 */
export function extractForbiddenTokens(manifest) {
  const tokens = new Set()
  for (const slug of Object.keys(manifest.repos)) {
    for (const part of normalizeSlug(slug).split('/')) if (part.length >= 3) tokens.add(part)
  }
  return [...tokens].sort()
}

const OPTIONS = {
  manifest: { type: 'string', default: DEFAULT_MANIFEST },
  assign: { type: 'string' },
  cve: { type: 'boolean', default: false },
  'clean-twin-of': { type: 'string' },
  pin: { type: 'string' },
  cohort: { type: 'string' },
  'check-audit': { type: 'string' },
  budget: { type: 'boolean', default: false },
  usd: { type: 'string' },
  minutes: { type: 'string' },
  list: { type: 'boolean', default: false },
}

const numFlag = (raw, flag) => {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isFinite(n)) throw fail(`${flag} must be a number`)
  return n
}

export function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values: v } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    const path = resolve(v.manifest)
    const modes = ['assign', 'pin', 'check-audit', 'budget', 'list'].filter(k => v[k])
    if (modes.length !== 1)
      throw fail('pass exactly one of --assign/--pin/--check-audit/--budget/--list')
    let result
    if (v.budget) {
      result = resolveFlashBudget({
        usd: numFlag(v.usd, '--usd'),
        minutes: numFlag(v.minutes, '--minutes'),
      })
    } else {
      const manifest = loadManifest(path)
      if (v.assign) {
        result = assignRepo(manifest, v.assign, {
          cve: v.cve,
          cleanTwinOf: v['clean-twin-of'] ?? null,
        })
        saveManifest(path, manifest)
      } else if (v.pin) {
        result = pinCohort(manifest, v.pin, v.cohort)
        saveManifest(path, manifest)
      } else if (v['check-audit']) {
        result = {
          action: 'AUDIT_ALLOWED',
          ...assertOfflineAuditAllowed(manifest, v['check-audit']),
        }
      } else {
        const counts = Object.fromEntries(COHORTS.map(c => [c, 0]))
        for (const e of Object.values(manifest.repos)) counts[e.cohort] += 1
        result = { schema: MANIFEST_SCHEMA, heldOutPct: manifest.heldOutPct, cohorts: counts }
      }
    }
    out(`${JSON.stringify(result)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`oss-corpus-manifest: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
