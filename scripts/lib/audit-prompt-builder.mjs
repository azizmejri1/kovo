#!/usr/bin/env node
/**
 * Coverage-loop gap-analysis prompt builder (defensive QA + patch review only).
 *
 * Three stages, each built from a secret-free structured gap tuple (`recall-death-map` codes only;
 * no routes, bodies, or test strings ever enter a prompt):
 *   triage         (Fable 5.2) classify WHY Kovo's verification funnel missed a known, ground-truth
 *                  vulnerability class (discovery / reachability / premise / kernel stage).
 *   invariant-gap  (Opus 5.5)  name the missing generic invariant or host capability in Kovo.
 *   fix-diff       (Opus 5.5)  author the minimal generic Kovo fix + vulnerable/clean-twin tests.
 *
 * Every build first passes the cohort firewall (`assertOfflineAuditAllowed`): held-out and
 * unmanaged repos are refused, fail-closed. `checkFixDiff` rejects any authored diff whose added
 * lines hardcode a corpus repo identity token (R4: zero target-app names in Kovo source).
 *
 *   node scripts/lib/audit-prompt-builder.mjs [--manifest p] --repo <slug> --stage <stage> --gap <json>
 *   node scripts/lib/audit-prompt-builder.mjs [--manifest p] --check-diff <file.diff>
 * Exit: 0 ok | 1 bad input / firewall refusal / forbidden token | 2 corrupt manifest.
 */
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  CANONICAL_SINK_FAMILIES,
  CANONICAL_VULN_CLASSES,
  canonicalizeVulnClass,
} from './coverage-gap-types.mjs'
import { fail, isObj } from './fingerprint-ledger.mjs'
import {
  assertOfflineAuditAllowed,
  extractForbiddenTokens,
  loadManifest,
} from './oss-corpus-manifest.mjs'
import { sanitizeCode } from './sqlite-funnel-reader.mjs'

const STAGE_MODELS = Object.freeze({
  triage: 'claude-fable-5-2',
  'invariant-gap': 'claude-opus-5-5',
  'fix-diff': 'claude-opus-5-5',
})
const GAP_CODE_FIELDS = Object.freeze(['vulnClass', 'oracle', 'tool', 'failedStage', 'reasonCode'])

const SYSTEM = [
  'You are a defensive QA engineer reviewing Kovo, a web-application security scanner used by',
  'authorized white-hat researchers to verify and remediate vulnerabilities in apps they own.',
  'You review Kovo source and structured funnel counters only. You never write exploit payloads,',
  'attack steps, or target-specific test strings; you reason about verification coverage and patches.',
].join(' ')

const STAGE_TASKS = Object.freeze({
  triage: [
    'A ground-truth vulnerability class (confirmed by a 2x cold-boot patch-differential receipt) was',
    'not confirmed by Kovo. Classify the funnel stage where coverage was lost: discovery, reachability,',
    'premise extraction, verification choreography, or confirmation kernel. Answer with JSON',
    '{"stage": "...", "failureClass": "...", "evidenceCodes": ["..."]}.',
  ],
  'invariant-gap': [
    'Given the triaged gap, name the missing GENERIC invariant or host-side capability in Kovo',
    '(never an app-specific rule). Cite Kovo files and functions. Answer with JSON',
    '{"invariant": "...", "files": ["..."], "classLevelGuard": "..."}.',
  ],
  'fix-diff': [
    'Author the minimal generic unified diff against Kovo that closes the invariant gap. Fix the',
    'mechanism across all callers, add one vulnerable-fixture test and one clean-twin test that must',
    'stay unconfirmed (0 false positives). Never hardcode target repo names, owners, or routes.',
  ],
})

/**
 * Auditor output contract for the taxonomy fields: the exact canonical enum lists, so paired auditors
 * (Fable 5.2 + Opus 5.5) emit identical keys and triangulate / cluster without synonym splits.
 */
export const TAXONOMY_OUTPUT_CONTRACT = Object.freeze([
  '"vulnClass" MUST be one of these canonical codes when any fits:',
  `${CANONICAL_VULN_CLASSES.join(', ')}.`,
  '"sinkFamily" MUST be one of these canonical codes when any fits:',
  `${CANONICAL_SINK_FAMILIES.join(', ')}.`,
  'Only when none fits, use a new short snake_case code; never a synonym of a listed code.',
])

/** Secret-free gap tuple: code-shaped fields only; `count` must be a non-negative integer. */
function sanitizeGap(gap) {
  if (!isObj(gap)) throw fail('--gap: expected a JSON object')
  const out = {}
  for (const k of GAP_CODE_FIELDS) if (gap[k] !== undefined) out[k] = sanitizeCode(gap[k])
  if (out.vulnClass) out.vulnClass = sanitizeCode(canonicalizeVulnClass(out.vulnClass))
  if (!out.vulnClass || !out.reasonCode)
    throw fail('--gap: needs `vulnClass` and `reasonCode` codes')
  if (gap.count !== undefined) {
    if (!Number.isInteger(gap.count) || gap.count < 0)
      throw fail('--gap: `count` must be an integer >= 0')
    out.count = gap.count
  }
  return out
}

/** Build one stage prompt after the cohort firewall admits the repo. */
export function buildAuditPrompt({ manifest, repo, stage, gap }) {
  const model = STAGE_MODELS[stage]
  if (!model) throw fail(`--stage must be ${Object.keys(STAGE_MODELS).join('|')}`)
  const { cohort } = assertOfflineAuditAllowed(manifest, repo)
  const user = [
    ...STAGE_TASKS[stage],
    '',
    `Gap tuple (cohort ${cohort}):`,
    JSON.stringify(sanitizeGap(gap)),
  ]
  return { stage, model, cohort, system: SYSTEM, user: user.join('\n') }
}

const isIdentChar = c => c !== undefined && /[a-z0-9]/.test(c)

/** Rejects added diff lines that hardcode a corpus identity token (identifier-boundary match). */
export function checkFixDiff(diffText, manifest) {
  const tokens = extractForbiddenTokens(manifest)
  const hits = new Set()
  for (const line of diffText.split('\n')) {
    if (!line.startsWith('+') || line.startsWith('+++')) continue
    const lower = line.slice(1).toLowerCase()
    for (const t of tokens) {
      for (let i = lower.indexOf(t); i !== -1; i = lower.indexOf(t, i + 1)) {
        if (!isIdentChar(lower[i - 1]) && !isIdentChar(lower[i + t.length])) hits.add(t)
      }
    }
  }
  return { ok: hits.size === 0, forbiddenTokenHits: hits.size }
}

const STATE_DIR = process.env.KOVO_STATE_DIR || join(homedir(), '.config', 'kovo')

export function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values: v } = parseArgs({
      args: argv,
      options: {
        manifest: { type: 'string', default: join(STATE_DIR, 'oss-corpus-manifest.json') },
        repo: { type: 'string' },
        stage: { type: 'string' },
        gap: { type: 'string' },
        'check-diff': { type: 'string' },
      },
      strict: true,
    })
    const manifest = loadManifest(resolve(v.manifest))
    if (v['check-diff'] !== undefined) {
      const result = checkFixDiff(readFileSync(resolve(v['check-diff']), 'utf8'), manifest)
      out(`${JSON.stringify(result)}\n`)
      return result.ok ? 0 : 1
    }
    if (!v.repo || !v.stage || !v.gap)
      throw fail('pass --repo, --stage, and --gap (or --check-diff)')
    let gap
    try {
      gap = JSON.parse(v.gap)
    } catch (err) {
      throw fail(`--gap: invalid JSON (${err.message})`)
    }
    out(`${JSON.stringify(buildAuditPrompt({ manifest, repo: v.repo, stage: v.stage, gap }))}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`audit-prompt-builder: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
