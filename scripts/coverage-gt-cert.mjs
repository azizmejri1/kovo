#!/usr/bin/env node
/**
 * Coverage-loop ground-truth certification CLI: compares two standalone DeepSeek V4.1 Flash fleet runs
 * (before / after an engine, compiler, or choreography change) against the `kovo.ground-truth/v2` ledger and
 * prints a falsifiable `kovo.coverage-scorecard/v1` (`scripts/lib/coverage-falsification.mjs`), including the
 * `coverage-overfit-guard.mjs` Layer 3 (held-out lift) and Layer 4 (clean-twin FP) checks.
 *
 *   node scripts/coverage-gt-cert.mjs --before <dir|json> --after <dir|json> --ground-truth <dir|json|jsonl>
 *        [--manifest <oss-corpus-manifest.json>] [--out <scorecard.json>] [--json]
 *
 * `--before` / `--after`: a scorecard JSON, or a run directory holding `scorecard.json` plus optional
 * `<target>/kovo.sqlite` (stage losses are classified read-only against the ground truth).
 * Exit: 0 ONLY on positive dev lift + non-negative held-out lift + strict 0 clean-twin FP (with a complete
 * ground-truth stage ledger, Flash-only runtime calls, and spend within the per-repo ceiling) | 1 falsified
 * | 2 bad input / unreadable evidence. Output is secret-free (counters and fixed codes only).
 */
import { writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  evaluateCoverageLift,
  loadCoverageSide,
  loadGroundTruth,
} from './lib/coverage-falsification.mjs'
import { fail } from './lib/fingerprint-ledger.mjs'
import { loadManifest } from './lib/oss-corpus-manifest.mjs'

/** Exit 1 is reserved for a falsified lift claim; every usage / evidence error exits 2. */
const BAD_INPUT_EXIT = 2
const OPTIONS = {
  before: { type: 'string' },
  after: { type: 'string' },
  'ground-truth': { type: 'string' },
  manifest: { type: 'string' },
  out: { type: 'string' },
  json: { type: 'boolean', default: false },
}

function defaultManifestPath(env) {
  return join(env.KOVO_STATE_DIR || join(homedir(), '.config', 'kovo'), 'oss-corpus-manifest.json')
}

const signed = n => (n > 0 ? `+${n}` : String(n))

const delta = (b, a, d) => `${b} -> ${a} (${signed(d)})`

function renderText(card) {
  const { dev, heldOut, cleanTwin, stageLoss: s, flash } = card
  const gtc = s.gtConverted
  const why = card.reasons.length ? ` — ${card.reasons.join(', ')}` : ''
  const devLine = delta(dev.devConfirmedBefore, dev.devConfirmedAfter, dev.devLift)
  const heldLine = delta(
    heldOut.heldOutConfirmedBefore,
    heldOut.heldOutConfirmedAfter,
    heldOut.heldOutLift,
  )
  const twins = `cleanTwinFp=${cleanTwin.cleanTwinFp} unknown=${cleanTwin.unknown}`
  const lines = [
    `coverage-gt-cert: ${card.verdict}${why}`,
    `  dev       ${devLine} over ${dev.targets} target(s)`,
    `  held-out  ${heldLine} over ${heldOut.targets} target(s)`,
    `  twins     ${twins} twins=${cleanTwin.twins}`,
    `  ground truth ${s.groundTruthFindings} finding(s); converted dev ${signed(gtc.gtDevLift)}, ` +
      `held-out ${signed(gtc.gtHeldOutLift)}`,
  ]
  for (const stage of Object.keys(s.delta))
    lines.push(`    ${stage.padEnd(24)} ${delta(s.before[stage], s.after[stage], s.delta[stage])}`)
  const cost = flash.flashCostPerRepoUsd === null ? 'unknown' : `$${flash.flashCostPerRepoUsd}`
  const nonFlash = flash.after.runtimeNonFlashCalls + flash.before.runtimeNonFlashCalls
  lines.push(
    `  flash     ${cost}/repo (default $${flash.defaultUsdPerRepo}, ceiling $${flash.ceilingUsdPerRepo});` +
      ` non-flash calls=${nonFlash} claude calls=${flash.runtimeClaudeCalls}`,
  )
  for (const [name, layer] of Object.entries(card.overfitGuard.layers)) {
    const fails = layer.reasons.length ? ` — ${layer.reasons.join(', ')}` : ''
    lines.push(`  ${layer.ok ? 'PASS' : 'FAIL'} overfit-guard ${name}${fails}`)
  }
  return `${lines.join('\n')}\n`
}

export async function main(
  argv = process.argv.slice(2),
  { out = s => process.stdout.write(s), env = process.env } = {},
) {
  try {
    const { values: v } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    if (!v.before || !v.after || !v['ground-truth'])
      throw fail('--before, --after, and --ground-truth are required')
    const groundTruth = loadGroundTruth(resolve(v['ground-truth']))
    const manifest = loadManifest(resolve(v.manifest ?? defaultManifestPath(env)))
    const card = evaluateCoverageLift({
      before: await loadCoverageSide(resolve(v.before), groundTruth, '--before'),
      after: await loadCoverageSide(resolve(v.after), groundTruth, '--after'),
      groundTruth,
      manifest,
    })
    const json = `${JSON.stringify(card)}\n`
    if (v.out) writeFileSync(resolve(v.out), json, { mode: 0o600 })
    out(v.json ? json : renderText(card))
    return card.ok ? 0 : 1
  } catch (err) {
    process.stderr.write(`coverage-gt-cert: ${err.message}\n`)
    if (err.exitCode === undefined && !String(err.code).startsWith('ERR_PARSE_ARGS')) throw err
    return BAD_INPUT_EXIT
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main()
}
