#!/usr/bin/env node
/**
 * oss-hunter-factory: fresh-OSS cohort scans in an air-gapped local lab (Council 27 W0F, C27-E13 / C27-E14).
 *
 * Defensive QA only: ledger dedupe -> SECURITY.md / PVR preflight -> pool-scheduler placement -> networked Phase-A
 * build + verified `--internal` zero-egress Phase-B runtime with out-of-root FS sentinels -> optional local scan.
 * Local-only, zero auto-submit. Logic lives in `scripts/lib/oss-hunter-factory.ts`.
 *
 *   node scripts/oss-hunter-factory.mjs --cohort <manifest.json> [--dry-run] [--verify-airgap] [--json]
 *        [--ledger <path>] [--only <owner/name@sha>] [--node <name>] [--no-place] [--scan-cmd <cmd>]
 */
import {
  FACTORY_USAGE,
  FACTORY_USAGE_EXIT,
  parseFactoryArgs,
  runFactory,
} from './lib/oss-hunter-factory.ts'

let opts
try {
  opts = parseFactoryArgs(process.argv.slice(2))
} catch (err) {
  process.stderr.write(
    `oss-hunter-factory: ${err instanceof Error ? err.message : String(err)}\n${FACTORY_USAGE}\n`,
  )
  process.exit(FACTORY_USAGE_EXIT)
}
runFactory(opts).then(
  code => process.exit(code),
  err => {
    process.stderr.write(
      `oss-hunter-factory: ${err instanceof Error ? err.message : String(err)}\n`,
    )
    process.exit(FACTORY_USAGE_EXIT)
  },
)
