/**
 * QUARANTINE placeholder (Benchmarks v2 Phase 1a, `b2-p1-delete-frozen-harness`).
 *
 * This suite exercised `synthesizeSpecs` from the frozen procedural harness
 * (`scripts/benchmark-specs*.ts` / `scripts/benchmark-probes.ts`), which was deleted. Every case
 * depended on harness-synthesized replay specs, so none survives as a live-product test.
 *
 * The four cases below are pinned in `tests/QUARANTINE.json` (owner `v4-v5-triage`). The fast-test
 * gate fails if a quarantined case name disappears or starts passing, so the names are kept
 * byte-for-byte as skipped placeholders until stream `t2-p1-quarantine-34` removes the entries and
 * this file. Do not add tests here.
 */
import { test } from 'node:test'

const REASON = 'procedural harness deleted in Benchmarks v2 Phase 1a; QUARANTINE entry awaits removal by t2-p1-quarantine-34'

test('business logic: concurrent out-of-bounds seat allocation confirms via read-back', { skip: REASON }, () => {})
test('info disclosure: viewer receives the tenant secret while the masked control does not', { skip: REASON }, () => {})
test('workflow: form-encoded creator whose body returns the id is replayed through to the skipped state', { skip: REASON }, () => {})
test('race: setup mint + burst + restore proves double-spend and restores state', { skip: REASON }, () => {})
