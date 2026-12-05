/**
 * Wave A #1 — Prompt Stage-Agnostic Tests (src/skills/ contract checks retired with the dir, c17-p3).
 *
 * Verifies:
 *  1. `src/server/agent-prompts.ts` has zero hardcoded `"Stage 1 -> Stage 2 -> Stage 3 -> Stage 4"`
 *     or `"Stages 2-4"` / `"Hops 2-4"` boilerplate, and `src/server/exec-dispatch.ts` does not
 *     tell workers to `"submit a DeclarativeReplaySpec"`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(new URL('..', import.meta.url).pathname)

test('agent-prompts.ts and exec-dispatch.ts avoid hardcoded 4-stage count boilerplate and DeclarativeReplaySpec directives', () => {
  const prompts = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
  const dispatch = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/exec-dispatch.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')

  assert.equal(prompts.includes('Stage 1 -> Stage 2 -> Stage 3 -> Stage 4'), false)
  assert.equal(prompts.includes('Stages 2-4'), false)
  assert.equal(prompts.includes('Hops 2-4'), false)
  assert.equal(dispatch.includes('submit a DeclarativeReplaySpec'), false)
})
