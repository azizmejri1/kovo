/**
 * Regression tests for M2 prompt and skill friction fixes:
 *  1. Zero stale `seal_capability({ regex: ... })` recommendations in `agent-prompts.ts` or
 *     `src/skills/*.md`; structured selectors (`jsonPath`, `header`, `cookie`, `value`) only.
 *  2. `ctx.chain(...)` is promoted as the preferred one-shot multi-hop builder in the
 *     multihop-chains skill.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SKILLS_DIR = join(REPO_ROOT, 'src/skills')
const PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

test('2. No stale seal_capability regex recommendations in agent-prompts.ts or src/skills/*.md', () => {
  const prompts = readFileSync(PROMPTS_PATH, 'utf8')
  const multihopSkill = readFileSync(join(SKILLS_DIR, 'multihop-chains.md'), 'utf8')

  for (const [label, text] of [
    ['agent-prompts.ts', prompts],
    ['multihop-chains.md', multihopSkill],
  ] as const) {
    assert.equal(/SSE\/non-JSON:\s*`?regex`?/i.test(text), false, `${label} still recommends SSE/non-JSON regex`)
    assert.equal(/extract capabilities with\s+`?regex`?/i.test(text), false, `${label} still instructs extracting with regex`)
    assert.equal(/jsonPath\s*\|\s*header\s*\|\s*cookie\s*\|\s*regex\s*\|\s*value/i.test(text), false, `${label} still lists regex as a seal_capability selector`)
    assert.equal(/seal_capability\s*\([^)]*\bregex\s*:/i.test(text), false, `${label} has seal_capability({ regex: ... }) snippet`)
  }

  // Must explicitly forbid regex and name structured selectors.
  assert.match(multihopSkill, /NEVER.*`?regex`?/i)
  assert.match(multihopSkill, /jsonPath/)
  assert.match(multihopSkill, /header/)
  assert.match(multihopSkill, /cookie/)
  assert.match(multihopSkill, /value/)

  for (const file of readdirSync(SKILLS_DIR)) {
    if (!file.endsWith('.md')) continue
    const content = readFileSync(join(SKILLS_DIR, file), 'utf8')
    assert.equal(
      /seal_capability\s*\([^)]*\bregex\s*:/i.test(content),
      false,
      `${file} must not contain seal_capability({ regex: ... })`,
    )
  }
})

test('3. ctx.chain builder is promoted in multihop-chains.md without contamination', () => {
  const multihopSkill = readFileSync(join(SKILLS_DIR, 'multihop-chains.md'), 'utf8')

  assert.ok(multihopSkill.includes('ctx.chain'), 'multihop-chains.md must promote ctx.chain')
  assert.ok(multihopSkill.includes('chain.hop('))
  assert.ok(multihopSkill.includes('chain.prove('))
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
