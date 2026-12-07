/**
 * Gap-analysis prompt builder taxonomy contract: the auditor output contract carries the exact
 * canonical `vulnClass` / `sinkFamily` enum lists, and gap tuples are keyed on canonical classes so
 * synonym spellings never split triage prompts. Hermetic: in-memory manifest only.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (name: string) => pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', name)).href
type Fn = (...args: any[]) => any
const prompts = (await import(lib('audit-prompt-builder.mjs'))) as Record<string, any>
const corpus = (await import(lib('oss-corpus-manifest.mjs'))) as Record<string, Fn>
const types = (await import(lib('coverage-gap-types.mjs'))) as Record<string, any>

const SALT_ENV = { KOVO_RB_HELDOUT_SALT: 'cd'.repeat(24) }
const REPO = 'acme/widget-shop'

describe('audit prompt builder canonical taxonomy', () => {
  const m = { ...corpus.loadManifest(join(REPO_ROOT, 'absent-manifest.json')), heldOutPct: 0 }
  corpus.assignRepo(m, REPO, { env: SALT_ENV })

  it('lists every canonical vulnClass and sinkFamily code in the auditor output contract', () => {
    const contract = prompts.TAXONOMY_OUTPUT_CONTRACT.join('\n')
    for (const c of types.CANONICAL_VULN_CLASSES) assert.ok(contract.includes(c), c)
    for (const c of types.CANONICAL_SINK_FAMILIES) assert.ok(contract.includes(c), c)
    assert.ok(!contract.includes('server_side_request_forgery'))
  })

  it('keys gap tuples on the canonical vulnClass and keeps unknown codes intact', () => {
    const build = (vulnClass: string) =>
      prompts.buildAuditPrompt({
        manifest: m,
        repo: REPO,
        stage: 'triage',
        gap: { vulnClass, reasonCode: 'premise_gap' },
      }).user
    assert.ok(build('server_side_request_forgery').includes('"vulnClass":"ssrf"'))
    assert.equal(build('ssrf'), build('server_side_request_forgery'))
    assert.ok(build('idor_read').includes('"vulnClass":"idor_read"'))
  })
})
