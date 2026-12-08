/**
 * Plane-1 (raw `string`) vs Plane-2 (`RedactedWireBody`) nominal boundary on the producer side.
 *
 * `src/server/core/redact/redact-heuristic.ts` is the sole minter of `RedactedWireBody`; the egress sanitizer's wire
 * channels (every channel except `llm_tool_args`) return it by routing through that minter, never a local cast.
 * The `requireWire` sink below is type-checked by `tsc` (tests are in the tsconfig include), so a regression of any
 * return type back to plain `string` fails the typecheck, while the runtime asserts prove the planted synthetic
 * credentials are actually gone. Every fake credential is assembled at runtime from obviously synthetic parts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

import { loadScanContext } from '../scripts/check-brand-casts.ts'
import { scanSourceFile } from '../scripts/lib/brand-cast-ast.ts'
import {
  createEgressSanitizer,
  type EgressWireChannel,
} from '../src/server/boundary/egress/sanitizer.ts'
import { compileSecretMatcher } from '../src/server/core/redact/redact-matcher.ts'
import { redactForExport, redactWithMatcher } from '../src/server/core/redact/redact-heuristic.ts'
import type { RedactedWireBody } from '../src/shared/brands.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

const T = 'kovoTEST'
const S = {
  bearer: `${T}bearer0a1b2c3d4e5f6g7h8`,
  jwt: ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJrb3ZvLXRlc3QifQ', `${T}jwtSig0a1b2c3`].join('.'),
  password: `${T}pw0a1b2c3d4`,
  vault: `${T}vaultSecret0a1b2c3d4e5`,
  signedQuery: `${T}amzSigQry0a1b2c3d4e5`,
} as const

const BODY = [
  `Authorization: Bearer ${S.bearer}`,
  `Leaked JWT ${S.jwt} in the response.`,
  `{"password":"${S.password}","note":"ok"}`,
  `registered value ${S.vault} echoed back`,
  'Benign: GET /api/v1/items/42?page=2',
].join('\n')

/** A Plane-2 sink: only accepts the brand, so passing raw `string` here is a compile error. */
function requireWire(body: RedactedWireBody): string {
  return body
}

function assertScrubbed(out: string, secrets: readonly string[]): void {
  for (const secret of secrets)
    assert.equal(out.includes(secret), false, 'planted synthetic secret leaked')
  assert.ok(out.includes('/api/v1/items/42?page=2'), 'benign text stays readable')
}

describe('RedactedWireBody minting in redact-heuristic', () => {
  it('redactWithMatcher strips heuristic credentials and exact registered secrets', () => {
    const matcher = compileSecretMatcher([{ value: S.vault, placeholder: '[redacted:vault]' }], {
      minLength: 4,
    })
    const out = requireWire(redactWithMatcher(BODY, matcher))
    assertScrubbed(out, Object.values(S))
    assert.ok(out.includes('[redacted:vault]'))
  })

  it('redactForExport also scrubs signed-URL query values and stays branded', () => {
    const raw = `${BODY}\nGET /upload?X-Amz-Signature=${S.signedQuery}&page=2`
    const out = requireWire(redactForExport(raw, [{ value: S.vault, placeholder: '[redacted]' }]))
    assertScrubbed(out, Object.values(S))
  })

  it('empty and short inputs pass through unchanged', () => {
    assert.equal(requireWire(redactWithMatcher('')), '')
    assert.equal(requireWire(redactForExport('ok')), 'ok')
  })
})

describe('EgressSanitizer wire channels return RedactedWireBody', () => {
  const sanitizer = createEgressSanitizer({
    secrets: [{ value: S.vault, placeholder: '[redacted:vault]' }],
  })
  const wireChannels: readonly EgressWireChannel[] = [
    'llm_context',
    'worker_rpc',
    'browser_result',
    'storage_log',
    'export',
  ]

  it('default and every wire channel strip heuristic + exact secrets', () => {
    assertScrubbed(requireWire(sanitizer.redactText(BODY)), Object.values(S))
    for (const channel of wireChannels) {
      const out = requireWire(sanitizer.redactText(BODY, channel))
      assertScrubbed(out, Object.values(S))
      assert.ok(out.includes('[redacted:vault]'), channel)
    }
    assert.equal(requireWire(sanitizer.redactText('')), '')
  })

  it('llm_tool_args stays exact-only plain text (heuristic patterns untouched, registered secret gone)', () => {
    const out: string = sanitizer.redactText(BODY, 'llm_tool_args')
    assert.equal(out.includes(S.vault), false)
    assert.ok(out.includes(S.jwt), 'tool args / code keep heuristic-looking text (H-25)')
  })

  it('persona capability placeholders still normalize on the wire path', () => {
    const out = requireWire(sanitizer.redactText('cap [persona:cap:hop_a1:b2:secret] end'))
    assert.equal(out, 'cap [redacted:cap:hop_a1:b2] end')
  })

  it('header maps strip auth headers and scrub embedded tokens', () => {
    const out = sanitizer.sanitizeHttpHeaders({
      Authorization: `Bearer ${S.bearer}`,
      'X-Trace': `id ${S.vault}`,
    })
    assert.equal(out.Authorization, '[redacted]')
    assert.equal(out['X-Trace'], 'id [redacted:vault]')
  })
})

describe('brand-cast gate for RedactedWireBody', () => {
  it('check-brand-casts passes with zero violations on the tree', () => {
    const res = spawnSync(process.execPath, ['scripts/check-brand-casts.ts', '--json'], {
      cwd: ROOT,
      encoding: 'utf8',
    })
    assert.equal(res.status, 0, 'check-brand-casts must pass')
    assert.match(res.stdout, /check-brand-casts: PASS/)
    const report = JSON.parse(res.stdout.slice(0, res.stdout.lastIndexOf('\n}') + 2)) as {
      violations: unknown[]
    }
    assert.deepEqual(report.violations, [])
  })

  it('forging the brand outside its owner file is a violation; the owner file itself is allowed', () => {
    const ctx = loadScanContext(ROOT, { version: 1, escapeCasts: {}, legacyRedeclarations: [] })
    assert.equal(
      ctx.registry.brands.RedactedWireBody?.ownerFile,
      'src/server/core/redact/redact-heuristic.ts',
    )
    const forged = [
      "import type { RedactedWireBody } from '../../../shared/brands.ts'",
      'export const launder = (raw: string): RedactedWireBody => raw.trim() as RedactedWireBody',
    ].join('\n')
    const scan = (rel: string) =>
      scanSourceFile(rel, ts.createSourceFile(rel, forged, ts.ScriptTarget.Latest, false), ctx)
        .violations
    const outside = scan('src/server/boundary/egress/sanitizer.ts')
    assert.ok(outside.some(v => v.vector === 'as-cast' && v.detail.includes('RedactedWireBody')))
    assert.deepEqual(scan('src/server/core/redact/redact-heuristic.ts'), [])
  })
})
