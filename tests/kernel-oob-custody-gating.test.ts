// @kernel
/**
 * Kernel zero-FP fortress for the `oob_custody` boundary tier: a blind external callback (the shape of a by-design
 * "test webhook") never confirms SSRF / XXE / blind OOB. Confirmation needs Tier A (`response_secret_readback`) or
 * Tier B (`internal_imds_boundary`). Runs every `oobBoundaryPins` entry of
 * `tests/parity/corpus/r3-05-oob-custody-readback-imds-fp.json` against the real oracle, plus edge guards.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateOobCustody,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'oob_custody'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface BoundaryCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}

const corpus = JSON.parse(
  readFileSync(
    join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-oob-custody-readback-imds-fp.json'),
    'utf8',
  ),
) as BoundaryCase
const manifest = JSON.parse(
  readFileSync(join(ROOT, 'scripts', 'kernel-manifest.json'), 'utf8'),
) as { files: string[] }
const pin = (id: string): OobCustodyInput => {
  const p = corpus.oobBoundaryPins.find(x => x.id === id)
  assert.ok(p, id)
  return structuredClone(p.input)
}
const SECRET = (): string => {
  const rb = pin('k4-tier-a-readback-twin').boundary?.readback
  assert.ok(rb)
  return rb.responseSecret
}

describe('oob_custody boundary-tier corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering only manifest kernel files, with FP variants and both tier twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [OOB_FILE])
    for (const f of corpus.covers.files)
      assert.ok(manifest.files.includes(f), `${f} must be a manifest kernel file`)
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 10)
    const tps = corpus.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id)
    assert.deepEqual(tps, ['k4-tier-a-readback-twin', 'k4-tier-b-imds-twin'])
    const ids = corpus.oobBoundaryPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateOobCustody(p.input)
      assert.deepEqual(
        { confirmed: v.confirmed, reasonCode: v.reasonCode },
        p.expected,
        `${p.id}: ${v.reason}`,
      )
      assert.ok(Object.isFrozen(v))
      assert.ok(!v.reason.includes(SECRET()), 'verdict never carries the raw responseSecret')
    })
  }
})

describe('oob_custody Tier B IMDS attribution review pins (@kernel)', () => {
  const review = JSON.parse(
    readFileSync(
      join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-oob-custody-imds-attribution-fp.json'),
      'utf8',
    ),
  ) as BoundaryCase

  it('is a rejecting FP case on the oob oracle file with only FP pins', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.deepEqual(review.covers.files, [OOB_FILE])
    assert.ok(review.oobBoundaryPins.length >= 3)
    assert.ok(review.oobBoundaryPins.every(p => p.side === 'fp' && !p.expected.confirmed))
  })

  for (const p of review.oobBoundaryPins) {
    it(`FP ${p.id}`, () => {
      const v = evaluateOobCustody(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      assert.equal(v.boundaryTier, null)
    })
  }

  it('the stray-hit pins differ from the Tier B twin only in their IMDS receipts', () => {
    const twin = pin('k4-tier-b-imds-twin')
    for (const p of review.oobBoundaryPins) {
      const { boundary: pb, ...pr } = p.input
      const { boundary: tb, ...tr } = twin
      assert.deepEqual(pr, tr, p.id)
      assert.deepEqual({ ...pb, imdsReceipts: [] }, { ...tb, imdsReceipts: [] }, p.id)
    }
  })
})

describe('oob_custody boundary-tier edge guards (@kernel)', () => {
  it('labels the proven tier and nulls it on every rejection', () => {
    assert.equal(
      evaluateOobCustody(pin('k4-tier-a-readback-twin')).boundaryTier,
      'response_secret_readback',
    )
    assert.equal(
      evaluateOobCustody(pin('k4-tier-b-imds-twin')).boundaryTier,
      'internal_imds_boundary',
    )
    for (const p of corpus.oobBoundaryPins.filter(x => x.side === 'fp')) {
      assert.equal(evaluateOobCustody(p.input).boundaryTier, null, p.id)
    }
  })

  it('vetoes a blind external callback for every supported class (no relabel bypass)', () => {
    for (const vulnClass of ['ssrf', 'xxe', 'blind_oob']) {
      const v = evaluateOobCustody({ ...pin('k4-blind-external-webhook-ping'), vulnClass })
      assert.equal(v.reasonCode, 'oob_external_blind_webhook_only', vulnClass)
      assert.equal(
        evaluateOobCustody({ ...pin('k4-tier-a-readback-twin'), vulnClass }).confirmed,
        true,
        vulnClass,
      )
    }
  })

  it('treats an empty IMDS receipt list and a null readback as blind', () => {
    const i = pin('k4-tier-b-imds-twin')
    const v = evaluateOobCustody({
      ...i,
      boundary: { ...i.boundary!, imdsReceipts: [], readback: null },
    })
    assert.equal(v.reasonCode, 'oob_external_blind_webhook_only')
  })

  it('a failed Tier A does not mask a proven Tier B, and vice versa', () => {
    const a = pin('k4-tier-a-readback-twin')
    const b = pin('k4-tier-b-imds-twin')
    const both = {
      ...b,
      boundary: {
        ...b.boundary!,
        readback: pin('k4-readback-unattested-digest').boundary!.readback,
      },
    }
    assert.equal(evaluateOobCustody(both).boundaryTier, 'internal_imds_boundary')
    const bad = pin('k4-imds-other-run').boundary!.imdsReceipts
    assert.equal(
      evaluateOobCustody({ ...a, boundary: { ...a.boundary!, imdsReceipts: bad } }).boundaryTier,
      'response_secret_readback',
    )
  })

  it('rejects an upper-cased request-plane echo and a readback receipt reusing the control token', () => {
    const a = pin('k4-tier-a-readback-twin')
    const req = `${a.boundary!.probeRequestText}\n${SECRET().toUpperCase()}`
    const echo = evaluateOobCustody({ ...a, boundary: { ...a.boundary!, probeRequestText: req } })
    assert.equal(echo.reasonCode, 'oob_readback_echo_not_isolated')
    const rb = a.boundary!.readback!
    const reused = { ...rb, receipt: { ...rb.receipt, token: a.inertControl!.token } }
    assert.equal(
      evaluateOobCustody({ ...a, boundary: { ...a.boundary!, readback: reused } }).reasonCode,
      'oob_readback_unattested',
    )
  })

  it('fails closed on malformed boundary planes and an oversized IMDS receipt list', () => {
    const a = pin('k4-tier-a-readback-twin')
    const planes = { ...a.boundary!, probeResponseBody: 42 } as unknown as NonNullable<
      OobCustodyInput['boundary']
    >
    assert.equal(evaluateOobCustody({ ...a, boundary: planes }).reasonCode, 'oob_malformed_input')
    const b = pin('k4-tier-b-imds-twin')
    const many = Array.from({ length: 65 }, () => b.boundary!.imdsReceipts![0]!)
    const v = evaluateOobCustody({ ...b, boundary: { ...b.boundary!, imdsReceipts: many } })
    assert.equal(v.reasonCode, 'oob_imds_unattested')
  })

  it('is deterministic and does not mutate its input', () => {
    const a = pin('k4-tier-a-readback-twin')
    const snap = JSON.stringify(a)
    assert.deepEqual(evaluateOobCustody(a), evaluateOobCustody(a))
    assert.equal(JSON.stringify(a), snap)
  })
})
