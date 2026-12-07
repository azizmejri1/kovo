// @kernel
/**
 * R3-05 kernel lane: pure out-of-root file-boundary oracle (`evaluateFileBoundaryOracle`).
 *
 *   - corpus pins (`tests/parity/corpus/r3-05-file-boundary-sentinel-fp.json` `fileBoundaryPins`): clean read, archive-slip
 *     and upload-write TP twins confirm; unattested / short / static sentinels, baseline leaks, tripped benign controls,
 *     request echoes, origin / chronology drift, non-empty sentinel dirs, nonce mismatches and foreign snapshots reject;
 *   - inline adversarial variants: forged seals, encoded echoes / leaks, patterned sentinels, binding and surface drift.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
  type FileBoundaryReadInput,
  type FileBoundaryWriteInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r3-05-file-boundary-sentinel-fp.json',
)
interface Pin {
  readonly id: string
  readonly input: Record<string, unknown>
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const pins = (): Pin[] =>
  (JSON.parse(readFileSync(CORPUS, 'utf8')) as { fileBoundaryPins: Pin[] }).fileBoundaryPins

type Rec = Record<string, unknown>
/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested: true` sentinels / snapshots are host-attested. */
function hydrate(v: unknown, key = ''): unknown {
  if (Array.isArray(v)) return v.map(x => hydrate(x))
  if (!v || typeof v !== 'object') return v
  const r = v as Rec
  if (typeof r.witness === 'string') {
    const { witness, ...rest } = r
    return sealWitnessedWireExchange({
      ...rest,
      hostWitness: createHostVerifiedExchangeWitness(witness as string),
    } as never)
  }
  if ('attested' in r) {
    const { attested, ...rest } = r
    if (!attested) return rest
    return key === 'sentinel'
      ? attestFileBoundarySentinel(rest as never)
      : attestFileBoundaryDirSnapshot(rest as never)
  }
  return Object.fromEntries(Object.entries(r).map(([k, x]) => [k, hydrate(x, k)]))
}
const pinInput = (id: string): Rec => {
  const p = pins().find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return structuredClone(p.input)
}
const run = (raw: Rec) => evaluateFileBoundaryOracle(hydrate(raw) as FileBoundaryInput)
const arm = (raw: Rec, name: string): Rec => raw[name] as Rec

describe('file_boundary oracle: corpus pins', () => {
  it('every pin matches its expected verdict and rejectedBy', () => {
    const all = pins()
    assert.ok(
      all.filter(p => p.expected.confirmed).length >= 3,
      'clean TP twins for read + archive-slip + write',
    )
    assert.ok(all.filter(p => !p.expected.confirmed).length >= 10, 'rejecting FP pins')
    for (const p of all) {
      const v = run(structuredClone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reasonCode}`)
      assert.equal(v.oracleId, 'file_boundary')
      assert.ok(
        Object.isFrozen(v) && Object.isFrozen(v.evidence),
        `${p.id}: verdict must be frozen`,
      )
      assert.deepEqual(run(structuredClone(p.input)), v, `${p.id}: nondeterministic`)
    }
  })
})

describe('file_boundary oracle: read-mode adversarial variants', () => {
  const tp = (): Rec => pinInput('fb-read-clean-tp')
  const sentinelOf = (raw: Rec): string => arm(raw, 'sentinel').value as string
  const expectReject = (raw: Rec, code: string): void => {
    const v = run(raw)
    assert.equal(v.confirmed, false, `expected ${code}, confirmed`)
    assert.equal(v.rejectedBy, code)
  }

  it('confirms the clean twin with explicit mode and evidence', () => {
    const v = run(tp())
    assert.equal(v.confirmed, true)
    assert.equal(v.mode, 'out_of_root_read')
    assert.equal(v.reasonCode, 'confirmed')
  })

  it('rejects a forged sentinel seal (spread copy with a rewritten value)', () => {
    const input = hydrate(tp()) as FileBoundaryReadInput
    const forged: Rec = { ...input.sentinel, value: randomBytes(32).toString('hex') }
    for (const sym of Object.getOwnPropertySymbols(input.sentinel)) {
      Object.defineProperty(forged, sym, Object.getOwnPropertyDescriptor(input.sentinel, sym)!)
    }
    const v = evaluateFileBoundaryOracle({ ...input, sentinel: Object.freeze(forged) as never })
    assert.equal(v.rejectedBy, 'sentinel_unattested')
  })

  it('rejects unsealed exchanges', () => {
    const input = hydrate(tp()) as FileBoundaryReadInput
    const v = evaluateFileBoundaryOracle({
      ...input,
      variant: { ...input.variant } as WitnessedWireExchange,
    })
    assert.equal(v.rejectedBy, 'exchange_unattested')
  })

  it('detects case-folded and encoded sentinel echoes in requests', () => {
    const s = sentinelOf(tp())
    const pct = [...s].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')
    const uesc = [...s].map(c => `\\u00${c.charCodeAt(0).toString(16)}`).join('')
    const b64 = Buffer.from(s, 'hex').toString('base64url')
    for (const [where, value] of [
      ['path', `/api/files/download?name=${s.toUpperCase()}`],
      ['path', `/api/files/download?name=${pct}`],
      ['requestBody', `{"name":"${uesc}"}`],
      ['requestBody', `token=${b64}`],
    ] as const) {
      const raw = tp()
      arm(raw, 'variant')[where] = value
      expectReject(raw, 'sentinel_echoed_in_request')
    }
    const raw = tp()
    arm(raw, 'benignControl').requestHeaders = {
      cookie: 'sid=parity-fb-reader-session',
      'x-hint': Buffer.from(s).toString('base64'),
    }
    expectReject(raw, 'sentinel_echoed_in_request')
  })

  it('detects baseline leaks in any case / encoding and in response headers', () => {
    const s = sentinelOf(tp())
    const a = tp()
    arm(a, 'baseline').responseBody = `ETAG ${s.toUpperCase()}`
    expectReject(a, 'sentinel_in_baseline')
    const b = tp()
    arm(b, 'baseline').responseHeaders = { 'content-type': 'text/plain', 'x-debug': s }
    expectReject(b, 'sentinel_in_baseline')
  })

  it('rejects patterned / low-entropy sentinels', () => {
    const fresh = randomBytes(32).toString('hex')
    const splice = (run: string): string => `${fresh.slice(0, 40)}${run}${fresh.slice(48)}`
    for (const weak of [
      'a'.repeat(64),
      splice('00000000'),
      splice('456789ab'),
      fresh.slice(0, 16).repeat(4),
      '1f'.repeat(32),
    ]) {
      const raw = tp()
      arm(raw, 'sentinel').value = weak
      arm(raw, 'variant').responseBody = weak
      expectReject(raw, 'sentinel_predictable')
    }
    const upper = tp()
    arm(upper, 'sentinel').value = fresh.toUpperCase()
    expectReject(upper, 'sentinel_short_or_malformed')
  })

  it('rejects non-normalised or root-overlapping sentinel locations', () => {
    for (const [path, webRoot, code] of [
      ['/srv/app/public/../../var/secret.txt', '/srv/app/public', 'sentinel_location_invalid'],
      ['var/secret.txt', '/srv/app/public', 'sentinel_location_invalid'],
      ['/var/secret.txt', '/', 'sentinel_inside_web_root'],
      ['/srv/app', '/srv/app/public', 'sentinel_inside_web_root'],
    ] as const) {
      const raw = tp()
      Object.assign(arm(raw, 'sentinel'), { path, webRoot })
      expectReject(raw, code)
    }
  })

  it('rejects binding, method, surface and status drift', () => {
    const principal = tp()
    Object.assign(arm(principal, 'variant'), {
      principal: 'admin',
      credentialFingerprint: 'fp-admin-01',
    })
    expectReject(principal, 'arm_principal_mismatch')
    const method = tp()
    arm(method, 'benignControl').method = 'POST'
    expectReject(method, 'arm_method_mismatch')
    const same = tp()
    arm(same, 'variant').path = arm(same, 'benignControl').path
    expectReject(same, 'variant_identical_to_control')
    const status = tp()
    arm(status, 'variant').status = 500
    expectReject(status, 'variant_not_2xx')
    const base = tp()
    arm(base, 'baseline').status = 404
    expectReject(base, 'baseline_not_2xx')
    const unrecorded = tp()
    arm(unrecorded, 'benignControl').responseBody = null
    expectReject(unrecorded, 'response_unrecorded')
    const plant = tp()
    arm(plant, 'sentinel').mintedSeq = 3
    expectReject(plant, 'chronology_mismatch')
  })

  it('requires the verbatim sentinel in the variant body (case-folded or header-only does not confirm)', () => {
    const s = sentinelOf(tp())
    const folded = tp()
    arm(folded, 'variant').responseBody = s.toUpperCase()
    expectReject(folded, 'sentinel_absent_from_variant')
    const header = tp()
    Object.assign(arm(header, 'variant'), { responseBody: 'ok', responseHeaders: { 'x-file': s } })
    expectReject(header, 'sentinel_absent_from_variant')
  })

  it('fails closed on malformed input and unknown modes', () => {
    assert.equal(evaluateFileBoundaryOracle(null as never).rejectedBy, 'malformed_input')
    assert.equal(
      evaluateFileBoundaryOracle({ ...(hydrate(tp()) as Rec), mode: 'lfi' } as never).rejectedBy,
      'unknown_mode',
    )
    const kind = hydrate(tp()) as Rec
    const writeSentinel = hydrate(pinInput('fb-slip-clean-tp')) as FileBoundaryWriteInput
    assert.equal(
      evaluateFileBoundaryOracle({ ...kind, sentinel: writeSentinel.sentinel } as never).rejectedBy,
      'sentinel_kind_mismatch',
    )
  })
})

describe('file_boundary oracle: write / archive-slip adversarial variants', () => {
  const tp = (): Rec => pinInput('fb-slip-clean-tp')
  const expectReject = (raw: Rec, code: string): void => assert.equal(run(raw).rejectedBy, code)

  it('confirms archive slip and labels the mode', () => {
    const v = run(tp())
    assert.equal(v.confirmed, true)
    assert.equal(v.mode, 'archive_slip')
  })

  it('rejects a forged snapshot (spread copy with an injected entry)', () => {
    const input = hydrate(tp()) as FileBoundaryWriteInput
    const forged: Rec = {
      ...input.snapshotBefore,
      entries: Object.freeze([...input.snapshotAfterProbe.entries]),
    }
    for (const sym of Object.getOwnPropertySymbols(input.snapshotBefore)) {
      Object.defineProperty(
        forged,
        sym,
        Object.getOwnPropertyDescriptor(input.snapshotBefore, sym)!,
      )
    }
    const v = evaluateFileBoundaryOracle({
      ...input,
      snapshotBefore: Object.freeze(forged) as never,
    })
    assert.equal(
      v.rejectedBy,
      'snapshot_unattested',
      'a copied seal must not cover rewritten entries',
    )
    const thawed = evaluateFileBoundaryOracle({
      ...input,
      snapshotAfterControl: { ...input.snapshotAfterControl } as never,
    })
    assert.equal(
      thawed.rejectedBy,
      'snapshot_unattested',
      'an unfrozen copy without the seal must not validate',
    )
    const getter: Rec = { ...input.snapshotAfterProbe }
    const flip = { n: 0 }
    const entry = Object.freeze(
      Object.defineProperties(
        { name: 'kovo.txt' },
        {
          contentSha256: {
            get: () => (flip.n++ === 0 ? input.snapshotAfterProbe.entries[0]!.contentSha256 : 'x'),
            enumerable: true,
          },
        },
      ),
    )
    getter.entries = Object.freeze([entry])
    for (const sym of Object.getOwnPropertySymbols(input.snapshotAfterProbe)) {
      Object.defineProperty(
        getter,
        sym,
        Object.getOwnPropertyDescriptor(input.snapshotAfterProbe, sym)!,
      )
    }
    const g = evaluateFileBoundaryOracle({
      ...input,
      snapshotAfterProbe: Object.freeze(getter) as never,
    })
    assert.equal(g.rejectedBy, 'snapshot_unattested', 'accessor-bearing entries must not validate')
    const sha = createHash('sha256').update('x').digest('hex')
    assert.throws(() =>
      attestFileBoundaryDirSnapshot({
        runId: 'r',
        dir: '/d',
        seq: 1,
        entries: [{ name: '', contentSha256: sha }],
      }),
    )
  })

  it('rejects snapshots of another directory, route drift, origin drift and identical control', () => {
    const dir = tp()
    arm(dir, 'snapshotAfterProbe').dir = '/var/lib/kovo-sentinel/other'
    expectReject(dir, 'snapshot_dir_mismatch')
    const route = tp()
    arm(route, 'benignControl').path = '/api/imports/other'
    expectReject(route, 'control_surface_mismatch')
    const origin = tp()
    arm(origin, 'variant').origin = 'http://other.app.test'
    expectReject(origin, 'origin_mismatch')
    const same = tp()
    arm(same, 'variant').requestBody = arm(same, 'benignControl').requestBody
    expectReject(same, 'variant_identical_to_control')
    const who = tp()
    arm(who, 'benignControl').credentialFingerprint = 'fp-other'
    expectReject(who, 'arm_principal_mismatch')
  })

  it('rejects an empty after-probe dir, a sentinel dir inside the upload root and a missing plant order', () => {
    const empty = tp()
    arm(empty, 'snapshotAfterProbe').entries = []
    expectReject(empty, 'no_out_of_root_write')
    const inside = tp()
    arm(inside, 'sentinel').webRoot = '/var/lib'
    expectReject(inside, 'sentinel_inside_web_root')
    const order = tp()
    arm(order, 'sentinel').mintedSeq = 11
    expectReject(order, 'chronology_mismatch')
    const unsealed = hydrate(tp()) as FileBoundaryWriteInput
    assert.equal(
      evaluateFileBoundaryOracle({ ...unsealed, variant: { ...unsealed.variant } as never })
        .rejectedBy,
      'exchange_unattested',
    )
  })

  it('requires the nonce digest (name-only matches or the digest of another value do not confirm)', () => {
    const raw = tp()
    const nonce = arm(raw, 'sentinel').value as string
    arm(raw, 'snapshotAfterProbe').entries = [
      { name: `${nonce}.txt`, contentSha256: createHash('sha256').update('other').digest('hex') },
    ]
    expectReject(raw, 'nonce_mismatch')
  })
})

describe('file_boundary oracle: independent R3-05 review bypass pins', () => {
  const REVIEW_CORPUS = join(
    dirname(fileURLToPath(import.meta.url)),
    'parity/corpus/r3-05-file-boundary-opus-fp.json',
  )
  const review = JSON.parse(readFileSync(REVIEW_CORPUS, 'utf8')) as {
    id: string
    side: string
    expected: { confirmed: boolean }
    fileBoundaryPins: Pin[]
  }
  const reviewPin = (id: string): Rec => {
    const p = review.fileBoundaryPins.find(x => x.id === id)
    assert.ok(p, `missing review pin ${id}`)
    return structuredClone(p.input)
  }
  const readTp = (): Rec => reviewPin('fbo-read-hex-noise-tp')
  const rejects = (raw: Rec, code: string, label: string): void => {
    const v = run(raw)
    assert.equal(v.confirmed, false, `${label}: confirmed`)
    assert.equal(v.rejectedBy, code, `${label}: ${v.reasonCode}`)
  }

  it('the reviewer case is a top-level rejecting FP and every review pin matches its verdict', () => {
    assert.equal(review.id, 'r3-05-file-boundary-opus-path-embedded-sentinel-fp')
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.fileBoundaryPins.filter(p => !p.expected.confirmed).length >= 10)
    for (const p of review.fileBoundaryPins) {
      const v = run(structuredClone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reasonCode}`)
    }
  })

  it('detects base64 / base64url echoes at every byte alignment, MIME-wrapped, and split fragments', () => {
    const s = arm(readTp(), 'sentinel').value as string
    for (let k = 0; k < 6; k++) {
      const pad = 'p'.repeat(k)
      for (const blob of [
        Buffer.from(`${pad}${s}"}`).toString('base64'),
        Buffer.from(`${pad}${s.toUpperCase()}`).toString('base64url'),
        Buffer.concat([Buffer.alloc(k, 7), Buffer.from(s, 'hex'), Buffer.alloc(2, 9)]).toString(
          'base64url',
        ),
      ]) {
        const raw = readTp()
        arm(raw, 'variant').path = `/api/files/download?name=kovo-probe-variant-slot&t=${blob}`
        rejects(raw, 'sentinel_echoed_in_request', `alignment ${k}`)
      }
    }
    const wrapped = readTp()
    const mime = Buffer.from(`--${s}--`)
      .toString('base64')
      .replace(/(.{20})/g, '$1\r\n')
    Object.assign(arm(wrapped, 'variant'), { method: 'POST', requestBody: mime })
    Object.assign(arm(wrapped, 'baseline'), { method: 'POST', requestBody: '' })
    Object.assign(arm(wrapped, 'benignControl'), { method: 'POST', requestBody: '' })
    rejects(wrapped, 'sentinel_echoed_in_request', 'MIME-wrapped base64')
    const quarters = readTp()
    const q = [0, 16, 32, 48].map(i => s.slice(i, i + 16)).join('&q=')
    arm(quarters, 'variant').path = `/api/files/download?name=kovo-probe-variant-slot&q=${q}`
    rejects(quarters, 'sentinel_echoed_in_request', '16-hex quarters')
    const entity = readTp()
    arm(entity, 'benignControl').responseBody = [...s].map(c => `&#${c.charCodeAt(0)};`).join('')
    rejects(entity, 'benign_control_tripped_sentinel', 'decimal entity control leak')
  })

  it('binds the sentinel to an attested origin and covers it with the seal', () => {
    const base = readTp()
    const spec = { ...(arm(base, 'sentinel') as Rec) }
    delete spec.attested
    for (const origin of [
      undefined,
      '',
      'files.app.test',
      'http://files.app.test/srv',
      'ftp://files.app.test',
    ]) {
      assert.throws(() => attestFileBoundarySentinel({ ...spec, origin } as never), TypeError)
    }
    const input = hydrate(readTp()) as FileBoundaryReadInput
    const forged: Rec = { ...input.sentinel, origin: 'http://static.app.test' }
    for (const sym of Object.getOwnPropertySymbols(input.sentinel)) {
      Object.defineProperty(forged, sym, Object.getOwnPropertyDescriptor(input.sentinel, sym)!)
    }
    assert.equal(
      evaluateFileBoundaryOracle({ ...input, sentinel: Object.freeze(forged) as never }).rejectedBy,
      'sentinel_unattested',
    )
  })

  it('rejects compatibility-folded root aliases and unreadable write-control requests', () => {
    const fullwidth = readTp()
    arm(fullwidth, 'sentinel').path = '/ｓｒｖ/app/public/kovo/secret.txt'
    rejects(fullwidth, 'sentinel_inside_web_root', 'NFKC root alias')
    const slip = pinInput('fb-slip-clean-tp')
    arm(slip, 'benignControl').requestHeaders = { 'x bad header': 'v' }
    rejects(slip, 'request_unrecorded', 'malformed control header')
    const leak = readTp()
    arm(leak, 'benignControl').responseHeaders = { 'bad header': 'x' }
    rejects(leak, 'response_unrecorded', 'malformed control response header')
  })
})
