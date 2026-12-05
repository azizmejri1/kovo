// @kernel
/**
 * Kernel zero-FP fortress for the C13 non-authz custody oracles `oob_custody` (`ssrf` / `xxe` / `blind_oob`) and
 * `browser_exec` (`xss_stored` / `xss_reflected` / `xss_dom`). Runs every `tests/parity/corpus/c13-fp-oob-xss-*.json`
 * `c13Pins` entry (rejecting FP variants + confirming clean twins) against the real oracle, plus edge-case guards.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateBrowserExec,
  type BrowserExecInput,
} from '../src/server/kernel/oracles/browser-exec.ts'
import {
  evaluateOobCustody,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(ROOT, 'tests', 'parity', 'corpus')
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'
const XSS_FILE = 'src/server/kernel/oracles/browser-exec.ts'

type Pin =
  | {
      id: string
      side: 'fp' | 'tp'
      oracle: 'oob_custody'
      input: OobCustodyInput
      expected: { confirmed: boolean; reasonCode: string }
    }
  | {
      id: string
      side: 'fp' | 'tp'
      oracle: 'browser_exec'
      input: BrowserExecInput
      expected: { confirmed: boolean; reasonCode: string }
    }
interface C13Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  paths: Record<string, boolean>
  c13Pins: Pin[]
}

const cases: C13Case[] = readdirSync(CORPUS_DIR)
  .filter(f => f.startsWith('c13-fp-oob-xss-') && f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C13Case)
const allPins = cases.flatMap(c => c.c13Pins)
/** Canonical single-hit TP twin per oracle (structured clone, so edge tests can spread-override freely). */
const TWIN_IDS = { oob_custody: 'stale-twin-in-window', browser_exec: 'clean-twin-silent' } as const
const tpPin = <O extends Pin['oracle']>(oracle: O) => {
  const p = allPins.find(x => x.id === TWIN_IDS[oracle] && x.side === 'tp' && x.oracle === oracle)
  assert.ok(p, `missing ${oracle} TP twin ${TWIN_IDS[oracle]}`)
  return structuredClone(p.input) as Extract<Pin, { oracle: O }>['input']
}
const runPin = (p: Pin) =>
  p.oracle === 'oob_custody' ? evaluateOobCustody(p.input) : evaluateBrowserExec(p.input)

describe('c13 corpus pins (@kernel)', () => {
  it('ships >= 6 rejecting FP corpus cases, each with FP variants and a confirming clean twin', () => {
    assert.ok(cases.length >= 6, `expected >= 6 c13-fp-oob-xss cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(Object.values(c.paths).filter(Boolean).length >= 2, `${c.id}: >= 2 entry points`)
      assert.ok(
        c.c13Pins.some(p => p.side === 'fp'),
        `${c.id}: needs an FP pin`,
      )
      assert.ok(
        c.c13Pins.some(p => p.side === 'tp'),
        `${c.id}: needs a clean twin`,
      )
    }
    const ids = allPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    assert.ok(allPins.filter(p => p.side === 'fp').length >= 6)
  })

  for (const c of cases) {
    for (const p of c.c13Pins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        assert.ok(
          c.covers.files.includes(p.oracle === 'oob_custody' ? OOB_FILE : XSS_FILE),
          `${c.id}: covers.files`,
        )
        assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
        const v = runPin(p)
        assert.deepEqual(
          { confirmed: v.confirmed, reasonCode: v.reasonCode },
          p.expected,
          `${p.id}: ${v.reason}`,
        )
        assert.ok(Object.isFrozen(v))
      })
    }
  }
})

const KEY = 'c13-parity-oob-custody-fixture-hmac-key-0001'
const sign = (runId: string, exId: string, origin: string, issued: number) =>
  `kovo-oob1.${issued}.${createHmac('sha256', KEY)
    .update(['kovo-oob1', runId, exId, origin, String(issued)].join('\0'))
    .digest('base64url')}`

describe('oob_custody edge guards (@kernel)', () => {
  it('confirms ssrf / xxe / blind_oob and rejects other classes', () => {
    for (const vulnClass of ['ssrf', 'xxe', 'blind_oob'])
      assert.equal(evaluateOobCustody({ ...tpPin('oob_custody'), vulnClass }).confirmed, true)
    for (const vulnClass of ['xss_reflected', 'rate_limit', '']) {
      assert.equal(
        evaluateOobCustody({ ...tpPin('oob_custody'), vulnClass }).reasonCode,
        'oob_unsupported_class',
      )
    }
  })

  it('rejects a replayed (already consumed) probe token', () => {
    const input = tpPin('oob_custody')
    const v = evaluateOobCustody({ ...input, consumedTokens: new Set([input.probe.token]) })
    assert.equal(v.reasonCode, 'oob_replayed')
  })

  it('rejects a token minted after the probe was sent', () => {
    const input = tpPin('oob_custody')
    const token = sign(
      input.runId,
      input.probe.exchangeId,
      input.probe.origin,
      input.probe.startedAtMs + 1,
    )
    const probe = {
      ...input.probe,
      token,
      oobHits: input.probe.oobHits.map(h => ({ ...h, token })),
    }
    assert.equal(evaluateOobCustody({ ...input, probe }).reasonCode, 'oob_token_minted_after_send')
  })

  it('rejects a wrong HMAC key and a collector hit for another token', () => {
    const input = tpPin('oob_custody')
    assert.equal(
      evaluateOobCustody({ ...input, hmacKey: 'c13-a-different-fixture-hmac-key-value-0002' })
        .reasonCode,
      'oob_bad_signature',
    )
    const probe = {
      ...input.probe,
      oobHits: input.probe.oobHits.map(h => ({ ...h, token: input.inertControl!.token })),
    }
    assert.equal(evaluateOobCustody({ ...input, probe }).reasonCode, 'oob_token_mismatch')
  })

  it('rejects a forged control token, an empty hit list, and malformed bounds', () => {
    const input = tpPin('oob_custody')
    const forged = sign(
      input.runId,
      'ex_some_other_exchange',
      input.probe.origin,
      input.inertControl!.startedAtMs - 10,
    )
    assert.equal(
      evaluateOobCustody({ ...input, inertControl: { ...input.inertControl!, token: forged } })
        .reasonCode,
      'oob_control_token_unverified',
    )
    assert.equal(
      evaluateOobCustody({ ...input, probe: { ...input.probe, oobHits: [] } }).reasonCode,
      'oob_no_hit',
    )
    assert.equal(
      evaluateOobCustody({ ...input, graceMs: 60_001 }).reasonCode,
      'oob_malformed_input',
    )
    assert.equal(
      evaluateOobCustody({ ...input, graceMs: Number.NaN }).reasonCode,
      'oob_malformed_input',
    )
    const swapped = { ...input, probe: { ...input.probe, carrierRole: 'inert' as const } }
    assert.equal(evaluateOobCustody(swapped).reasonCode, 'oob_malformed_input')
    const tooMany = {
      ...input.probe,
      oobHits: Array.from({ length: 65 }, () => input.probe.oobHits[0]!),
    }
    assert.equal(evaluateOobCustody({ ...input, probe: tooMany }).reasonCode, 'oob_malformed_input')
    assert.equal(
      evaluateOobCustody(null as unknown as OobCustodyInput).reasonCode,
      'oob_unsupported_class',
    )
  })

  it('bounds the control watch by the earliest confirming callback and is deterministic and non-mutating', () => {
    const input = tpPin('oob_custody')
    const first = input.probe.oobHits[0]!
    const late = { ...first, receivedAtMs: input.probe.endedAtMs + 14_000 }
    const probe = { ...input.probe, oobHits: [late, first] }
    const ctrl = {
      ...input.inertControl!,
      observedUntilMs:
        input.inertControl!.startedAtMs + (first.receivedAtMs - input.probe.startedAtMs),
    }
    const snapshot = JSON.stringify({ ...input, probe, inertControl: ctrl })
    const a = evaluateOobCustody({ ...input, probe, inertControl: ctrl })
    assert.equal(a.confirmed, true, a.reason)
    assert.equal(a.hitReceivedAtMs, first.receivedAtMs)
    assert.deepEqual(evaluateOobCustody({ ...input, probe, inertControl: ctrl }), a)
    assert.equal(JSON.stringify({ ...input, probe, inertControl: ctrl }), snapshot)
  })
})

describe('browser_exec edge guards (@kernel)', () => {
  it('confirms xss_dom without requiring the navigation to carry the payload', () => {
    const input = tpPin('browser_exec')
    const v = evaluateBrowserExec({
      ...input,
      vulnClass: 'xss_dom',
      probe: { ...input.probe, carriesNonce: false },
    })
    assert.equal(v.confirmed, true, v.reason)
  })

  it('rejects reflected XSS whose navigation did not carry the payload', () => {
    const input = tpPin('browser_exec')
    const v = evaluateBrowserExec({
      ...input,
      vulnClass: 'xss_reflected',
      probe: { ...input.probe, carriesNonce: false },
    })
    assert.equal(v.reasonCode, 'xss_reflected_navigation_lacks_payload')
  })

  it('rejects weak or non-base64url sink nonces and unsupported classes', () => {
    const input = tpPin('browser_exec')
    for (const nonce of [
      'short',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'c13SinkN0nce 7fQ2xLm9Rk4Tz8VbW3',
    ]) {
      const w = input.probe.witnesses.map(x => ({ ...x, nonce }))
      const v = evaluateBrowserExec({
        ...input,
        sinkNonce: { ...input.sinkNonce, nonce },
        probe: { ...input.probe, witnesses: w },
      })
      assert.equal(v.reasonCode, 'xss_weak_nonce', nonce)
    }
    assert.equal(
      evaluateBrowserExec({ ...input, vulnClass: 'ssrf' }).reasonCode,
      'xss_unsupported_class',
    )
    assert.equal(
      evaluateBrowserExec(undefined as unknown as BrowserExecInput).reasonCode,
      'xss_unsupported_class',
    )
  })

  it('rejects a witness outside the probe window, a probe on another origin, and a non-http target', () => {
    const input = tpPin('browser_exec')
    const w = input.probe.witnesses.map(x => ({ ...x, observedAtMs: input.probe.endedAtMs + 1 }))
    assert.equal(
      evaluateBrowserExec({ ...input, probe: { ...input.probe, witnesses: w } }).reasonCode,
      'xss_witness_out_of_navigation',
    )
    const elsewhere = { ...input.probe, origin: 'https://other.example.test' }
    assert.equal(
      evaluateBrowserExec({ ...input, probe: elsewhere }).reasonCode,
      'xss_malformed_input',
    )
    assert.equal(
      evaluateBrowserExec({ ...input, targetOrigin: 'javascript:void(0)' }).reasonCode,
      'xss_malformed_input',
    )
  })

  it('confirms when one well-formed witness accompanies malformed ones, and is deterministic and non-mutating', () => {
    const input = tpPin('browser_exec')
    const good = input.probe.witnesses[0]!
    const probe = {
      ...input.probe,
      witnesses: [
        { ...good, context: 'console' },
        { ...good, origin: 'https://evil.example.net' },
        good,
      ],
    }
    const snapshot = JSON.stringify(probe)
    const v = evaluateBrowserExec({ ...input, probe })
    assert.equal(v.confirmed, true, v.reason)
    assert.deepEqual(evaluateBrowserExec({ ...input, probe }), v)
    assert.equal(JSON.stringify(probe), snapshot)
  })

  it('rejects a clean twin that reuses the probe navigation id', () => {
    const input = tpPin('browser_exec')
    const cleanTwin = { ...input.cleanTwin!, navigationId: input.probe.navigationId }
    assert.equal(
      evaluateBrowserExec({ ...input, cleanTwin }).reasonCode,
      'xss_clean_twin_not_same_page',
    )
  })
})
