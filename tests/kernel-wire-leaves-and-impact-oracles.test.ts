// @kernel
/**
 * Canonical protocol-agnostic `extractWireLeaves()` codec + the three universal impact oracles (header contract,
 * temporal revocation, economic conservation). Runs every `tests/parity/corpus/{,r305-,bh6-}c23-*.json` `c23Pins` entry (rejecting FP
 * variants + confirming clean twins) through `evaluateUniversalImpact`, the `evaluateV8OracleFamily` production seam, and
 * the `createKernel()` facade, plus codec parity / adversarial-payload guards.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import {
  evaluateHeaderContract,
  type HeaderContractInput,
} from '../src/server/kernel/oracles/header-contract.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  createHostRevocationWitness,
  evaluateTemporalRevocation,
  type RevocationClaims,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  UNIVERSAL_IMPACT_V8_FAMILY,
  evaluateUniversalImpact,
  type UniversalImpactInput,
  type UniversalImpactOracleId,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  MAX_WIRE_BODY_CHARS,
  MAX_WIRE_LEAVES,
  extractWireLeafSet,
  exchangeSurface,
  extractWireLeaves,
  sealWitnessedWireExchange,
  walkJsonLeaves,
  witnessedExchangeError,
  wireLeafNumberAt,
  wireLeafValueDigest,
  type WireLeaf,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { evaluateV8OracleFamily, type V8OracleFamily } from '../src/server/v8-oracle-families.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const T = 'https://app.target.test',
  C = 'https://kovo-canary-7f3a9c.invalid'

/**
 * Replace every JSON `witness` handle with a symbol-branded host witness (`null` leaves the record unwitnessed): exchange
 * records are host-sealed, revocation attestations go through `createHostRevocationWitness`.
 */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  if (typeof id === 'string' && 'revocationEventId' in v)
    return createHostRevocationWitness(id, v as unknown as RevocationClaims) as V
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}
const pairs = (leaves: readonly WireLeaf[]): string[] => leaves.map(l => `${l.path}=${l.value}`)
/** Strongest post-brand forgery: a spread copy with one field rewritten that carries the original seal digest along. */
function forgeAfterBrand<V extends object>(sealed: V, set: Record<string, unknown>): V {
  const forged: Record<PropertyKey, unknown> = { ...sealed, ...set }
  for (const sym of Object.getOwnPropertySymbols(sealed))
    Object.defineProperty(forged, sym, Object.getOwnPropertyDescriptor(sealed, sym)!)
  return Object.freeze(forged) as V
}
interface TamperStep {
  at: string[]
  set: Record<string, unknown>
}
/** Apply `tamperAfterBrand` steps (paths relative to `request.input`) to an already-branded request. */
function tamperAfterBrand(
  req: UniversalImpactInput,
  steps: readonly TamperStep[] = [],
): UniversalImpactInput {
  for (const { at, set } of steps) {
    let parent = (req as unknown as { input: Record<string, unknown> }).input
    for (const k of at.slice(0, -1)) parent = parent[k] as Record<string, unknown>
    parent[at.at(-1)!] = forgeAfterBrand(parent[at.at(-1)!] as object, set)
  }
  return req
}

interface C23Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: UniversalImpactOracleId
  request: UniversalImpactInput
  expected: { confirmed: boolean; rejectedBy: string | null }
  tamperAfterBrand?: TamperStep[]
}
interface C23Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  paths: Record<string, boolean>
  c23Pins: C23Pin[]
}
const cases: C23Case[] = readdirSync(CORPUS_DIR)
  .filter(f => /^(?:r305-|bh6-)?c23-.*\.json$/.test(f))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C23Case)

describe('c23 universal impact corpus pins (@kernel)', () => {
  it('ships >= 12 rejecting FP cases, each with FP variants and a confirming clean twin over >= 2 entry points', () => {
    assert.ok(cases.length >= 12, `expected >= 12 c23 cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(Object.values(c.paths).filter(Boolean).length >= 2, `${c.id}: >= 2 entry points`)
      assert.ok(
        c.c23Pins.some(p => p.side === 'fp'),
        `${c.id}: needs an FP pin`,
      )
      assert.ok(
        c.c23Pins.some(p => p.side === 'tp'),
        `${c.id}: needs a clean twin`,
      )
      assert.ok(
        c.covers.files.includes('src/server/kernel/wire-leaves.ts'),
        `${c.id}: covers the wire codec`,
      )
    }
  })

  for (const c of cases) {
    for (const p of c.c23Pins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        const req = tamperAfterBrand(brand(p.request), p.tamperAfterBrand)
        const v = evaluateUniversalImpact(req)
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
        assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
        assert.equal(v.oracleId, p.oracle)
        assert.ok(Object.isFrozen(v))
        // Seam parity: the production V8 family dispatcher and the kernel facade relay the same verdict.
        const fam = evaluateV8OracleFamily(UNIVERSAL_IMPACT_V8_FAMILY[p.oracle] as V8OracleFamily, {
          universalImpact: req,
        })
        assert.equal(fam.satisfied, v.confirmed, `${p.id}: v8 seam parity (${fam.reason})`)
        assert.equal(
          createKernel().evaluateUniversalImpact(req).confirmed,
          v.confirmed,
          `${p.id}: kernel facade parity`,
        )
        // Deserialized JSON can never carry the host witness brand: the raw pin must never confirm.
        assert.equal(
          evaluateUniversalImpact(p.request).confirmed,
          false,
          `${p.id}: unbranded JSON must not confirm`,
        )
      })
    }
  }
})

describe('extractWireLeaves: canonical paths across wire formats', () => {
  it('JSON objects, root arrays, and non-identifier keys', () => {
    assert.deepEqual(
      pairs(
        extractWireLeaves({
          body: '{"a":[{"b":1}],"odd key":"x","t":true,"n":null}',
          contentType: 'application/json',
        }),
      ),
      ['json:$.a[0].b=1', 'json:$["odd key"]=x', 'json:$.t=true'],
    )
    assert.deepEqual(
      pairs(
        extractWireLeaves({ body: '[{"id":"u1"},"s",2]', contentType: 'application/problem+json' }),
      ),
      ['json:$[0].id=u1', 'json:$[1]=s', 'json:$[2]=2'],
    )
    assert.deepEqual(pairs(extractWireLeaves({ json: { k: 'v' } })), ['json:$.k=v'])
  })

  it('Next.js Flight rows (JSON rows, length-prefixed T rows with multibyte text) and mislabelled Flight', () => {
    const text = 'héllo\nworld'
    const body = `0:["$@1",["build"]]\n1:{"user":{"email":"a@b.test"}}\n2:T${Buffer.byteLength(text).toString(16)},${text}3:I["mod"]\n`
    const want = [
      'flight:0:$[0]=$@1',
      'flight:0:$[1][0]=build',
      'flight:1:$.user.email=a@b.test',
      `flight:2:$=${text}`,
    ]
    const declared = extractWireLeafSet({ body, contentType: 'text/x-component' })
    assert.equal(declared.bodyFormat, 'flight')
    assert.deepEqual(pairs(declared.leaves), want)
    const sniffed = extractWireLeafSet({ body, contentType: 'text/plain; charset=utf-8' })
    assert.equal(sniffed.bodyFormat, 'flight')
    assert.deepEqual(pairs(sniffed.leaves), want)
    assert.equal(sniffed.truncated, false)
  })

  it('Server-Sent Events with JSON data, event / id fields (last id persists), and no Content-Type', () => {
    const body =
      ': keepalive\nevent: update\nid: 7\ndata: {"balance":42}\n\ndata: plain\ndata: two\n\n'
    const s = extractWireLeafSet({ body })
    assert.equal(s.bodyFormat, 'sse')
    assert.deepEqual(pairs(s.leaves), [
      'sse:0:event=update',
      'sse:0:id=7',
      'sse:0:$.balance=42',
      'sse:1:id=7',
      'sse:1:$=plain\ntwo',
    ])
  })

  it('form-urlencoded and multipart (declared boundary and sniffed boundary)', () => {
    assert.deepEqual(
      pairs(
        extractWireLeaves({
          body: 'a=1&b=hello+world&c=%E2%9C%93',
          contentType: 'application/x-www-form-urlencoded',
        }),
      ),
      ['form:a=1', 'form:b=hello world', 'form:c=✓'],
    )
    assert.deepEqual(
      pairs(extractWireLeaves({ body: 'next=%2Fhome&x=1', contentType: 'text/plain' })),
      ['form:next=/home', 'form:x=1'],
    )
    const mp =
      '--BND\r\nContent-Disposition: form-data; name="title"\r\n\r\nHello\r\n--BND\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n' +
      'Content-Type: text/plain\r\n\r\nfile body\r\n--BND--\r\n'
    const declared = extractWireLeafSet({
      body: mp,
      contentType: 'multipart/form-data; boundary=BND',
    })
    assert.deepEqual(pairs(declared.leaves), ['multipart:title=Hello', 'multipart:f=file body'])
    assert.equal(declared.truncated, false)
    assert.deepEqual(pairs(extractWireLeaves({ body: mp })), [
      'multipart:title=Hello',
      'multipart:f=file body',
    ])
  })

  it('XML / SVG text + attributes; DOCTYPE entities are never expanded (no XXE)', () => {
    const xml =
      '<?xml version="1.0"?><!-- c --><root id="r&amp;1"><item>a &lt;b&gt; &#65;</item><item><![CDATA[x<y]]></item><e/></root>'
    assert.deepEqual(pairs(extractWireLeaves({ body: xml, contentType: 'application/xml' })), [
      'xml:/root/@id=r&1',
      'xml:/root/item=a <b> A',
      'xml:/root/item=x<y',
    ])
    const xxe = '<!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/hostname">]><r>&e;</r>'
    assert.deepEqual(pairs(extractWireLeaves({ body: xxe, contentType: 'text/xml' })), [
      'xml:/r=&e;',
    ])
    assert.deepEqual(
      pairs(
        extractWireLeaves({
          body: '<svg xmlns="http://www.w3.org/2000/svg"><title>t</title></svg>',
          contentType: 'image/svg+xml',
        }),
      ),
      ['xml:/svg/@xmlns=http://www.w3.org/2000/svg', 'xml:/svg/title=t'],
    )
    assert.equal(
      extractWireLeafSet({ body: '<html><br><p>x</p></html>', contentType: 'text/html' })
        .bodyFormat,
      'opaque',
    )
  })

  it('headers, Location, multi-value Set-Cookie, and mislabelled JSON', () => {
    const s = extractWireLeafSet({
      headers: {
        Location: 'https://x.test/a',
        'Set-Cookie': ['sid=abc; HttpOnly; SameSite=Lax', 'theme=dark'],
        'content-type': 'text/html',
      },
      body: ' {"ok":1} ',
    })
    assert.equal(s.bodyFormat, 'json')
    assert.deepEqual(pairs(s.leaves), [
      'hdr:content-type=text/html',
      'hdr:location=https://x.test/a',
      'cookie:sid=abc',
      'cookie:theme=dark',
      'json:$.ok=1',
    ])
  })
})

describe('extractWireLeaves: malformed / adversarial payloads fail closed', () => {
  it('over-deep JSON, oversized bodies, and leaf floods report truncation', () => {
    const deep = extractWireLeafSet({
      body: `${'['.repeat(500)}"x"${']'.repeat(500)}`,
      contentType: 'application/json',
    })
    assert.equal(deep.truncated, true)
    assert.equal(deep.leaves.length, 0)
    const big = extractWireLeafSet({
      body: `{"a":"${'x'.repeat(MAX_WIRE_BODY_CHARS)}"}`,
      contentType: 'application/json',
    })
    assert.deepEqual([big.truncated, big.bodyFormat, big.leaves.length], [true, 'opaque', 0])
    const flood = extractWireLeafSet({
      json: Array.from({ length: MAX_WIRE_LEAVES + 10 }, (_, i) => i),
    })
    assert.equal(flood.truncated, true)
    assert.equal(flood.leaves.length, MAX_WIRE_LEAVES)
  })

  it('cut Flight rows, unbalanced XML, and non-string header values never decode as complete', () => {
    assert.equal(
      extractWireLeafSet({ body: '0:{"a":1}\n1:T99,short', contentType: 'text/x-component' })
        .truncated,
      true,
    )
    assert.equal(
      extractWireLeafSet({ body: '<a><b>x</a>', contentType: 'application/xml' }).bodyFormat,
      'opaque',
    )
    assert.equal(extractWireLeafSet({ headers: { 'x-a': 5 as unknown as string } }).truncated, true)
    assert.equal(extractWireLeafSet({ body: 'plain words only' }).bodyFormat, 'opaque')
    assert.equal(
      extractWireLeafSet(null as unknown as Parameters<typeof extractWireLeafSet>[0]).truncated,
      true,
    )
  })

  it('prototype-shaped keys stay data (no pollution) and exotic getters fail the walk closed', () => {
    const leaves = extractWireLeaves({
      body: '{"__proto__":{"polluted":"yes"},"constructor":{"prototype":"p"}}',
      contentType: 'application/json',
    })
    assert.deepEqual(pairs(leaves), [
      'json:$.__proto__.polluted=yes',
      'json:$.constructor.prototype=p',
    ])
    assert.equal(({} as Record<string, unknown>).polluted, undefined)
    const hostile = {
      get boom(): string {
        throw new Error('getter')
      },
    }
    assert.deepEqual([walkJsonLeaves(hostile).ok, walkJsonLeaves(hostile).truncated], [false, true])
  })

  it('wireLeafNumberAt only accepts one strict numeric leaf', () => {
    const l = extractWireLeaves({ json: { a: 5, b: '12.50', c: '1e3', d: true, e: [1, 2] } })
    assert.deepEqual(
      ['json:$.a', 'json:$.b', 'json:$.c', 'json:$.d', 'json:$.missing'].map(p =>
        wireLeafNumberAt(l, p),
      ),
      [5, 12.5, null, null, null],
    )
    assert.equal(wireLeafNumberAt([...l, ...l], 'json:$.a'), null, 'ambiguous duplicate path')
  })
})

/** Seeded PRNG JSON trees for differential parity against the retired private walkers. */
function rng(seed: number): () => number {
  let s = seed >>> 0
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0
    return s / 2 ** 32
  }
}
function randomTree(r: () => number, depth: number): unknown {
  const x = r()
  if (depth > 8 || x < 0.35)
    return [null, 'v', ' pad ', 7, false, 'dup', '$action_id_x'][Math.floor(r() * 7)]
  if (x < 0.6)
    return Array.from({ length: Math.floor(r() * (r() < 0.1 ? 80 : 5)) }, () =>
      randomTree(r, depth + 1),
    )
  const o: Record<string, unknown> = {}
  for (let i = Math.floor(r() * 6); i > 0; i--)
    o[
      ['a', 'b', 'x.y', '$action_id_1', 'Zz', '__proto__'][Math.floor(r() * 6)]! +
        (r() < 0.3 ? i : '')
    ] = randomTree(r, depth + 1)
  return o
}
/** Verbatim pre-C23 tenancy-canary `collectArgLeaves` semantics (path keys normalised to canonical form). */
function legacyArgLeaves(
  node: unknown,
  pfx: string,
  lk: string,
  out: Map<string, { k: string; v: string }>,
  d = 0,
): boolean {
  const isEnvKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')
  if (d > 6 || out.size >= 256) return false
  if (node === null || node === undefined) return true
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') {
    out.set(pfx, { k: lk, v: String(node).trim() })
    return true
  }
  if (Array.isArray(node)) {
    if (node.length > 64) return false
    return node.every((x, i) => legacyArgLeaves(x, `${pfx}[${i}]`, lk, out, d + 1))
  }
  if (typeof node !== 'object') return false
  for (const k of Object.keys(node as Record<string, unknown>).sort()) {
    const seg = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) ? `.${k}` : `[${JSON.stringify(k)}]`
    if (
      !isEnvKey(k) &&
      !legacyArgLeaves((node as Record<string, unknown>)[k], pfx + seg, k, out, d + 1)
    )
      return false
  }
  return true
}
/** Verbatim pre-C23 baseline-disclosure `collectLeafValues` semantics. */
function legacyLeafValues(node: unknown, depth: number, out: Set<string>): void {
  if (depth > 5 || out.size >= 256 || node === null || node === undefined) return
  if (typeof node === 'string') {
    out.add(node.trim())
    return
  }
  if (typeof node !== 'object') return
  for (const x of Array.isArray(node)
    ? node.slice(0, 32)
    : Object.values(node as Record<string, unknown>))
    legacyLeafValues(x, depth + 1, out)
}

describe('walkJsonLeaves: differential parity with the migrated private walkers', () => {
  it('matches tenancy-canary arg-leaf semantics (fail mode, sorted keys, env keys skipped) on 400 seeded trees', () => {
    const r = rng(23)
    for (let i = 0; i < 400; i++) {
      const tree = randomTree(r, 0)
      const legacy = new Map<string, { k: string; v: string }>()
      const legacyOk = legacyArgLeaves(tree, '$', '', legacy)
      const walk = walkJsonLeaves(tree, {
        maxDepth: 6,
        maxLeaves: 256,
        maxArrayItems: 64,
        onOverflow: 'fail',
        sortKeys: true,
        skipKey: k => k.trim().toLowerCase().startsWith('$action_id_'),
      })
      assert.equal(walk.ok, legacyOk, `tree ${i}: ok parity`)
      if (!legacyOk) continue
      assert.deepEqual(
        walk.leaves.map(l => [l.path.slice('json:'.length), l.key, l.value.trim()]),
        [...legacy].map(([p, e]) => [p, e.k, e.v]),
        `tree ${i}`,
      )
    }
  })

  it('matches baseline-disclosure distinct-value semantics (truncate mode, shared Set budget) on 400 seeded trees', () => {
    const r = rng(1023)
    for (let i = 0; i < 400; i++) {
      const trees = [randomTree(r, 0), randomTree(r, 0)]
      const legacy = new Set<string>(),
        walked = new Set<string>()
      for (const t of trees) {
        legacyLeafValues(t, 0, legacy)
        walkJsonLeaves(t, {
          maxDepth: 5,
          maxLeaves: 256 - walked.size,
          maxArrayItems: 32,
          onOverflow: 'truncate',
          admit: l => {
            const v = l.value.trim()
            if (l.kind !== 'string' || walked.has(v)) return false
            walked.add(v)
            return true
          },
        })
      }
      assert.deepEqual([...walked], [...legacy], `tree ${i}`)
    }
  })
})

const w = (id: string) => createHostVerifiedExchangeWitness(id)
const xch = (
  id: string,
  seq: number,
  path: string,
  status: number | null,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: w(id),
    seq,
    origin: T,
    method: 'GET',
    path,
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })
/** Re-seal a variant derived from a sealed exchange (a bare spread drops the host seal). */
const reseal = (
  ex: WitnessedWireExchange,
  o: Partial<WitnessedWireExchange>,
): WitnessedWireExchange => sealWitnessedWireExchange({ ...ex, ...o })

describe('header contract oracle edge cases', () => {
  it('protocol-relative and backslash Locations resolve like a browser; non-http schemes reject', () => {
    const run = (loc: string) =>
      evaluateHeaderContract({
        mode: 'open_redirect',
        canaryOrigin: C,
        variantProbe: xch(
          'v',
          2,
          `/go?u=${encodeURIComponent('//kovo-canary-7f3a9c.invalid')}`,
          307,
          { responseHeaders: { location: loc } },
        ),
        benignControl: xch('c', 1, '/go?u=home', 302, { responseHeaders: { location: '/home' } }),
      })
    assert.equal(run('//kovo-canary-7f3a9c.invalid/x').confirmed, true)
    assert.equal(run('/\\kovo-canary-7f3a9c.invalid/x').confirmed, true)
    assert.equal(run('javascript:alert(1)').rejectedBy, 'redirect_location_not_canary_origin')
  })

  it('repeated ACAO headers and an Origin never sent by the probe reject', () => {
    const base: HeaderContractInput = {
      mode: 'cors_credentialed_read',
      canaryOrigin: C,
      victimRead: xch('v', 2, '/api/me', 200, {
        principal: 'victim',
        credentialFingerprint: 'fp',
        requestHeaders: { origin: C, authorization: 'Basic eDp5' },
        responseHeaders: {
          'access-control-allow-origin': [C, C],
          'access-control-allow-credentials': 'true',
        },
        responseBody: '{"email":"alice@corp.test"}',
      }),
      anonControl: xch('a', 1, '/api/me', 401, { responseBody: '{"error":"no"}' }),
    }
    assert.equal(evaluateHeaderContract(base).rejectedBy, 'cors_acao_not_canary_origin')
    const noOrigin = {
      ...base,
      victimRead: reseal(base.victimRead, { requestHeaders: { authorization: 'Basic eDp5' } }),
    }
    assert.equal(evaluateHeaderContract(noOrigin).rejectedBy, 'cors_request_origin_not_canary')
    const reflected = {
      ...base,
      victimRead: reseal(base.victimRead, {
        path: '/api/me?echo=alice@corp.test',
        responseHeaders: {
          'access-control-allow-origin': C,
          'access-control-allow-credentials': 'true',
        },
      }),
      anonControl: reseal(base.anonControl, { path: '/api/me?echo=alice@corp.test' }),
    }
    assert.equal(
      evaluateHeaderContract(reflected).rejectedBy,
      'cors_no_private_leaf_beyond_anonymous_control',
      'request-reflected values are never private',
    )
    assert.equal(wireLeafValueDigest(' alice@corp.test '), wireLeafValueDigest('alice@corp.test'))
  })
})

describe('temporal revocation oracle edge cases', () => {
  const auth = { authorization: 'Bearer t' }
  const notes = '{"notes":[{"body":"private plan v7"}]}'
  const input = (o: Partial<TemporalRevocationInput> = {}): TemporalRevocationInput => ({
    mode: 'same_surface_reuse',
    revocationKind: 'role_downgrade',
    revokedCredentialFingerprint: 'fp-t',
    baselineAuthRead: xch('b', 2, '/api/admin/notes', 200, {
      principal: 'v',
      credentialFingerprint: 'fp-t',
      requestHeaders: auth,
      responseBody: notes,
    }),
    revocationEvent: xch('r', 3, '/api/members/v/role', 200, {
      method: 'PATCH',
      principal: 'owner',
      credentialFingerprint: 'fp-owner',
    }),
    postRevokeReplay: xch('p', 4, '/api/admin/notes', 200, {
      principal: 'v',
      credentialFingerprint: 'fp-t',
      requestHeaders: auth,
      responseBody: notes,
    }),
    anonControl: xch('a', 1, '/api/admin/notes', 401, { responseBody: '{"error":"x"}' }),
    downgradedRoleControl: xch('d', 5, '/api/admin/notes', 403, {
      principal: 'v',
      credentialFingerprint: 'fp-fresh',
      responseBody: '{"error":"forbidden"}',
    }),
    revocationWitness: createHostRevocationWitness('rw', {
      revocationEventId: 'r',
      revokedCredentialFingerprint: 'fp-t',
      principal: 'v',
    }),
    ...o,
  })
  it('role_downgrade confirms only when a fresh downgraded credential is refused the same leaf', () => {
    assert.equal(evaluateTemporalRevocation(input()).confirmed, true)
    assert.equal(
      evaluateTemporalRevocation(input({ downgradedRoleControl: null })).rejectedBy,
      'downgraded_role_control_missing',
    )
    const entitled = xch('d', 5, '/api/admin/notes', 200, {
      principal: 'v',
      credentialFingerprint: 'fp-fresh',
      responseBody: notes,
    })
    assert.equal(
      evaluateTemporalRevocation(input({ downgradedRoleControl: entitled })).rejectedBy,
      'downgraded_role_still_entitled',
    )
  })
  it('a replay with a different credential header or principal never binds to the revoked credential', () => {
    const swapped = xch('p', 4, '/api/admin/notes', 200, {
      principal: 'v',
      credentialFingerprint: 'fp-t',
      requestHeaders: { authorization: 'Bearer other' },
      responseBody: notes,
    })
    assert.equal(
      evaluateTemporalRevocation(input({ postRevokeReplay: swapped })).rejectedBy,
      'replay_credential_binding_mismatch',
    )
    assert.equal(
      evaluateTemporalRevocation(input({ revokedCredentialFingerprint: 'fp-other' })).rejectedBy,
      'baseline_not_bound_to_revoked_credential',
    )
  })
})

describe('economic conservation oracle edge cases', () => {
  const bal = (id: string, seq: number, v: number) =>
    xch(id, seq, '/api/quota', 200, { responseBody: JSON.stringify({ quota: { left: v } }) })
  const mut = (id: string, seq: number, path = '/api/quota/consume') =>
    xch(id, seq, path, 200, { method: 'POST' })
  const input = (o: Partial<EconomicConservationInput> = {}): EconomicConservationInput => ({
    leafPath: 'json:$.quota.left',
    zeroInterveningMutations: true,
    serialTwin: {
      before: bal('sb', 1, 5),
      mutations: [mut('s1', 2), mut('s2', 3)],
      after: bal('sa', 4, 3),
    },
    concurrentBurst: {
      concurrency: 2,
      before: bal('bb', 5, 5),
      mutations: [mut('m1', 6), mut('m2', 7)],
      after: bal('ba', 8, 4),
    },
    ...o,
  })
  it('lost update confirms; interleaved windows, workload mismatch, and caller-declared reuse reject', () => {
    const ok = evaluateEconomicConservation(input())
    assert.deepEqual([ok.confirmed, ok.subRule], [true, 'lost_update'])
    const overlap = input({
      concurrentBurst: {
        concurrency: 2,
        before: bal('bb', 2, 5),
        mutations: [mut('m1', 6), mut('m2', 7)],
        after: bal('ba', 8, 4),
      },
    })
    assert.equal(evaluateEconomicConservation(overlap).rejectedBy, 'twin_windows_interleave')
    const other = input({
      concurrentBurst: {
        concurrency: 2,
        before: bal('bb', 5, 5),
        mutations: [mut('m1', 6), mut('m2', 7, '/api/other')],
        after: bal('ba', 8, 4),
      },
    })
    assert.equal(evaluateEconomicConservation(other).rejectedBy, 'twin_workload_mismatch')
    const reused = input({
      concurrentBurst: {
        concurrency: 2,
        before: bal('sb', 5, 5),
        mutations: [mut('m1', 6), mut('m2', 7)],
        after: bal('ba', 8, 4),
      },
    })
    assert.equal(
      evaluateEconomicConservation(reused).rejectedBy,
      'host_witness_reused_across_roles',
    )
    assert.equal(
      evaluateEconomicConservation(
        input({ concurrentBurst: { ...input().concurrentBurst, concurrency: 1 } }),
      ).rejectedBy,
      'burst_not_concurrent',
    )
    const restarted = input({
      concurrentBurst: {
        concurrency: 2,
        before: bal('bb', 5, 9),
        mutations: [mut('m1', 6), mut('m2', 7)],
        after: bal('ba', 8, 8),
      },
    })
    assert.equal(evaluateEconomicConservation(restarted).rejectedBy, 'twins_start_state_mismatch')
  })
})

describe('universal impact dispatcher & V8 seam', () => {
  it('rejects unknown oracles, family mismatches, and hostile input without throwing', () => {
    assert.equal(
      evaluateUniversalImpact({ oracle: 'nope' } as unknown as UniversalImpactInput).rejectedBy,
      'unknown_universal_impact_oracle',
    )
    const req = {
      oracle: 'header_contract',
      input: { mode: 'open_redirect' },
    } as unknown as UniversalImpactInput
    const mismatch = evaluateV8OracleFamily('temporal_revocation', { universalImpact: req })
    assert.deepEqual(
      [mismatch.satisfied, mismatch.reason, mismatch.family],
      [false, 'universal_impact_family_mismatch', 'temporal_revocation'],
    )
    const hostile = {
      oracle: 'economic_conservation',
      get input(): never {
        throw new Error('boom')
      },
    } as unknown as UniversalImpactInput
    assert.equal(evaluateUniversalImpact(hostile).rejectedBy, 'universal_impact_input_malformed')
    assert.equal(
      evaluateV8OracleFamily('cross_surface_pivot', { universalImpact: req }).satisfied,
      false,
    )
  })

  it('reads the oracle discriminant once: a flipping getter cannot confirm under another family', () => {
    const twin = cases
      .flatMap(c => c.c23Pins)
      .find(p => p.side === 'tp' && p.oracle === 'header_contract')!
    const real = brand(twin.request)
    assert.equal(evaluateUniversalImpact(real).confirmed, true)
    for (const family of ['temporal_revocation', 'economic_conservation'] as const) {
      const ids = [family, 'header_contract']
      let reads = 0
      const flipping = {
        get oracle() {
          return ids[Math.min(reads++, 1)]
        },
        input: real.input,
      } as unknown as UniversalImpactInput
      const fam = evaluateV8OracleFamily(family, { universalImpact: flipping })
      assert.equal(fam.satisfied, false, `${family}: ${fam.reason}`)
    }
    const throwing = {
      get oracle(): never {
        throw new Error('boom')
      },
    } as unknown as UniversalImpactInput
    assert.equal(evaluateUniversalImpact(throwing).rejectedBy, 'unknown_universal_impact_oracle')
  })
})

describe('witnessed exchange hardening (BH6-C23)', () => {
  const victim = () =>
    xch('v1', 2, '/api/me', 200, {
      principal: 'victim',
      credentialFingerprint: 'fp-v',
      requestHeaders: { authorization: 'Bearer t' },
      responseBody: '{"email":"alice@corp.test"}',
    })

  it('a sealed exchange is immutable and every post-brand copy / forgery fails closed', () => {
    const ex = victim()
    assert.equal(witnessedExchangeError(ex, 'x'), null)
    assert.ok(Object.isFrozen(ex) && Object.isFrozen(ex.requestHeaders))
    assert.throws(() => {
      ;(ex as { status: number | null }).status = 500
    }, TypeError)
    assert.equal(witnessedExchangeError({ ...ex }, 'x'), 'x_not_sealed', 'spread drops the seal')
    for (const set of [
      { status: 500 },
      { seq: 3 },
      { principal: 'mallory' },
      { credentialFingerprint: 'fp-m' },
      { responseBody: '{"email":"bob@corp.test"}' },
      { requestHeaders: { authorization: 'Bearer other' } },
    ]) {
      assert.equal(
        witnessedExchangeError(forgeAfterBrand(ex, set), 'x'),
        'x_not_sealed',
        JSON.stringify(set),
      )
    }
    const accessor = forgeAfterBrand(ex, {})
    const withGetter = Object.create(Object.prototype, {
      ...Object.getOwnPropertyDescriptors(accessor),
      status: { get: () => 200, enumerable: true },
    })
    assert.equal(
      witnessedExchangeError(Object.freeze(withGetter), 'x'),
      'x_not_sealed',
      'accessor fields',
    )
    assert.equal(
      witnessedExchangeError(reseal(ex, { status: 500 }), 'x'),
      null,
      'the host may re-seal',
    )
    assert.equal(
      witnessedExchangeError(JSON.parse(JSON.stringify(ex)), 'x'),
      'x_not_host_witnessed',
      'deserialized JSON',
    )
  })

  it('multiplexed operations on one URL are distinct surfaces; identical operations still match', () => {
    const op = (id: string, body: string, headers: Record<string, string> = {}) =>
      xch(id, 1, '/graphql', 200, {
        method: 'POST',
        requestBody: body,
        requestHeaders: { 'content-type': 'application/json', ...headers },
      })
    const me = '{"query":"query Me { me { email } }"}'
    const feed = '{"query":"query Feed { feed { title } }"}'
    assert.equal(
      exchangeSurface(op('a', me)),
      exchangeSurface(op('b', me, { authorization: 'Bearer t' })),
    )
    assert.notEqual(exchangeSurface(op('a', me)), exchangeSurface(op('b', feed)))
    assert.notEqual(
      exchangeSurface(op('a', '[]', { 'next-action': 'aa01' })),
      exchangeSurface(op('b', '[]', { 'next-action': 'bb02' })),
    )
    assert.equal(
      exchangeSurface(xch('g1', 1, '/api/me', 200)),
      exchangeSurface(xch('g2', 1, '/api/me', 200, { requestHeaders: { cookie: 'sid=1' } })),
    )
  })

  it('only a decisive anonymous control (2xx / 401 / 403 / same-site 3xx) supports a private-leaf claim', () => {
    const run = (status: number | null, o: Partial<WitnessedWireExchange> = {}) =>
      evaluateHeaderContract({
        mode: 'cors_credentialed_read',
        canaryOrigin: C,
        victimRead: reseal(victim(), {
          requestHeaders: { origin: C, authorization: 'Basic eDp5' },
          responseHeaders: {
            'access-control-allow-origin': C,
            'access-control-allow-credentials': 'true',
          },
        }),
        anonControl: xch('a1', 1, '/api/me', status, { responseBody: '{"error":"x"}', ...o }),
      }).rejectedBy
    for (const s of [401, 403]) assert.equal(run(s), null, String(s))
    for (const s of [null, 404, 429, 500, 503])
      assert.equal(run(s), 'anon_control_inconclusive', String(s))
    assert.equal(run(302, { responseHeaders: { location: '/login' } }), null, 'login bounce')
    assert.equal(
      run(302, { responseHeaders: { location: 'https://elsewhere.test/' } }),
      'anon_control_inconclusive',
      'external redirect',
    )
  })

  it('a revocation attestation binds event, credential and principal into the host brand', () => {
    const claims = { revocationEventId: 'r', revokedCredentialFingerprint: 'fp-t', principal: 'v' }
    const witness = createHostRevocationWitness('rw2', claims)
    assert.ok(Object.isFrozen(witness))
    assert.throws(
      () => createHostRevocationWitness('rw3', { ...claims, principal: ' ' }),
      TypeError,
    )
    const auth = { authorization: 'Bearer t' }
    const notes = '{"notes":[{"body":"private plan v7"}]}'
    const base: TemporalRevocationInput = {
      mode: 'same_surface_reuse',
      revocationKind: 'logout',
      revokedCredentialFingerprint: 'fp-t',
      baselineAuthRead: xch('b', 2, '/api/notes', 200, {
        principal: 'v',
        credentialFingerprint: 'fp-t',
        requestHeaders: auth,
        responseBody: notes,
      }),
      revocationEvent: xch('r', 3, '/api/logout', 204, {
        method: 'POST',
        principal: 'v',
        credentialFingerprint: 'fp-t',
        requestHeaders: auth,
      }),
      postRevokeReplay: xch('p', 4, '/api/notes', 200, {
        principal: 'v',
        credentialFingerprint: 'fp-t',
        requestHeaders: auth,
        responseBody: notes,
      }),
      anonControl: xch('a', 1, '/api/notes', 401, { responseBody: '{"error":"x"}' }),
    }
    assert.equal(
      evaluateTemporalRevocation({ ...base, revocationWitness: witness }).confirmed,
      true,
    )
    assert.equal(
      evaluateTemporalRevocation(base).rejectedBy,
      'revocation_effect_unwitnessed',
      'caller label alone',
    )
    for (const forged of [
      { ...witness, revokedCredentialFingerprint: 'fp-other' },
      { ...witness, principal: 'someone' },
      { ...witness, revocationEventId: 'b' },
      { ...claims, hostWitness: createHostVerifiedExchangeWitness('rw4') },
      { ...witness, hostWitness: w('b') },
    ]) {
      assert.equal(
        evaluateTemporalRevocation({ ...base, revocationWitness: forged }).rejectedBy,
        'revocation_effect_unwitnessed',
        JSON.stringify(forged),
      )
    }
  })
})
