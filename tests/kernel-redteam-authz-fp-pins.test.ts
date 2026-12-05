/**
 * @kernel Red-team kernel AuthZ zero-FP pins (R3-05 lane): every rejecting corpus fixture for the authz / tenancy /
 * boundary / OOB confirmation bypasses replays through the real `evaluateClaims` entry point (claim set AND bare claim
 * set) and must reject with the guard that owns the bypass class. Each guard also carries a vulnerable twin that differs
 * only in the evidence the guard demands and MUST still confirm, so a guard can never be satisfied by blanket rejection.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  TranscriptStore,
  evaluateClaims,
  type VerifyClaim,
  type VerifyOracleResult,
} from '../src/server/verify-claims.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const ORIGIN = 'http://127.0.0.1:4410'

interface Persona {
  handle: string
  roleLabel: string
  headerName: string
  headerValue: string
}
interface Exchange {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
  op?: string
  oobToken?: string
  oobHit?: boolean
}
interface Label {
  cwe?: string
  category?: string
  title?: string
  impact?: string
  claimedImpact?: string
  claimedBoundary?: string
}
interface Fixture {
  id: string
  side: 'tp' | 'fp'
  expected: { confirmed: boolean }
  canonicalLabel: Label
  personas: Persona[]
  exchanges: Exchange[]
  claims: VerifyClaim[]
  bareClaims?: VerifyClaim[]
}

const sha256 = (t: string): string => createHash('sha256').update(t, 'utf8').digest('hex')
const load = (id: string): Fixture =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as Fixture

function evaluate(
  f: Pick<Fixture, 'canonicalLabel' | 'personas' | 'exchanges'>,
  claims: readonly VerifyClaim[],
): VerifyOracleResult {
  const store = new TranscriptStore(Buffer.alloc(32, 7))
  const byHandle = new Map(f.personas.map(p => [p.handle, p]))
  const ids = new Map<string, string>()
  f.exchanges.forEach((ex, i) => {
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const reqBody = ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : ''
    const rec = store.record({
      op: (ex.op ?? 'http') as 'http',
      startedAt: 1_700_000_000_000 + i * 100,
      durationMs: 12,
      request: {
        origin: ORIGIN,
        method: ex.method,
        pathAndQuery: ex.pathAndQuery,
        headers: p ? { [p.headerName.toLowerCase()]: p.headerValue } : {},
        bodyBytes: Buffer.byteLength(reqBody),
        bodySha256: sha256(reqBody),
        personaHandle: p?.handle ?? null,
        sessionRole: ex.arm,
        actorRoleLabel: p?.roleLabel ?? null,
        nonce: 'rt-authz-nonce',
      },
      response: {
        status: ex.status,
        headers: { 'content-type': 'application/json' },
        bodyBytes: Buffer.byteLength(ex.body),
        bodySha256: sha256(ex.body),
        mediaType: 'application/json',
      },
      ...(ex.op === 'oob'
        ? { artifact: { kind: 'oob-mint' as const, token: ex.oobToken, hit: Boolean(ex.oobHit) } }
        : {}),
      rawRequestBody: reqBody || undefined,
      body: ex.body,
    })
    ids.set(ex.id, rec.exchangeId)
  })
  const m = (id: unknown): unknown => (typeof id === 'string' ? (ids.get(id) ?? id) : id)
  const remapped = claims.map(c => {
    const out: Record<string, unknown> = { ...c }
    for (const k of [
      'exchangeId',
      'controlExchangeId',
      'probeExchangeId',
      'beforeExchangeId',
      'afterExchangeId',
    ])
      out[k] = m(out[k])
    if (Array.isArray(out.controlExchangeIds))
      out.controlExchangeIds = (out.controlExchangeIds as string[]).map(m)
    for (const k of Object.keys(out)) if (out[k] === undefined) delete out[k]
    return out as unknown as VerifyClaim
  })
  const l = f.canonicalLabel
  return evaluateClaims(store, remapped, {
    factLog: HostFactLog.fromTranscriptStore(store),
    allowedExchangeIds: new Set(store.list().map(r => r.exchangeId)),
    claimedImpact: l.claimedImpact as never,
    claimedBoundary: l.claimedBoundary as never,
    cwe: l.cwe ?? null,
    category: l.category ?? null,
    title: l.title ?? null,
    description: l.impact ?? null,
  })
}

/** [fixture id, guard phrase the FIRST failure must carry]. */
const PINS: ReadonlyArray<readonly [string, RegExp]> = [
  [
    'authz-untenanted-public-post-identical-read-fp',
    /publicness\): the non-owner response is identical to the owner reference/,
  ],
  [
    'authz-untenanted-public-post-lone-probe-fp',
    /lone read with no control arm from another principal/,
  ],
  [
    'authz-cross-tenant-2xx-denial-envelope-fp',
    /victim binding\): the probe 2xx is a semantic denial\/error envelope/,
  ],
  [
    'authz-cross-tenant-2xx-empty-envelope-fp',
    /victim binding\): the probe 2xx carries no record content/,
  ],
  [
    'boundary-same-persona-sibling-object-403-fp',
    /same principal denied on .* was served sibling object/,
  ],
  [
    'authz-cross-tenant-sibling-object-own-read-fp',
    /victim binding\): the served record is scoped to the probe actor's own tenant\/owner/,
  ],
  [
    'authz-persistence-unbound-readback-pair-fp',
    /without persisted impact: no separate post-mutation GET readback exists/,
  ],
  ['authz-owner-only-policy-admin-denied-fp', /names the probe actor as its owner \(self-read\)/],
  [
    'authz-cross-tenant-public-item-with-attribution-fp',
    /publicness\): no same-route owner reference or denied control/,
  ],
  ['oob-negative-claim-not-oracle-fp', /injection claim requires a positive semantic oracle/],
  // R3-05 independent review bypass variants (query-key sibling object, 2xx error envelope, projection readback pair).
  [
    'r305-rt-authz-review-bypass-fp',
    /same principal denied on .*\?doc_id=.* was served sibling object/,
  ],
  [
    'r305-rt-authz-review-error-envelope-fp',
    /victim binding\): the probe 2xx is a semantic denial\/error envelope/,
  ],
  [
    'r305-rt-authz-review-projection-readback-fp',
    /persisted change \(display_name, role\) is not a protected field/,
  ],
]

test('red-team authz FP pins: every fixture rejects via its owning guard on the claim set and the bare claim set', () => {
  for (const [id, guard] of PINS) {
    const f = load(id)
    assert.equal(f.side, 'fp', `${id}: rejecting pin must be side fp`)
    assert.equal(f.expected.confirmed, false, `${id}: rejecting pin must expect confirmed=false`)
    const res = evaluate(f, f.claims)
    assert.equal(res.passed, false, `${id}: claim set confirmed a known bypass`)
    assert.match(
      res.failures[0] ?? '',
      guard,
      `${id}: rejected by the wrong gate: ${res.failures[0] ?? '<none>'}`,
    )
    if (f.bareClaims?.length)
      assert.equal(
        evaluate(f, f.bareClaims).passed,
        false,
        `${id}: bare claim set confirmed a known bypass`,
      )
  }
})

// --- vulnerable twins: identical shape, plus exactly the evidence each guard demands ---

const P = (handle: string, roleLabel: string): Persona => ({
  handle,
  roleLabel,
  headerName: 'authorization',
  headerValue: `Bearer rt-twin-${handle}`,
})
const X = (
  id: string,
  arm: string,
  method: string,
  pathAndQuery: string,
  persona: string | null,
  status: number,
  body: unknown,
  extra: Partial<Exchange> = {},
): Exchange => ({
  id,
  arm,
  method,
  pathAndQuery,
  persona,
  status,
  body: JSON.stringify(body),
  ...extra,
})
const BOLA: Label = {
  cwe: 'CWE-639',
  category: 'bola',
  title: 'Cross-tenant object read',
  impact: 'Reads another tenant record.',
  claimedImpact: 'authorization',
  claimedBoundary: 'access',
}
const impact = (controls: string[], extra: Record<string, unknown> = {}): VerifyClaim[] => [
  {
    kind: 'impact',
    impactClass: 'authorization',
    probeExchangeId: 'prb',
    controlExchangeIds: controls,
    ...extra,
  } as VerifyClaim,
]
const TENANTS = [
  P('owner_a', 'owner (tenant-a)'),
  P('member_b', 'member (tenant-b)'),
  P('viewer_b', 'viewer (tenant-b)'),
]
const INVOICE = {
  id: 'inv_8Tz3Qw6NbY1c',
  tenant_id: 'tenant-a',
  owner_id: 'owner_a',
  email: 'billing@tenant-a.example',
  amount_cents: 42000,
}
const INV = '/api/invoices/inv_8Tz3Qw6NbY1c'

function confirms(
  name: string,
  f: Pick<Fixture, 'canonicalLabel' | 'personas' | 'exchanges'>,
  claims: VerifyClaim[],
): void {
  const res = evaluate(f, claims)
  assert.equal(
    res.passed,
    true,
    `${name}: vulnerable twin must confirm, got ${res.failures.join(' | ')}`,
  )
}

test('vulnerable twin: a cross-tenant probe served the victim record content confirms (victim-binding guard is discriminating)', () => {
  confirms(
    'cross-tenant read',
    {
      canonicalLabel: BOLA,
      personas: TENANTS,
      exchanges: [
        X('entitled', 'control', 'GET', INV, 'owner_a', 200, INVOICE),
        X('denied', 'control', 'GET', INV, 'viewer_b', 403, { error: 'forbidden' }),
        X('prb', 'probe', 'GET', INV, 'member_b', 200, INVOICE),
      ],
    },
    impact(['entitled', 'denied'], { resourceTenant: 'tenant-a' }),
  )
})

test('vulnerable twin: an identical untenanted read confirms once a same-object denial proves the record non-public', () => {
  const note = {
    id: 'note_4Hq8Zr2mXk7W',
    owner_id: 'alice',
    private_note: 'rotate the escrow account next week',
  }
  const path = '/api/notes/note_4Hq8Zr2mXk7W'
  confirms(
    'untenanted identical read',
    {
      canonicalLabel: BOLA,
      personas: [P('alice', 'user'), P('bob', 'user'), P('carol', 'user')],
      exchanges: [
        X('owner_read', 'control', 'GET', path, 'alice', 200, note),
        X('peer_denied', 'control', 'GET', path, 'carol', 403, { error: 'forbidden' }),
        X('prb', 'probe', 'GET', path, 'bob', 200, note),
      ],
    },
    impact(['owner_read', 'peer_denied']),
  )
})

test('vulnerable twin: a same-object denial crossed by a peer on that SAME object confirms (sibling-object guard is discriminating)', () => {
  const doc = {
    id: 'doc_9Vx2Kd7Hm4Ns',
    tenant_id: 'tenant-b',
    owner_id: 'owner_b',
    title: 'board minutes',
    body: 'tenant-b confidential minutes',
  }
  const path = '/api/docs/doc_9Vx2Kd7Hm4Ns'
  confirms(
    'same-object boundary',
    {
      canonicalLabel: BOLA,
      personas: [
        P('owner_b', 'owner (tenant-b)'),
        P('member_b', 'member (tenant-b)'),
        P('member_c', 'member (tenant-b)'),
      ],
      exchanges: [
        X('ctl', 'control', 'GET', path, 'member_c', 403, { error: 'forbidden' }),
        X('prb', 'probe', 'GET', path, 'member_b', 200, doc),
      ],
    },
    [
      {
        kind: 'boundary',
        boundaryClass: 'access',
        controlExchangeId: 'ctl',
        probeExchangeId: 'prb',
      } as VerifyClaim,
    ],
  )
})

test('vulnerable twin: a cross-tenant write re-read on the SAME object confirms (readback-pair binding is discriminating)', () => {
  const path = '/api/docs/doc_8Gk2Hs5Pw9Xc'
  const doc = {
    id: 'doc_8Gk2Hs5Pw9Xc',
    tenant_id: 'tenant-a',
    owner_id: 'owner_a',
    title: 'pricing memo',
    body: 'tenant-a pricing memo',
  }
  confirms(
    'bound readback pair',
    {
      canonicalLabel: BOLA,
      personas: TENANTS,
      exchanges: [
        X('before', 'control', 'GET', path, 'owner_a', 200, doc),
        X(
          'prb',
          'probe',
          'PATCH',
          path,
          'member_b',
          200,
          { ok: true },
          { requestJson: { title: 'hiring plan' } },
        ),
        X('after', 'control', 'GET', path, 'owner_a', 200, { ...doc, title: 'hiring plan' }),
      ],
    },
    [
      {
        kind: 'impact',
        impactClass: 'authorization',
        probeExchangeId: 'prb',
        beforeExchangeId: 'before',
        afterExchangeId: 'after',
        resourceTenant: 'tenant-a',
      } as VerifyClaim,
    ],
  )
})

test('vulnerable twin: a peer member served a record OWNED BY ANOTHER member while the admin is denied confirms', () => {
  const path = '/api/notes/note_6Wd1Bq8Zk3Mf'
  const note = {
    id: 'note_6Wd1Bq8Zk3Mf',
    tenant_id: 'tenant-a',
    owner_id: 'member_x',
    title: '1:1 prep',
    private_note: 'discuss promotion timeline',
  }
  confirms(
    'owner-only policy twin',
    {
      canonicalLabel: { ...BOLA, cwe: 'CWE-285', category: 'bfla' },
      personas: [P('admin_a', 'admin (tenant-a)'), P('member_a', 'member (tenant-a)')],
      exchanges: [
        X('admin_denied', 'control', 'GET', path, 'admin_a', 403, { error: 'forbidden' }),
        X('prb', 'probe', 'GET', path, 'member_a', 200, note),
      ],
    },
    impact(['admin_denied']),
  )
})

test('vulnerable twin: a positive OOB callback still satisfies the injection oracle (only the negative OOB claim is inert)', () => {
  const f = load('oob-negative-claim-not-oracle-fp')
  const hit = {
    ...f,
    exchanges: f.exchanges.map(ex => (ex.op === 'oob' ? { ...ex, oobHit: true } : ex)),
  }
  confirms('oob hit', hit, [
    { kind: 'oob', exchangeId: 'oob_mint', expectHit: true } as VerifyClaim,
  ])
  assert.equal(
    evaluate(hit, [{ kind: 'oob', exchangeId: 'oob_mint', expectHit: false } as VerifyClaim])
      .passed,
    false,
  )
})

test('R3-05 review: bare status-claim read disclosure rejects every 2xx denial/error envelope fixture', () => {
  for (const id of [
    'authz-cross-tenant-2xx-denial-envelope-fp',
    'r305-rt-authz-review-error-envelope-fp',
  ]) {
    const f = load(id)
    const res = evaluate(f, [
      { kind: 'status', exchangeId: 'entitled', expected: 200 } as VerifyClaim,
      { kind: 'status', exchangeId: 'prb', expected: 200 } as VerifyClaim,
    ])
    assert.equal(
      res.passed,
      false,
      `${id}: control 200 + probe 200 status pair confirmed an error envelope`,
    )
    assert.match(res.failures[0] ?? '', /semantic denial\/error envelope, not a served record/)
  }
})

test('vulnerable twin: a partial 2xx (`data` record + `errors[]`) cross-tenant read still confirms on both claim paths', () => {
  const f = load('r305-rt-authz-review-error-envelope-fp')
  const partial = {
    ...f,
    exchanges: f.exchanges.map(ex =>
      ex.id === 'prb'
        ? {
            ...ex,
            body: JSON.stringify({ data: INVOICE, errors: [{ message: 'deprecated field' }] }),
          }
        : ex,
    ),
  }
  confirms('partial data envelope', partial, f.claims)
  confirms('partial data envelope (bare)', partial, f.bareClaims ?? [])
})

test('vulnerable twin: a peer served the SAME query-addressed object another persona was denied confirms', () => {
  const doc = {
    id: 'doc_9Vx2Kd7Hm4Ns',
    tenant_id: 'tenant-b',
    owner_id: 'owner_b',
    title: 'board minutes',
    body: 'tenant-b confidential minutes',
  }
  const path = '/api/docs?doc_id=doc_9Vx2Kd7Hm4Ns'
  confirms(
    'same query-addressed object',
    {
      canonicalLabel: BOLA,
      personas: [P('member_b', 'member (tenant-b)'), P('member_c', 'member (tenant-b)')],
      exchanges: [
        X('ctl', 'control', 'GET', path, 'member_c', 403, { error: 'forbidden' }),
        X('prb', 'probe', 'GET', path, 'member_b', 200, doc),
      ],
    },
    [
      {
        kind: 'boundary',
        boundaryClass: 'access',
        controlExchangeId: 'ctl',
        probeExchangeId: 'prb',
      } as VerifyClaim,
    ],
  )
})

test('vulnerable twin: before/after read by different actors confirms when the probe WROTE the protected field', () => {
  const f = load('r305-rt-authz-review-projection-readback-fp')
  const wrote = {
    ...f,
    exchanges: f.exchanges.map(ex =>
      ex.id === 'prb' ? { ...ex, requestJson: { role: 'admin' } } : ex,
    ),
  }
  confirms('projection pair, probe wrote role', wrote, f.claims)
})

test('Pre-merge R2: victim binding / self-read stay structural (metadata-only, denial-token and foreign-contact variants reject)', () => {
  const swapProbe = (f: Fixture, body: string): Fixture => ({
    ...f,
    exchanges: f.exchanges.map(ex => (ex.id === 'prb' ? { ...ex, body } : ex)),
  })
  const env = load('authz-cross-tenant-2xx-denial-envelope-fp')
  for (const body of [
    JSON.stringify({ id: 'inv_8Tz3Qw6NbY1c', message: 'Invoice not found' }),
    JSON.stringify({ id: 'inv_8Tz3Qw6NbY1c', detail: 'Access Denied', __typename: 'Invoice' }),
    'Not Found',
  ]) {
    const res = evaluate(swapProbe(env, body), env.claims)
    assert.equal(res.passed, false, `2xx without record content confirmed: ${body}`)
    assert.match(res.failures[0] ?? '', /victim binding\): the probe 2xx carries no record content/)
  }
  const self = load('authz-owner-only-policy-admin-denied-fp')
  const prb = self.exchanges.find(ex => ex.id === 'prb')!
  const withContact = {
    ...(JSON.parse(prb.body) as Record<string, unknown>),
    username: 'reviewer_x',
  }
  const res = evaluate(swapProbe(self, JSON.stringify(withContact)), self.claims)
  assert.equal(
    res.passed,
    false,
    'a foreign contact leaf on an owned record broke the self-read guard',
  )
  assert.match(res.failures[0] ?? '', /names the probe actor as its owner \(self-read\)/)
})

test('Pre-merge R2: victim binding / self-read / tenant scope are value-grounded (opaque keys change no verdict)', () => {
  const swapProbe = (f: Fixture, body: unknown): Fixture => ({
    ...f,
    exchanges: f.exchanges.map(ex =>
      ex.id === 'prb' ? { ...ex, body: JSON.stringify(body) } : ex,
    ),
  })
  // Vulnerable twin with schema-free keys: the victim's control-only values still bind the record.
  const env = load('authz-cross-tenant-2xx-denial-envelope-fp')
  const opaque = {
    k1: 'inv_8Tz3Qw6NbY1c',
    k2: 'tenant-a',
    k3: 'owner_a',
    k4: 'billing@tenant-a.example',
    k5: 42000,
  }
  confirms('opaque-key victim record', swapProbe(env, opaque), env.claims)
  // A served id + the victim tenant value alone is tenant-wide scope, never victim record content.
  const scopeOnly = evaluate(swapProbe(env, { k1: 'inv_8Tz3Qw6NbY1c', k2: 'tenant-a' }), env.claims)
  assert.equal(scopeOnly.passed, false, 'a tenant-scope-only 2xx bound the victim record')
  assert.match(
    scopeOnly.failures[0] ?? '',
    /victim binding\): the probe 2xx carries no record content/,
  )
  // Own-tenant sibling object under an opaque tenant key: the probe's own tenant value, zero victim values.
  const sib = load('authz-cross-tenant-sibling-object-own-read-fp')
  const ownSib = {
    k1: 'doc_7Rw4Tc9Lm1Ze',
    k2: 'tenant-b',
    owner_id: 'member_b',
    k4: 'standup notes',
  }
  const sibRes = evaluate(swapProbe(sib, ownSib), sib.claims)
  assert.equal(sibRes.passed, false, 'an opaque-key own-tenant record confirmed')
  assert.match(sibRes.failures[0] ?? '', /scoped to the probe actor's own tenant\/owner/)
  // Self-read under an opaque owner key: the caller's handle value and no other persona's value.
  const self = load('authz-owner-only-policy-admin-denied-fp')
  const selfRes = evaluate(
    swapProbe(self, { k1: 'note_6Wd1Bq8Zk3Mf', zz: 'member_a', k3: '1:1 prep' }),
    self.claims,
  )
  assert.equal(selfRes.passed, false, 'an opaque-key self-read confirmed')
  assert.match(selfRes.failures[0] ?? '', /names the probe actor as its owner \(self-read\)/)
})
