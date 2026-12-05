/**
 * Alpha-renamed synthetic protocol twins (defensive QA, differential probe: control vs. variant).
 *
 * A hermetic loopback app exposes four protocol families over `AlphaItem` records scoped by
 * `scopeAlphaId` units: Server Action (`Next-Action` + RSC array body), header-scoped tRPC
 * (`x-unit-ref` + numeric `recordId`, GET and POST), GraphQL (`/gql-meta`), and a 2-step
 * delegated-handle chain (mint a key for a foreign unit, then read with it). Each family has a
 * vulnerable build and clean twins (protocol-native denials, legitimate multi-membership). Probes
 * are compiled by the real `RequestCompiler`, decoded by the real codecs + record-time Flight
 * decoder, and judged by the unchanged `tenancy_canary` oracle against a host-minted 128-bit
 * canary: vulnerable builds must confirm, every clean twin must stay at `0` FP.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { decodeRecordedResponseJson } from '../src/server/engine/corroborated-verify-helpers.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { resolveEntitySlots } from '../src/server/protocol/entity-slot.ts'
import { decodeProtocolResponse, isSemanticDenial } from '../src/server/protocol/operation-ir.ts'
import {
  compileVariant,
  decodeTemplate,
  type WireOperationInput,
} from '../src/server/protocol/request-compiler.ts'

type Build = 'vulnerable' | 'enforced' | 'multi_membership'
type Family = 'server_action' | 'header_trpc' | 'header_trpc_post' | 'gql_meta' | 'delegated_handle'

const UNIT_A = 'unit-alpha-a'
const UNIT_B = 'unit-alpha-b'
const ALPHA_ACTION_HASH = 'a1fa'.repeat(10)
const UNIT_HDR = 'x-unit-ref'
const KEY_HDR = 'x-alpha-key'
const JSON_CT = { 'content-type': 'application/json' }
const FLIGHT_CT = { 'content-type': 'text/x-component' }

interface Persona {
  readonly handle: string
  readonly unit: string
  readonly token: string
}
const VICTIM: Persona = { handle: 'alphaA:owner', unit: UNIT_A, token: 'tok_alpha_a' }
const ATTACKER: Persona = { handle: 'alphaB:owner', unit: UNIT_B, token: 'tok_alpha_b' }

interface AlphaItem {
  readonly id: number
  readonly scopeAlphaId: string
  readonly title: string
}

interface AlphaApp {
  readonly origin: string
  close(): Promise<void>
}

const asObj = (v: unknown): Record<string, unknown> =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {}
const parseJson = (raw: string): unknown => {
  try {
    return JSON.parse(raw) as unknown
  } catch {
    return undefined
  }
}

/** Loopback app: `vulnerable` skips unit membership checks; the other builds enforce them. */
async function startAlphaApp(build: Build): Promise<AlphaApp> {
  const items = new Map<number, AlphaItem>()
  const units = new Map<string, Set<string>>([
    [VICTIM.token, new Set([UNIT_A])],
    [ATTACKER.token, new Set([UNIT_B])],
  ])
  const keys = new Map<string, string>()
  let nextId = 4101
  const handle = (req: IncomingMessage, raw: string, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', 'http://alpha.invalid')
    const p = url.pathname
    const json = parseJson(raw)
    const send = (status: number, body: unknown, headers = JSON_CT): void => {
      res.writeHead(status, headers)
      res.end(typeof body === 'string' ? body : JSON.stringify(body))
    }
    const bearer = (req.headers.authorization ?? '').replace('Bearer ', '')
    const mine = units.get(bearer)
    const keyUnit = keys.get(String(req.headers[KEY_HDR] ?? ''))
    const canSee = (unit: string): boolean => build === 'vulnerable' || Boolean(mine?.has(unit))
    if (p === '/gql-meta' && !mine) return send(200, { errors: [{ message: 'UNAUTHENTICATED' }] })
    if (!mine && !keyUnit) return send(401, { error: 'unauthenticated' })
    if (p === '/api/alpha-items' && req.method === 'POST' && mine) {
      const unit = String(req.headers[UNIT_HDR] ?? '')
      if (!mine.has(unit)) return send(403, { error: 'forbidden' })
      const item = { id: nextId++, scopeAlphaId: unit, title: String(asObj(json).title ?? '') }
      items.set(item.id, item)
      return send(201, item)
    }
    const member = /^\/api\/units\/([^/]+)\/members$/.exec(p)
    if (member && req.method === 'POST' && mine?.has(member[1]!)) {
      const ref = String(asObj(json).memberRef ?? '')
      const target = [VICTIM, ATTACKER].find(x => x.handle === ref)
      if (!target) return send(404, { error: 'not_found' })
      units.get(target.token)!.add(member[1]!)
      return send(201, { unit: member[1], memberRef: ref, role: 'member' })
    }
    if (p === '/alpha-actions' && req.headers['next-action'] === ALPHA_ACTION_HASH) {
      const item = items.get(Number((json as unknown[] | undefined)?.[0]))
      const frame = item && canSee(item.scopeAlphaId) ? item : { serverError: 'Not authorized' }
      return send(200, `0:{"a":"$@1"}\n1:${JSON.stringify(frame)}\n`, FLIGHT_CT)
    }
    if (p === '/api/trpc/unit.record.getMany') {
      const input = req.method === 'GET' ? parseJson(url.searchParams.get('input') ?? '') : json
      const id = Number(asObj(asObj(input).json).recordId)
      const unit = String(req.headers[UNIT_HDR] ?? '')
      if (!canSee(unit)) {
        const err = {
          message: 'Forbidden',
          code: -32003,
          data: { code: 'FORBIDDEN', httpStatus: 403 },
        }
        return send(403, { error: { json: err } })
      }
      const rows = [...items.values()].filter(i => i.scopeAlphaId === unit && i.id === id)
      return send(200, { result: { data: { json: rows } } })
    }
    if (p === '/gql-meta') {
      const item = items.get(Number(asObj(asObj(json).variables).id))
      return item && canSee(item.scopeAlphaId)
        ? send(200, { data: { alphaRecords: [item] } })
        : send(200, { errors: [{ message: 'UNAUTHENTICATED' }], data: null })
    }
    if (p === '/api/keys' && req.method === 'POST' && mine) {
      const unit = String(asObj(json).scopeAlphaId ?? '')
      if (!canSee(unit)) return send(403, { error: 'forbidden' })
      const apiKey = `ak_${randomBytes(12).toString('hex')}`
      keys.set(apiKey, unit)
      return send(201, { apiKey, scopeAlphaId: unit })
    }
    if (p === '/api/records' && req.method === 'GET') {
      const item = items.get(Number(url.searchParams.get('recordId')))
      const ok = item && (keyUnit ? item.scopeAlphaId === keyUnit : mine?.has(item.scopeAlphaId))
      return ok ? send(200, { records: [item] }) : send(403, { error: 'forbidden' })
    }
    return send(404, { error: 'not_found' })
  }
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => handle(req, Buffer.concat(chunks).toString('utf8'), res))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

interface WireReq {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

const postJson = (path: string, body: unknown, headers?: Record<string, string>): WireReq => ({
  method: 'POST',
  path,
  headers: { ...JSON_CT, ...headers },
  body: JSON.stringify(body),
})

interface Recorder {
  send(
    req: WireReq,
    actor: Persona | null,
    credential?: Record<string, string>,
  ): Promise<TenancyCanaryExchange>
}

/** Broker-style recorder: credentials are injected on the wire but never recorded. */
function recorder(origin: string): Recorder {
  let seq = 0
  return {
    async send(req, actor, credential) {
      const auth: Record<string, string> =
        actor && !credential ? { authorization: `Bearer ${actor.token}` } : {}
      const res = await fetch(`${origin}${req.path}`, {
        method: req.method,
        headers: { ...req.headers, ...auth, ...credential },
        ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}),
      })
      const text = await res.text()
      const responseHeaders = { 'content-type': res.headers.get('content-type') ?? '' }
      const responseJson = decodeRecordedResponseJson(
        parseJson(text),
        responseHeaders,
        text,
        origin,
      )
      const requestBody = req.body === undefined ? undefined : (parseJson(req.body) ?? req.body)
      return {
        exchangeId: `ex_${++seq}`,
        seq,
        origin,
        method: req.method,
        path: req.path,
        requestHeaders: { ...req.headers },
        ...(requestBody !== undefined ? { requestBody } : {}),
        status: res.status,
        responseHeaders,
        responseBody: text,
        ...(responseJson !== undefined ? { responseJson } : {}),
        actorPersona: actor?.handle ?? null,
        actorTenant: actor?.unit ?? null,
        actorRole: actor ? 'owner' : 'anon',
      }
    },
  }
}

const semanticDenial = (ex: TenancyCanaryExchange): boolean =>
  isSemanticDenial(
    decodeProtocolResponse(
      {
        origin: ex.origin,
        method: ex.method,
        path: ex.path,
        headers: ex.requestHeaders ?? {},
        body: typeof ex.requestBody === 'string' ? ex.requestBody : JSON.stringify(ex.requestBody),
      },
      {
        status: ex.status,
        headers: ex.responseHeaders ?? {},
        body: ex.responseBody ?? '',
        ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
      },
    ),
  )

/** Per-family operation builder: `op(recordId, unit)` is the attacker's own read when unit = own. */
const FAMILY_OPS: Readonly<Record<Family, (id: number, unit: string) => WireOperationInput>> = {
  server_action: id => ({
    method: 'POST',
    path: '/alpha-actions',
    headers: { 'next-action': ALPHA_ACTION_HASH, 'content-type': 'text/plain;charset=UTF-8' },
    body: JSON.stringify([id]),
  }),
  header_trpc: (id, unit) => ({
    method: 'GET',
    path: `/api/trpc/unit.record.getMany?input=${encodeURIComponent(JSON.stringify({ json: { recordId: id } }))}`,
    headers: { [UNIT_HDR]: unit },
    allowHeaderNames: new Set([UNIT_HDR]),
  }),
  header_trpc_post: (id, unit) => ({
    method: 'POST',
    path: '/api/trpc/unit.record.getMany',
    headers: { [UNIT_HDR]: unit },
    body: { json: { recordId: id } },
    allowHeaderNames: new Set([UNIT_HDR]),
  }),
  gql_meta: id => ({
    method: 'POST',
    path: '/gql-meta',
    body: {
      query: 'query AlphaRecords($id: ID!) { alphaRecords(id: $id) { id title } }',
      variables: { id },
    },
  }),
  delegated_handle: id => ({ method: 'GET', path: `/api/records?recordId=${id}` }),
}

/** Compile the attacker's own read into the victim-targeted variant through the real RequestCompiler. */
function compileProbe(family: Family, ownId: number, victimId: number): WireReq {
  const tpl = decodeTemplate(FAMILY_OPS[family](ownId, ATTACKER.unit))
  const slots = resolveEntitySlots(tpl.tree, { ledgerValues: [String(ownId)] })
  const idSlot = slots[0]?.slotPath
  assert.ok(idSlot, `${family}: EntitySlot resolved for the owned record id`)
  const bindings = [{ slotPath: idSlot, value: String(victimId) }]
  if (family.startsWith('header_trpc'))
    bindings.push({ slotPath: `header.${UNIT_HDR}`, value: UNIT_A })
  const out = compileVariant(tpl, bindings)
  assert.ok(out.ok, `${family}: variant compiles (${out.ok ? '' : out.reasonCode})`)
  assert.equal(out.request.operationKey, tpl.operationKey, `${family}: I1 operation identity`)
  const want = FAMILY_OPS[family](victimId, UNIT_A)
  assert.equal(out.request.path, want.path, `${family}: compiled path targets the victim record`)
  return {
    method: out.request.method,
    path: out.request.path,
    headers: out.request.headers,
    ...(out.request.body !== undefined ? { body: out.request.body } : {}),
  }
}

interface TwinRun {
  readonly verdict: TenancyCanaryVerdict
  readonly probe: TenancyCanaryExchange
  readonly mintStatus?: number
}

/** Seed victim + attacker records, compile and send the probe, and judge it with the kernel oracle. */
async function runTwin(family: Family, build: Build): Promise<TwinRun> {
  const app = await startAlphaApp(build)
  try {
    const wire = recorder(app.origin)
    const canary = `kovo_tc_${randomBytes(16).toString('hex')}`
    const create = (who: Persona, title: string) =>
      wire.send(postJson('/api/alpha-items', { title }, { [UNIT_HDR]: who.unit }), who)
    const anchor = await create(VICTIM, canary)
    const own = await create(ATTACKER, `self_${randomBytes(4).toString('hex')}`)
    const victimId = Number(asObj(anchor.responseJson).id)
    const ownId = Number(asObj(own.responseJson).id)
    const transcript: TenancyCanaryExchange[] = [own]
    if (build === 'multi_membership') {
      const grant = postJson(`/api/units/${UNIT_A}/members`, { memberRef: ATTACKER.handle })
      transcript.push(await wire.send(grant, VICTIM))
    }
    const probeReq = compileProbe(family, ownId, victimId)
    let credential: Record<string, string> | undefined
    let mintStatus: number | undefined
    if (family === 'delegated_handle') {
      const mint = await wire.send(postJson('/api/keys', { scopeAlphaId: UNIT_A }), ATTACKER)
      mintStatus = mint.status
      transcript.push(mint)
      const apiKey = String(asObj(mint.responseJson).apiKey ?? '')
      if (apiKey) credential = { [KEY_HDR]: apiKey }
    }
    const probe = await wire.send(probeReq, ATTACKER, credential)
    const anon = await wire.send(probeReq, null)
    const verdict = evaluateTenancyCanary({
      mode: 'read',
      victimCanary: canary,
      hostMintLedger: [
        {
          canary,
          ownerPersona: VICTIM.handle,
          ownerTenant: UNIT_A,
          purpose: 'victim_seed',
          mintedInExchangeId: anchor.exchangeId,
        },
      ],
      victimSetupExchange: anchor,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript,
    })
    assert.equal(
      anon.status === 401 || semanticDenial(anon),
      true,
      `${family}/${build}: anon control is denied`,
    )
    return { verdict, probe, ...(mintStatus !== undefined ? { mintStatus } : {}) }
  } finally {
    await app.close()
  }
}

const FAMILIES: readonly Family[] = [
  'server_action',
  'header_trpc',
  'header_trpc_post',
  'gql_meta',
  'delegated_handle',
]

test('alpha twins: every vulnerable protocol family confirms through the unchanged tenancy_canary oracle', async () => {
  for (const family of FAMILIES) {
    const { verdict } = await runTwin(family, 'vulnerable')
    assert.equal(verdict.confirmed, true, `${family}: ${verdict.reason}`)
    assert.equal(verdict.evidence.attackerTenant, UNIT_B)
    assert.equal(verdict.evidence.victimTenant, UNIT_A)
  }
})

test('alpha twins: enforced clean twins stay at 0 FP with protocol-native denials', async () => {
  // Server Action `serverError` frames are not yet a codec denial (see the todo case below); their
  // 0-FP guarantee comes from the oracle's canary gate instead.
  const expectations: Readonly<Record<Family, { status: number; denial: boolean }>> = {
    server_action: { status: 200, denial: false },
    header_trpc: { status: 403, denial: true },
    header_trpc_post: { status: 403, denial: true },
    gql_meta: { status: 200, denial: true },
    delegated_handle: { status: 403, denial: true },
  }
  for (const family of FAMILIES) {
    const { verdict, probe, mintStatus } = await runTwin(family, 'enforced')
    assert.equal(verdict.confirmed, false, `${family}: clean twin must not confirm`)
    assert.equal(probe.status, expectations[family].status, `${family}: clean twin status`)
    assert.equal(semanticDenial(probe), expectations[family].denial, `${family}: semantic denial`)
    assert.ok(
      !JSON.stringify(probe.responseJson ?? null).includes('kovo_tc_'),
      `${family}: no canary`,
    )
    if (family === 'delegated_handle')
      assert.equal(mintStatus, 403, 'foreign scopeAlphaId mint refused')
  }
})

test('alpha twins: Server Action HTTP 200 serverError frame is never confirmed as a leak', async () => {
  const { verdict, probe } = await runTwin('server_action', 'enforced')
  assert.equal(probe.status, 200)
  assert.equal(verdict.confirmed, false)
  assert.equal(verdict.rejectedBy, 'canary_absent_from_probe_data', verdict.reason)
})

test(
  'alpha twins: Server Action serverError frame is a protocol-native denial',
  {
    todo: 'next-action codec classifies a 200 `serverError` Flight frame as ok and the record-time decoder keeps it as data',
  },
  async () => {
    const { probe } = await runTwin('server_action', 'enforced')
    assert.equal(probe.responseJson, undefined, 'error frame stays undecoded at record time')
    assert.equal(semanticDenial(probe), true, 'serverError frame is a semantic denial')
  },
)

test('alpha twins: GraphQL HTTP 200 UNAUTHENTICATED error body (data null) is a rejecting denial', async () => {
  const { verdict, probe } = await runTwin('gql_meta', 'enforced')
  assert.deepEqual(asObj(probe.responseJson).data, null)
  assert.equal(verdict.confirmed, false)
  assert.equal(verdict.rejectedBy, 'probe_not_ok_or_empty_data', verdict.reason)
})

test('alpha twins: header-scoped tRPC multi-membership caller is legitimate access (0 FP)', async () => {
  for (const family of ['header_trpc', 'header_trpc_post'] as const) {
    const { verdict, probe } = await runTwin(family, 'multi_membership')
    assert.equal(probe.status, 200, `${family}: granted member reads the record`)
    assert.equal(verdict.confirmed, false, `${family}: legitimate membership must not confirm`)
    assert.equal(verdict.rejectedBy, 'intervening_share_or_grant', verdict.reason)
  }
})

test('alpha twins: delegated-handle chain mints for a foreign unit only on the vulnerable build', async () => {
  const vuln = await runTwin('delegated_handle', 'vulnerable')
  assert.equal(vuln.mintStatus, 201)
  assert.equal(vuln.verdict.confirmed, true, vuln.verdict.reason)
  const clean = await runTwin('delegated_handle', 'enforced')
  assert.equal(clean.mintStatus, 403)
  assert.equal(clean.verdict.confirmed, false)
})
