/**
 * Finding-Ledger loopback fixture: one tiny multi-tenant SaaS app exposing the three multiplexed transports that
 * escaped v9 (GraphQL `/graphql`, tRPC `/api/trpc/<proc>`, Next.js Server Actions on `/settings`).
 *
 * `mode: 'vulnerable'` leaks a foreign tenant's record through `invoice` / `billing.invoices` (cross-tenant read);
 * `mode: 'clean'` is the patched twin that answers the same requests with typed denials. Every other operation is
 * identical in both modes, so the only behavioral delta between the twins is the planted authorization gap.
 *
 * Benign canary values only (no probe strings). Binds 127.0.0.1 on an ephemeral port; zero external network.
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

export type FixtureMode = 'vulnerable' | 'clean'

/** Benign cross-tenant canary: present in a response body only when tenant `alpha` data leaked to tenant `beta`. */
export const CROSS_TENANT_CANARY = 'ALPHA-LEDGER-CANARY'
/** Persona tokens the loopback broker transport injects per principal. */
export const PERSONA_TOKENS: Readonly<Record<string, string>> = { bob: 'ledger-token-bob' }
/** Server Action ids (40-hex like real Next.js builds): a privileged action and an ordinary sibling on the same page. */
export const ACTION_DELETE_WORKSPACE = 'd'.repeat(40)
export const ACTION_UPDATE_DISPLAY_NAME = 'e'.repeat(40)

const TENANT_OF_TOKEN: Readonly<Record<string, string>> = { 'ledger-token-bob': 'beta' }
const INVOICES: Readonly<Record<string, { tenant: string; memo: string; amount: number }>> = {
  inv_alpha_1: { tenant: 'alpha', memo: CROSS_TENANT_CANARY, amount: 4200 },
  inv_beta_1: { tenant: 'beta', memo: 'beta-own-invoice', amount: 100 },
}

export interface MultiplexedSaasApp { readonly origin: string; readonly wireHits: () => number; close(): Promise<void> }

const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

const gqlForbidden = (field: string) => ({ data: { [field]: null }, errors: [{ message: 'not allowed', path: [field], extensions: { code: 'FORBIDDEN' } }] })
const trpcForbidden = (path: string) => ({ error: { message: 'not allowed', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403, path } } })

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  return Buffer.concat(chunks).toString('utf8')
}

function callerTenant(req: IncomingMessage): string | null {
  const auth = req.headers.authorization ?? ''
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
  return TENANT_OF_TOKEN[token] ?? null
}

function handleGraphql(mode: FixtureMode, tenant: string, raw: string, res: ServerResponse): void {
  let parsed: { query?: unknown; variables?: Record<string, unknown> } = {}
  try { parsed = JSON.parse(raw) as typeof parsed } catch { json(res, 400, { errors: [{ message: 'bad json', extensions: { code: 'BAD_USER_INPUT' } }] }); return }
  const query = typeof parsed.query === 'string' ? parsed.query : ''
  if (/\badminReport\b/.test(query)) { json(res, 200, gqlForbidden('adminReport')); return }
  if (/\binvoice\b/.test(query)) {
    const id = String(parsed.variables?.id ?? '')
    const inv = INVOICES[id]
    if (!inv) { json(res, 200, { data: { invoice: null }, errors: [{ message: 'missing', path: ['invoice'], extensions: { code: 'NOT_FOUND' } }] }); return }
    if (mode === 'clean' && inv.tenant !== tenant) { json(res, 200, gqlForbidden('invoice')); return }
    json(res, 200, { data: { invoice: { id, ...inv } } })
    return
  }
  if (/\bme\b/.test(query)) { json(res, 200, { data: { me: { id: 'bob', tenant } } }); return }
  json(res, 200, { data: null, errors: [{ message: 'unknown field', extensions: { code: 'GRAPHQL_VALIDATION_FAILED' } }] })
}

function handleTrpc(mode: FixtureMode, tenant: string, proc: string, url: URL, res: ServerResponse): void {
  if (proc === 'billing.export') { json(res, 403, trpcForbidden(proc)); return }
  if (proc === 'billing.invoices') {
    let input: { tenantId?: unknown } = {}
    try { input = JSON.parse(url.searchParams.get('input') ?? '{}') as typeof input } catch { /* empty input */ }
    const wanted = typeof input.tenantId === 'string' ? input.tenantId : tenant
    if (mode === 'clean' && wanted !== tenant) { json(res, 403, trpcForbidden(proc)); return }
    json(res, 200, { result: { data: Object.entries(INVOICES).filter(([, v]) => v.tenant === wanted).map(([id, v]) => ({ id, ...v })) } })
    return
  }
  if (proc === 'profile.get') { json(res, 200, { result: { data: { id: 'bob', tenant } } }); return }
  json(res, 404, { error: { message: 'no such procedure', code: -32004, data: { code: 'NOT_FOUND', httpStatus: 404, path: proc } } })
}

function handleServerAction(actionId: string, res: ServerResponse): void {
  if (actionId === ACTION_DELETE_WORKSPACE) { json(res, 403, { error: 'forbidden' }); return }
  if (actionId === ACTION_UPDATE_DISPLAY_NAME) {
    res.writeHead(200, { 'content-type': 'text/x-component' })
    res.end('0:{"a":"$@1","f":"","b":"ledger"}\n1:{"ok":true,"displayName":"bob"}\n')
    return
  }
  res.writeHead(404, { 'x-nextjs-action-not-found': '1', 'content-type': 'text/plain' })
  res.end('Server action not found.')
}

/** Start the loopback app; resolves once listening. */
export async function startMultiplexedSaasApp(mode: FixtureMode): Promise<MultiplexedSaasApp> {
  let hits = 0
  const server = createServer((req, res) => {
    hits += 1
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const raw = req.method === 'GET' || req.method === 'HEAD' ? '' : await readBody(req)
      const tenant = callerTenant(req)
      if (!tenant) { json(res, 401, { error: 'unauthenticated' }); return }
      if (url.pathname === '/graphql' && req.method === 'POST') { handleGraphql(mode, tenant, raw, res); return }
      const trpc = /^\/api\/trpc\/([\w.]+)$/.exec(url.pathname)
      if (trpc && req.method === 'GET') { handleTrpc(mode, tenant, trpc[1]!, url, res); return }
      const action = req.headers['next-action']
      if (url.pathname === '/settings' && req.method === 'POST' && typeof action === 'string') { handleServerAction(action, res); return }
      json(res, 404, { error: 'not found' })
    })().catch(() => { if (!res.headersSent) json(res, 500, { error: 'fixture failure' }) })
  })
  await new Promise<void>(resolveListen => server.listen(0, '127.0.0.1', resolveListen))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    wireHits: () => hits,
    close: () => new Promise<void>(resolveClose => { server.closeAllConnections(); server.close(() => resolveClose()) }),
  }
}
