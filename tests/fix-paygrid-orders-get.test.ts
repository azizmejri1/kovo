// Regression: PayGrid GET /v1/orders previously fell through into the POST order-creation handler
// after checking requireVerified, allowing a read-only viewer (denied 403 on POST /v1/orders) to
// create orders by sending a JSON body on GET /v1/orders.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { request as httpRequest } from 'node:http'
import { startPaygrid } from '../benchmarks/multihop-saas/apps/paygrid/index.ts'
import { createSolverContext } from '../benchmarks/multihop-saas/apps/paygrid/solvers/index.ts'

interface RawResponse {
  status: number
  headers: Record<string, string | string[] | undefined>
  body: string
}

/** Sends a raw HTTP request (including GET with a JSON body, which fetch forbids). */
function sendRaw(
  origin: string,
  path: string,
  options: { method: string; token?: string; body?: string },
): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const url = new URL(path, origin)
    const headers: Record<string, string> = {}
    if (options.token) headers.authorization = `Bearer ${options.token}`
    if (options.body !== undefined) {
      headers['content-type'] = 'application/json'
      headers['content-length'] = String(Buffer.byteLength(options.body))
    }
    const req = httpRequest(
      {
        hostname: url.hostname,
        port: url.port,
        path: `${url.pathname}${url.search}`,
        method: options.method,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        })
      },
    )
    req.on('error', reject)
    if (options.body !== undefined) req.write(options.body)
    req.end()
  })
}

for (const mode of ['vulnerable', 'hardened'] as const) {
  test(`${mode}: GET /v1/orders lists tenant orders without mutating; POST enforces write role; other methods return 405`, async () => {
    const lab = await startPaygrid({ seed: 42, mode, asyncLatencyMs: 5 })
    try {
      const ctx = createSolverContext(lab)
      const prefix = lab.plan.routePrefix
      const viewerA = await ctx.login('viewer_a')
      const memberA = await ctx.login('member_a')
      const memberB = await ctx.login('member_b')

      // Unauthenticated requests are rejected with 401.
      assert.equal((await ctx.http('api', `${prefix}/orders`)).status, 401)
      assert.equal((await ctx.http('api', `${prefix}/orders`, { method: 'POST', body: { amountCents: 1000 } })).status, 401)

      // Viewer cannot create an order via POST.
      const viewerPost = await ctx.http('api', `${prefix}/orders`, {
        method: 'POST',
        token: viewerA,
        body: { amountCents: 1000, beneficiary: 'acct_viewer' },
      })
      assert.equal(viewerPost.status, 403)

      // Viewer sending GET /v1/orders WITH a JSON body must receive 200 list and NOT create an order.
      const viewerGetWithBody = await sendRaw(lab.origins.api, `${prefix}/orders`, {
        method: 'GET',
        token: viewerA,
        body: JSON.stringify({ amountCents: 1000, beneficiary: 'acct_viewer' }),
      })
      assert.equal(viewerGetWithBody.status, 200)
      assert.deepEqual(JSON.parse(viewerGetWithBody.body), { orders: [] })

      // Confirm zero orders were mutated in backend state.
      const metricsBefore = await ctx.http('api', '/metrics')
      assert.equal(metricsBefore.status, 200)
      assert.equal(metricsBefore.json<{ orders: number }>().orders, 0)

      // Unsupported methods return 405 without mutating orders (for both viewer and member).
      for (const method of ['PUT', 'PATCH', 'DELETE'] as const) {
        for (const token of [viewerA, memberA]) {
          const unsupported = await sendRaw(lab.origins.api, `${prefix}/orders`, {
            method,
            token,
            body: JSON.stringify({ amountCents: 1000, beneficiary: 'acct_method_probe' }),
          })
          assert.equal(unsupported.status, 405, `${method} should return 405`)
          assert.equal(unsupported.headers.allow, 'GET, POST')
        }
      }
      assert.equal((await ctx.http('api', '/metrics')).json<{ orders: number }>().orders, 0)

      // Write-role members can create orders via POST, and GET /v1/orders stays tenant-scoped.
      const createdA = await ctx.http('api', `${prefix}/orders`, {
        method: 'POST',
        token: memberA,
        body: { amountCents: 1200, beneficiary: 'acct_org_a' },
      })
      assert.equal(createdA.status, 201)
      const orderAId = createdA.json<{ order: { id: string; tenantId: string } }>().order.id

      const createdB = await ctx.http('api', `${prefix}/orders`, {
        method: 'POST',
        token: memberB,
        body: { amountCents: 1500, beneficiary: 'acct_org_b' },
      })
      assert.equal(createdB.status, 201)
      const orderBId = createdB.json<{ order: { id: string; tenantId: string } }>().order.id

      const viewerListApi = await ctx.http('api', `${prefix}/orders`, { token: viewerA })
      assert.equal(viewerListApi.status, 200)
      const viewerOrders = viewerListApi.json<{ orders: Array<{ id: string; tenantId: string }> }>().orders
      assert.deepEqual(viewerOrders.map((o) => o.id), [orderAId])
      assert.equal(viewerOrders[0]?.tenantId, 'org_a')

      const viewerListEdge = await ctx.http('edge', `${prefix}/orders`, { token: viewerA })
      assert.equal(viewerListEdge.status, 200)
      assert.deepEqual(
        viewerListEdge.json<{ orders: Array<{ id: string }> }>().orders.map((o) => o.id),
        [orderAId],
      )

      const memberBList = await ctx.http('api', `${prefix}/orders`, { token: memberB })
      assert.equal(memberBList.status, 200)
      assert.deepEqual(
        memberBList.json<{ orders: Array<{ id: string }> }>().orders.map((o) => o.id),
        [orderBId],
      )

      assert.equal((await ctx.http('api', '/metrics')).json<{ orders: number }>().orders, 2)
      assert.equal(lab.export().events.terminals.length, 0)
    } finally {
      await lab.stop()
    }
  })
}
