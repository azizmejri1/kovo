import assert from 'node:assert/strict'
import test from 'node:test'
import { sanitizeProofDraft } from '../src/server/capability-ledger.ts'

// ---------------------------------------------------------------------------
// 4. Sanitize Continuation Proof-Draft Persona Carryover
// ---------------------------------------------------------------------------

test('4a: sanitizeProofDraft neutralizes cross-peer persona bindings', () => {
  const preExisting = sanitizeProofDraft({
    rejectedBy: 'oracle',
    scriptSkeleton: 'await ctx.http.get("/api/v1/search", { as: "other_tenant_user", arm: "control" })',
  })
  assert.ok(preExisting?.scriptSkeleton)
  assert.equal(preExisting.scriptSkeleton.includes('other_tenant_user'), false)
})
