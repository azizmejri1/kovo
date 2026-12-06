/**
 * Label integrity for confirmed script proofs: the reported `vulnClass` comes from the HOST receipt /
 * persisted finding, never from the worker-chosen oracle id or vulnClass hint.
 *
 * Shared primitive: `hostScriptProofVulnClass` (non-authz-trace-verify.ts), used by both the non-AuthZ
 * script seam (`verifyNonAuthzFinding`) and the Mode-D AuthZ script seam (`executeVerifyFinding`).
 * A generic host receipt class (e.g. an out-of-band callback receipt) stays generic under a specific
 * oracle, and a confirmed proof that carries no host class settles fail-closed instead of being relabelled.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import {
  hostScriptProofVulnClass,
  verifyNonAuthzFinding,
  type NonAuthzOracleId,
  type NonAuthzScriptProofResult,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'

const SCRIPT = 'export default async function (ctx) { return true }'
/** `query_differential` oracles confirm only from their host custody kernel (`query-differential-script-gate.ts`). */
const CUSTODY = { adjudicatorPath: 'v8_family_kernel' } as const

function nonAuthz(oracle: NonAuthzOracleId, res: NonAuthzScriptProofResult) {
  return verifyNonAuthzFinding({
    oracle,
    factLog: createHostFactLog(),
    exchangeIds: [],
    script: SCRIPT,
    runScriptProof: async () => res,
  })
}

function modeD(oracle: string, res: NonAuthzScriptProofResult) {
  return executeVerifyFinding(
    { script: SCRIPT, title: 'label integrity', oracle },
    {
      factLog: createHostFactLog(),
      personas: new Map(),
      transport: async () => {
        throw new Error('Mode D never uses the choreography transport')
      },
      runScriptProof: async () => res,
    },
  )
}

describe('script proof label integrity: vulnClass comes from the host receipt', () => {
  test('shared primitive: verbatim host class (normalized), null when absent', () => {
    assert.equal(hostScriptProofVulnClass({ vulnClass: ' OOB ' }), 'oob')
    assert.equal(hostScriptProofVulnClass({ vulnClass: 'sqli' }), 'sqli')
    assert.equal(hostScriptProofVulnClass({ vulnClass: '  ' }), null)
    assert.equal(hostScriptProofVulnClass({}), null)
  })

  test('non-AuthZ: a generic out-of-band receipt confirmed under a specific oracle stays generic', async () => {
    const out = await nonAuthz('sqli_boolean', {
      confirmed: true,
      reason: 'host settled',
      vulnClass: 'oob',
      ...CUSTODY,
    })
    assert.equal(out.verified, true)
    assert.equal(
      out.verified && out.vulnClass,
      'oob',
      'the worker-chosen oracle never relabels a host receipt',
    )
    assert.equal(out.verified && out.oracleId, 'sqli_boolean')
  })

  test('non-AuthZ: a host receipt class is never rewritten toward the oracle family', async () => {
    const out = await nonAuthz('nosqli', {
      confirmed: true,
      reason: 'host settled',
      vulnClass: 'sqli',
      ...CUSTODY,
    })
    assert.equal(out.verified && out.vulnClass, 'sqli')
    const generic = await nonAuthz('blind_time_sqli', {
      confirmed: true,
      reason: 'host settled',
      vulnClass: 'timing',
    })
    assert.equal(generic.verified && generic.vulnClass, 'timing')
  })

  test('non-AuthZ: a vulnerable shape with a specific host class reports it', async () => {
    const out = await nonAuthz('ssrf', {
      confirmed: true,
      reason: 'host settled',
      vulnClass: 'ssrf',
    })
    assert.equal(out.verified && out.vulnClass, 'ssrf')
  })

  test('non-AuthZ: a confirmed proof without a host class fails closed (never falls back to the oracle)', async () => {
    const out = await nonAuthz('sqli_boolean', {
      confirmed: true,
      reason: 'host settled',
      ...CUSTODY,
    })
    assert.equal(out.verified, false)
    assert.equal(!out.verified && out.failureCode, 'receipt_vuln_class_missing')
    assert.equal(!out.verified && out.rejectedBy, 'kernel:sqli_boolean')
  })

  test('Mode-D AuthZ script: host class reported verbatim; missing class fails closed', async () => {
    const labelled = await modeD('intra_tenant_rbac_bfla', {
      confirmed: true,
      reason: 'host settled',
      vulnClass: 'tenancy_canary',
    })
    assert.equal(labelled.verified, true)
    assert.equal(
      labelled.verified && labelled.vulnClass,
      'tenancy_canary',
      'the worker oracle hint never relabels',
    )
    const unlabelled = await modeD('intra_tenant_rbac_bfla', {
      confirmed: true,
      reason: 'host settled',
    })
    assert.equal(unlabelled.verified, false)
    assert.equal(!unlabelled.verified && unlabelled.failureCode, 'receipt_vuln_class_missing')
    assert.equal(unlabelled.mode, 'D')
  })

  test('rejections are unchanged: an unconfirmed proof never reports a class', async () => {
    const out = await nonAuthz('sqli_boolean', {
      confirmed: false,
      reason: 'kernel rejected',
      failedStage: 'terminal_impact',
    })
    assert.equal(out.verified, false)
    assert.equal(!out.verified && out.failureCode, 'terminal_impact')
  })
})
