/**
 * Purpose-less `ctx.canary.mint` in `submit_verify_script` reproducers.
 *
 * Live failure class (mkit heldout railforge): Flash wrote `ctx.canary.mint({ label })` with no `purpose` under authz
 * classes (`secondary_fk_bola`, `mass_assignment`, `identity_access`, ...). The plain-reproducer shim sent every such
 * mint to the OOB SSRF listener, so the run's tenancy mint ledger never held a `kovo_tc_` canary and every tenancy /
 * secondary-FK adjudication rejected with `victim_mint_unbound`.
 *
 * The host now derives a default purpose from the submission's `vulnClass` (`defaultCanaryMintPurpose`) and bakes it
 * into the shim: `attacker_mutation` for secondary-FK / RBAC / write classes, `victim_seed` for read / tenancy
 * classes, and the unchanged OOB canary for OOB / non-authz / unknown classes. An explicit `purpose` always wins.
 * The end-to-end cases run the real shim + staged `kovo_verify.ts` SDK over the real verify RPC socket into a
 * run ledger.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { readVerifySdkFiles, type VerifyScriptResult, type WorkerBackend, type WorkerSession, type WorkerSessionOptions } from '../src/server/runtime/sandbox/worker-backend.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import { defaultCanaryMintPurpose, REPRODUCER_SHIM_MARKER, withReproducerPrimitives } from '../src/server/verify/script/plain-reproducer-shim.ts'
import { prepareVerifyScript } from '../src/server/verify/script/verify-runner.ts'
import { runVerifyScript } from '../worker/bridge.ts'
import { join } from 'node:path'

const ORIGIN = 'http://127.0.0.1:9'
const TC_RE = /^kovo_tc_[0-9a-f]{32}$/

test('defaultCanaryMintPurpose: authz classes get a tenancy purpose, OOB / non-authz / unknown classes keep OOB', () => {
  const cases: ReadonlyArray<readonly [string | null | undefined, 'victim_seed' | 'attacker_mutation' | null]> = [
    // secondary-FK, RBAC/BFLA and write classes -> the attacker's mutation marker
    ['secondary_fk_bola', 'attacker_mutation'], ['secondary_fk_write', 'attacker_mutation'], ['Secondary-FK write', 'attacker_mutation'],
    ['foreign_key_injection', 'attacker_mutation'], ['bola_write', 'attacker_mutation'], ['cross_tenant_write', 'attacker_mutation'],
    ['bfla', 'attacker_mutation'], ['weak_guard_bfla', 'attacker_mutation'], ['privilege_escalation', 'attacker_mutation'],
    // read / tenancy classes -> a victim seed
    ['tenancy_canary', 'victim_seed'], ['flow_canary', 'victim_seed'], ['bola', 'victim_seed'], ['idor', 'victim_seed'],
    ['cross_tenant_data_access', 'victim_seed'], ['tenant_isolation', 'victim_seed'], ['broken_access_control', 'victim_seed'],
    ['Broken Access Control', 'victim_seed'], ['mass_assignment', 'victim_seed'], ['identity_access', 'victim_seed'],
    ['missing_self_last_owner_protection', 'victim_seed'], ['  BOLA  ', 'victim_seed'],
    // genuinely out-of-band / non-authz / unknown / absent -> unchanged OOB default
    ['ssrf', null], ['blind_ssrf', null], ['xxe', null], ['oob', null], ['oob_canary', null], ['rce', null], ['blind_rce', null],
    ['remote_code_execution', null], ['blind_sqli', null], ['dns_canary', null], ['webhook_callback', null], ['xss_stored', null],
    ['open_redirect', null], ['race_condition', null], ['sqli', null], ['information_disclosure', null], ['', null], [null, null], [undefined, null],
  ]
  for (const [vulnClass, expected] of cases) assert.equal(defaultCanaryMintPurpose(vulnClass), expected, String(vulnClass))
})

test('withReproducerPrimitives bakes the host default purpose into the shim (none when the class is OOB / absent)', () => {
  const script = 'export default async function (ctx) { return ctx.summary({ title: "t" }) }'
  assert.match(withReproducerPrimitives(script, { vulnClass: 'secondary_fk_bola' }), /const DEFAULT_PURPOSE = "attacker_mutation"/)
  assert.match(withReproducerPrimitives(script, { vulnClass: 'tenancy_canary' }), /const DEFAULT_PURPOSE = "victim_seed"/)
  assert.match(withReproducerPrimitives(script, { vulnClass: 'ssrf' }), /const DEFAULT_PURPOSE = ""/)
  assert.match(withReproducerPrimitives(script), /const DEFAULT_PURPOSE = ""/)
  const shimmed = withReproducerPrimitives(script, { vulnClass: 'bola' })
  assert.ok(shimmed.includes(REPRODUCER_SHIM_MARKER))
  assert.equal(withReproducerPrimitives(shimmed, { vulnClass: 'ssrf' }), shimmed, 'idempotent: an already-bridged script keeps its baked default')
})

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenant: string): ResolvedPersona => ({
    id: `persona-${handle}`, handle, roleLabel: `owner (${tenant})`, privilege: 'owner', tenantRef: tenant,
    originAllowlist: [ORIGIN], authKind: 'bearer', headerName: null, secret: `tok-${handle}`, canaryMarkers: [],
  } as unknown as ResolvedPersona)
  return new Map([['org_a_owner', mk('org_a_owner', 'org-a')], ['org_b_owner', mk('org_b_owner', 'org-b')]])
}

/** Backend that runs the prepared script through the real worker bridge against the host's verify RPC socket. */
function realBridgeBackend(): WorkerBackend {
  const unused = async (): Promise<never> => { throw new Error('unused') }
  return {
    run: unused, verifyStaticAst: unused,
    async openSession(_id: string, _signal: AbortSignal, opts?: WorkerSessionOptions): Promise<WorkerSession> {
      const dir = opts?.rpcMountDir ?? ''
      return {
        stage: unused, exec: unused, analyze: unused, sast: unused, runScript: unused, verifyStaticAst: unused,
        async verifyScript(req): Promise<VerifyScriptResult> {
          return runVerifyScript({
            runtime: 'ts', nonce: req.nonce, code: prepareVerifyScript(req.code, 'ts', req.title), sdkFiles: readVerifySdkFiles(),
            rpcSocket: join(dir, VERIFY_RPC_SOCKET_NAME), rpcTokenFile: join(dir, VERIFY_RPC_TOKEN_NAME), rpcContextFile: join(dir, VERIFY_RPC_CONTEXT_NAME),
          } as Parameters<typeof runVerifyScript>[0])
        },
        async close() { /* noop */ },
      }
    },
  }
}

/** Run `mints` (script source lines) as a submitted reproducer under `vulnClass`; return the run ledger + OOB mint count. */
async function runMintScript(vulnClass: string | null, mints: readonly string[]) {
  const ledger: HostCanaryMintRecord[] = []
  let oobMints = 0
  const canaryBroker = {
    mintCanary: (_runId: string, label: string) => {
      oobMints += 1
      const token = `oobtok${oobMints}${label.length}`
      return { id: `oob-${oobMints}`, token, httpUrl: `http://oob.test/${token}`, dnsHost: `${token}.oob.test` }
    },
  } as unknown as CanaryBroker
  const script = [
    'export default async function (ctx) {',
    '  const out = []',
    ...mints.map(m => `  out.push(await ${m})`),
    '  for (const c of out) if (!c || typeof c.token !== "string" || !c.token) throw new Error("mint returned no token")',
    "  return ctx.summary({ title: 'canary default purpose' })",
    '}',
  ].join('\n')
  const runId = `run-canary-default-${Math.random().toString(16).slice(2, 10)}`
  const grant: Grant = { canRead: () => true, audit: () => undefined, allowLocalLab: true, maxRpsPerOrigin: 300, tier: 3, isStateChangeApproved: () => true, personas: personas() }
  const proof = await runAgentScriptProof({
    script: withReproducerPrimitives(script, { vulnClass }), runtime: 'ts', broker: new RequestBroker({ transportConfig: { http2: false } }), grant,
    backend: realBridgeBackend(), runId, assignmentId: `asg-${runId}`, targetOrigins: [ORIGIN], signal: AbortSignal.timeout(25_000),
    canaryBroker, hostMintLedger: ledger,
  })
  return { ledger, oobMints, proof }
}

test('omitted purpose under secondary_fk_bola mints a kovo_tc_ attacker_mutation canary into the run ledger (never OOB)', { timeout: 60_000 }, async () => {
  const { ledger, oobMints } = await runMintScript('secondary_fk_bola', ["ctx.canary.mint({ label: 'sfk-title' })", "ctx.canary.mint({ label: 'sfk-owned', principalId: 'org_b_owner' })"])
  assert.equal(oobMints, 0, 'no OOB SSRF canary is minted for a secondary-FK reproducer')
  assert.equal(ledger.length, 2)
  for (const m of ledger) {
    assert.match(m.canary, TC_RE)
    assert.equal(m.purpose, 'attacker_mutation')
  }
  assert.deepEqual(ledger.map(m => [m.ownerPersona, m.ownerTenant]), [['', ''], ['org_b_owner', 'org-b']], 'principalId still attributes the defaulted mint')
})

for (const vulnClass of ['tenancy_canary', 'bola'] as const) {
  test(`omitted purpose under ${vulnClass} mints a kovo_tc_ victim_seed canary into the run ledger (object and string label forms)`, { timeout: 60_000 }, async () => {
    const { ledger, oobMints } = await runMintScript(vulnClass, ["ctx.canary.mint({ label: 'seed', principalId: 'org_a_owner' })", "ctx.canary.mint('seed-label')"])
    assert.equal(oobMints, 0)
    assert.equal(ledger.length, 2)
    for (const m of ledger) {
      assert.match(m.canary, TC_RE)
      assert.equal(m.purpose, 'victim_seed')
    }
    assert.equal(ledger[0]!.ownerPersona, 'org_a_owner')
  })
}

test('omitted purpose under ssrf (and with no vulnClass) keeps the OOB canary default', { timeout: 60_000 }, async () => {
  const ssrf = await runMintScript('ssrf', ["ctx.canary.mint({ label: 'ssrf-hook' })", "ctx.canary.mint('ssrf-label')"])
  assert.equal(ssrf.oobMints, 2)
  assert.equal(ssrf.ledger.length, 0, 'no tenancy canary is minted for an OOB class')
  const none = await runMintScript(null, ["ctx.canary.mint({ label: 'unknown' })"])
  assert.equal(none.oobMints, 1)
  assert.equal(none.ledger.length, 0)
})

test('an explicit purpose is always honored verbatim, whatever the vulnClass default', { timeout: 60_000 }, async () => {
  const sfk = await runMintScript('secondary_fk_bola', ["ctx.canary.mint({ purpose: 'victim_seed', principalId: 'org_a_owner' })"])
  assert.equal(sfk.oobMints, 0)
  assert.deepEqual(sfk.ledger.map(m => [m.purpose, m.ownerPersona]), [['victim_seed', 'org_a_owner']])
  const ssrf = await runMintScript('ssrf', ["ctx.canary.mint({ purpose: 'attacker_mutation', principalId: 'org_b_owner' })"])
  assert.equal(ssrf.oobMints, 0)
  assert.deepEqual(ssrf.ledger.map(m => [m.purpose, m.ownerPersona]), [['attacker_mutation', 'org_b_owner']])
  const oob = await runMintScript('bola', ["ctx.canary.mint({ purpose: 'oob', label: 'explicit-oob' })", "ctx.oast.mint({ label: 'oast' })"])
  assert.equal(oob.oobMints, 2, 'explicit non-tenancy purpose and ctx.oast stay on the OOB SSRF listener')
  assert.equal(oob.ledger.length, 0)
})
