/**
 * `verify_finding` file-boundary alias intercept + `{{sentinelPath}}` join:
 *   (a) path-traversal / archive-slip aliases with a Mode D script run the host script proof (never `unknown_oracle`);
 *   (b) non-script calls reject `file_boundary_needs_script` with the `ctx.prove.fileBoundary` recipe as `nextHint`;
 *   (c) `/{{sentinelPath}}` joins an absolute sentinel read path with a single `/`;
 *   (d) clean twins: registered oracles / unrelated labels are never re-routed and relative joins stay verbatim.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { fileBoundaryProveRecipe } from '../src/server/engine/swarm-unit-planning.ts'
import { scriptOnlyOracleRoute } from '../src/server/engine/tools/verify-finding-script-only.ts'
import {
  ALL_VERIFY_FINDING_ORACLES,
  executeVerifyFinding,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { renderFileReadSpec } from '../src/server/verify/rpc/prove-high-impact-handlers.ts'

const ALIASES = [
  'path_traversal',
  'file_boundary',
  'lfi',
  'directory_traversal',
  'zip_slip',
  'archive_slip',
]
const SCRIPT =
  "export default async function (ctx) { await ctx.prove.fileBoundary({ mode: 'out_of_root_read' }) }"

const deps = (onScript?: (vulnClass: string | undefined) => void) => ({
  factLog: new HostFactLog({ runId: 'run-file-boundary-alias' }),
  personas: new Map(),
  transport: {} as never,
  runScriptProof: async (input: { vulnClass?: string }) => {
    onScript?.(input.vulnClass)
    return { confirmed: false, reason: 'Claims did not survive transcript re-check' }
  },
})

describe('verify_finding file-boundary alias intercept', () => {
  for (const oracle of ALIASES) {
    it(`${oracle} with a script runs the host script proof (never unknown_oracle)`, async () => {
      let ran = false
      const out = await executeVerifyFinding(
        { oracle, script: SCRIPT },
        deps(() => (ran = true)) as never,
      )
      assert.equal(ran, true, 'script proof reached')
      assert.equal(out.verified, false, 'an unconfirmed proof stays unverified (0 FP)')
      if (out.verified) return
      assert.notEqual(out.failureCode, 'unknown_oracle')
      assert.notEqual(out.failureCode, 'file_boundary_needs_script')
    })

    it(`${oracle} with cited exchanges rejects file_boundary_needs_script + the Mode D recipe`, async () => {
      let ran = false
      const out = await executeVerifyFinding(
        { oracle, exchangeIds: ['ex-1'] },
        deps(() => (ran = true)) as never,
      )
      assert.equal(ran, false)
      assert.equal(out.verified, false)
      if (out.verified) return
      assert.equal(out.failureCode, 'file_boundary_needs_script')
      assert.equal(out.nextHint, fileBoundaryProveRecipe())
      assert.match(out.nextHint, /ctx\.prove\.fileBoundary/)
    })
  }

  it('the script proof gets no worker-chosen class label', async () => {
    let routed: string | undefined = 'unset'
    await executeVerifyFinding(
      { oracle: 'path_traversal', script: 'await ctx.prove.fileBoundary({})' },
      deps(v => (routed = v)) as never,
    )
    assert.notEqual(routed, 'path_traversal')
  })

  it('clean twin: registered oracles and unrelated labels are never re-routed', () => {
    const known = new Set(ALL_VERIFY_FINDING_ORACLES)
    for (const oracle of ALL_VERIFY_FINDING_ORACLES) {
      const route = scriptOnlyOracleRoute(oracle, known)
      assert.notEqual(route?.failureCode, 'file_boundary_needs_script', oracle)
    }
    for (const label of ['path', 'file_upload', 'traversal', 'ssrf'])
      assert.equal(scriptOnlyOracleRoute(label, known), null, label)
    assert.equal(scriptOnlyOracleRoute('path_traversal', new Set(['path_traversal'])), null)
  })

  it('clean twin: an unknown non-alias oracle still rejects unknown_oracle', async () => {
    const out = await executeVerifyFinding(
      { oracle: 'not_an_oracle', script: SCRIPT },
      deps() as never,
    )
    assert.equal(out.verified, false)
    if (out.verified) return
    assert.equal(out.failureCode, 'unknown_oracle')
  })
})

describe('fileBoundary {{sentinelPath}} join', () => {
  const READ = '/var/lib/kovo-sentinel-ab12/secret'
  const render = (path: string, readPath = READ): string =>
    (renderFileReadSpec({ path }, readPath, '/tmp/w') as { path: string }).path

  it('/{{sentinelPath}} joins an absolute read path with a single slash', () => {
    assert.equal(render('/static/{{sentinelPath}}'), `/static${READ}`)
    assert.equal(render('/static/../../{{sentinelPath}}'), `/static/../..${READ}`)
    assert.equal(render('/{{sentinelPath}}'), READ)
    assert.doesNotMatch(render('/a/{{sentinelPath}}'), /\/\//)
  })

  it('clean twin: standalone and relative joins stay verbatim', () => {
    assert.equal(render('{{sentinelPath}}'), READ)
    assert.equal(render('/static/../..{{sentinelPath}}'), `/static/../..${READ}`)
    assert.equal(render('/f?name=..%2f{{sentinelPath}}'), `/f?name=..%2f${READ}`)
    assert.equal(render('/a/{{sentinelPath}}', 'rel/secret'), '/a/rel/secret')
  })

  it('nested spec leaves and {{sentinelDir}} still render', () => {
    const out = renderFileReadSpec(
      { q: ['/x/{{sentinelPath}}', '{{sentinelDir}}/n'] },
      READ,
      '/tmp/w',
    )
    assert.deepEqual(out, { q: [`/x${READ}`, '/tmp/w/n'] })
  })
})
