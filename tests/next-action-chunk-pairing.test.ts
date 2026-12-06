/**
 * C21 Unlock-1: Next.js Server Action chunk harvesting + pairing.
 *
 * Large App Router builds keep most `createServerReference` calls in split / route chunks that only the webpack runtime
 * chunk map (or the page flight payload) enumerates, and production minification drops readable binding names. This
 * suite locks the general mechanisms (no app-specific routes or names):
 *   - export-name recovery from webpack / Turbopack export getters and SWC action-entry annotations (40/42-hex ids);
 *   - chunk-map URL harvesting from webpack runtimes, `_buildManifest.js`, and escaped flight payloads;
 *   - the Next.js action-chunk lane (queue + fetch ceilings scaled to the per-origin request budget, not 128/96);
 *   - an end-to-end loopback App Router fixture behind a landing redirect: every `'use server'` export paired;
 *   - browser-only signals (a live `Next-Action` request frame, RSC / HTML bodies the browser loaded) feeding the ledger
 *     and the post-harvest `[param]` page pass when the broker JS queue never saw a `/_next/` script;
 *   - route-IR binding of actions behind deep component chains or colocated in `app/`, and build-manifest naming.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  BrowserVisitResult,
  ScopedBrowser,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  RequestBroker,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import {
  actionEntryNames,
  exportNameFromGetter,
  localBindingBefore,
} from '../src/server/discovery/next-action-export-names.ts'
import { appRouterCanonicalPaths } from '../src/server/discovery/next-flight-canonical.ts'
import {
  enqueuePrioritizedJsChunk,
  extractNextChunkMapUrls,
  extractNextServerActionRefs,
  isNextClientChunkPath,
  NEXT_CLIENT_CHUNK_QUEUE_CEILING,
  NextServerActionLedger,
} from '../src/server/discovery/nextjs-server-actions.ts'
import { discoverNextServerReferenceManifestActions } from '../src/server/discovery/next-server-reference-manifest.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  browserObservedNextChunk,
  noteBrowserNextChunk,
} from '../src/server/discovery/providers/phase0/stages/origin-browser-next-signals.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import { MAX_SERVER_ACTION_BIND_DEPTH } from '../src/server/run-safety-budgets.ts'
import { resolveJsChunkFetchCeilings } from '../src/server/discovery/providers/phase0/stages/origin-js.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import type { Run } from '../src/server/store.ts'
import {
  makeLabGrant,
  makeStore,
  setupApprovedRun,
  startHttpFixture,
  withEnv,
} from './v4-tier-helpers.ts'
import {
  NEXT_ACTIONS_PER_ORIGIN_MAX,
  NEXT_SERVER_REFERENCE_MANIFEST_CEILINGS,
} from '../src/server/run-safety-budgets.ts'

const hex40 = (n: number): string => n.toString(16).padStart(40, '0')
const hex42 = (n: number): string => `7f${hex40(n)}`
const range1 = (n: number): number[] => Array.from({ length: n }, (_, i) => i + 1)
const MARKER = 'createServerReference'

describe('export-name recovery for minified createServerReference calls', () => {
  it('webpack function-form getter names a Next 14 style reference with a minified binding', () => {
    const code =
      `123:function(e,t,n){"use strict";n.d(t,{archiveItemAction:function(){return s}});var r=n(4321);` +
      `let s=(0,r.createServerReference)("${hex40(1)}")}`
    assert.deepEqual(extractNextServerActionRefs(code), [
      { actionId: hex40(1), exportName: 'archiveItemAction' },
    ])
  })

  it('webpack arrow-form getter names several comma-chained references in one module', () => {
    const code =
      `9:(e,t,n)=>{"use strict";n.d(t,{createItemAction:()=>s,deleteItemAction:()=>c});var r=n(1);` +
      `let s=(0,r.createServerReference)("${hex40(2)}",r.callServer,void 0,r.findSourceMapURL),` +
      `c=(0,r.createServerReference)("${hex40(3)}",r.callServer,void 0,r.findSourceMapURL)}`
    assert.deepEqual(extractNextServerActionRefs(code), [
      { actionId: hex40(2), exportName: 'createItemAction' },
      { actionId: hex40(3), exportName: 'deleteItemAction' },
    ])
  })

  it('Turbopack quoted-key getter names a 42-hex (type-prefixed) reference', () => {
    const code =
      `{"[project]/x/actions.ts [app-client] (ecmascript)":(e=>{"use strict";e.s({"renameItemAction":()=>a});` +
      `var t=e.i(1);let a=(0,t.createServerReference)("${hex42(4)}",t.callServer,void 0,t.findSourceMapURL)})}`
    assert.deepEqual(extractNextServerActionRefs(code), [
      { actionId: hex42(4), exportName: 'renameItemAction' },
    ])
  })

  it('a trailing export-name literal still wins over the getter', () => {
    const code = `n.d(t,{$:()=>s});let s=(0,r.createServerReference)("${hex40(5)}",r.callServer,void 0,r.findSourceMapURL,"saveItemAction")`
    assert.deepEqual(extractNextServerActionRefs(code), [
      { actionId: hex40(5), exportName: 'saveItemAction' },
    ])
  })

  it('refuses mangled 1-2 char export keys and a neighbouring module getter for the same minified binding', () => {
    const mangled = `n.d(t,{$:()=>s});var r=n(1);let s=(0,r.createServerReference)("${hex40(6)}")`
    assert.deepEqual(extractNextServerActionRefs(mangled), [{ actionId: hex40(6) }])
    const neighbour =
      `1:(e,t,n)=>{n.d(t,{otherThing:()=>s});let s=5},` +
      `2:(e,t,n)=>{var r=n(1);let s=(0,r.createServerReference)("${hex40(7)}")}`
    assert.deepEqual(
      extractNextServerActionRefs(neighbour),
      [{ actionId: hex40(7) }],
      'cross-module getter is not trusted',
    )
    const neighbourFn =
      `1:function(e,t,n){n.d(t,{otherThing:function(){return s}});let s=5},` +
      `2:function(e,t,n){var r=n(1);let s=(0,r.createServerReference)("${hex40(8)}")}`
    assert.deepEqual(extractNextServerActionRefs(neighbourFn), [{ actionId: hex40(8) }])
  })

  it('reads SWC action-entry annotations and the low-level helpers stay bounded', () => {
    const code =
      `/* __next_internal_action_entry_do_not_use__ {"${hex40(9).toUpperCase()}":"exportCsvAction"} */` +
      `let a=(0,r.createServerReference)("${hex40(9)}")`
    assert.deepEqual(extractNextServerActionRefs(code), [
      { actionId: hex40(9), exportName: 'exportCsvAction' },
    ])
    assert.deepEqual(
      [...actionEntryNames('/* __next_internal_action_entry_do_not_use__ not-json */')],
      [],
    )
    assert.equal(localBindingBefore('let s=(0,r.', 'let s=(0,r.'.length), 's')
    assert.equal(exportNameFromGetter('x', 'not an ident', 1), undefined)
    const at = markerAt(`n.d(t,{saveThing:()=>q});let q=(0,r.${MARKER})("${hex40(1)}")`)
    assert.equal(exportNameFromGetter(at.code, 'q', at.idx), 'saveThing')
  })

  it('module window is structural: a far getter in the SAME module resolves, a far neighbour module does not', () => {
    // Module bodies far wider than any char window (incl. braces and quoted braces) still pair end to end.
    const filler = `var z=[${'{a:"}{",b:1},'.repeat(9_000)}];`
    const head = `1:(e,t,n)=>{n.d(t,{saveFarThing:()=>s});${filler}var r=n(1);`
    const far = markerAt(`${head}let s=(0,r.${MARKER})("${hex40(2)}")}`)
    assert.ok(far.idx > 100_000)
    assert.equal(exportNameFromGetter(far.code, 's', far.idx), 'saveFarThing')
    const foot = markerAt(
      `2:(e,t,n)=>{var r=n(1);let s=(0,r.${MARKER})("${hex40(3)}");${filler}e.s(["saveFootThing",()=>s])}`,
    )
    assert.equal(exportNameFromGetter(foot.code, 's', foot.idx), 'saveFootThing')
    // A getter in the module BEFORE / AFTER the reference's module is never trusted, however far.
    const before = markerAt(
      `1:(e,t,n)=>{n.d(t,{otherThing:()=>s});let s=5;${filler}},2:(e,t,n)=>{var r=n(1);let s=(0,r.${MARKER})("${hex40(4)}")}`,
    )
    assert.equal(exportNameFromGetter(before.code, 's', before.idx), undefined)
    const afterMod = markerAt(
      `2:(e,t,n)=>{var r=n(1);let s=(0,r.${MARKER})("${hex40(5)}")},3:(e,t,n)=>{${filler}e.s(["otherThing",()=>s])}`,
    )
    assert.equal(exportNameFromGetter(afterMod.code, 's', afterMod.idx), undefined)
    // The annotation JSON must close inside its own comment.
    assert.deepEqual(
      [
        ...actionEntryNames(
          `/* __next_internal_action_entry_do_not_use__ */ x={"${hex40(6)}":"notAnnotated"}`,
        ),
      ],
      [],
    )
  })
})

function markerAt(code: string): { code: string; idx: number } {
  return { code, idx: code.indexOf(MARKER) }
}

describe('Next.js chunk-map harvesting', () => {
  it('reconstructs webpack runtime chunk URLs and reads _buildManifest / escaped flight literals', () => {
    const runtime = `t.u=e=>"static/chunks/"+(({77:"app/(app)/t/[tenant]/s1/page"})[e]||e)+"."+({77:"abcdef01",1001:"0a1b2c3d"})[e]+".js"`
    const urls = extractNextChunkMapUrls(runtime)
    assert.ok(urls.includes('/_next/static/chunks/1001.0a1b2c3d.js'), urls.join(','))
    assert.ok(
      urls.includes('/_next/static/chunks/app/(app)/t/[tenant]/s1/page.abcdef01.js'),
      urls.join(','),
    )
    const buildManifest = `self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-11aa.js"],sortedPages:["/"]}`
    assert.deepEqual(extractNextChunkMapUrls(buildManifest), [
      '/_next/static/chunks/pages/index-11aa.js',
    ])
    const flight = `self.__next_f.push([1,"2:I[\\"5\\",[\\"static/chunks/2048-ffee.js\\"],\\"Client\\"]"])`
    assert.deepEqual(extractNextChunkMapUrls(flight), ['/_next/static/chunks/2048-ffee.js'])
  })

  it('reads the App Router flight canonical path (escaped in HTML and raw), rejecting non-segment values', () => {
    const html = `<script>self.__next_f.push([1,"0:{\\"b\\":\\"x\\",\\"c\\":[\\"\\",\\"t\\",\\"acme\\",\\"home\\"],\\"i\\":false}"])</script>`
    assert.deepEqual(appRouterCanonicalPaths(html), ['/t/acme/home'])
    assert.deepEqual(appRouterCanonicalPaths('0:{"c":["","orders","42"]}'), ['/orders/42'])
    assert.deepEqual(appRouterCanonicalPaths('0:{"c":["","a b"]}'), [])
    assert.deepEqual(appRouterCanonicalPaths('{"c":["x","y"]}'), [])
    assert.deepEqual(appRouterCanonicalPaths('<html>no flight</html>'), [])
  })

  it('Next.js client chunks ride a queue lane past the generic cap; generic chunks keep it', () => {
    assert.equal(isNextClientChunkPath('/_next/static/chunks/1001.0a1b2c3d.js?dpl=1'), true)
    assert.equal(isNextClientChunkPath('/base/_next/static/chunks/app/x/page-1.mjs'), true)
    assert.equal(isNextClientChunkPath('/assets/index-1.js'), false)
    assert.equal(isNextClientChunkPath('/_next/static/css/app.css'), false)
    const queue: string[] = []
    const max = 4
    for (let i = 0; i < 10; i += 1)
      assert.equal(
        enqueuePrioritizedJsChunk(queue, `/_next/static/chunks/${i}.aa.js`, 0, max),
        true,
      )
    assert.equal(
      enqueuePrioritizedJsChunk(queue, '/assets/vendor.js', 0, max),
      false,
      'generic chunk still capped',
    )
    assert.equal(queue.length, 10)
    assert.ok(NEXT_CLIENT_CHUNK_QUEUE_CEILING > max)
  })

  it('fetch ceilings: generic ceiling unchanged; Next lane uses the request budget minus the template reserve', () => {
    assert.deepEqual(
      resolveJsChunkFetchCeilings({
        genericCeiling: 96,
        remainingRequests: 220,
        nextClientChunksQueued: false,
      }),
      {
        total: 96,
        generic: 96,
      },
    )
    assert.deepEqual(
      resolveJsChunkFetchCeilings({
        genericCeiling: 96,
        remainingRequests: 220,
        nextClientChunksQueued: true,
      }),
      {
        total: 200,
        generic: 96,
      },
    )
    assert.deepEqual(
      resolveJsChunkFetchCeilings({
        genericCeiling: 96,
        remainingRequests: 50,
        nextClientChunksQueued: true,
      }),
      {
        total: 50,
        generic: 50,
      },
    )
    assert.deepEqual(
      resolveJsChunkFetchCeilings({
        genericCeiling: 96,
        remainingRequests: -3,
        nextClientChunksQueued: true,
      }),
      {
        total: 0,
        generic: 0,
      },
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// End-to-end loopback App Router fixture
// ---------------------------------------------------------------------------------------------------------------------

const PAGES = 12
const ACTIONS_PER_PAGE = 6
const SPLIT_CHUNKS = 120
const TURBO_CHUNKS = 8
const pageAction = (p: number, a: number): string => `updatePage${p}Field${a}Action`
const splitAction = (i: number): string => `mutateSharedRecord${i}Action`
const turboAction = (i: number): string => `toggleWidget${i}Action`
const pageId = (p: number, a: number): string => hex40(0x1000 + p * 16 + a)
const splitId = (i: number): string => hex40(0x5000 + i)
const turboId = (i: number): string => hex42(0x9000 + i)
const splitHash = (i: number): string => (0xabc000 + i).toString(16).padStart(8, '0')
const pageChunk = (p: number): string =>
  `/_next/static/chunks/app/(app)/t/%5Btenant%5D/s${p}/page-${p}aa.js`

function pageChunkBody(p: number): string {
  const ids = Array.from({ length: ACTIONS_PER_PAGE }, (_, a) => a)
  const binds = ids.map(a => `b${a}`)
  const getters = ids.map(a => `${pageAction(p, a)}:()=>${binds[a]}`).join(',')
  const defs = ids
    .map(
      a => `${binds[a]}=(0,r.${MARKER})("${pageId(p, a)}",r.callServer,void 0,r.findSourceMapURL)`,
    )
    .join(',')
  return `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[${p}],{${4000 + p}:(e,t,n)=>{"use strict";n.d(t,{${getters}});var r=n(1);let ${defs}}}]);`
}

const splitChunkBody = (i: number): string =>
  `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[${1001 + i}],{${7000 + i}:function(e,t,n){"use strict";` +
  `n.d(t,{${splitAction(i)}:function(){return s}});var r=n(4321);let s=(0,r.${MARKER})("${splitId(i)}")}}]);`

const turboChunkBody = (i: number): string =>
  `(globalThis.TURBOPACK=globalThis.TURBOPACK||[]).push([{},{"[project]/m/actions.ts [app-client] (ecmascript)":(e=>{"use strict";` +
  `e.s({"${turboAction(i)}":()=>a});var t=e.i(1);let a=(0,t.${MARKER})("${turboId(i)}",t.callServer,void 0,t.findSourceMapURL)})}]);`

const WEBPACK_RUNTIME =
  `(()=>{"use strict";var o={};function t(e){return o[e]}t.u=e=>"static/chunks/"+(({})[e]||e)+"."+(` +
  `{${Array.from({ length: SPLIT_CHUNKS }, (_, i) => `${1001 + i}:"${splitHash(i)}"`).join(',')}}` +
  `)[e]+".js";})();`

function pageHtml(p: number): string {
  const flight = Array.from(
    { length: TURBO_CHUNKS },
    (_, i) => `\\"static/chunks/turbo-${i}.js\\"`,
  ).join(',')
  return (
    `<!doctype html><html><head>` +
    `<script src="/_next/static/chunks/webpack-r1.js" async></script>` +
    `<script src="/_next/static/chunks/main-app-1.js" async></script>` +
    `<script src="${pageChunk(p)}" async></script>` +
    `</head><body><main>page ${p}</main>` +
    `<script>self.__next_f.push([1,"0:{\\"b\\":\\"bid\\",\\"p\\":\\"\\",\\"c\\":[\\"\\",\\"t\\",\\"acme\\",\\"s${p}\\"],\\"i\\":false}\\n"])</script>` +
    `<script>self.__next_f.push([1,"2:I[\\"77\\",[${flight}],\\"Widget\\"]\\n"])</script></body></html>`
  )
}

function repoFixture(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-next-action-pairing-'))
  roots.push(root)
  const files: Record<string, string> = {
    'package.json': JSON.stringify({
      name: 'fx-app',
      dependencies: { next: '14.2.0', react: '18' },
    }),
  }
  const exportsOf = (names: string[]): string =>
    `'use server'\n${names.map(n => `export async function ${n}(id: string) {\n  return id\n}\n`).join('')}`
  for (let p = 0; p < PAGES; p += 1) {
    const names = Array.from({ length: ACTIONS_PER_PAGE }, (_, a) => pageAction(p, a))
    files[`app/(app)/t/[tenant]/s${p}/actions.ts`] = exportsOf(names)
    files[`app/(app)/t/[tenant]/s${p}/page.tsx`] =
      `import { ${names.join(', ')} } from './actions'\nexport default function Page() {\n  return [${names.join(', ')}]\n}\n`
  }
  files['modules/records/actions.ts'] = exportsOf(
    Array.from({ length: SPLIT_CHUNKS }, (_, i) => splitAction(i)),
  )
  files['modules/widgets/actions.ts'] = exportsOf(
    Array.from({ length: TURBO_CHUNKS }, (_, i) => turboAction(i)),
  )
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

describe('loopback App Router fixture: landing redirect + chunk-map harvesting pairs every Server Action', () => {
  it('lifts paired actions to 100% across page, split, and Turbopack chunks (beyond the generic 128/96 JS caps)', async t => {
    const fx = await startHttpFixture(t, (req, _body, res) => {
      const rawUrl = (req.url ?? '/').split('?')[0]!
      let url = rawUrl
      try {
        url = decodeURI(rawUrl)
      } catch {
        /* hostile probe paths stay raw */
      }
      const js = (body: string): void => {
        res.setHeader('Content-Type', 'application/javascript')
        res.end(body)
      }
      if (url === '/') {
        res.statusCode = 307
        res.setHeader('Location', '/t/acme/s0')
        res.end()
        return
      }
      const page = /^\/t\/acme\/s(\d+)$/.exec(url)
      if (page && Number(page[1]) < PAGES) {
        res.setHeader('Content-Type', 'text/html')
        res.end(pageHtml(Number(page[1])))
        return
      }
      if (url === '/_next/static/chunks/webpack-r1.js') return js(WEBPACK_RUNTIME)
      if (url === '/_next/static/chunks/main-app-1.js')
        return js('(()=>{"use strict";self.__app=1})();')
      const pc =
        /^\/_next\/static\/chunks\/app\/\(app\)\/t\/\[tenant\]\/s(\d+)\/page-\d+aa\.js$/.exec(url)
      if (pc) return js(pageChunkBody(Number(pc[1])))
      const sc = /^\/_next\/static\/chunks\/(\d+)\.([0-9a-f]{8})\.js$/.exec(url)
      if (sc) {
        const i = Number(sc[1]) - 1001
        if (i >= 0 && i < SPLIT_CHUNKS && sc[2] === splitHash(i)) return js(splitChunkBody(i))
      }
      const tc = /^\/_next\/static\/chunks\/turbo-(\d+)\.js$/.exec(url)
      if (tc && Number(tc[1]) < TURBO_CHUNKS) return js(turboChunkBody(Number(tc[1])))
      res.statusCode = 404
      res.setHeader('Content-Type', 'text/plain')
      res.end('not found')
    })
    const repoDir = repoFixture()
    const { storage } = makeStore(t, 'kovo-next-action-pairing-')
    const budgetRequests = 2000
    const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests })
    const run = storage.run(setup.runId)
    const asset = run.candidates.find(c => c.origin === fx.origin) ?? run.candidates[0]!
    const worker = storage.makeWorker(
      run,
      'threat_model',
      asset,
      'Phase-0',
      'Next action pairing',
      { sourceOrigins: [fx.origin] },
    )

    const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
      runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 3,
        origins: [fx.origin],
        budgetRequests,
        reposDir: repoDir,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant: makeLabGrant(fx.origin, { tier: 3 }),
        signal: AbortSignal.timeout(60_000),
        assignmentId: worker.id,
      }),
    )

    const actions = result.runtimeServerActions ?? []
    const expectedTotal = PAGES * ACTIONS_PER_PAGE + SPLIT_CHUNKS + TURBO_CHUNKS
    const fetchedChunks = new Set(
      fx.requests
        .map(r => (r.url ?? '').split('?')[0])
        .filter(u => u.includes('/_next/static/chunks/')),
    )
    assert.ok(
      fetchedChunks.size > 128,
      `chunk fetches exceed the generic queue/fetch caps (${fetchedChunks.size})`,
    )
    assert.equal(
      actions.length,
      expectedTotal,
      `every live action id harvested (${actions.length}/${expectedTotal})`,
    )
    assert.ok(
      actions.every(a => a.exportName),
      'every live action carries its recovered export name',
    )
    for (let p = 0; p < PAGES; p += 1) {
      for (let a = 0; a < ACTIONS_PER_PAGE; a += 1) {
        const hit = actions.find(x => x.actionId === pageId(p, a))
        assert.equal(hit?.exportName, pageAction(p, a))
        assert.ok(
          hit?.pageRoute?.endsWith(`/s${p}`),
          `page-chunk action bound to its page route (${hit?.pageRoute})`,
        )
      }
    }
    assert.ok(
      actions.some(a => a.actionId === turboId(3) && a.exportName === turboAction(3)),
      'Turbopack 42-hex action named',
    )

    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const graph = {
      signal: new AbortController().signal,
      storage: {
        event: (_r: string, kind: string, _m: string, detail: Record<string, unknown>) =>
          events.push({ kind, detail }),
      },
    } as unknown as LiveRunGraph
    const surface = buildSessionStaticSurface({
      graph,
      run: { id: setup.runId } as Run,
      assignmentId: worker.id,
      repoDir,
      approvedOrigins: [fx.origin],
      livePaths: [],
      runtimeServerActions: actions,
    })
    try {
      const built = events.find(e => e.kind === 'session.static_surface.built')!.detail
      assert.equal(built.serverActionsPaired, expectedTotal, JSON.stringify(built))
      assert.equal(built.serverActionsSourceOnly, 0)
      assert.equal(built.serverActionsLive, expectedTotal)
      assert.equal(built.serverActionsLiveUnnamed, 0)
      assert.equal(built.serverActionsLiveNamedUnmatched, 0)
      assert.ok((built.serverActionsLiveWithPageRoute as number) >= PAGES * ACTIONS_PER_PAGE)
    } finally {
      surface.release()
    }
  })
})

const SUMMARY_TEMPLATE = '/environments/:environmentId/surveys/:surveyId/summary'
const SUMMARY_DIR = 'app/(app)/environments/[environmentId]/surveys/[surveyId]/summary'

describe('browser-only Next.js signals feed the action ledger and the post-harvest page pass', () => {
  const ORIGIN = 'https://app.example.test'
  const OBSERVED_ID = 'ab'.repeat(20)

  function exchange(
    req: Pick<BrokerHttpRequest, 'origin' | 'method' | 'pathAndQuery'>,
    status: number,
    mediaType: string,
    body: string,
  ): BrokerExchangeResult {
    return {
      id: `ex-${Math.random().toString(36).slice(2)}`,
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      status,
      mediaType,
      respHeaders: { 'content-type': mediaType },
      reqHeaders: {},
      body,
      bodyPreview: body.slice(0, 256),
      bodySha256: '0'.repeat(64),
      truncated: false,
      elapsedMs: 1,
      redirectPaths: [],
      redirectOrigins: [req.origin],
      finalOrigin: req.origin,
      finalPathAndQuery: req.pathAndQuery,
      personaHandle: null,
      createdAt: Date.now(),
    } as unknown as BrokerExchangeResult
  }

  it('a Next-Action frame records the action and browser RSC bodies unlock the 2-param summary page', async t => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-next-browser-signals-'))
    roots.push(repoDir)
    const page = join(repoDir, 'web', SUMMARY_DIR, 'page.tsx')
    mkdirSync(dirname(page), { recursive: true })
    writeFileSync(page, `export default function Page() { return <form action={reset} /> }\n`)
    writeFileSync(join(repoDir, 'web', 'next.config.js'), 'module.exports = {}\n')

    const brokerPaths: string[] = []
    const broker = {
      async executeHttp(req: BrokerHttpRequest) {
        brokerPaths.push(req.pathAndQuery)
        // The seed document carries no `/_next/` script (an auth shell); only the browser renders the app.
        if (req.pathAndQuery === '/')
          return exchange(req, 200, 'text/html', '<html><body>loading</body></html>')
        if (req.pathAndQuery === '/environments/env_1/surveys/surv_1/summary')
          return exchange(req, 200, 'text/html', '<html><body>summary</body></html>')
        return exchange(req, 404, 'text/plain', 'not found')
      },
    } as unknown as RequestBroker

    type FrameSink = (frame: Record<string, unknown>) => void
    const browser = {
      async visitPage(req: {
        origin: string
        pathAndQuery: string
        onCapturedFrame?: FrameSink
      }): Promise<BrowserVisitResult> {
        const list = {
          origin: ORIGIN,
          method: 'GET' as const,
          pathAndQuery: '/environments/env_1/surveys',
        }
        req.onCapturedFrame?.({
          method: 'POST',
          url: `${ORIGIN}/environments/env_1/surveys`,
          origin: ORIGIN,
          resourceType: 'fetch',
          persona: null,
          requestHeaders: { 'Next-Action': OBSERVED_ID.toUpperCase(), accept: 'text/x-component' },
          requestBody: '[]',
          requestBodyTruncated: false,
          status: 200,
          mediaType: 'text/x-component',
          responseBody: null,
          responseBodyTruncated: false,
          frameworkRpc: true,
        })
        return {
          origin: req.origin,
          pathAndQuery: req.pathAndQuery,
          finalUrl: `${req.origin}${req.pathAndQuery}`,
          title: 'app',
          links: [],
          forms: [],
          xhrRequests: [],
          allRequests: [],
          exchanges: [
            exchange(list, 200, 'text/html', '<html><body>surveys</body></html>'),
            exchange(
              { ...list, pathAndQuery: '/environments/env_1/surveys?_rsc=1' },
              200,
              'text/x-component',
              '1:{"surveys":[{"surveyId":"surv_1","name":"Quarterly"}]}\n',
            ),
          ],
          localStorageKeys: [],
          sessionStorageKeys: [],
          postMessageListeners: { count: 0, hasOnMessage: false },
          domSnippet: '<html><body>app</body></html>',
        } as unknown as BrowserVisitResult
      },
    } as unknown as ScopedBrowser

    const grant = {
      runId: 'test-run',
      scopeRevision: 1,
      tier: 2,
      allowLocalLab: true,
      personas: new Map(),
      canRead: (origin: string) => origin.startsWith(ORIGIN),
      canWrite: (origin: string) => origin.startsWith(ORIGIN),
      canUseAuth: () => true,
      audit() {},
    } as unknown as Grant
    const { storage } = makeStore(t, 'kovo-next-browser-signals-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const result = await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 2,
      origins: [ORIGIN],
      perOriginCap: 40,
      reposDir: repoDir,
      broker,
      browser,
      grant,
      signal: AbortSignal.timeout(20_000),
    })

    assert.ok(
      !brokerPaths.some(p => p.includes('/_next/')),
      'the broker JS queue never saw a Next.js script',
    )
    const observed = (result.runtimeServerActions ?? []).find(a => a.actionId === OBSERVED_ID)
    assert.equal(observed?.pageRoute, '/environments/env_1/surveys', JSON.stringify(observed))
    const endpoints = storage.listEndpoints(setup.runId, { origin: ORIGIN, offset: 0 })
    assert.ok(
      endpoints.some(e => e.method === 'POST' && e.pathTemplate === '/environments/:id/surveys'),
      'the observed action is recorded as POST <pageRoute> (+ Next-Action header param)',
    )
    assert.ok(
      brokerPaths.includes('/environments/env_1/surveys/surv_1/summary'),
      `browser-loaded bodies bind ${SUMMARY_TEMPLATE}: ${JSON.stringify(brokerPaths)}`,
    )
  })

  it('the ledger records header-observed ids once, keeps the first route, and rejects malformed ids', () => {
    const ledger = new NextServerActionLedger()
    const first = ledger.addObserved({ origin: ORIGIN, actionId: OBSERVED_ID, pageRoute: '/a?x=1' })
    assert.equal(first?.pageRoute, '/a')
    assert.equal(first?.headerHint, 'Next-Action')
    assert.equal(
      ledger.addObserved({ origin: ORIGIN, actionId: OBSERVED_ID, pageRoute: '/b' })?.pageRoute,
      '/a',
    )
    assert.equal(ledger.addObserved({ origin: ORIGIN, actionId: 'not-a-hash' }), null)
    assert.equal(ledger.hints().length, 1)
    assert.equal(ledger.harvestCounts()['autorize.harvest.next_actions_observed'], 1)
  })

  it('a browser-loaded Next.js client chunk marks the origin as Next.js; other scripts do not', () => {
    const oc = { origin: ORIGIN }
    noteBrowserNextChunk(oc, `${ORIGIN}/assets/vendor.js`)
    assert.equal(browserObservedNextChunk(oc), undefined)
    noteBrowserNextChunk(oc, `${ORIGIN}/_next/static/chunks/main-app-1.js`)
    assert.equal(browserObservedNextChunk(oc), '/_next/static/chunks/main-app-1.js')
  })
})

describe('route-IR server action binding: deep component chains and colocated app/ modules', () => {
  const chainFiles = (components = 4): Map<string, string> => {
    const files = new Map<string, string>()
    files.set(
      `${SUMMARY_DIR}/page.tsx`,
      `import { C1 } from '@/components/c1'\nexport default function Page() { return <C1 /> }`,
    )
    for (let i = 1; i <= components; i += 1) {
      const next =
        i < components
          ? `import { C${i + 1} } from './c${i + 1}'`
          : `import { resetSurveyAction } from '@/lib/survey/actions'`
      files.set(
        `components/c${i}.tsx`,
        `'use client'\n${next}\nexport function C${i}() { return null }`,
      )
    }
    files.set(
      'lib/survey/actions.ts',
      `'use server'\nexport async function resetSurveyAction(input: { surveyId: string }) { return input.surveyId }`,
    )
    files.set(
      'tsconfig.json',
      '{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"] } } }',
    )
    return files
  }
  const actionRecord = (res: ReturnType<typeof extractRouteGuardIR>, name: string) =>
    res.records.filter(r => r.opKey.endsWith(`#action:${name}`))

  it('a depth-5 import chain (page -> C1..C4 -> actions) binds the action to the multi-param page route', () => {
    const res = extractRouteGuardIR({ files: chainFiles() })
    const recs = actionRecord(res, 'resetSurveyAction')
    assert.deepEqual(
      recs.map(r => r.pathTemplate),
      [SUMMARY_TEMPLATE],
      JSON.stringify(recs),
    )
    assert.equal(recs[0]!.provenance, 'inferred')
    assert.equal(res.diagnostics.unboundServerActions, 0)
    assert.deepEqual(res.truncated, [])
  })

  it('a chain past MAX_SERVER_ACTION_BIND_DEPTH records importDepth truncation and falls back to the root route', () => {
    // page -> C1..C(depth) -> actions: the action module sits one hop beyond the BFS ceiling.
    const res = extractRouteGuardIR({ files: chainFiles(MAX_SERVER_ACTION_BIND_DEPTH) })
    assert.deepEqual(
      actionRecord(res, 'resetSurveyAction').map(r => r.pathTemplate),
      ['/'],
    )
    assert.deepEqual(
      res.truncated.filter(t => t.budget === 'importDepth'),
      [
        {
          budget: 'importDepth',
          limit: MAX_SERVER_ACTION_BIND_DEPTH,
          dropped: 1,
          reason: 'server action binding',
        },
      ],
    )
    assert.equal(res.diagnostics.unboundServerActions, 1)
    assert.equal(res.diagnostics.colocatedServerActions, 0)
  })

  it('an unimported colocated app/ action binds to its page directory route (route group stripped), not /', () => {
    const files = new Map<string, string>([
      [`${SUMMARY_DIR}/page.tsx`, 'export default function Page() { return null }'],
      [
        `${SUMMARY_DIR}/components/actions.ts`,
        `'use server'\nexport async function deleteSurveyAction(id: string) { return id }`,
      ],
      [
        'app/(app)/environments/[environmentId]/surveys/[surveyId]/edit/actions.ts',
        `'use server'\nexport async function updateSurveyAction(id: string) { return id }`,
      ],
      ['lib/orphan.ts', `'use server'\nexport async function orphanAction() {}`],
    ])
    const res = extractRouteGuardIR({ files })
    assert.deepEqual(
      actionRecord(res, 'deleteSurveyAction').map(r => r.pathTemplate),
      [SUMMARY_TEMPLATE],
    )
    // No page in the module's directory chain: its own directory template.
    assert.deepEqual(
      actionRecord(res, 'updateSurveyAction').map(r => r.pathTemplate),
      ['/environments/:environmentId/surveys/:surveyId/edit'],
    )
    assert.deepEqual(
      actionRecord(res, 'orphanAction').map(r => r.pathTemplate),
      ['/'],
    )
    assert.equal(
      res.diagnostics.unboundServerActions,
      1,
      'only the root-route fallback counts as unbound',
    )
    assert.equal(
      res.diagnostics.colocatedServerActions,
      2,
      'colocated app/ bindings are counted apart from unbound',
    )
  })
})

describe('Next.js server-reference-manifest naming (mounted build output)', () => {
  const NAMED = hex40(0xa1)
  const EDGE = hex42(0xa2)
  const UNNAMED = hex40(0xa3)
  const manifest = {
    node: {
      [NAMED]: {
        workers: {
          'app/(app)/x/page': { moduleId: 12, async: false, exportedName: 'resetSurveyAction' },
        },
        layer: {},
      },
      [UNNAMED]: { workers: { 'app/(app)/y/page': 14 }, layer: {} },
      'not-an-action': { exportedName: 'nope' },
    },
    edge: {
      [EDGE]: { exportedName: 'archiveSurveyAction', filename: 'app/actions.ts', workers: {} },
    },
    encryptionKey: 'redacted-test-value',
  }

  it('yields exact (actionId, exportName) pairs from node + edge tables and names ledger hints', () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-'))
    roots.push(repoDir)
    const at = join(repoDir, 'apps', 'web', '.next', 'server', 'server-reference-manifest.json')
    mkdirSync(dirname(at), { recursive: true })
    writeFileSync(at, JSON.stringify(manifest))
    assert.deepEqual(discoverNextServerReferenceManifestActions(repoDir), {
      actions: [
        { actionId: NAMED, exportName: 'resetSurveyAction' },
        { actionId: EDGE, exportName: 'archiveSurveyAction' },
      ],
      truncated: [],
      dropped: 0,
      warnings: [],
    })
    const ledger = new NextServerActionLedger()
    ledger.addObserved({ origin: 'https://app.example.test', actionId: NAMED, pageRoute: '/x' })
    ledger.addObserved({ origin: 'https://app.example.test', actionId: UNNAMED, pageRoute: '/y' })
    assert.equal(ledger.nameFromBuildManifest(repoDir).named, 1)
    assert.deepEqual(
      ledger.hints().map(h => [h.actionId, h.exportName]),
      [
        [NAMED, 'resetSurveyAction'],
        [UNNAMED, undefined],
      ],
    )
  })

  const EMPTY = { actions: [], truncated: [], dropped: 0, warnings: [] }
  const writeManifest = (repoDir: string, appRel: string, body: string | Buffer): string => {
    const at = join(repoDir, appRel, '.next', 'server', 'server-reference-manifest.json')
    mkdirSync(dirname(at), { recursive: true })
    writeFileSync(at, body)
    return join(appRel, '.next', 'server', 'server-reference-manifest.json')
  }
  const namedTable = (ids: readonly number[]): Record<string, unknown> =>
    Object.fromEntries(ids.map(i => [hex40(0x10_0000 + i), { exportedName: `action${i}` }]))
  const sinkInto =
    (calls: Array<[string, number, number]>) => (c: string, cap: number, observed: number) =>
      calls.push([c, cap, observed])

  it('an absent repo dir or a source-only repo is a clean no-op (no actions, no warnings, no truncation)', () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-src-'))
    roots.push(repoDir)
    mkdirSync(join(repoDir, 'app'), { recursive: true })
    writeFileSync(
      join(repoDir, 'app', 'page.tsx'),
      'export default function Page() { return null }\n',
    )
    assert.deepEqual(discoverNextServerReferenceManifestActions(repoDir), EMPTY)
    assert.deepEqual(discoverNextServerReferenceManifestActions(undefined), EMPTY)
    assert.deepEqual(new NextServerActionLedger().nameFromBuildManifest(repoDir), {
      named: 0,
      manifest: EMPTY,
    })
  })

  it('a missing repo dir or malformed / non-object manifest JSON is a structured warning, never a silent []', () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-bad-'))
    roots.push(repoDir)
    assert.deepEqual(discoverNextServerReferenceManifestActions(join(repoDir, 'missing')), {
      ...EMPTY,
      warnings: [{ kind: 'repo_realpath_failed', path: '.', code: 'ENOENT' }],
    })
    const arrayRel = writeManifest(repoDir, 'apps/arr', '[1]')
    const corruptRel = writeManifest(repoDir, 'apps/web', '{"node": {')
    const notObjectRel = writeManifest(repoDir, 'apps/edge', '"string"')
    const goodRel = writeManifest(repoDir, 'apps/ok', JSON.stringify({ node: namedTable([1]) }))
    assert.ok(goodRel)
    const result = discoverNextServerReferenceManifestActions(repoDir)
    assert.deepEqual(
      result.actions,
      [{ actionId: hex40(0x10_0001), exportName: 'action1' }],
      'a corrupt sibling never hides a good build',
    )
    assert.deepEqual(result.warnings, [
      { kind: 'manifest_not_object', code: 'array', path: arrayRel },
      { kind: 'manifest_not_object', code: 'string', path: notObjectRel },
      { kind: 'manifest_parse_failed', code: 'SyntaxError', path: corruptRel },
    ])
    assert.ok(
      result.warnings.every(w => !w.path.startsWith('/')),
      'warning paths are repo-relative',
    )
  })

  it('a failed manifest read is not cached by the ledger: a later clean read names the hint', () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-retry-'))
    roots.push(repoDir)
    writeManifest(repoDir, '.', '{"node": {"partial')
    const ledger = new NextServerActionLedger()
    ledger.addObserved({ origin: 'https://app.example.test', actionId: NAMED, pageRoute: '/x' })
    const first = ledger.nameFromBuildManifest(repoDir)
    assert.equal(first.named, 0)
    assert.deepEqual(
      first.manifest.warnings.map(w => w.kind),
      ['manifest_parse_failed'],
    )
    writeManifest(repoDir, '.', JSON.stringify(manifest))
    const second = ledger.nameFromBuildManifest(repoDir)
    assert.equal(
      second.named,
      1,
      'the transient parse failure was retried, not cached as "no names"',
    )
    assert.deepEqual(second.manifest.warnings, [])
    assert.equal(ledger.hints()[0]?.exportName, 'resetSurveyAction')
    writeManifest(repoDir, '.', '{}')
    assert.equal(
      ledger.nameFromBuildManifest(repoDir).manifest.actions.length,
      2,
      'a clean read is cached per repo dir',
    )
  })

  it('an oversized manifest is skipped with structured byte-ceiling truncation telemetry', () => {
    const { manifestBytes } = NEXT_SERVER_REFERENCE_MANIFEST_CEILINGS
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-big-'))
    roots.push(repoDir)
    writeManifest(repoDir, 'apps/huge', Buffer.alloc(manifestBytes + 1, 0x20))
    writeManifest(repoDir, 'apps/web', JSON.stringify({ node: namedTable([2]) }))
    const calls: Array<[string, number, number]> = []
    const result = discoverNextServerReferenceManifestActions(repoDir, {
      onTruncated: sinkInto(calls),
    })
    assert.deepEqual(result.actions, [{ actionId: hex40(0x10_0002), exportName: 'action2' }])
    assert.deepEqual(result.truncated, [
      { category: 'next_manifest_bytes', cap: manifestBytes, observed: manifestBytes + 1 },
    ])
    assert.deepEqual(calls, [['next_manifest_bytes', manifestBytes, manifestBytes + 1]])
    assert.deepEqual(result.warnings, [])
  })

  it('counts distinct action ids dropped past the per-origin ceiling (per manifest and across manifests)', () => {
    const max = NEXT_ACTIONS_PER_ORIGIN_MAX
    const range = (from: number, to: number): number[] =>
      Array.from({ length: to - from }, (_, i) => from + i)
    // edge repeats two of the ids dropped from node: they are counted once.
    const oneDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-cap1-'))
    roots.push(oneDir)
    const oneBody = { node: namedTable(range(0, max + 3)), edge: namedTable([max, max + 1]) }
    writeManifest(oneDir, '.', JSON.stringify(oneBody))
    const one = discoverNextServerReferenceManifestActions(oneDir)
    assert.equal(one.actions.length, max)
    assert.equal(one.dropped, 3)
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-cap-'))
    roots.push(repoDir)
    writeManifest(repoDir, 'apps/a', JSON.stringify({ node: namedTable(range(0, max + 2)) }))
    writeManifest(repoDir, 'apps/b', JSON.stringify({ node: namedTable(range(max + 1, max + 4)) }))
    const calls: Array<[string, number, number]> = []
    const result = discoverNextServerReferenceManifestActions(repoDir, {
      onTruncated: sinkInto(calls),
    })
    assert.equal(result.actions.length, max)
    assert.equal(result.dropped, 4, 'ids max..max+3 dropped once each across both builds')
    assert.deepEqual(result.truncated, [
      { category: 'next_manifest_actions', cap: max, observed: max + 4 },
    ])
    assert.deepEqual(calls, [['next_manifest_actions', max, max + 4]])
  })

  it('reports the app-root walk depth and entry ceilings instead of silently stopping', () => {
    const { appRootDepth, walkEntries } = NEXT_SERVER_REFERENCE_MANIFEST_CEILINGS
    const deepDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-deep-'))
    roots.push(deepDir)
    mkdirSync(join(deepDir, ...range1(appRootDepth + 1).map(i => `d${i}`)), { recursive: true })
    const deep = discoverNextServerReferenceManifestActions(deepDir)
    assert.deepEqual(deep.truncated, [
      { category: 'next_manifest_walk_depth', cap: appRootDepth, observed: appRootDepth + 1 },
    ])
    const wideDir = mkdtempSync(join(tmpdir(), 'kovo-next-manifest-wide-'))
    roots.push(wideDir)
    for (let i = 0; i <= walkEntries; i += 1) writeFileSync(join(wideDir, `f${i}.txt`), '')
    const calls: Array<[string, number, number]> = []
    const wide = discoverNextServerReferenceManifestActions(wideDir, {
      onTruncated: sinkInto(calls),
    })
    assert.deepEqual(wide.truncated, [
      { category: 'next_manifest_walk_entries', cap: walkEntries, observed: walkEntries + 1 },
    ])
    assert.deepEqual(calls, [['next_manifest_walk_entries', walkEntries, walkEntries + 1]])
  })
})
