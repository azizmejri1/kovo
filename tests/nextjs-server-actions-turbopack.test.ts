/**
 * Council 25 W0-B: bidirectional Next.js Server Action export pairing + ledger-id App Router page seeding.
 *
 * Locks the general mechanisms (no app-specific routes or names):
 *   - export-name recovery from Turbopack foot export arrays and webpack Harmony getters emitted BEFORE or AFTER the
 *     `createServerReference` call, through same-module wrapper chains and aliased reference factories, with
 *     module-boundary and mangled-key rejection;
 *   - redirect-URL query ids and live collection ids materializing parameterized App Router page seeds;
 *   - the route-module closure fallback pairing a nameless live action to its page's sole static export (1:1 only);
 *   - Server Action param shapes restricted to the route-IR AST declarations (no second repo walk).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import {
  extractNextServerActionRefs,
  NextServerActionLedger,
  routeParamIdsFromCollections,
  routeParamIdsFromUrls,
} from '../src/server/discovery/nextjs-server-actions.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/index.ts'
import { pairStaticServerActions } from '../src/server/engine/app-knowledge-static-ops.ts'
import { extractServerActionParamShapesFromRepo } from '../src/server/engine/next-action-hydrate.ts'

const hex40 = (n: number): string => n.toString(16).padStart(40, '0')
const ref = (n: number): string =>
  `(0,t.createServerReference)("${hex40(n)}",t.callServer,void 0,t.findSourceMapURL)`

async function withRepo<T>(
  files: Record<string, string>,
  fn: (root: string) => Promise<T> | T,
): Promise<T> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-w0b-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return await fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

describe('bidirectional export-name recovery', () => {
  it('Turbopack foot export array (getter and value entries) emitted AFTER createServerReference', () => {
    const code =
      `{"[project]/app/surveys/actions.ts [app-client] (ecmascript)":(e=>{"use strict";var t=e.i(1);` +
      `let a=${ref(1)},b=${ref(2)};e.s(["createSurveyAction",()=>a,"deleteSurveyAction",0,b])})}`
    assert.deepEqual(extractNextServerActionRefs(code), [
      { actionId: hex40(1), exportName: 'createSurveyAction' },
      { actionId: hex40(2), exportName: 'deleteSurveyAction' },
    ])
  })

  it('Turbopack export array emitted BEFORE the references (hoisted module head)', () => {
    const code = `(e=>{e.s(["archiveSurveyAction",()=>a]);var t=e.i(1);let a=${ref(3)}})`
    assert.deepEqual(extractNextServerActionRefs(code), [
      { actionId: hex40(3), exportName: 'archiveSurveyAction' },
    ])
  })

  it('webpack Harmony getters before AND after createServerReference', () => {
    const before = `5:(e,t,n)=>{"use strict";n.d(t,{updateTeamAction:()=>s});var t=n(1);let s=${ref(4)}}`
    const after = `6:(e,t,n)=>{"use strict";var t=n(1);let s=${ref(5)};n.d(t,{renameTeamAction:()=>s})}`
    const afterFn = `7:function(e,t,n){var t=n(1);let s=${ref(6)};n.d(t,{removeTeamAction:function(){return s}})}`
    assert.deepEqual(extractNextServerActionRefs(before), [
      { actionId: hex40(4), exportName: 'updateTeamAction' },
    ])
    assert.deepEqual(extractNextServerActionRefs(after), [
      { actionId: hex40(5), exportName: 'renameTeamAction' },
    ])
    assert.deepEqual(extractNextServerActionRefs(afterFn), [
      { actionId: hex40(6), exportName: 'removeTeamAction' },
    ])
  })

  it('follows a same-module safe-action / middleware wrapper chain to the exported binding', () => {
    const code =
      `(e=>{var t=e.i(1),i=e.i(2);let s=${ref(7)};let u=(0,i.withActionGuard)(s,{retry:1}),v=i.withTelemetry(u);` +
      `e.s(["inviteMemberAction",()=>v])})`
    assert.deepEqual(extractNextServerActionRefs(code), [
      { actionId: hex40(7), exportName: 'inviteMemberAction' },
    ])
  })

  it('walks a long wrapper chain to its acyclic fixed point and stops on a wrapper cycle', () => {
    const hops = ['u1', 'u2', 'u3', 'u4', 'u5', 'u6']
    const chain = hops.map((h, i) => `${h}=i.wrap${i}(${i === 0 ? 's' : hops[i - 1]})`).join(',')
    const deep = `(e=>{var t=e.i(1),i=e.i(2);let s=${ref(12)};let ${chain};e.s(["publishSurveyAction",()=>u6])})`
    assert.deepEqual(extractNextServerActionRefs(deep), [
      { actionId: hex40(12), exportName: 'publishSurveyAction' },
    ])
    // `p=wrap(q)` / `q=wrap(p)` cycle with no getter: terminates, no name.
    const cyclic = `(e=>{var t=e.i(1),i=e.i(2);let s=${ref(13)};let p=i.wrap(s),q=i.wrap(p);p=i.wrap(q)})`
    assert.deepEqual(extractNextServerActionRefs(cyclic), [{ actionId: hex40(13) }])
  })

  it('follows every distinct createServerReference alias in a chunk (no fan-out cap)', () => {
    const n = 12
    const mods = Array.from(
      { length: n },
      (_, i) =>
        `${i}:(e=>{var{createServerReference:o${i}}=e.i(1);let s${i}=o${i}("${hex40(20 + i)}");` +
        `e.s(["teamAction${String.fromCharCode(65 + i)}",()=>s${i}])})`,
    )
    assert.deepEqual(
      extractNextServerActionRefs(`{${mods.join(',')}}`),
      Array.from({ length: n }, (_, i) => ({
        actionId: hex40(20 + i),
        exportName: `teamAction${String.fromCharCode(65 + i)}`,
      })),
    )
  })

  it('pairs calls through an aliased createServerReference binding (destructure and uncalled member read)', () => {
    const destructured = `(e=>{var{createServerReference:o,callServer:c}=e.i(1);let s=o("${hex40(8)}",c);e.s(["exportRowsAction",()=>s])})`
    const member = `(e=>{var t=e.i(1),o=t.createServerReference;let s=o("${hex40(9)}");n.d(r,{importRowsAction:()=>s})})`
    assert.deepEqual(extractNextServerActionRefs(destructured), [
      { actionId: hex40(8), exportName: 'exportRowsAction' },
    ])
    assert.deepEqual(extractNextServerActionRefs(member), [
      { actionId: hex40(9), exportName: 'importRowsAction' },
    ])
    // An alias call without a hex action id literal is not a reference.
    assert.deepEqual(extractNextServerActionRefs(`var{createServerReference:o}=e.i(1);o(x,c)`), [])
  })

  it('rejects a following module export array and mangled array keys (fail closed: no name)', () => {
    const neighbour = `{1:(e=>{var t=e.i(1);let a=${ref(10)}}),2:(e=>{let a=5;e.s(["otherThing",()=>a])})}`
    assert.deepEqual(extractNextServerActionRefs(neighbour), [{ actionId: hex40(10) }])
    const mangled = `(e=>{var t=e.i(1);let a=${ref(11)};e.s(["Ab",()=>a])})`
    assert.deepEqual(extractNextServerActionRefs(mangled), [{ actionId: hex40(11) }])
  })
})

describe('ledger-id App Router page seeding', () => {
  const repo = {
    'app/environments/[environmentId]/surveys/page.tsx': `export default function S() { return null }`,
    'app/dashboard/page.tsx': `export default function D() { return null }`,
  }
  const base = {
    origin: 'http://app.test',
    origins: ['http://app.test'],
    scripts: ['/_next/static/chunks/main-app.js'],
    links: [] as string[],
    shouldStop: () => false,
  }

  it('id sources from redirect-URL query keys and collection listings (structural keys only)', () => {
    assert.deepEqual(
      routeParamIdsFromUrls(['/onboarding?environmentId=env-1&valid=true&team_id=t-2&id=x']),
      [
        { fieldName: 'environmentId', entityKind: 'environment', resourceId: 'env-1' },
        { fieldName: 'team_id', entityKind: 'team', resourceId: 't-2' },
      ],
    )
    assert.deepEqual(routeParamIdsFromCollections(new Map([['/api/v1/environments', ['env-9']]])), [
      { fieldName: 'id', entityKind: 'environments', resourceId: 'env-9' },
    ])
  })

  it('a redirect target carrying the environment id materializes /environments/[environmentId]/surveys', async () => {
    await withRepo(repo, async root => {
      const visited: string[] = []
      const n = await new NextServerActionLedger().visitPageSeeds({
        ...base,
        reposDir: root,
        visit: async route => {
          visited.push(route)
          return route === '/dashboard' ? ['/onboarding?environmentId=env-42'] : []
        },
      })
      assert.equal(n, 2)
      assert.deepEqual(visited, ['/dashboard', '/environments/env-42/surveys'])
    })
  })

  it('collection ids harvested during earlier visits bind the template on the next pass', async () => {
    await withRepo(
      { 'app/environments/[environmentId]/surveys/page.tsx': repo['app/dashboard/page.tsx'] },
      async root => {
        const collections = new Map<string, string[]>()
        const visited: string[] = []
        await new NextServerActionLedger().visitPageSeeds({
          ...base,
          reposDir: root,
          ids: () => routeParamIdsFromCollections(collections),
          visit: async route => {
            visited.push(route)
            if (route === '/') collections.set('/api/v1/environments', ['env-7'])
            return route === '/' ? ['/home'] : []
          },
        })
        assert.deepEqual(visited, ['/', '/environments/env-7/surveys'])
      },
    )
  })
})

const actionRecord = (
  name: string,
  path: string,
  file: string,
  line: number,
): RouteGuardIRRecord => ({
  opKey: `server_action:POST ${path}#action:${name}`,
  protocol: 'server_action',
  framework: 'next-server-action',
  method: 'POST',
  pathTemplate: path,
  sourceFile: file,
  line,
  mountChain: [],
  guardChain: [],
  paramSlots: [],
  provenance: 'proven',
  confidence: 1,
})

describe('route-module closure fallback pairing', () => {
  const origin = 'http://app.test'
  const records = [
    actionRecord(
      'updateSurveyAction',
      '/environments/:environmentId/surveys',
      'app/surveys/actions.ts',
      4,
    ),
    actionRecord('createTagAction', '/environments/:environmentId/tags', 'app/tags/actions.ts', 3),
    actionRecord('deleteTagAction', '/environments/:environmentId/tags', 'app/tags/actions.ts', 9),
  ]

  it('pairs a nameless live action with its page sole unpaired static export', () => {
    const { live, sourceOnly } = pairStaticServerActions(
      [{ origin, actionId: hex40(20), pageRoute: '/environments/env-1/surveys' }],
      records,
    )
    assert.equal(live[0]!.source?.name, 'updateSurveyAction')
    assert.deepEqual(sourceOnly.map(s => s.symbol).sort(), ['createTagAction', 'deleteTagAction'])
  })

  it('stays unpaired on ambiguity: two static exports on the page, or two nameless live actions', () => {
    const twoStatic = pairStaticServerActions(
      [{ origin, actionId: hex40(21), pageRoute: '/environments/env-1/tags' }],
      records,
    )
    assert.equal(twoStatic.live[0]!.source, undefined)
    const twoLive = pairStaticServerActions(
      [
        { origin, actionId: hex40(22), pageRoute: '/environments/env-1/surveys' },
        { origin, actionId: hex40(23), pageRoute: '/environments/env-1/surveys' },
      ],
      records,
    )
    assert.deepEqual(
      twoLive.live.map(l => l.source),
      [undefined, undefined],
    )
    // Once the named action pairs, the remaining nameless one is its page's sole unpaired action again.
    const named = pairStaticServerActions(
      [
        {
          origin,
          actionId: hex40(24),
          exportName: 'createTagAction',
          pageRoute: '/environments/env-1/tags',
        },
        { origin, actionId: hex40(25), pageRoute: '/environments/env-1/tags' },
      ],
      records,
    )
    assert.deepEqual(
      named.live.map(l => l.source?.name),
      ['createTagAction', 'deleteTagAction'],
    )
  })
})

describe('server action param shapes come from the route-IR AST declarations', () => {
  it('describes declared exports only (a commented-out export is not an action)', async () => {
    await withRepo(
      {
        'app/environments/[environmentId]/surveys/actions.ts': [
          `'use server'`,
          `// export async function ghostAction(input: { environmentId: string }) {}`,
          `export async function updateSurveyAction(input: { environmentId: string; name: string }) { return input }`,
        ].join('\n'),
      },
      root => {
        const shapes = extractServerActionParamShapesFromRepo(root)
        assert.deepEqual(
          shapes.map(s => [s.actionName, s.inferredPageTemplate, s.fkFields]),
          [['updateSurveyAction', '/environments/:environmentId/surveys', ['environmentId']]],
        )
      },
    )
  })
})
