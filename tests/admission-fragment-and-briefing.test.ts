/**
 * `#fragment` admission denial + clean Turn-1 briefing operation labels:
 *   (a) a direct URL carrying a `#fragment` is denied with the actionable `url_fragment_forbidden` code and message,
 *       never the misleading "outside the current assignment scope" scope denial;
 *   (b) briefing rows move GraphQL / Next-Action ops out of the HTTP path into a bracketed hint and render each GraphQL
 *       op on its real transport mount via `AppKnowledgeIndex.graphqlMountByOp`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  briefingOperationLabel,
  graphqlMountByOpOf,
} from '../src/server/engine/app-knowledge-briefing.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'

const LAB = 'http://127.0.0.1:3000'
const FRAGMENT_REASON =
  'HTTP wire paths must not include a #fragment; pass protocol operations in headers/body.'

describe('admission: #fragment URLs', () => {
  const engine = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
  const grant = { canRead: (o: string) => o === LAB, allowLocalLab: true, tier: 3 as const }

  it('denies a direct #fragment URL with url_fragment_forbidden and an actionable message', () => {
    const dec = engine.admit(
      { kind: 'http', origin: LAB, method: 'POST', pathAndQuery: '/graphql#foo' },
      grant,
    )
    assert.equal(dec.allowed, false)
    assert.equal(dec.reasonCode, 'url_fragment_forbidden')
    assert.equal(dec.matchedRule, 'admission.denied.url_fragment_forbidden')
    assert.equal(dec.reason, FRAGMENT_REASON)
    assert.ok(!dec.reason.includes('outside the current assignment scope'))
  })

  it('keeps fragment-free in-scope paths admitted and scope denials unchanged', () => {
    const ok = engine.admit(
      { kind: 'http', origin: LAB, method: 'GET', pathAndQuery: '/graphql' },
      grant,
    )
    assert.equal(ok.allowed, true, ok.reason)
    const oos = engine.admit(
      { kind: 'http', origin: 'http://127.0.0.1:1', method: 'GET', pathAndQuery: '/x#foo' },
      grant,
    )
    assert.equal(oos.allowed, false)
    assert.equal(
      oos.reasonCode,
      'out_of_scope',
      'a genuine scope denial still wins over the fragment',
    )
  })
})

describe('briefing: clean protocol operation labels', () => {
  const mounts = graphqlMountByOpOf([
    { type: 'Mutation', field: 'uploadWorkspaceLogo', mount: '/metadata' },
    { type: 'Query', field: 'listItems', mount: '/graphql' },
    { type: 'Mutation', field: 'dual', mount: '/graphql' },
    { type: 'Mutation', field: 'dual', mount: '/metadata' },
  ])

  it('maps each op to its unique mount and drops ambiguous ops', () => {
    assert.equal(mounts.get('mutation:uploadWorkspaceLogo'), '/metadata')
    assert.equal(mounts.get('query:listItems'), '/graphql')
    assert.equal(mounts.has('mutation:dual'), false)
  })

  it('renders GraphQL ops on the real mount and Next-Action ids as a header hint', () => {
    assert.equal(
      briefingOperationLabel('POST /graphql#gql:mutation:uploadWorkspaceLogo', mounts),
      'POST /metadata [graphql mutation uploadWorkspaceLogo]',
    )
    assert.equal(
      briefingOperationLabel('POST /graphql#gql:mutation:dual', mounts),
      'POST /graphql [graphql mutation dual]',
    )
    assert.equal(
      briefingOperationLabel('POST /environments/:id/settings#next-action:abc123', mounts),
      'POST /environments/:id/settings [Next-Action: abc123]',
    )
    assert.equal(briefingOperationLabel('GET /api/items', mounts), 'GET /api/items')
  })

  it('AppKnowledgeIndex exposes graphqlMountByOp and the briefing carries no raw #gql: / #next-action:', () => {
    const route = (method: string, pathTemplate: string): GridRoute => ({
      routeKey: `${LAB} ${method} ${pathTemplate}`,
      origin: LAB,
      method,
      pathTemplate,
      authSchemes: [],
      isMutation: method !== 'GET',
      isAuthInfra: false,
      authoritative: true,
    })
    const index = buildAppKnowledgeIndex({
      routes: [route('POST', '/graphql'), route('POST', '/metadata')],
      sdlOperations: [
        { type: 'Mutation', field: 'uploadWorkspaceLogo', file: 'runtime:/metadata', line: 0 },
      ],
      hostRolePremises: [
        {
          kind: 'role_defining_mutation',
          effectKind: 'role_change',
          changedField: 'logo',
          hostVerified: true,
          operationKey: 'POST /graphql#gql:mutation:uploadWorkspaceLogo',
          requiredRole: 'admin',
        },
        {
          kind: 'role_defining_mutation',
          effectKind: 'role_change',
          changedField: 'name',
          hostVerified: true,
          operationKey: 'POST /environments/:id/settings#next-action:abc123',
          requiredRole: 'admin',
        },
      ],
    })
    assert.equal(index.graphqlMountByOp.get('mutation:uploadWorkspaceLogo'), '/metadata')
    const text = index.turnOneBriefing
    assert.ok(text.includes('POST /metadata [graphql mutation uploadWorkspaceLogo]'), text)
    assert.ok(text.includes('POST /environments/:id/settings [Next-Action: abc123]'), text)
    assert.ok(!text.includes('#gql:') && !text.includes('#next-action:'), text)
  })
})
