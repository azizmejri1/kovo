/**
 * `verify_finding` role-premise lookup keys on the operation the replayed attacker probe decodes to on the wire: a
 * GraphQL probe carries its `#gql:<kind>:<field>` operation id on every mount path (`/metadata`, `/api/graphql`,
 * `/v1/gql`), so a mount-agnostic `POST /graphql#gql:` policy premise binds it even when the replay's template key is a
 * bare `METHOD /path`. Non-GraphQL bodies stay bare REST keys; rounds that disagree keep the template key (fail-closed).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  resolveHostRolePremises,
  type HostPremisesResolvedEvent,
} from '../src/server/engine/tools/verify-finding-premises.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { replayedProbeOperationKey } from '../src/server/verify/compiler/probe-operation-key.ts'
import type { WitnessReplayRound } from '../src/server/verify/compiler/trace-witness-plan.ts'

const MUTATION = 'mutation UpdateWorkspace { updateWorkspace(data: {}) { id } }'

function roundWith(path: string, body: string | null, round = 0): WitnessReplayRound {
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: `probe_${round}`,
    origin: 'http://app.test',
    method: 'POST',
    pathAndQuery: path,
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: body,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"data":{"updateWorkspace":{"id":"w1"}}}',
    actor: 'member',
  })
  return {
    round,
    factLog,
    mintLedger: [],
    victimCanary: 'canary',
    mutationCanary: null,
    arms: { attacker_probe: `probe_${round}` },
    hops: [],
    capabilities: [],
    reboundEntityIds: 0,
  }
}

const gqlBody = JSON.stringify({ operationName: 'UpdateWorkspace', query: MUTATION, variables: {} })

test('replayed GraphQL probe carries #gql: operation id on every mount path', () => {
  for (const mount of ['/metadata', '/graphql', '/api/graphql', '/v1/gql']) {
    const key = replayedProbeOperationKey({
      operationKey: `POST ${mount}`,
      rounds: [roundWith(mount, gqlBody, 0), roundWith(mount, gqlBody, 1)],
    })
    assert.equal(key, `POST ${mount}#gql:mutation:updateWorkspace`, mount)
  }
})

test('non-GraphQL JSON probe bodies keep their bare REST operation key', () => {
  const body = JSON.stringify({ displayName: 'Acme', data: { query: 'not a document' } })
  const key = replayedProbeOperationKey({
    operationKey: 'POST /metadata',
    rounds: [roundWith('/api/workspaces/:id', body)],
  })
  assert.equal(key, 'POST /api/workspaces/:id')
  const plain = replayedProbeOperationKey({
    operationKey: 'POST /metadata',
    rounds: [roundWith('/metadata', JSON.stringify({ name: 'x' }))],
  })
  assert.equal(plain, 'POST /metadata')
})

test('rounds decoding to different operations or lacking a probe keep the template key (fail-closed)', () => {
  const other = JSON.stringify({ query: 'mutation { deleteWorkspace { id } }' })
  const split = replayedProbeOperationKey({
    operationKey: 'POST /metadata',
    rounds: [roundWith('/metadata', gqlBody, 0), roundWith('/metadata', other, 1)],
  })
  assert.equal(split, 'POST /metadata')
  const none = { ...roundWith('/metadata', gqlBody), arms: {} }
  assert.equal(
    replayedProbeOperationKey({ operationKey: 'POST /metadata', rounds: [none] }),
    'POST /metadata',
  )
})

const GUARDS = [
  `export class AdminPanelGuard implements CanActivate {`,
  `  canActivate(context: ExecutionContext): boolean {`,
  `    const request = GqlExecutionContext.create(context).getContext().req`,
  `    return userIsFullAdmin(request.user)`,
  `  }`,
  `}`,
].join('\n')
const RESOLVER = [
  `import { UseGuards } from '@nestjs/common'`,
  `import { Mutation, Resolver } from '@nestjs/graphql'`,
  `@Resolver()`,
  `export class WorkspaceResolver {`,
  `  @UseGuards(AdminPanelGuard)`,
  `  @Mutation(() => Boolean)`,
  `  async updateWorkspace() {`,
  `    return this.svc.update()`,
  `  }`,
  `}`,
].join('\n')

function withRepo<T>(fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-gql-opkey-'))
  try {
    for (const [rel, text] of Object.entries({
      'src/engine/guards/nest-guards.ts': GUARDS,
      'src/engine/core-modules/workspace/workspace.resolver.ts': RESOLVER,
    })) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('a bare-template /metadata replay binds the POST /graphql#gql: policy premise via the wire probe key', () => {
  withRepo(repoRoot => {
    const events: HostPremisesResolvedEvent[] = []
    const deps = {
      repoRoot,
      emit: (e: { type: string }) => {
        if (e.type === 'swarm.verify_finding.host_premises_resolved')
          events.push(e as HostPremisesResolvedEvent)
      },
    }
    const replay = { operationKey: 'POST /metadata', rounds: [roundWith('/metadata', gqlBody)] }
    const bound = resolveHostRolePremises({}, deps, replay, 'intra_tenant_rbac_bfla')
    assert.equal(events.length, 1)
    assert.equal(events[0]!.resolved, true, JSON.stringify(events))
    assert.equal(events[0]!.premiseKind, 'whitebox_guard_premise')
    assert.equal(events[0]!.bound, 1, 'the premise is re-keyed onto the wire probe key')
    assert.ok(
      bound.premises.every(p => p.operationKey === 'POST /metadata#gql:mutation:updateWorkspace'),
    )

    // Same repo, non-GraphQL probe: the bare key never matches a #gql: premise.
    events.length = 0
    const rest = {
      operationKey: 'POST /metadata',
      rounds: [roundWith('/metadata', '{"name":"x"}')],
    }
    const out = resolveHostRolePremises({}, deps, rest, 'intra_tenant_rbac_bfla')
    assert.equal(events[0]!.resolved, false)
    assert.equal(out.premises.length, 0)
  })
})
