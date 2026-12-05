/**
 * `runtime/sandbox/container-supervisor.ts` is a facade over cohesive `container-supervisor-*.ts`
 * sub-modules: the contract (owner labels + types), crash-recovery record files, signal/exit
 * reaping hooks, and the `ContainerSupervisor` class chain (registry -> reaper -> facade). This
 * suite locks the facade's runtime surface and the chain shape (one definition per method), then
 * smoke-checks owner labeling, record persistence, recovery, and signal reaping across the seams
 * with a deterministic fake Docker runner.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import * as facade from '../src/server/runtime/sandbox/container-supervisor.ts'
import * as contract from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import { ContainerSupervisorReaper } from '../src/server/runtime/sandbox/container-supervisor-reaper.ts'
import * as records from '../src/server/runtime/sandbox/container-supervisor-records.ts'
import { ContainerSupervisorRegistry } from '../src/server/runtime/sandbox/container-supervisor-registry.ts'
import * as signals from '../src/server/runtime/sandbox/container-supervisor-signals.ts'

const FACADE_RUNTIME_EXPORTS = [
  'ContainerSupervisor',
  'DEFAULT_LAB_FOREIGN_OWNER_TTL_MS',
  'LAB_OWNER_PID_LABEL',
  'LAB_OWNER_PID_NS_LABEL',
  'LAB_OWNER_SESSION_LABEL',
  'LAB_OWNER_START_TIME_LABEL',
  'bindLabSignalHooks',
  'getSharedContainerSupervisor',
  'labRunRecordPath',
  'labStateDir',
  'readLabRunRecord',
  'removeLabRunRecord',
  'writeLabRunRecord',
]

const FACADE_OWN_METHODS = [
  'deleteContainerRow',
  'isOwnerLiveOrProtected',
  'listByLabel',
  'reclaimPersisted',
  'recover',
  'recoverAll',
]

const CHAIN = [ContainerSupervisorRegistry, ContainerSupervisorReaper, facade.ContainerSupervisor]

const ownMethods = (c: { prototype: object }): string[] =>
  Object.getOwnPropertyNames(c.prototype).filter(name => name !== 'constructor')

function fakeDocker(): { calls: string[][]; docker: (args: string[]) => Promise<string> } {
  const calls: string[][] = []
  return {
    calls,
    docker: async (args: string[]) => {
      calls.push(args)
      return ''
    },
  }
}

function withStateDir(fn: (stateDir: string) => Promise<void> | void): () => Promise<void> {
  return async () => {
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-cs-split-'))
    try {
      await fn(stateDir)
    } finally {
      rmSync(stateDir, { recursive: true, force: true })
    }
  }
}

describe('container-supervisor module split', () => {
  test('facade exposes exactly the pre-split runtime surface, re-exporting sub-module values', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
    assert.strictEqual(facade.LAB_OWNER_PID_LABEL, contract.LAB_OWNER_PID_LABEL)
    assert.strictEqual(facade.LAB_OWNER_SESSION_LABEL, contract.LAB_OWNER_SESSION_LABEL)
    assert.strictEqual(facade.writeLabRunRecord, records.writeLabRunRecord)
    assert.strictEqual(facade.removeLabRunRecord, records.removeLabRunRecord)
    assert.strictEqual(facade.labRunRecordPath, records.labRunRecordPath)
    assert.strictEqual(facade.bindLabSignalHooks, signals.bindLabSignalHooks)
    assert.equal(facade.DEFAULT_LAB_FOREIGN_OWNER_TTL_MS, 30 * 60_000)
  })

  test('ContainerSupervisor is the leaf of a single registry -> reaper chain', () => {
    for (let i = 1; i < CHAIN.length; i += 1) {
      assert.strictEqual(Object.getPrototypeOf(CHAIN[i]), CHAIN[i - 1])
    }
    assert.deepEqual(ownMethods(facade.ContainerSupervisor).sort(), FACADE_OWN_METHODS)
    const seen = new Map<string, string>()
    for (const layer of CHAIN) {
      for (const name of ownMethods(layer)) {
        assert.ok(!seen.has(name), `${name} defined in both ${seen.get(name)} and ${layer.name}`)
        seen.set(name, layer.name)
      }
    }
    for (const name of [
      'ownerExtraLabels',
      'registerActiveRun',
      'removeContainerAndRow',
      'reapSyncAll',
      'stopRun',
    ]) {
      assert.ok(seen.has(name), `${name} lives on the chain`)
    }
    assert.strictEqual(facade.getSharedContainerSupervisor(), facade.getSharedContainerSupervisor())
  })

  test(
    'constructor resolves options into the registry layer and labels the owner',
    withStateDir(stateDir => {
      const fake = fakeDocker()
      const supervisor = new facade.ContainerSupervisor({
        docker: fake.docker,
        stateDir,
        env: {},
        ownerPid: 4242,
        ownerPidNs: 'pid:[1]',
        ownerStartTime: '777',
      })
      assert.ok(supervisor instanceof ContainerSupervisorRegistry)
      assert.strictEqual(supervisor.docker, fake.docker)
      assert.equal(supervisor.stateDir, stateDir)
      const labels = supervisor.ownerExtraLabels()
      assert.equal(labels[facade.LAB_OWNER_PID_LABEL], '4242')
      assert.equal(labels[facade.LAB_OWNER_PID_NS_LABEL], 'pid:[1]')
      assert.equal(labels[facade.LAB_OWNER_START_TIME_LABEL], '777')
      assert.match(labels[facade.LAB_OWNER_SESSION_LABEL] ?? '', /^[0-9a-f-]{36}$/)
      assert.equal(
        new facade.ContainerSupervisor({ env: {}, ownerPidNs: null }).stateDir,
        facade.labStateDir({}),
      )
      supervisor.markBooting('run-a')
      assert.equal(supervisor.isBooting('run-a'), true)
      supervisor.clearBooting('run-a')
      assert.equal(supervisor.isBooting('run-a'), false)
    }),
  )

  test(
    'crash record written by the records module is recovered and removed by the facade',
    withStateDir(async stateDir => {
      const runId = 'run-split-1'
      facade.writeLabRunRecord(stateDir, {
        version: 1,
        runId,
        networkName: 'kovo-net-split',
        containerNames: ['kovo-app-split'],
        containerIds: [],
        volumes: ['kovo-vol-split'],
        startedAt: 1,
        updatedAt: 1,
        pid: 999_999,
      })
      assert.equal(facade.readLabRunRecord(stateDir, runId)?.networkName, 'kovo-net-split')

      const fake = fakeDocker()
      const supervisor = new facade.ContainerSupervisor({
        docker: fake.docker,
        stateDir,
        env: {},
        isPidAlive: () => false,
      })
      const results = await supervisor.recoverAll()
      assert.equal(results.length, 1)
      assert.equal(results[0]?.runId, runId)
      assert.equal(results[0]?.recoveredFromRecord, true)
      assert.equal(results[0]?.containersRemoved, 1)
      assert.equal(results[0]?.networksRemoved, 1)
      assert.equal(results[0]?.volumesRemoved, 1)
      assert.ok(fake.calls.some(args => args.join(' ') === 'container rm --force kovo-app-split'))
      assert.equal(facade.readLabRunRecord(stateDir, runId), null)
    }),
  )

  test('signal hooks reap once, defer re-raise to sibling listeners, and dispose cleanly', () => {
    const listeners = new Map<string, Array<() => void>>()
    const target: facade.LabSignalHookTarget = {
      once: (event, listener) => listeners.set(event, [...(listeners.get(event) ?? []), listener]),
      prependOnceListener: (event, listener) =>
        listeners.set(event, [listener, ...(listeners.get(event) ?? [])]),
      listenerCount: event => (listeners.get(event) ?? []).length,
      removeListener: (event, listener) =>
        listeners.set(
          event,
          (listeners.get(event) ?? []).filter(l => l !== listener),
        ),
    }
    let reaped = 0
    const reraised: string[] = []
    const hooks = facade.bindLabSignalHooks({
      target,
      reap: () => reaped++,
      reraise: s => reraised.push(s),
    })
    listeners.get('SIGTERM')?.[0]?.()
    assert.equal(reaped, 1)
    assert.deepEqual(reraised, [], 'own handler is still registered on the fake target')
    hooks.dispose()
    for (const event of ['exit', 'SIGINT', 'SIGTERM', 'SIGHUP']) {
      assert.equal(listeners.get(event)?.length ?? 0, 0, `${event} listener removed`)
    }
  })
})
