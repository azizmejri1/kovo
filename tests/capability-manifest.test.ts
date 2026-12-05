/**
 * Composition-Root Capability Manifest Test (CQ-11).
 *
 * Builds the real `AppRuntime` + `Execution` composition root for `docker`, `dood`, and
 * `local-jq` backends and snapshots:
 *   - registered live tools (the pure-v9 Option 7 investigator actions, AST-pinned to `executeInvestigatorAction`)
 *   - reachable floor recipe IDs (core + Cut 3 + persisted envelope + wired specKind mappings)
 *   - registered terminal oracle families (v8 families + single-hop rules)
 *   - live approval & scope binders wired onto `Grant`, `RequestBroker`, and `Execution`
 *
 * Diffs against `tests/fixtures/capability-manifest.json`. Any capability removal must be
 * intentional and accompanied by a `Contract-change:` commit trailer.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import ts from 'typescript'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { runCommand } from '../src/domain.ts'
import { floorRecipeIds } from '../src/replay-spec.ts'
import { createAppRuntime } from '../src/server/app-runtime.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import {
  CUT3_FLOOR_RECIPE_IDS,
  FLOOR_RECIPE_IDS,
  RETIRED_FLOOR_RECIPE_IDS,
  wiredRecipeForSpecKind,
} from '../src/server/verify/floor/floor-recipes.ts'
import type { Assignment, Run, Store } from '../src/server/store.ts'
import {
  defaultTerminalOracleRegistry,
  REGISTERED_V8_ORACLE_FAMILIES,
  SINGLE_HOP_ORACLE_RULES,
} from '../src/server/terminal-oracle-registry.ts'
import {
  LinuxWorkerBackend,
  resolveDoodMountArg,
  resolveDoodScratchConfig,
  type WorkerBackend,
} from '../src/server/runtime/sandbox/worker-backend.ts'

const repoRoot = resolve(new URL('..', import.meta.url).pathname)
const fixturePath = join(repoRoot, 'tests/fixtures/capability-manifest.json')

export type BackendProfile = 'docker' | 'dood' | 'local-jq'

export interface BackendCapabilitySnapshot {
  backendKind: BackendProfile
  doodMode: 'none' | 'host_bind' | 'volume_subpath'
  supportsVerifyScript: boolean
  registeredTools: string[]
  reachableRecipes: {
    core: string[]
    cut3: string[]
    persisted: string[]
    wiredSpecKinds: string[]
  }
  oracleFamilies: {
    singleHopRules: string[]
    v8Families: string[]
  }
  approvalBinders: {
    grantBinders: string[]
    brokerReauthWired: boolean
    tier3CoordinatorWired: boolean
    stateChangeLedgerWired: boolean
    burstApprovalInstancesWired: boolean
  }
}

export interface CapabilityManifest {
  version: 1
  backends: Record<BackendProfile, BackendCapabilitySnapshot>
}

export interface CapabilityManifestDiff {
  added: string[]
  removed: string[]
  changed: string[]
}

function parseSourceFile(relPath: string): ts.SourceFile {
  const full = join(repoRoot, relPath)
  return ts.createSourceFile(relPath, readFileSync(full, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
}


function findFirstNode<T extends ts.Node>(root: ts.Node, pred: (n: ts.Node) => n is T): T | undefined {
  let found: T | undefined
  const visit = (n: ts.Node) => {
    if (found) return
    if (pred(n)) { found = n; return }
    ts.forEachChild(n, visit)
  }
  visit(root)
  return found
}

/**
 * Extract the exact pure-v9 investigator action set dispatched by `executeInvestigatorAction()`
 * (`src/server/engine/option7-tools.ts`) via TypeScript AST, so any added or removed live tool
 * immediately shows up in the capability manifest diff. Kill-v8 Stage 2 deleted the v8
 * `ExecWorkerRunner` handler bundle; Option 7 is the only live LLM tool surface.
 */
function discoverV9InvestigatorActions(): string[] {
  const toolsSf = parseSourceFile('src/server/engine/option7-tools.ts')
  const dispatchFn = findFirstNode(
    toolsSf,
    (n): n is ts.FunctionDeclaration =>
      ts.isFunctionDeclaration(n) && Boolean(n.name && n.name.text === 'executeInvestigatorAction'),
  )
  assert.ok(dispatchFn?.body, 'option7-tools.ts executeInvestigatorAction() not found')
  const toolSwitch = findFirstNode(
    dispatchFn.body,
    (n): n is ts.SwitchStatement => ts.isSwitchStatement(n) && n.expression.getText(toolsSf) === 'action.tool',
  )
  assert.ok(toolSwitch, 'executeInvestigatorAction() must dispatch on switch (action.tool)')
  const actions = new Set<string>()
  for (const clause of toolSwitch.caseBlock.clauses) {
    if (ts.isCaseClause(clause) && ts.isStringLiteral(clause.expression)) actions.add(clause.expression.text)
  }
  assert.ok(actions.has('http_send'), 'v9 investigator surface must expose http_send')
  assert.ok(actions.has('verify_finding'), 'v9 investigator surface must expose verify_finding')
  return [...actions].sort()
}

async function emitBackendSnapshot(
  profile: BackendProfile,
  investigatorActions: readonly string[],
): Promise<BackendCapabilitySnapshot> {
  const dir = mkdtempSync(join(tmpdir(), `kovo-cap-manifest-${profile}-`))
  const runtime = createAppRuntime({
    dataDir: dir,
    maintenance: false,
    autoStartMaintenance: false,
  })
  let execution: Execution | null = null
  try {
    const doodEnv: NodeJS.ProcessEnv = profile === 'dood'
      ? {
          KOVO_HOST_SCRATCH_DIR: '/host/kovo-scratch',
          KOVO_CONTAINER_SCRATCH_DIR: '/scratch',
        }
      : {}
    const doodConfig = resolveDoodScratchConfig(doodEnv)
    if (profile === 'dood') {
      assert.equal(doodConfig?.mode, 'host_bind', 'DooD profile must resolve host_bind scratch config')
      assert.equal(
        resolveDoodMountArg('/scratch/session-1/rpc', '/kovo-rpc', { readonly: true, env: doodEnv }),
        'type=bind,source=/host/kovo-scratch/session-1/rpc,target=/kovo-rpc,readonly',
        'DooD mount resolver must translate container scratch subpath to host bind path',
      )
    } else {
      assert.equal(doodConfig, null, `${profile} profile must not enable DooD scratch config`)
    }

    const backend: WorkerBackend = profile === 'local-jq'
      ? new LocalJqBackend()
      : new LinuxWorkerBackend({
          workspace: { id: runtime.store.workspace.id, directory: dir },
        })

    execution = new Execution(runtime.store, { runtime, backend })
    assert.equal(runtime.hasStore(), true, `${profile}: AppRuntime must own Store`)
    assert.equal(runtime.hasCanaryBroker(), true, `${profile}: AppRuntime must attach CanaryBroker`)

    const internals = execution as unknown as {
      verifier: { backendSupportsVerifyScript(): boolean }
      tier3Approvals: unknown
      stateChangeApprovals: unknown
      burstApprovalInstances: unknown
      buildGrant: (
        job: { assignment: Assignment; origins: Set<string>; controller: AbortController },
        run: Run,
        permitted: ReadonlySet<string>,
      ) => { grant: Grant }
    }

    const supportsVerifyScript = internals.verifier.backendSupportsVerifyScript()

    // The v9 investigator action surface is backend-independent; verify-script support is per-backend.
    const registeredTools = [...investigatorActions]

    // Build a live Grant through Execution.buildGrant() to verify all approval/scope binders.
    const storage: Store = runtime.store
    const origin = `https://${profile}.capability-manifest.example.invalid`
    const project = storage.createProject({
      requestId: randomUUID(),
      name: `Manifest ${profile}`,
      seeds: [origin],
      environment: 'public',
      sandboxWriteAllowlist: [{ origin, method: 'POST', pathPattern: '/api/safe/*' }],
    })
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Snapshot composition-root capability manifest',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'strict',
      maxRpsPerOrigin: 5,
    } as Parameters<Store['createRun']>[0])
    storage.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
    const discovered = storage.run(runId)
    storage.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
    }))
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const liveRun = storage.run(runId)
    const worker = storage.makeWorker(liveRun, 'investigation', liveRun.candidates[0], 'Manifest', 'Snapshot grant binders')
    const { grant } = internals.buildGrant(
      { assignment: worker, origins: new Set([origin]), controller: new AbortController() },
      liveRun,
      new Set([origin]),
    )

    const grantRecord = grant as unknown as Record<string, unknown>
    const binderKeys = [
      'approvalLeases',
      'approvalPolicy',
      'audit',
      'canRead',
      'getMaxRpsPerOrigin',
      'isStateChangeApproved',
      'mintCanary',
      'sandboxWriteAllowlist',
      'scopePolicy',
    ].filter(key => grantRecord[key] !== undefined && grantRecord[key] !== null).sort()

    const reauthHandler = (execution.broker as unknown as { reauthHandler?: unknown }).reauthHandler

    return {
      backendKind: profile,
      doodMode: doodConfig?.mode ?? 'none',
      supportsVerifyScript,
      registeredTools,
      reachableRecipes: {
        core: [...FLOOR_RECIPE_IDS].sort(),
        cut3: [...CUT3_FLOOR_RECIPE_IDS].sort(),
        persisted: [...floorRecipeIds].sort(),
        wiredSpecKinds: wiredSpecKindRows(),
      },
      oracleFamilies: {
        singleHopRules: [...defaultTerminalOracleRegistry.listRegisteredRules()].sort(),
        v8Families: [...defaultTerminalOracleRegistry.listRegisteredV8Families()].sort(),
      },
      approvalBinders: {
        grantBinders: binderKeys,
        brokerReauthWired: typeof reauthHandler === 'function',
        tier3CoordinatorWired: Boolean(internals.tier3Approvals),
        stateChangeLedgerWired: Boolean(internals.stateChangeApprovals),
        burstApprovalInstancesWired: internals.burstApprovalInstances instanceof Map,
      },
    }
  } finally {
    if (execution) execution.stop()
    await runtime.dispose()
    rmSync(dir, { recursive: true, force: true })
  }
}

export async function emitCapabilityManifest(): Promise<CapabilityManifest> {
  const investigatorActions = discoverV9InvestigatorActions()
  const [docker, dood, localJq] = await Promise.all([
    emitBackendSnapshot('docker', investigatorActions),
    emitBackendSnapshot('dood', investigatorActions),
    emitBackendSnapshot('local-jq', investigatorActions),
  ])
  return {
    version: 1,
    backends: {
      docker,
      dood,
      'local-jq': localJq,
    },
  }
}

function diffStringList(prefix: string, expected: readonly string[], actual: readonly string[], diff: CapabilityManifestDiff): void {
  const expSet = new Set(expected)
  const actSet = new Set(actual)
  for (const item of actual) {
    if (!expSet.has(item)) diff.added.push(`${prefix}:${item}`)
  }
  for (const item of expected) {
    if (!actSet.has(item)) diff.removed.push(`${prefix}:${item}`)
  }
}

export function diffCapabilityManifests(expected: CapabilityManifest, actual: CapabilityManifest): CapabilityManifestDiff {
  const diff: CapabilityManifestDiff = { added: [], removed: [], changed: [] }
  const profiles: BackendProfile[] = ['docker', 'dood', 'local-jq']
  for (const profile of profiles) {
    const exp = expected.backends[profile]
    const act = actual.backends[profile]
    if (!exp || !act) {
      diff.changed.push(`backends.${profile}:missing`)
      continue
    }
    if (exp.doodMode !== act.doodMode) diff.changed.push(`${profile}.doodMode:${exp.doodMode}->${act.doodMode}`)
    if (exp.supportsVerifyScript !== act.supportsVerifyScript) {
      diff.changed.push(`${profile}.supportsVerifyScript:${exp.supportsVerifyScript}->${act.supportsVerifyScript}`)
    }
    diffStringList(`${profile}.registeredTools`, exp.registeredTools, act.registeredTools, diff)
    diffStringList(`${profile}.reachableRecipes.core`, exp.reachableRecipes.core, act.reachableRecipes.core, diff)
    diffStringList(`${profile}.reachableRecipes.cut3`, exp.reachableRecipes.cut3, act.reachableRecipes.cut3, diff)
    diffStringList(`${profile}.reachableRecipes.persisted`, exp.reachableRecipes.persisted, act.reachableRecipes.persisted, diff)
    diffStringList(`${profile}.reachableRecipes.wiredSpecKinds`, exp.reachableRecipes.wiredSpecKinds, act.reachableRecipes.wiredSpecKinds, diff)
    diffStringList(`${profile}.oracleFamilies.singleHopRules`, exp.oracleFamilies.singleHopRules, act.oracleFamilies.singleHopRules, diff)
    diffStringList(`${profile}.oracleFamilies.v8Families`, exp.oracleFamilies.v8Families, act.oracleFamilies.v8Families, diff)
    diffStringList(`${profile}.approvalBinders.grantBinders`, exp.approvalBinders.grantBinders, act.approvalBinders.grantBinders, diff)
    for (const flag of ['brokerReauthWired', 'tier3CoordinatorWired', 'stateChangeLedgerWired', 'burstApprovalInstancesWired'] as const) {
      if (exp.approvalBinders[flag] !== act.approvalBinders[flag]) {
        if (exp.approvalBinders[flag] && !act.approvalBinders[flag]) {
          diff.removed.push(`${profile}.approvalBinders.${flag}`)
        } else {
          diff.added.push(`${profile}.approvalBinders.${flag}`)
        }
      }
    }
  }
  return diff
}

/**
 * The live manifest is a pure snapshot of the composition root, so every test below shares one
 * emission (3 backend runtimes) instead of rebuilding it per test. Tests that need to mutate it
 * (`diffCapabilityManifests` degradation) `structuredClone` first; the shared value stays pristine.
 */
let sharedManifest: Promise<CapabilityManifest> | null = null
function liveCapabilityManifest(): Promise<CapabilityManifest> {
  sharedManifest ??= emitCapabilityManifest()
  return sharedManifest
}

/** Legacy floor spec kinds and vulnerability classes probed against the wired recipe guard. */
const PROBED_SPEC_KINDS = ['http_chain', 'sql_boolean_diff', 'sql_time_diff', 'race_burst', 'browser_chain', 'rce_proof', 'auth_protocol_proof', 'cache_differential'] as const
const PROBED_VULN_CLASSES = [
  'authorization', 'bfla', 'bola', 'business_logic', 'command_injection', 'cross_tenant_read', 'cross_tenant_write', 'csrf', 'disclosure',
  'dom_xss', 'idor', 'info_disclosure', 'injection', 'mass_assignment', 'open_redirect', 'path_traversal', 'price_tampering',
  'race_double_spend', 'rce', 'secret_disclosure', 'sqli', 'ssrf', 'ssti', 'webhook_forgery', 'workflow_bypass', 'xss', 'xss_reflected',
  'xss_stored', 'xxe',
] as const

/** Wired `specKind:recipe:[vulnClasses]` rows, derived through the exported `wiredRecipeForSpecKind` guard. */
function wiredSpecKindRows(): string[] {
  const rows = new Map<string, string[]>()
  for (const specKind of PROBED_SPEC_KINDS) {
    for (const vulnClass of PROBED_VULN_CLASSES) {
      const recipe = wiredRecipeForSpecKind(specKind, vulnClass)
      if (!recipe) continue
      const key = `${specKind}:${recipe}`
      rows.set(key, [...(rows.get(key) ?? []), vulnClass])
    }
  }
  return [...rows].map(([key, classes]) => `${key}:[${classes.sort().join(',')}]`).sort()
}

test('Composition-root capability manifest matches checked-in fixture across docker, DooD, and local-jq', async () => {
  const actual = await liveCapabilityManifest()
  if (process.env.UPDATE_CAPABILITY_MANIFEST === '1') {
    writeFileSync(fixturePath, `${JSON.stringify(actual, null, 2)}\n`, 'utf8')
  }
  const expected = JSON.parse(readFileSync(fixturePath, 'utf8')) as CapabilityManifest
  const diff = diffCapabilityManifests(expected, actual)

  const removalNotice = diff.removed.length > 0
    ? `\nCAPABILITY REMOVED (requires explicit Contract-change: trailer): ${diff.removed.join(', ')}`
    : ''
  assert.deepEqual(
    actual,
    expected,
    `Capability manifest drifted from tests/fixtures/capability-manifest.json.\n`
      + `added=[${diff.added.join(', ')}] removed=[${diff.removed.join(', ')}] changed=[${diff.changed.join(', ')}]`
      + removalNotice,
  )
})

test('verify-script support is PRESENT on docker and DooD and ABSENT on local-jq; the v9 investigator surface is backend-independent', async () => {
  const manifest = await liveCapabilityManifest()

  assert.equal(manifest.backends.docker.supportsVerifyScript, true)
  assert.equal(manifest.backends.docker.doodMode, 'none')
  assert.ok(manifest.backends.docker.registeredTools.includes('verify_finding'), 'docker must register verify_finding')

  assert.equal(manifest.backends.dood.supportsVerifyScript, true)
  assert.equal(manifest.backends.dood.doodMode, 'host_bind')
  assert.deepEqual(manifest.backends.dood.registeredTools, manifest.backends.docker.registeredTools)

  assert.equal(manifest.backends['local-jq'].supportsVerifyScript, false)
  assert.deepEqual(manifest.backends['local-jq'].registeredTools, manifest.backends.docker.registeredTools)
  for (const profile of ['docker', 'dood', 'local-jq'] as const) {
    for (const legacy of ['kovo_verify', 'propose_chain_finding', 'request_http', 'verify_replay_spec']) {
      assert.ok(!manifest.backends[profile].registeredTools.includes(legacy), `${profile}: deleted v8 worker tool ${legacy} must not be registered`)
    }
  }
})

test('Reachable recipes, terminal oracle families, and approval binders are complete and aligned', async () => {
  const manifest = await liveCapabilityManifest()
  const unionRecipes = [...new Set([...FLOOR_RECIPE_IDS, ...CUT3_FLOOR_RECIPE_IDS, ...RETIRED_FLOOR_RECIPE_IDS])].sort()

  for (const profile of ['docker', 'dood', 'local-jq'] as const) {
    const snap = manifest.backends[profile]
    assert.deepEqual(snap.reachableRecipes.persisted, unionRecipes, `${profile}: persisted recipe IDs must equal core ∪ cut3 ∪ retired`)
    for (const retired of RETIRED_FLOOR_RECIPE_IDS) {
      assert.equal(snap.reachableRecipes.core.includes(retired), false, `${profile}: retired recipe ${retired} must be absent from core`)
      assert.equal(snap.reachableRecipes.cut3.includes(retired), false, `${profile}: retired recipe ${retired} must be absent from cut3`)
    }
    assert.deepEqual(snap.oracleFamilies.v8Families, [...REGISTERED_V8_ORACLE_FAMILIES].sort())
    assert.deepEqual(snap.oracleFamilies.singleHopRules, [...SINGLE_HOP_ORACLE_RULES].sort())
    assert.equal(snap.approvalBinders.brokerReauthWired, true)
    assert.equal(snap.approvalBinders.tier3CoordinatorWired, true)
    assert.equal(snap.approvalBinders.stateChangeLedgerWired, true)
    assert.equal(snap.approvalBinders.burstApprovalInstancesWired, true)
    for (const requiredBinder of ['approvalLeases', 'approvalPolicy', 'canRead', 'isStateChangeApproved', 'scopePolicy']) {
      assert.ok(snap.approvalBinders.grantBinders.includes(requiredBinder), `${profile}: grant missing ${requiredBinder}`)
    }
  }
})

test('diffCapabilityManifests flags removed capabilities for Contract-change review', async () => {
  const base = await liveCapabilityManifest()
  const degraded: CapabilityManifest = structuredClone(base)
  degraded.backends.docker.registeredTools = degraded.backends.docker.registeredTools.filter(t => t !== 'verify_finding')
  degraded.backends.docker.oracleFamilies.v8Families = degraded.backends.docker.oracleFamilies.v8Families.filter(f => f !== 'dual_tenant_abac')
  degraded.backends.docker.approvalBinders.brokerReauthWired = false

  const diff = diffCapabilityManifests(base, degraded)
  assert.ok(diff.removed.includes('docker.registeredTools:verify_finding'))
  assert.ok(diff.removed.includes('docker.oracleFamilies.v8Families:dual_tenant_abac'))
  assert.ok(diff.removed.includes('docker.approvalBinders.brokerReauthWired'))
  assert.deepEqual(diff.added, [])
})

// The live-repo unwired-export / runtime import-cycle / ARCHITECTURE.md citation ratchet (zero
// proof-kernel cycle) is asserted on the single live `runUnwiredCheck` walk in
// tests/suite-gate-scoping-and-reachability.test.ts ("live repo check-unwired passes ...").

