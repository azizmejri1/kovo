/**
 * `src/server/lab-runner.ts` is a backward-compatible facade over cohesive `runtime/lab/lab-runner-*`
 * sub-modules (`-types`, `-repo-sandbox`, `-base`). These checks pin the facade's public runtime surface,
 * prove re-exports are the sub-module-owned bindings, and smoke the lifted repo-sandbox and base-class
 * behavior. Layer/cycle/size rules are enforced by the static gates.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import * as facade from '../src/server/lab-runner.ts'
import type {
  LabRunnerOptions,
  LabTargetHandle,
  SeededPersonaSummary,
  StartLabTargetParams,
} from '../src/server/lab-runner.ts'
import * as base from '../src/server/runtime/lab/lab-runner-base.ts'
import * as repoSandbox from '../src/server/runtime/lab/lab-runner-repo-sandbox.ts'

/** Compile-time pin: every moved public type stays importable from the facade (erased at runtime). */
export type LabRunnerFacadeTypes = [
  LabRunnerOptions,
  LabTargetHandle,
  SeededPersonaSummary,
  StartLabTargetParams,
]

/** The pre-split module's runtime export surface, byte-for-byte. */
const FACADE_VALUE_EXPORTS = [
  'ContainerSupervisor',
  'DEFAULT_LAB_CPUS',
  'DEFAULT_LAB_MEMORY_LIMIT',
  'DEFAULT_LAB_PIDS_LIMIT',
  'LAB_CONTAINER_USER_ENV',
  'LAB_DB_VOLUMES_ENV',
  'LAB_LABELS',
  'LAB_OWNER_PID_LABEL',
  'LAB_PATHS',
  'LAB_PROXY_IMAGE_DEFAULT',
  'LAB_PROXY_IMAGE_ENV',
  'LAB_PROXY_SCRIPT',
  'LAB_STATE_DIR_ENV',
  'LabRunner',
  'MAX_IAST_TELEMETRY_RUN_DIRS',
  'MAX_IAST_TELEMETRY_TOTAL_BYTES',
  'MAX_LAB_CPUS',
  'MAX_LAB_MEMORY_LIMIT_MB',
  'MAX_LAB_PIDS_LIMIT',
  'applyUnifiedDiffToDirectory',
  'assertIastTelemetryDirWritable',
  'assertLocalLabAllowed',
  'bindLabSignalHooks',
  'buildIastTelemetryMountArgs',
  'buildLabContainerRunArgs',
  'buildLabNetworkCreateArgs',
  'buildLabProxyRunArgs',
  'buildWritableDataOverlay',
  'createLabProxyDir',
  'createLoopbackSocketForwarder',
  'createPerRunIastTelemetryDir',
  'defaultLabDatabasePort',
  'deriveHealthPathFromHealthcheck',
  'detectLabDatabaseKind',
  'getSharedContainerSupervisor',
  'getSharedLabRunner',
  'ingestLabTelemetry',
  'labDataVolumeName',
  'labProxySocketMode',
  'labRunRecordPath',
  'labStateDir',
  'normalizeImageRepository',
  'parseAndSanitizeComposeYaml',
  // C27 W2: non-constructing shared-runner peek (`ctx.prove.fileBoundary` sentinel lookup).
  'peekSharedLabRunner',
  'prepareIastTelemetryDir',
  'pruneLabTelemetryDirs',
  'readLabRunRecord',
  'removeLabRunRecord',
  'resolveLabContainerUser',
  'resolveLabServiceResourceLimits',
  'rewriteSqliteDatabaseUrl',
  'safeRemoveLabTempDir',
  'safeResolveUnderRoot',
  'validateLabRunId',
  'waitForLabProxySocket',
  'writeLabProxyTarget',
  'writeLabRunRecord',
]

/** Every LabRunner method reachable on instances before the split (own + inherited prototype chain). */
const LAB_RUNNER_METHODS = [
  'constructor',
  // Externally launched lab sentinels (CLI boot id / scan-child descriptor hand-off) bound to the scan run id.
  'adoptFsSentinel',
  // C27 W2: host view of the run's out-of-root FS sentinels (`ctx.prove.fileBoundary`).
  'fsSentinelFor',
  'getTarget',
  'launchServiceContainer',
  'listTargets',
  'reapSyncAll',
  'rebuildWithPatch',
  'reclaimPersisted',
  'recover',
  'recoverAll',
  'recoverOnStartup',
  'runSeedCommand',
  'startLabTarget',
  'stopAll',
  'stopLabTarget',
]

function prototypeChainMethods(ctor: { prototype: object }): string[] {
  const names = new Set<string>()
  for (
    let proto = ctor.prototype;
    proto && proto !== Object.prototype;
    proto = Object.getPrototypeOf(proto)
  ) {
    for (const name of Object.getOwnPropertyNames(proto)) names.add(name)
  }
  return [...names].sort()
}

function withTempDir(fn: (dir: string) => void): void {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-runner-split-')))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('lab-runner facade split', () => {
  test('facade keeps the exact pre-split runtime export surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
  })

  test('re-exports are the sub-module-owned bindings, not copies', () => {
    assert.equal(facade.assertLocalLabAllowed, base.assertLocalLabAllowed)
    assert.equal(facade.applyUnifiedDiffToDirectory, repoSandbox.applyUnifiedDiffToDirectory)
    assert.equal(facade.safeResolveUnderRoot, repoSandbox.safeResolveUnderRoot)
  })

  test('LabRunner extends LabRunnerBase and keeps the full pre-split method set', () => {
    assert.equal(Object.getPrototypeOf(facade.LabRunner), base.LabRunnerBase)
    assert.deepEqual(prototypeChainMethods(facade.LabRunner), [...LAB_RUNNER_METHODS].sort())
  })

  test('base-class state is wired from injected options without touching Docker', async () => {
    withTempDir(stateDir => {
      const calls: string[][] = []
      const runner = new facade.LabRunner({
        stateDir,
        env: {},
        ownerPid: 4242,
        docker: async args => {
          calls.push(args)
          return ''
        },
      })
      assert.ok(runner instanceof base.LabRunnerBase)
      assert.ok(runner.supervisor instanceof facade.ContainerSupervisor)
      assert.equal(runner.getTarget('run-missing'), undefined)
      assert.deepEqual(runner.listTargets(), [])
      assert.deepEqual(calls, [])
    })
  })

  test('public projects stay forbidden by the moved local-lab guard', () => {
    assert.throws(() => facade.assertLocalLabAllowed('public'), /forbidden on "public" projects/)
  })

  test('repo sandbox rejects traversal and symlink escapes', () => {
    withTempDir(dir => {
      const root = join(dir, 'root')
      mkdirSync(join(root, 'src'), { recursive: true })
      assert.throws(
        () => facade.safeResolveUnderRoot(root, '../outside.txt'),
        /Unsafe file path rejected/,
      )
      symlinkSync(dir, join(root, 'escape'))
      assert.throws(
        () => facade.safeResolveUnderRoot(root, 'escape/x.txt'),
        /Symlinked path rejected/,
      )
      assert.equal(facade.safeResolveUnderRoot(root, 'b/src/app.ts'), join(root, 'src', 'app.ts'))
    })
  })

  test('unified diffs apply through the moved repo-sandbox module', () => {
    withTempDir(dir => {
      mkdirSync(join(dir, 'src'))
      writeFileSync(join(dir, 'src/app.ts'), 'const a = 1\nconst b = 2\n')
      const diff = [
        '--- a/src/app.ts',
        '+++ b/src/app.ts',
        '@@ -1,2 +1,2 @@',
        ' const a = 1',
        '-const b = 2',
        '+const b = 3',
        '',
      ].join('\n')
      const result = facade.applyUnifiedDiffToDirectory(dir, diff)
      assert.deepEqual(result.filesModified, ['src/app.ts'])
      assert.equal(readFileSync(join(dir, 'src/app.ts'), 'utf8'), 'const a = 1\nconst b = 3\n')
    })
  })
})
