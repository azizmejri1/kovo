/**
 * Contract for the `worker/analyzers.ts` facade over `worker/analyzers/*.ts` sub-modules:
 *  - the facade's runtime export surface is pinned and every re-export is the sub-module's own binding;
 *  - every sub-module is in the `bridge.ts` runtime closure, un-ignored by `worker/.dockerignore`, and never
 *    imports the facade back (acyclic, so the worker boots under Node type stripping);
 *  - each sub-module stays within the 800-line module budget;
 *  - the guard-name regexes rebuilt from alternation lists keep their matching behaviour.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { dockerignoreMatcher, runtimeClosure } from '../scripts/check-prod-deps.ts'
import { loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import * as facade from '../worker/analyzers.ts'
import * as astUtils from '../worker/analyzers/ast-utils.ts'
import * as callGraph from '../worker/analyzers/call-graph.ts'
import { DEFAULT_GUARD_RE, isGuardLikeName } from '../worker/analyzers/call-graph-model.ts'
import * as inspectors from '../worker/analyzers/inspectors.ts'
import * as jsHarvestModule from '../worker/analyzers/js-harvest.ts'

const WORKER_ROOT = resolve(import.meta.dirname, '..', 'worker')
const SUB_MODULES = readdirSync(join(WORKER_ROOT, 'analyzers'))
  .filter(name => name.endsWith('.ts'))
  .sort()

test('facade keeps the exact runtime export surface, re-exporting each sub-module binding by identity', () => {
  assert.deepEqual(Object.keys(facade).sort(), [
    'ANALYZERS',
    'ANALYZER_NAMES',
    'buildCallGraphFromFiles',
    'diffResponse',
    'dnsTakeoverAnalyze',
    'exceedsJsAstNestingDepth',
    'graphqlParse',
    'isAnalyzerName',
    'jsHarvest',
    'jwtInspect',
    'openapiParse',
    'runAnalyzer',
    'secretScan',
    'techFingerprint',
  ])
  assert.equal(facade.exceedsJsAstNestingDepth, astUtils.exceedsJsAstNestingDepth)
  assert.equal(facade.jsHarvest, jsHarvestModule.jsHarvest)
  assert.equal(facade.buildCallGraphFromFiles, callGraph.buildCallGraphFromFiles)
  for (const name of [
    'secretScan',
    'jwtInspect',
    'graphqlParse',
    'openapiParse',
    'diffResponse',
    'dnsTakeoverAnalyze',
    'techFingerprint',
  ] as const) {
    assert.equal(facade[name], inspectors[name], name)
  }
  assert.deepEqual(facade.ANALYZER_NAMES, [
    'js-harvest',
    'jwt-inspect',
    'graphql-parse',
    'openapi-parse',
    'diff-response',
    'dns-takeover',
    'secret-scan',
    'tech-fingerprint',
    'call-graph',
  ])
  const viaTable = facade.runAnalyzer(
    'secret-scan',
    { text: 'no credentials here', sourceName: 'inline.txt' },
    () => '',
  )
  assert.deepEqual(viaTable, inspectors.secretScan('no credentials here', 'inline.txt'))
})

test('every sub-module ships in the worker image closure and never imports the facade back', () => {
  assert.ok(SUB_MODULES.length >= 2, 'worker/analyzers/ must hold the split sub-modules')
  const closure = runtimeClosure(loadResolverConfig(WORKER_ROOT), ['bridge.ts'])
  const inClosure = new Set(closure.sources.map(s => s.rel))
  const ignored = dockerignoreMatcher(readFileSync(join(WORKER_ROOT, '.dockerignore'), 'utf8'))
  for (const name of SUB_MODULES) {
    const rel = `analyzers/${name}`
    assert.ok(inClosure.has(rel), `${rel} must be reachable from bridge.ts (no orphan sub-modules)`)
    assert.equal(ignored(rel), null, `${rel} must be un-ignored by worker/.dockerignore`)
  }
  const backEdges = closure.localImports.filter(
    edge => edge.from.startsWith('analyzers/') && edge.target === 'analyzers.ts',
  )
  assert.deepEqual(
    backEdges.map(edge => edge.from),
    [],
  )
})

test('each analyzer sub-module and the facade stay within the 800-line module budget', () => {
  for (const rel of ['analyzers.ts', ...SUB_MODULES.map(name => `analyzers/${name}`)]) {
    const lineCount = readFileSync(join(WORKER_ROOT, rel), 'utf8').split('\n').length
    assert.ok(lineCount <= 800, `${rel} has ${lineCount} lines (> 800)`)
  }
})

test('guard-name regexes rebuilt from alternation lists keep their matching behaviour', () => {
  assert.equal(DEFAULT_GUARD_RE.flags, '')
  for (const name of [
    'requireAuth',
    'requireOrgMembership',
    'verifyWebhook',
    'checkTenant',
    'assertOwner',
    'isAuthenticated',
    'authMiddleware',
  ]) {
    assert.ok(DEFAULT_GUARD_RE.test(name), name)
  }
  for (const name of ['requireFoo', 'RequireAuth', 'xrequireAuth', 'requireAuthz'])
    assert.ok(!DEFAULT_GUARD_RE.test(name), name)
  for (const name of [
    'authorizeUser',
    'AUTHENTICATED',
    'withGuard',
    'isAdmin',
    'checkX',
    'enforceRequireLogin',
    'rbacPolicy',
  ]) {
    assert.ok(isGuardLikeName(name), name)
  }
  for (const name of ['render', 'inventory', 'handler', 'formatDate'])
    assert.ok(!isGuardLikeName(name), name)
})
