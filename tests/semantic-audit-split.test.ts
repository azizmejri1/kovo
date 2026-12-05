/**
 * Semantic-audit module split contract: `semantic-audit.ts` stays the single stable import path and keeps the exact
 * pre-split public surface, while the schemas / rule serializers / pure helpers live in cohesive sub-modules.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import * as facade from '../src/server/discovery/audit/semantic-audit.ts'
import type {
  AuditSinkKind,
  CallGraphEdge,
  CallGraphIndex,
  CallGraphNode,
  DynamicRuleSpec,
  GitHistoryMiningResult,
  GitSecurityCommitSignal,
  ProjectSecuritySpec,
  RepoContextSummary,
  ResolvedEntrypoint,
  ResolvedEntrypointHop,
  SemanticAuditContext,
  SemanticAuditLlmCall,
  SemanticAuditPipelineOptions,
  SemanticAuditPipelineResult,
  SemanticAuditSuspect,
  SemanticAuditWarning,
  SinkBackwardPath,
  ValidatedDynamicRule,
  VariantSweepQuery,
  VariantSweepResult,
} from '../src/server/discovery/audit/semantic-audit.ts'
import * as helpers from '../src/server/discovery/audit/semantic-audit-helpers.ts'
import * as rules from '../src/server/discovery/audit/semantic-audit-rules.ts'
import * as types from '../src/server/discovery/audit/semantic-audit-types.ts'

/** Compile-time pin: every pre-split exported type still resolves through the facade. */
type FacadeTypeSurface = [
  AuditSinkKind,
  CallGraphEdge,
  CallGraphIndex,
  CallGraphNode,
  DynamicRuleSpec,
  GitHistoryMiningResult,
  GitSecurityCommitSignal,
  ProjectSecuritySpec,
  RepoContextSummary,
  ResolvedEntrypoint,
  ResolvedEntrypointHop,
  SemanticAuditContext,
  SemanticAuditLlmCall,
  SemanticAuditPipelineOptions,
  SemanticAuditPipelineResult,
  SemanticAuditSuspect,
  SemanticAuditWarning,
  SinkBackwardPath,
  ValidatedDynamicRule,
  VariantSweepQuery,
  VariantSweepResult,
]
const typeSurfaceArity: FacadeTypeSurface['length'] = 21

const PRE_SPLIT_VALUE_EXPORTS = [
  'DEFAULT_AUDIT_SUSPECTS_BUDGET',
  'MAX_AUDIT_SUSPECTS_CEILING',
  'MAX_DYNAMIC_RULES_PER_STAGE',
  'MAX_GIT_COMMITS_TO_MINE',
  'MAX_REGEX_LENGTH',
  'MAX_VARIANT_MATCHES_PER_FINDING',
  'analyzeSinkBackwardPaths',
  'auditSinkKindSchema',
  'buildRepoCallGraph',
  'callGraphFromProgramGraph',
  'codeAuditSuspectLocationKey',
  'collectRepoContextForSpec',
  'combineCallGraphs',
  'createReasoningLlmCall',
  'dedupeCodeAuditSuspects',
  'dynamicRuleSpecSchema',
  'extractProjectSecuritySpecAndRules',
  'extractRemovedGuardsFromDiff',
  'generateVariantSweepQueries',
  'inferProjectSecuritySpecDeterministic',
  'mineGitSecurityHistory',
  'normalizeReconRoute',
  'normalizeRepoIdentifier',
  'projectSecuritySpecGuardSchema',
  'projectSecuritySpecInvariantSchema',
  'projectSecuritySpecSanitizerSchema',
  'projectSecuritySpecSchema',
  'projectSecuritySpecSinkSchema',
  'projectSecuritySpecSourceSchema',
  'reconcileSuspectWithEndpoints',
  'resolveSuspectEntrypoint',
  'routeTemplateParamNames',
  'runValidatedDynamicRulesInWorker',
  'runVariantSweepForFinding',
  'sanitizeGitDiffBase',
  'scoreAndBuildSuspects',
  'validateAndSerializeDynamicRule',
  'validateRawRuleYaml',
  'validateSafeRegex',
] as const

test('facade keeps the exact pre-split runtime export surface (no additions, no losses)', () => {
  assert.equal(typeSurfaceArity, 21)
  assert.deepEqual(Object.keys(facade).sort(), [...PRE_SPLIT_VALUE_EXPORTS].sort())
})

test('facade re-exports are the sub-module bindings themselves (one implementation, no copies)', () => {
  const owners: Array<[string, Record<string, unknown>]> = [
    ['types', types],
    ['rules', rules],
    ['helpers', helpers],
  ]
  const facadeValues = facade as unknown as Record<string, unknown>
  let reexported = 0
  for (const name of PRE_SPLIT_VALUE_EXPORTS) {
    const homes = owners.filter(([, mod]) => name in mod)
    assert.ok(homes.length <= 1, `${name} must have a single home module`)
    if (homes.length === 0) continue
    assert.equal(
      facadeValues[name],
      homes[0][1][name],
      `${name} re-export must be identity-equal to ${homes[0][0]}`,
    )
    reexported += 1
  }
  assert.ok(reexported >= 10, 'schemas, rule helpers and route helpers are served from sub-modules')
})

test('rule validation spans facade + rules module with the shared regex-length guard', () => {
  const spec = {
    id: 'kovo.split.query-sink',
    engine: 'opengrep',
    languages: ['typescript'],
    message: 'dynamic query sink',
    patterns: ['$DB.query($Q)'],
    metavariableRegex: { $Q: 'a'.repeat(rules.MAX_REGEX_LENGTH) },
  }
  const ok = facade.validateAndSerializeDynamicRule(spec)
  assert.ok(ok.ok)
  assert.match(ok.value.yaml, /kovo\.split\.query-sink/)
  assert.match(ok.value.sha256, /^[0-9a-f]{64}$/)
  const again = facade.validateAndSerializeDynamicRule(spec)
  assert.ok(again.ok)
  assert.equal(again.value.sha256, ok.value.sha256)

  const astGrep = facade.validateAndSerializeDynamicRule({
    ...spec,
    engine: 'ast-grep',
    metavariableRegex: undefined,
  })
  assert.ok(astGrep.ok)
  assert.notEqual(astGrep.value.sha256, ok.value.sha256)

  const tooLong = facade.validateAndSerializeDynamicRule({
    ...spec,
    metavariableRegex: { $Q: 'a'.repeat(rules.MAX_REGEX_LENGTH + 1) },
  })
  assert.equal(tooLong.ok, false)
  assert.deepEqual(facade.validateSafeRegex('a'.repeat(rules.MAX_REGEX_LENGTH + 1)).ok, false)
  assert.equal(facade.validateAndSerializeDynamicRule({ ...spec, patterns: ['$X'] }).ok, false)
})

test('input sanitizers and suspect helpers behave identically through the facade', () => {
  assert.equal(facade.normalizeRepoIdentifier('/repos/acme/web/'), 'acme/web')
  assert.throws(() => facade.normalizeRepoIdentifier('../escape'))
  assert.equal(facade.sanitizeGitDiffBase(' main '), 'main')
  assert.equal(facade.sanitizeGitDiffBase('   '), undefined)
  assert.throws(() => facade.sanitizeGitDiffBase('--output=x'))
  assert.deepEqual(facade.routeTemplateParamNames('/orgs/:orgId/items/{itemId}/:orgId'), [
    'orgId',
    'itemId',
  ])

  const suspects = [
    { id: 'a', data: { repo: 'acme/web', file: 'src/db.ts', line: 12, sinkKind: 'db_query' } },
    { id: 'b', data: { repo: 'acme/web', file: 'src/db.ts', line: 12, sinkKind: 'db_query' } },
    { id: 'c', data: { repo: 'acme/web', file: 'src/db.ts', line: 13, sinkKind: 'db_query' } },
    { id: 'd', data: null },
  ]
  assert.deepEqual(
    facade.dedupeCodeAuditSuspects(suspects).map(s => s.id),
    ['a', 'c', 'd'],
  )
  assert.equal(facade.auditSinkKindSchema.parse('db_query'), 'db_query')
})
