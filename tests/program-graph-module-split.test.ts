/**
 * `program-graph.ts` is a backward-compatible facade over cohesive sub-modules (types, helpers, extract, routes,
 * query, analysis). These checks pin the facade's public surface and prove the re-exports are the very same
 * bindings the sub-modules own, plus an end-to-end extraction smoke through the facade.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/discovery/graph/program-graph.ts'
import type {
  CodeDataflowSlice,
  CodeHypothesisKind,
  CodeSliceBuildOptions,
  CodeSliceGuardDiff,
  CodeSliceHint,
  CodeSliceHop,
  CodeToRuntimeHypothesis,
  CommitDiffInput,
  CommitDiffLine,
  CommitDiffSignal,
  LineIndex,
  MiddlewarePolicyDiff,
  MonorepoOriginInput,
  MonorepoService,
  ProgramEdge,
  ProgramEdgeKind,
  ProgramExtractionMode,
  ProgramFramework,
  ProgramGraph,
  ProgramGraphIndex,
  ProgramNode,
  ProgramNodeKind,
  ProgramRoute,
  ProgramRouteInput,
  ProgramSinkKind,
  RenderedCodeDataflowSlice,
  ResolvedRouteLocation,
  ReversePathOptions,
  RouteSinkPath,
  ServiceOriginMapping,
  StaticCodeLead,
} from '../src/server/discovery/graph/program-graph.ts'
import * as helpers from '../src/server/discovery/graph/program-graph-helpers.ts'
import * as query from '../src/server/discovery/graph/program-graph-query.ts'
import * as analysis from '../src/server/discovery/graph/program-graph-analysis.ts'

/** Compile-time pin: every public type stays importable from the facade (erased at runtime). */
export type ProgramGraphFacadeTypes = [
  CodeDataflowSlice,
  CodeHypothesisKind,
  CodeSliceBuildOptions,
  CodeSliceGuardDiff,
  CodeSliceHint,
  CodeSliceHop,
  CodeToRuntimeHypothesis,
  CommitDiffInput,
  CommitDiffLine,
  CommitDiffSignal,
  LineIndex,
  MiddlewarePolicyDiff,
  MonorepoOriginInput,
  MonorepoService,
  ProgramEdge,
  ProgramEdgeKind,
  ProgramExtractionMode,
  ProgramFramework,
  ProgramGraph,
  ProgramGraphIndex,
  ProgramNode,
  ProgramNodeKind,
  ProgramRoute,
  ProgramRouteInput,
  ProgramSinkKind,
  RenderedCodeDataflowSlice,
  ResolvedRouteLocation,
  ReversePathOptions,
  RouteSinkPath,
  ServiceOriginMapping,
  StaticCodeLead,
]

const FACADE_VALUE_EXPORTS = [
  'CODE_DATAFLOW_SLICE_EXPANDED_BYTES',
  'CODE_DATAFLOW_SLICE_MAX_BYTES',
  'attachCodeSlicesToHypotheses',
  'buildCodeDataflowSlice',
  'buildLineIndex',
  'collectModuleCodeHints',
  'deriveCodeToRuntimeHypotheses',
  'deriveGraphCodeHints',
  'describeGuardDiffs',
  'diffMiddlewarePolicies',
  'expandCodeSlicePath',
  'extractLineRange',
  'extractProgramGraph',
  'extractStaticSecretsAndIacLeads',
  'iterateRouteSinkPaths',
  'lineAtOffset',
  'mapServicesToOrigins',
  'mineSecurityRelevantCommitDiffs',
  'programGraphIndex',
  'renderCodeDataflowSlice',
  'renderCodeDataflowSliceText',
  'resolveRouteForLocation',
  'resolveRouteSinkPaths',
  'routeModuleKey',
]

describe('program-graph facade split', () => {
  test('facade exposes exactly the pre-split value exports', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
  })

  test('facade re-exports are the sub-module bindings themselves', () => {
    assert.equal(facade.buildLineIndex, helpers.buildLineIndex)
    assert.equal(facade.lineAtOffset, helpers.lineAtOffset)
    assert.equal(facade.extractLineRange, helpers.extractLineRange)
    assert.equal(facade.programGraphIndex, query.programGraphIndex)
    assert.equal(facade.resolveRouteSinkPaths, query.resolveRouteSinkPaths)
    assert.equal(facade.diffMiddlewarePolicies, query.diffMiddlewarePolicies)
    assert.equal(facade.extractStaticSecretsAndIacLeads, query.extractStaticSecretsAndIacLeads)
    assert.equal(facade.buildCodeDataflowSlice, analysis.buildCodeDataflowSlice)
    assert.equal(facade.deriveCodeToRuntimeHypotheses, analysis.deriveCodeToRuntimeHypotheses)
    assert.equal(facade.CODE_DATAFLOW_SLICE_MAX_BYTES, analysis.CODE_DATAFLOW_SLICE_MAX_BYTES)
  })

  test('extraction, reverse paths, and slices still compose end to end through the facade', () => {
    const graph = facade.extractProgramGraph({
      files: [
        {
          path: 'src/app.ts',
          content: [
            "import express from 'express'",
            'const app = express()',
            "app.get('/api/items/:id', requireAuth, (req, res) => {",
            '  db.query(`select * from items where id = ${req.params.id}`)',
            '  res.json({})',
            '})',
          ].join('\n'),
        },
      ],
    })
    const route = graph.routes.find(r => r.path === '/api/items/:id')
    assert.ok(route, 'express route extracted')
    assert.equal(route.method, 'GET')
    assert.ok(route.guards.includes('requireAuth'))
    const location = facade.resolveRouteForLocation(graph, { file: 'src/app.ts', line: 4 })
    assert.equal(location?.route.id, route.id)
    const slice = facade.buildCodeDataflowSlice(graph, route.id)
    assert.ok(slice, 'slice built for the extracted route')
    assert.ok(
      facade.renderCodeDataflowSliceText(slice).length <= facade.CODE_DATAFLOW_SLICE_MAX_BYTES,
    )
  })

  test('line-index helpers keep offset to line semantics', () => {
    const index = facade.buildLineIndex('a\nbb\nccc')
    assert.equal(facade.lineAtOffset(index, 0), 1)
    assert.equal(facade.lineAtOffset(index, 3), 2)
    assert.equal(facade.lineAtOffset(index, 6), 3)
  })
})
