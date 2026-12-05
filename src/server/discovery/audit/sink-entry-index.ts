/**
 * Sink-compiler source index anchored on route-IR entry files: the bounded repo walk plus every in-root entry file
 * (and its package) the walk's budget missed, with route-IR `sourceFile`s normalized to repo-relative POSIX paths.
 */
import * as rsb from '../../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import { anchorRouteIrEntryFiles, repoRelSourcePath } from '../route-ir/walker.ts'
import * as dao from './data-access-obligations.ts'
import * as cg from './sink-callgraph-binder.ts'

export interface SinkEntryIndex {
  readonly routeIr: readonly RouteGuardIRRecord[]
  readonly files: readonly dao.RepoSourceFile[]
  readonly roots: readonly string[]
  readonly truncated: boolean
  /** Files the anchored entry pass added beyond the bounded walk. */
  readonly anchoredFiles: number
}

const fileOf = (rel: string, text: string): dao.RepoSourceFile | null =>
  isSecretWorkspacePath(rel) ? null : { rel, ext: rel.slice(rel.lastIndexOf('.')), text }

export function buildSinkEntryIndex(input: {
  readonly repoDir: string
  readonly allowedRelRoots?: readonly string[] | undefined
  readonly routeIr: readonly RouteGuardIRRecord[]
}): SinkEntryIndex {
  const budgets = rsb.resolveDataAccessObligationScanBudgets({})
  const walked = cg.walkRelRoots(input, budgets, dao.buildRepoSourceIndex)
  const routeIr = input.routeIr.map(r => ({
    ...r,
    sourceFile: repoRelSourcePath(input.repoDir, r.sourceFile),
  }))
  const entryFiles = routeIr.map(r => r.sourceFile).filter(f => cg.underRelRoots(f, walked.roots))
  // Physical OOM ceilings only (the operator-tunable walk default must not decide which routes resolve).
  const hard = rsb.DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS
  const anchored = anchorRouteIrEntryFiles(
    input.repoDir,
    walked,
    entryFiles,
    { maxFiles: hard.maxFiles, maxTotalBytes: hard.maxTotalBytes, maxFileBytes: hard.maxFileBytes },
    (dir, left) =>
      dao.buildRepoSourceIndex(dir, {
        ...budgets,
        maxFiles: left.maxFiles,
        maxTotalBytes: left.maxTotalBytes,
      }),
    fileOf,
  )
  const restricted = dao.restrictToRelRoots(
    { ...walked, files: anchored.files },
    input.allowedRelRoots,
  )
  return {
    routeIr,
    files: restricted.files,
    roots: walked.roots,
    truncated: walked.truncated,
    anchoredFiles: anchored.anchoredFiles,
  }
}
