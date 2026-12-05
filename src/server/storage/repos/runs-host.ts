/**
 * Host port of the `RunsRepository` facade (`./runs.ts`) for its free-function sub-modules
 * (`runs-approval-decisions.ts`, `runs-board.ts`, `runs-commands.ts`, `runs-report.ts`). The class
 * chain behind the facade is pinned, so command, approval-decision, board-admission, and report
 * logic lives in plain functions that reach the repository only through this port. The facade
 * binds it once, with late-bound arrows, so every call still dispatches through the live instance.
 */
import type { RunsRepository } from './runs.ts'

type R = RunsRepository

export interface RunsFacadeHost {
  readonly session: R['session']
  readonly projects: R['projects']
  readonly findings: R['findings']
  run: R['run']
  updateRun: R['updateRun']
  setStatus: R['setStatus']
  scopePolicy: R['scopePolicy']
  approvedOriginsFor: R['approvedOriginsFor']
  workerList: R['workerList']
  updateWorker: R['updateWorker']
  makeWorker: R['makeWorker']
  recordInventory: R['recordInventory']
  addChainStep: R['addChainStep']
  updateChainStep: R['updateChainStep']
  boardMember: R['boardMember']
  boardHandleAllowList: R['boardHandleAllowList']
  cleanBoardBody: R['cleanBoardBody']
  upsertBoardMember: R['upsertBoardMember']
  retireBoardMember: R['retireBoardMember']
  postBoardMessage: R['postBoardMessage']
  writeApprovalAuditColumns: R['writeApprovalAuditColumns']
  getApprovalRequest: R['getApprovalRequest']
  listApprovalRequests: R['listApprovalRequests']
  grantApprovalLease: R['grantApprovalLease']
  applyRouteOrPrefixApproval: R['applyRouteOrPrefixApproval']
}
