/**
 * App-layer dependency bundle for TanStack Start server-function handlers (`src/actions*.ts`).
 *
 * The actions files stay thin RPC shims (validator + one-line delegation); every handler body lives in
 * `src/server/app/rpc/**` and reaches server state only through an `ActionContext` instead of ad-hoc
 * module singletons. Members are plain functions (never `this`-bound) so handlers may destructure them.
 */
import { execution } from '../execution.ts'
import type { Execution } from '../execution.ts'
import { GITHUB_VCS_PROVIDER } from '../remediation/index.ts'
import type { VcsProvider } from '../remediation/index.ts'
import { findingsRepo } from '../storage/repos/findings.ts'
import type { FindingsRepo } from '../storage/repos/findings.ts'
import { runsRepo } from '../storage/repos/runs.ts'
import type { RunsRepo } from '../storage/repos/runs.ts'
import { store } from '../store.ts'
import type { Store } from '../store.ts'

export interface ActionContext {
  /** Workspace store (SQLite-backed repositories). */
  store(): Store
  /** Run execution engine (wake-ups, supervised background tasks, broker, LabRunner). */
  execution(): Execution
  /** Narrow run-repository port (run lookup, run commands, approval previews, run labels). */
  runs(): RunsRepo
  /** Narrow findings-repository port (operator triage + patch proposal review). */
  findings(): FindingsRepo
  /** Source-control provider seam (auth status, device flow, token, repo listing + sync). */
  vcs: VcsProvider
}

/** Build a context over the process singletons, optionally overriding individual dependencies. */
export function createActionContext(overrides: Partial<ActionContext> = {}): ActionContext {
  const ctx: ActionContext = {
    store: overrides.store ?? store,
    execution: overrides.execution ?? execution,
    runs: overrides.runs ?? (() => runsRepo(ctx.store())),
    findings: overrides.findings ?? (() => findingsRepo(ctx.store())),
    vcs: overrides.vcs ?? GITHUB_VCS_PROVIDER,
  }
  return ctx
}

let defaultActionContext: ActionContext | undefined

/** Lazily-created default context bound to the `store()` / `execution()` singletons and the GitHub VCS provider. */
export function actionContext(): ActionContext {
  defaultActionContext ??= createActionContext()
  return defaultActionContext
}
