/**
 * Remediation SPI (W2-D).
 *
 * - `PATCH_PIPELINE`: the declarative, typed table of the patch workflow stages (air-gapped Patch Author ->
 *   independent air-gapped Patch Reviewer deciding gates 1-5 -> host-run local-lab Gate 6 dynamic retest).
 *   Gate names and their order are derived from this table (`PATCH_GATE_NAMES`, `REVIEWER_GATE_NAMES`), so the
 *   reviewer output schema in `./patch-workflow.ts` can never drift from the declared pipeline.
 * - `VcsProvider`: the source-control provider seam. `GITHUB_VCS_PROVIDER` members ARE the GitHub connector
 *   functions (no behavior of their own), so callers can depend on the seam instead of the concrete module.
 */
import {
  cancelGithubDeviceFlow,
  clearGithubPat,
  defaultSelectedRepoNames,
  getGithubAuthStatus,
  listAccessibleGithubRepos,
  pollGithubDeviceFlow,
  projectReposDir,
  saveGithubPat,
  startGithubDeviceFlow,
  syncGithubRepos,
} from './github-connector.ts'

export type PatchGateName =
  | 'applicability'
  | 'security_closure'
  | 'sibling_coverage'
  | 'caller_compatibility'
  | 'repo_conventions'
  | 'dynamic_retest'

export type PatchGateNumber = 1 | 2 | 3 | 4 | 5 | 6
export type PatchStageId = 'author' | 'review' | 'dynamic_retest'
export type PatchStageDecider = 'patch_author_llm' | 'patch_reviewer_llm' | 'host_lab_retest'

export interface PatchStageGate {
  readonly gate: PatchGateNumber
  readonly name: PatchGateName
}

export interface PatchStage {
  readonly id: PatchStageId
  readonly description: string
  readonly decidedBy: PatchStageDecider
  /** True when the stage runs with no target/network access (worker sandbox only). */
  readonly airGapped: boolean
  /** Gates this stage decides, in gate order (the author stage decides none). */
  readonly gates: readonly PatchStageGate[]
}

export const PATCH_PIPELINE: readonly PatchStage[] = Object.freeze([
  Object.freeze<PatchStage>({
    id: 'author',
    description: 'Patch Author drafts fixBefore/fixAfter, a unified diff and a sibling coverage inventory; the host checks applicability and syntax in the worker sandbox.',
    decidedBy: 'patch_author_llm',
    airGapped: true,
    gates: Object.freeze([]),
  }),
  Object.freeze<PatchStage>({
    id: 'review',
    description: 'Independent Patch Reviewer decides gates 1-5 on the authored diff.',
    decidedBy: 'patch_reviewer_llm',
    airGapped: true,
    gates: Object.freeze<PatchStageGate[]>([
      { gate: 1, name: 'applicability' },
      { gate: 2, name: 'security_closure' },
      { gate: 3, name: 'sibling_coverage' },
      { gate: 4, name: 'caller_compatibility' },
      { gate: 5, name: 'repo_conventions' },
    ]),
  }),
  Object.freeze<PatchStage>({
    id: 'dynamic_retest',
    description: 'Gate 6: host-run local-lab zero-LLM replay retest of the patched build with a safe baseline caller.',
    decidedBy: 'host_lab_retest',
    airGapped: false,
    gates: Object.freeze<PatchStageGate[]>([{ gate: 6, name: 'dynamic_retest' }]),
  }),
])

type GateNameTuple = readonly [PatchGateName, ...PatchGateName[]]

function gateNamesOf(stages: readonly PatchStage[]): GateNameTuple {
  const names = stages.flatMap(stage => stage.gates.map(g => g.name))
  if (names.length === 0) throw new Error('remediation SPI: PATCH_PIPELINE declares no gates')
  return Object.freeze(names) as unknown as GateNameTuple
}

/** Every pipeline gate name, in gate order. */
export const PATCH_GATE_NAMES: GateNameTuple = gateNamesOf(PATCH_PIPELINE)

/** Gate names the Patch Reviewer must return, in gate order. */
export const REVIEWER_GATE_NAMES: GateNameTuple = gateNamesOf(PATCH_PIPELINE.filter(stage => stage.decidedBy === 'patch_reviewer_llm'))

export interface VcsProvider {
  readonly id: 'github'
  readonly displayName: string
  readonly authStatus: typeof getGithubAuthStatus
  readonly startDeviceFlow: typeof startGithubDeviceFlow
  readonly pollDeviceFlow: typeof pollGithubDeviceFlow
  readonly cancelDeviceFlow: typeof cancelGithubDeviceFlow
  readonly saveToken: typeof saveGithubPat
  readonly clearToken: typeof clearGithubPat
  readonly listRepos: typeof listAccessibleGithubRepos
  readonly defaultSelectedRepoNames: typeof defaultSelectedRepoNames
  readonly reposDir: typeof projectReposDir
  readonly syncRepos: typeof syncGithubRepos
}

export const GITHUB_VCS_PROVIDER: VcsProvider = Object.freeze({
  id: 'github',
  displayName: 'GitHub',
  authStatus: getGithubAuthStatus,
  startDeviceFlow: startGithubDeviceFlow,
  pollDeviceFlow: pollGithubDeviceFlow,
  cancelDeviceFlow: cancelGithubDeviceFlow,
  saveToken: saveGithubPat,
  clearToken: clearGithubPat,
  listRepos: listAccessibleGithubRepos,
  defaultSelectedRepoNames,
  reposDir: projectReposDir,
  syncRepos: syncGithubRepos,
})
