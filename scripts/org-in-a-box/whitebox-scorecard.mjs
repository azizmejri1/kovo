// ORG-SIM Tier 2 scorecard: white-box multi-repo coverage check (pure; unit-tested by tests/org-sim-whitebox-scorecard.test.ts).
//
// C21 swarm (the only engine path): the white-box pre-pass is $0-LLM (nothing packed for a planner), the run session's
// single `SessionStaticSurface` (`session.static_surface.built`) indexed routes in >= 3 repos, and the swarm scout read
// the seeded handler in >= 3 distinct repos through the host's jailed `read_source` (the mock only counts a read whose returned content holds that handler's route literal).
// The retired v9-v11 graders (blocking planner JSON, multi-lens hunter `submit_specialist_leads` JSON) left with the
// prompts and parsers they graded; a run that still emits planner packing fails closed instead of passing on it, and the
// retired WB-1 matrix (`v9.option7.wb_static_matrix`, `inspect.wbMatrix`) is never accepted as the static index.
export const WB_COVERAGE_CHECK = 'white-box source from >= 3 repos (static index + swarm read_source)'
export const MIN_WB_REPOS = 3

const n = v => (typeof v === 'number' && Number.isFinite(v) ? v : 0)

/** `[name, pass, detail]` for the scorecard, from the driver's `inspect` JSON and the mock gateway's `/__llm/state`. */
export function whiteBoxCoverageCheck(inspect = {}, llm = {}) {
  const surface = inspect.staticSurface
  const reposIndexed = n(surface?.reposIndexed), reposDetected = n(surface?.reposDetected)
  const packedFiles = n(inspect.wbPlan?.packedFiles)
  const swarmRequests = n(llm.byKind?.swarm)
  const reposRead = Array.isArray(llm.swarmReposRead) ? new Set(llm.swarmReposRead).size : 0
  const pass = surface != null && reposIndexed >= MIN_WB_REPOS && packedFiles === 0
    && swarmRequests >= 1 && n(llm.toolCalls?.read_source) >= MIN_WB_REPOS && reposRead >= MIN_WB_REPOS
  const detail = [
    `staticSurface reposIndexed=${reposIndexed}/${reposDetected} routeIr=${n(surface?.routeIrRecords)}`,
    `packedFiles=${packedFiles}`,
    `swarm requests=${swarmRequests} read_source=${n(llm.toolCalls?.read_source)} reposRead=${reposRead}`,
  ].join(' ')
  return [WB_COVERAGE_CHECK, pass, detail]
}
