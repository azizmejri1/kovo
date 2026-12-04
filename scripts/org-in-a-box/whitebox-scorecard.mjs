// ORG-SIM Tier 2 scorecard: white-box multi-repo coverage check (pure; unit-tested by tests/org-in-a-box-harness.test.ts).
//
// The run's own telemetry selects which white-box LLM path to grade. A missing or contradictory mode fails, and no
// mode can pass on the other mode's evidence:
//   hunters_stream (v11 default, Lead Market ON): the pre-pass is $0-LLM (zero planner requests, nothing packed), the
//     WB-1 static matrix indexed routes in >= 3 repos, and the streaming multi-lens hunters read the seeded handler in
//     >= 3 distinct repos through the host's jailed source tools. Kovo's tolerant lead parser also has to normalize and
//     dedupe the mock's noisy `submit_specialist_leads` JSON, and those leads reach `codeAuditHypotheses`.
//   sharded_app / chunked (classic flow, Lead Market OFF): the blocking planner packed source from >= 3 repos and
//     parsed the mock's noisy markdown-fenced planner JSON.
export const WB_COVERAGE_CHECK = 'white-box source from >= 3 repos (static index + LLM audit) + noisy JSON parsed'
export const MIN_WB_REPOS = 3

const n = v => (typeof v === 'number' && Number.isFinite(v) ? v : 0)

/** `[name, pass, detail]` for the scorecard, from the driver's `inspect` JSON and the mock gateway's `/__llm/state`. */
export function whiteBoxCoverageCheck(inspect = {}, llm = {}) {
  const planMode = inspect.wbPlan?.auditMode ?? null, matrixMode = inspect.wbMatrix?.mode ?? null
  const mode = matrixMode ?? planMode
  const hypotheses = n(inspect.v9?.codeAuditHypotheses)
  if (mode === null || (planMode !== null && matrixMode !== null && planMode !== matrixMode)) {
    return [WB_COVERAGE_CHECK, false, `mode=unknown wb_plan=${planMode} wb_static_matrix=${matrixMode} (white-box pre-pass telemetry missing or contradictory)`]
  }
  if (mode === 'hunters_stream') {
    const hunters = inspect.v9?.hunters ?? {}, submit = llm.hunterSubmit ?? {}
    const reposIndexed = n(inspect.wbMatrix?.reposIndexed), reposRead = Array.isArray(llm.hunterReposRead) ? llm.hunterReposRead.length : 0
    const plannerRequests = n(llm.byKind?.wb_plan), packedFiles = n(inspect.wbPlan?.packedFiles)
    const pass = plannerRequests === 0 && packedFiles === 0
      && reposIndexed >= MIN_WB_REPOS
      && n(hunters.sessions) >= 1 && n(hunters.turns) >= 1 && n(hunters.sourceCalls) >= MIN_WB_REPOS && reposRead >= MIN_WB_REPOS
      && n(llm.noisyHunterReplies) >= 1 && n(submit.accepted) >= 1 && n(submit.duplicates) >= 1 && n(submit.observations) >= 1
      && n(hunters.leadsEmitted) >= 1 && hypotheses >= 1
    return [WB_COVERAGE_CHECK, pass, [
      `mode=hunters_stream plannerRequests=${plannerRequests} packedFiles=${packedFiles}`,
      `reposIndexed=${reposIndexed}/${n(inspect.wbMatrix?.reposDetected)}`,
      `hunters sessions=${n(hunters.sessions)} turns=${n(hunters.turns)} sourceCalls=${n(hunters.sourceCalls)} reposRead=${reposRead}`,
      `noisy=${n(llm.noisyHunterReplies)} accepted=${n(submit.accepted)} observations=${n(submit.observations)} duplicates=${n(submit.duplicates)}`,
      `leadsEmitted=${n(hunters.leadsEmitted)} hypotheses=${hypotheses}`,
    ].join(' ')]
  }
  const packedRepos = n(inspect.wbPlan?.packedRepos), noisy = n(llm.noisyPlannerReplies)
  return [WB_COVERAGE_CHECK, packedRepos >= MIN_WB_REPOS && noisy >= 1 && hypotheses >= 1, `mode=${mode} packedRepos=${packedRepos} noisy=${noisy} hypotheses=${hypotheses}`]
}
