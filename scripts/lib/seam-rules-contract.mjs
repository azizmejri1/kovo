/**
 * The ONE canonical 8-Rule seam-review contract (R1–R8) shared by every surface that states the rules:
 *   - the implement-worker seam preamble (`kovo-dispatch-velocity.mjs` `SEAM_CONTRACT_PREAMBLE`),
 *   - the self-repair / auto-repair briefs (cited rules via `renderSeamReviewerRules({ ids })`),
 *   - the Opus pre-merge reviewer prompt (`scripts/opus-diff-review.mjs` renders `renderSeamReviewerRules()`).
 * Rule IDs, severities, and the R3 budget-registry paths are defined here only, so a worker is never told one
 * rule and then bounced by the reviewer for another (`tests/seam-rules-parity.test.ts` pins the parity).
 */

/** Every registry where a non-trivial scan/walk ceiling may live (R3). */
export const SEAM_BUDGET_REGISTRY_PATHS = Object.freeze([
  'src/server/run-safety-budgets.ts',
  'src/server/core/budgets/*.ts',
])

const BUDGET_PATHS_TEXT = SEAM_BUDGET_REGISTRY_PATHS.map(p => `\`${p}\``).join(' or ')

/** Wrap width for rendered rule lines (R8: added lines stay <= 140 chars). */
export const SEAM_RULE_WRAP_COLUMNS = 116

/**
 * `{ id, severity, advisory, title, worker, reviewer, allowlist }` per rule: `worker` is the up-front
 * implementer summary, `reviewer` + `allowlist` the exact gate wording the Opus reviewer applies.
 */
export const SEAM_RULES_CONTRACT = Object.freeze(
  [
    {
      id: 'R1',
      severity: 'P0',
      title: 'Hollow wiring & orphan exports',
      worker:
        'No hollow wiring: every new exported function, tool, option, interface field, or return property needs a ' +
        'live production caller/reader in `src/` or `worker/`, and callers never drop a meaningful return field.',
      reviewer:
        'a new export/tool/option/return field with no live production caller in src/ or worker/, or a caller that ' +
        'silently drops a meaningful return field (e.g. redirect, SurfaceDelta, credentialFingerprint, codeLocations).',
      allowlist: 'test helpers under tests/; CLI entry points in scripts/.',
    },
    {
      id: 'R2',
      severity: 'P0',
      title: 'Semantic regex / keyword heuristics',
      worker:
        'Zero keyword/wordlist heuristics: never classify authz, tenancy, privilege, roles, sensitivity, PII, or ' +
        'error semantics with English wordlists or name-matching regexes; use AST, ORM/SQL schema declarations, ' +
        'or attested runtime values.',
      reviewer:
        'regexes or hardcoded English word lists that guess auth, roles, sensitivity, PII, or error semantics ' +
        '(e.g. matching words like admin/owner/billing/secret, or a path substring check for an admin segment).',
      allowlist:
        'wire/protocol/syntax parsers (HTTP headers, URL templates, UUID/JWT format, ANSI stripping, AST tokens, ' +
        'git trailers, CLI flags).',
    },
    {
      id: 'R3',
      severity: 'P0',
      title: 'Arbitrary unscaled caps',
      worker:
        'No unregistered magic caps: every non-trivial scan/walk ceiling, `.slice(0, N)`, or truncation in ' +
        `\`src/server/**\` or \`worker/**\` is registered in ${BUDGET_PATHS_TEXT} and emits truncation telemetry ` +
        'or fails closed cleanly.',
      reviewer:
        'magic .slice(0, N), fixed limits, or silent array truncation in src/server/** or worker/** that is not ' +
        'a registered ceiling.',
      allowlist: `ceilings registered in ${BUDGET_PATHS_TEXT} with truncation telemetry (or a clean fail-closed).`,
    },
    {
      id: 'R4',
      severity: 'P0',
      title: 'Target-app heuristics',
      worker:
        'Zero target-app vocabulary in `src/server/**` or `worker/**`: no benchmark/target app names or ' +
        'app-specific enums, flags, routes, tables, or doc examples.',
      reviewer:
        'hardcoded benchmark/target app names or app-specific routes/tables inside src/server/** or worker/**.',
      allowlist: 'benchmarks/**, foundry/**, tests/**.',
    },
    {
      id: 'R5',
      severity: 'P0',
      title: 'Pipeline feature flags & dual paths',
      worker:
        'No pipeline feature flags or dual paths: no new default-OFF stage flag (`KOVO_V*`, `KOVO_ENABLE_*`) and ' +
        'no second implementation beside an existing path; extend the shared primitive and retire the old path.',
      reviewer:
        'new default-OFF pipeline/stage flags (KOVO_V*, KOVO_ENABLE_*, ...) or a second implementation added ' +
        'beside an existing path instead of replacing it.',
      allowlist:
        'operational config (KOVO_DATA_DIR, timeouts, KOVO_OFFLINE, opt-out kill switches).',
    },
    {
      id: 'R6',
      severity: 'P0',
      title: 'Mode parity & silent fallbacks',
      worker:
        'Fail closed with mode parity: no silent `catch {}`, `{}` tool-arg fallback, or unintended fallback, and ' +
        'no shared capability wired into only agentic or only `--no-llm` mode.',
      reviewer:
        'catch {} error erasure, silent {} tool-arg fallback, or a shared capability wired into only agentic or ' +
        'only --no-llm mode.',
      allowlist:
        'explicit non-fatal telemetry in telemetry.ts; best-effort cleanup catches with a comment.',
    },
    {
      id: 'R7',
      severity: 'P0',
      title: 'State / cache / budget leaks',
      worker:
        'Deterministic run-scoped disposal of per-run state (maps, sets, handles, timers): no unbounded per-run ' +
        'maps/buffers, no `messages[0]` mutation (KV prefix drift), no missing `canaryRunId` or cleanup.',
      reviewer:
        'mutating messages[0] (KV prefix drift), unbounded per-run maps/buffers, missing canaryRunId or cleanup ' +
        '(P0 for leaks that grow per run, else P1).',
      allowlist: 'none.',
    },
    {
      id: 'R8',
      severity: 'P1',
      advisory: true,
      title: 'Layer & god-file creep',
      worker:
        'No layer or god-file creep: no leaky cross-layer imports or duplicated tool/contract tables; modified ' +
        'files stay <= 800 effective lines and added lines stay <= 140 chars.',
      reviewer:
        'leaky cross-layer imports (e.g. engine/ running raw SQL), duplicated tool/contract tables, new ' +
        'god-functions (P1 only, never blocks).',
      allowlist: 'none.',
    },
  ].map(r => Object.freeze({ advisory: false, ...r })),
)

export const SEAM_RULE_IDS = Object.freeze(SEAM_RULES_CONTRACT.map(r => r.id))
/** Advisory rules never block a merge (always P1). */
export const SEAM_ADVISORY_RULE_IDS = Object.freeze(
  SEAM_RULES_CONTRACT.filter(r => r.advisory).map(r => r.id),
)

/** Greedy word wrap of `text` behind `prefix`; continuation lines get `indent`. */
export function wrapContractLine(
  prefix,
  text,
  { width = SEAM_RULE_WRAP_COLUMNS, indent = '  ' } = {},
) {
  const out = []
  let line = prefix
  let empty = true
  for (const word of String(text).split(/\s+/).filter(Boolean)) {
    if (!empty && line.length + 1 + word.length > width) {
      out.push(line)
      line = `${indent}${word}`
    } else {
      line += `${empty ? '' : ' '}${word}`
    }
    empty = false
  }
  out.push(line)
  return out
}

/** Rules for `ids` (default: all), in canonical order; an unknown ID throws (no silent drop). */
export function selectSeamRules(ids = SEAM_RULE_IDS) {
  const want = new Set(ids)
  for (const id of want)
    if (!SEAM_RULE_IDS.includes(id)) throw new Error(`unknown seam rule id ${JSON.stringify(id)}`)
  return SEAM_RULES_CONTRACT.filter(r => want.has(r.id))
}

/** Worker-preamble bullet lines (`- R1 ...`), wrapped with a two-space continuation. */
export function renderSeamWorkerRules(ids = SEAM_RULE_IDS) {
  return selectSeamRules(ids).flatMap(r =>
    wrapContractLine(`- ${r.id}${r.advisory ? ' (advisory)' : ''} `, r.worker),
  )
}

/**
 * Reviewer-format rule block (`R1 (P0) Title: body Allowlist: ...`, three-space continuation) — the exact
 * wording the Opus seam gate applies; repair briefs cite only the finding's rules via `ids`.
 */
export function renderSeamReviewerRules({ ids = SEAM_RULE_IDS } = {}) {
  return selectSeamRules(ids)
    .flatMap(r =>
      wrapContractLine(
        `${r.id} (${r.severity}) ${r.title}: `,
        `${r.reviewer} Allowlist: ${r.allowlist}`,
        { indent: '   ' },
      ),
    )
    .join('\n')
}

/** Cited rule IDs among `findings` (`{ ruleId }`), canonical order, unknown IDs ignored. */
export function citedSeamRuleIds(findings) {
  const cited = new Set((Array.isArray(findings) ? findings : []).map(f => f?.ruleId))
  return SEAM_RULE_IDS.filter(id => cited.has(id))
}
