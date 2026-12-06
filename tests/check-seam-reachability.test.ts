import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { checkSeamReachability, main, readBaseline, scanPipelineFlags, type SeamReport } from '../scripts/check-seam-reachability.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch: string[] = []
after(() => { for (const d of scratch) rmSync(d, { recursive: true, force: true }) })

const ENGINE = 'src/server/engine'
const AUDITOR_WORKER_SRC = [
  "export const EMIT_BLUEPRINT_TOOL = { name: 'emit_blueprint', description: 'd', parameters: {} }",
  'export function codeAuditorToolNames(gates) {',
  "  return Object.freeze([...(gates.code_graph ? ['code_graph'] : []), EMIT_BLUEPRINT_TOOL.name, 'complete'])",
  '}',
].join('\n')
const AUDITOR_LAUNCH_SRC = 'export const launch = () => assertCodeAuditorToolSurface(codeAuditorToolNames({ code_graph: true }))'
const BASE_FILES: Readonly<Record<string, string>> = {
  [`${ENGINE}/tools/verify-finding.ts`]: [
    "export const VERIFY_FINDING_PI_TOOL = { name: 'verify_finding', description: 'd', parameters: {} }",
    "export const VERIFY_FINDING_PROMPT_RULE = '- verify_finding(...) rule'",
    "export const isOn = (env = process.env) => env.KOVO_V10_OLD_STAGE === '1' && Number(env.KOVO_V9_HTTP_TIMEOUT_MS) > 0",
  ].join('\n'),
  [`${ENGINE}/live-turn-driver.ts`]: [
    "import { VERIFY_FINDING_PI_TOOL } from './tools/verify-finding.ts'",
    "import { EMIT_BLUEPRINT_TOOL } from './code-auditor-worker.ts'",
    'export const OPTION7_PI_TOOLS = [',
    "  { name: 'http_send', description: 'send', parameters: {} },",
    '  VERIFY_FINDING_PI_TOOL,',
    "  { name: 'code_graph', description: 'graph', parameters: {} },",
    '  EMIT_BLUEPRINT_TOOL,',
    "  { name: 'complete', description: 'done', parameters: {} },",
    ']',
  ].join('\n'),
  [`${ENGINE}/option7-tools.ts`]: [
    'export async function executeInvestigatorAction(ctx, branchId, asset, action) {',
    "  const tool = typeof action.tool === 'string' ? action.tool : 'unknown'",
    "  if (tool === 'verify_finding') return 'verified'",
    '  switch (action.tool) {',
    "    case 'http_send': return 'sent'",
    "    case 'complete': return 'done'",
    "    default: return 'unknown'",
    '  }',
    '}',
  ].join('\n'),
  [`${ENGINE}/swarm-worker.ts`]: [
    "import { VERIFY_FINDING_PROMPT_RULE } from './tools/verify-finding.ts'",
    'export const rules = (): string[] => [VERIFY_FINDING_PROMPT_RULE]',
  ].join('\n'),
  [`${ENGINE}/code-auditor-worker.ts`]: AUDITOR_WORKER_SRC,
  [`${ENGINE}/option7-coordinator.ts`]: AUDITOR_LAUNCH_SRC,
  [`${ENGINE}/skill-loader.ts`]: "export const SKILL = 'chains.md'",
  'src/skills/chains.md': 'Use `http_send(...)` then `complete(...)`; script SDK: `ctx.seal_capability(...)`.',
  'scripts/pipeline-flags-baseline.json': JSON.stringify({ pipelineFlags: ['KOVO_V10_OLD_STAGE'], orphanSkills: [], phantomSkillToolRefs: [] }),
}

/** Hermetic mini repo: BASE_FILES with per-test overrides (`null` deletes a file). */
function fixture(overrides: Readonly<Record<string, string | null>> = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'seam-reach-'))
  scratch.push(root)
  for (const [rel, text] of Object.entries({ ...BASE_FILES, ...overrides })) {
    if (text === null) continue
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
const run = (root: string): SeamReport => checkSeamReachability(root, readBaseline(join(root, 'scripts/pipeline-flags-baseline.json')))
const rules = (r: SeamReport): string[] => r.violations.map(v => v.rule)
/** In-process CLI (`main` is what run-static-checks.ts calls): exit code + captured stdout/stderr. */
function cli(...args: string[]): { status: number; stdout: string; stderr: string } {
  const out: string[] = [], err: string[] = [], { log, error } = console
  console.log = (...a: unknown[]) => { out.push(a.join(' ')) }
  console.error = (...a: unknown[]) => { err.push(a.join(' ')) }
  try { return { status: main(args), stdout: out.join('\n'), stderr: err.join('\n') } } finally { Object.assign(console, { log, error }) }
}

describe('check-seam-reachability', () => {
  test('real repo passes cleanly (single in-process CLI scan, exit 0)', () => {
    const res = cli('--json')
    assert.equal(res.status, 0, res.stderr)
    const report = JSON.parse(res.stdout) as SeamReport
    assert.deepEqual(report.violations, [])
    assert.ok(report.current.pipelineFlags.length <= readBaseline(join(REPO, 'scripts/pipeline-flags-baseline.json')).pipelineFlags.length)
    assert.ok(report.stats.dispatchedTools > 0 && report.stats.schemaTools >= report.stats.dispatchedTools)
  })

  test('baseline fixture passes; baselined flag + operational timeout are not violations', () => {
    const report = run(fixture())
    assert.deepEqual(report.violations, [])
    assert.deepEqual(report.current.pipelineFlags, ['KOVO_V10_OLD_STAGE'])
  })

  test('a synthetic process.env.KOVO_V99_NEW_FLAG fails closed with a clear message', () => {
    const root = fixture({ 'src/server/engine/new-stage.ts': "export const on = process.env.KOVO_V99_NEW_FLAG === '1'" })
    const report = run(root)
    assert.deepEqual(rules(report), ['pipeline_flag'])
    assert.equal(report.violations[0]!.file, 'src/server/engine/new-stage.ts')
    assert.ok(report.violations[0]!.detail.includes("new pipeline feature flag 'KOVO_V99_NEW_FLAG'"))
    const res = cli('--root', root)
    assert.equal(res.status, 1)
    assert.ok(res.stderr.includes('KOVO_V99_NEW_FLAG') && res.stderr.includes('[pipeline_flag]'), res.stderr)
  })

  test('flags are caught in worker/ and via string-literal env reads, ENABLE_* included', () => {
    const report = run(fixture({ 'worker/stage.ts': "const FLAG = 'KOVO_ENABLE_SHADOW_LANE'\nexport const on = process.env[FLAG] === '1'" }))
    assert.deepEqual(report.violations.map(v => `${v.rule}:${v.file}`), ['pipeline_flag:worker/stage.ts'])
  })

  test('comments, *_ENV const identifiers, operational knobs and test files are not flag reads', () => {
    const src = [
      '// KOVO_V77_COMMENTED_OUT=1 enables nothing',
      "export const KOVO_V77_STAGE_ENV = 'KOVO_V10_OLD_STAGE'",
      "export const t = process.env.KOVO_V77_HTTP_TIMEOUT_MS ?? process.env.KOVO_V77_MAX_TURNS ?? process.env.KOVO_DATA_DIR ?? process.env.KOVO_CANARY_HOST",
    ].join('\n')
    assert.deepEqual(scanPipelineFlags('x.ts', src).map(h => h.flag), ['KOVO_V10_OLD_STAGE'])
    assert.deepEqual(rules(run(fixture({ 'src/server/engine/x.test.ts': "process.env.KOVO_V99_TEST_ONLY = '1'" }))), [])
  })

  test('an unregistered tool dispatch in executeInvestigatorAction fails closed', () => {
    const tools = BASE_FILES[`${ENGINE}/option7-tools.ts`]!.replace("    case 'complete':", "    case 'ghost_tool': return 'boo'\n    case 'complete':")
    const root = fixture({ [`${ENGINE}/option7-tools.ts`]: tools })
    const report = run(root)
    assert.deepEqual(rules(report), ['unregistered_tool'])
    assert.ok(report.violations[0]!.detail.includes("'ghost_tool' is dispatched by executeInvestigatorAction but has no schema in OPTION7_PI_TOOLS"))
    const res = cli('--root', root)
    assert.equal(res.status, 1)
    assert.ok(res.stderr.includes('ghost_tool'), res.stderr)
  })

  test('an unresolvable OPTION7_PI_TOOLS element fails closed', () => {
    const driver = BASE_FILES[`${ENGINE}/live-turn-driver.ts`]!.replace('  VERIFY_FINDING_PI_TOOL,', '  VERIFY_FINDING_PI_TOOL,\n  ...extraTools,')
    assert.deepEqual(rules(run(fixture({ [`${ENGINE}/live-turn-driver.ts`]: driver }))), ['unresolved_schema'])
  })

  test('verify_finding orphaned from the schema list or the prompt view fails closed', () => {
    const noSchema = BASE_FILES[`${ENGINE}/live-turn-driver.ts`]!.replace('  VERIFY_FINDING_PI_TOOL,\n', '')
    const r1 = run(fixture({ [`${ENGINE}/live-turn-driver.ts`]: noSchema }))
    assert.deepEqual(rules(r1).sort(), ['unregistered_tool', 'verdict_tool_orphan'])
    const unrendered = "import { VERIFY_FINDING_PROMPT_RULE } from './tools/verify-finding.ts'\nexport const rules = (): string[] => []"
    const r2 = run(fixture({ [`${ENGINE}/swarm-worker.ts`]: unrendered }))
    assert.deepEqual(rules(r2), ['verdict_tool_orphan'])
    assert.ok(r2.violations[0]!.detail.includes('imported but never rendered'))
  })

  test('new orphan skill files and phantom skill tool calls fail; baselined ones pass', () => {
    const report = run(fixture({ [`${ENGINE}/skill-loader.ts`]: 'export {}', 'src/skills/chains.md': 'Call `teleport_session(...)`.' }))
    assert.deepEqual(rules(report).sort(), ['orphan_skill', 'phantom_skill_tool'])
    const baselined = JSON.stringify({ pipelineFlags: ['KOVO_V10_OLD_STAGE'], orphanSkills: ['src/skills/chains.md'], phantomSkillToolRefs: ['src/skills/chains.md#teleport_session'] })
    assert.deepEqual(rules(run(fixture({ [`${ENGINE}/skill-loader.ts`]: 'export {}', 'src/skills/chains.md': 'Call `teleport_session(...)`.', 'scripts/pipeline-flags-baseline.json': baselined }))), [])
  })

  test('--update-baseline only lowers: drops stale entries, refuses new flags', () => {
    const stale = JSON.stringify({ pipelineFlags: ['KOVO_V10_OLD_STAGE', 'KOVO_V11_RETIRED'], orphanSkills: [], phantomSkillToolRefs: [] })
    const root = fixture({ 'scripts/pipeline-flags-baseline.json': stale })
    const pass = cli('--root', root)
    assert.equal(pass.status, 0, pass.stderr)
    assert.ok(pass.stdout.includes('lowerable') && pass.stdout.includes('KOVO_V11_RETIRED'))
    assert.equal(cli('--root', root, '--update-baseline').status, 0)
    assert.deepEqual(readBaseline(join(root, 'scripts/pipeline-flags-baseline.json')).pipelineFlags, ['KOVO_V10_OLD_STAGE'])

    const raised = fixture({ 'src/server/engine/new-stage.ts': "export const on = process.env.KOVO_V99_NEW_FLAG === '1'" })
    const before = readFileSync(join(raised, 'scripts/pipeline-flags-baseline.json'), 'utf8')
    const refused = cli('--root', raised, '--update-baseline')
    assert.equal(refused.status, 1)
    assert.ok(refused.stderr.includes('REFUSED') && refused.stderr.includes('KOVO_V99_NEW_FLAG'), refused.stderr)
    assert.equal(readFileSync(join(raised, 'scripts/pipeline-flags-baseline.json'), 'utf8'), before)
  })

  describe('C4 code_auditor_surface (Code Auditor manifest always exposes emit_blueprint)', () => {
    const auditorFile = `${ENGINE}/code-auditor-worker.ts`
    const surfaceViolations = (overrides: Readonly<Record<string, string>>): string[] =>
      run(fixture(overrides)).violations.filter(v => v.rule === 'code_auditor_surface').map(v => v.detail)

    test('dropping emit_blueprint from the manifest fails closed', () => {
      const src = AUDITOR_WORKER_SRC.replace(' EMIT_BLUEPRINT_TOOL.name,', '')
      const details = surfaceViolations({ [auditorFile]: src })
      assert.equal(details.length, 1)
      assert.ok(details[0]!.includes("must list 'emit_blueprint' as a direct, unconditional element"), details[0])
    })

    test('gating emit_blueprint behind a capability (conditional spread) fails closed', () => {
      const src = AUDITOR_WORKER_SRC.replace(
        ' EMIT_BLUEPRINT_TOOL.name,',
        ' ...(gates.graphql ? [EMIT_BLUEPRINT_TOOL.name] : []),',
      )
      assert.equal(surfaceViolations({ [auditorFile]: src }).length, 1)
    })

    test('a manifest tool with no OPTION7_PI_TOOLS schema (silently dropped by the live driver) fails closed', () => {
      const src = AUDITOR_WORKER_SRC.replace("'complete'])", "'complete', 'ghost_reader'])")
      const details = surfaceViolations({ [auditorFile]: src })
      assert.equal(details.length, 1)
      assert.ok(details[0]!.includes("'ghost_reader' has no schema in OPTION7_PI_TOOLS"), details[0])
    })

    test('a hand-built auditor launch surface (bypassing the resolver + assertion) fails closed', () => {
      const details = surfaceViolations({
        [`${ENGINE}/option7-coordinator.ts`]: "export const launch = () => ['read_source', 'complete']",
      })
      assert.equal(details.length, 1)
      assert.ok(details[0]!.includes('assertCodeAuditorToolSurface(codeAuditorToolNames(...))'), details[0])
    })
  })
})
