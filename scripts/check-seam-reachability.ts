#!/usr/bin/env node
/**
 * Seam-reachability + Zero-Pipeline-Feature-Flags guard (Plan L3 S5 / Plan M4; hermetic, read-only, <1.5s).
 *
 * "Hollow wiring" = a capability that exists on one side of a seam but is unreachable from the other (a tool
 * handler the model is never offered, a verdict tool whose prompt rule was dropped, a skill file nothing loads)
 * or a new default-OFF pipeline flag that forks `main` into two products. This guard fails closed on all three:
 *
 *   C1 pipeline_flag        — a pipeline/stage feature-flag token (`PIPELINE_FLAG_RE`: `KOVO_V<n>_*`,
 *                             `KOVO_FRONTIER_V<n>`, `KOVO_PROVE_HYPOTHESIS_V<n>`, `KOVO_STATIC_TOOL_SURFACE`,
 *                             `KOVO_ROUTE_IR_V<n>`, `KOVO_ENABLE_*`) in a string literal or `.KOVO_*` member read
 *                             under `src/server/**` / `worker/**` (tests excluded) that is NOT in
 *                             `scripts/pipeline-flags-baseline.json#pipelineFlags`. Operational config (timeouts,
 *                             budgets, caps, dirs: `OPERATIONAL_FLAG_RE`) is exempt. Comments and `*_ENV` const
 *                             identifiers are not reads. Plan M3 ratchets the baseline to `[]`.
 *   C2 unregistered_tool    — a tool literal dispatched by `executeInvestigatorAction` (`option7-tools.ts`) with no
 *                             schema in `OPTION7_PI_TOOLS` (`live-turn-driver.ts`, imported entries such as
 *                             `PROVE_HYPOTHESIS_PI_TOOL` resolved through their declaring module).
 *      unresolved_schema    — an `OPTION7_PI_TOOLS` element whose `name` cannot be statically resolved.
 *   C3 verdict_tool_orphan  — `prove_hypothesis` missing from the schema list, the dispatcher, or `prompt-views.ts`
 *                             (which must render the declaring module's `PROVE_HYPOTHESIS_PROMPT_RULE`).
 *      orphan_skill         — a `src/skills/*.md` no `src/server|worker` source references (not in `orphanSkills`).
 *      phantom_skill_tool   — a bare `snake_case(` tool call in a skill that is neither offered nor dispatched
 *                             (not in `phantomSkillToolRefs`; `ctx.*` script-SDK calls are not tool calls).
 *   C4 code_auditor_surface — the Code Auditor tool manifest (`codeAuditorToolNames`, `code-auditor-worker.ts`) must
 *                             list `emit_blueprint` as a direct, unconditional element; every name it can return
 *                             (conditional spreads included) must have a schema in `OPTION7_PI_TOOLS`; and the swarm
 *                             launch (`option7-coordinator.ts`) must build it via `assertCodeAuditorToolSurface(
 *                             codeAuditorToolNames(...))` (never a hand-built list that can silently drop a tool).
 *
 * Baseline lists only move DOWN: entries no longer present are reported as lowerable (PASS) and
 * `--update-baseline` rewrites them away; it refuses (exit 1) while any current entry is missing from the baseline.
 *
 *   node scripts/check-seam-reachability.ts [--json] [--root <repo>] [--baseline <file>] [--update-baseline]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const TAG = 'check-seam-reachability'

export const BASELINE_REL = 'scripts/pipeline-flags-baseline.json'
export const FLAG_SCAN_ROOTS: readonly string[] = Object.freeze(['src/server', 'worker'])
export const PIPELINE_FLAG_RE = /^KOVO_(?:V\d+_[A-Z0-9_]+|FRONTIER_V\d+|PROVE_HYPOTHESIS_V\d+|STATIC_TOOL_SURFACE|ROUTE_IR_V\d+|ENABLE_[A-Z0-9_]+)/
/** Operational knobs (timeouts, budgets, caps, locations) are run configuration, never pipeline forks. */
export const OPERATIONAL_FLAG_RE = /_(?:MS|TIMEOUTS?|COOLDOWN|BUDGET|LIMIT|CAP|CONCURRENCY|DIR|PATH|URL|PORT|BYTES|SECONDS|TURNS)$|_(?:MAX|MIN)_/
const KOVO_TOKEN_RE = /(?<![A-Z0-9_])KOVO_[A-Z0-9_]+/g
const SOURCE_EXT_RE = /\.(?:[cm]?ts|[cm]?js)$/
const TEST_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]s$/
const SKIP_DIRS: ReadonlySet<string> = new Set(['node_modules', 'dist', 'build', '.git', 'tests', '__tests__'])

export const TOOLS_FILE = 'src/server/engine/option7-tools.ts'
export const SCHEMA_FILE = 'src/server/engine/live-turn-driver.ts'
export const PROMPT_FILE = 'src/server/engine/swarm-worker.ts'
export const SKILLS_DIR = 'src/skills'
export const DISPATCH_FN = 'executeInvestigatorAction'
export const SCHEMA_CONST = 'OPTION7_PI_TOOLS'
export const VERDICT_TOOL = 'verify_finding'
export const VERDICT_SCHEMA_CONST = 'VERIFY_FINDING_PI_TOOL'
export const VERDICT_PROMPT_CONST = 'VERIFY_FINDING_PROMPT_RULE'
export const AUDITOR_FILE = 'src/server/engine/code-auditor-worker.ts'
export const AUDITOR_MANIFEST_FN = 'codeAuditorToolNames'
export const AUDITOR_ASSERT_FN = 'assertCodeAuditorToolSurface'
export const AUDITOR_LAUNCH_FILE = 'src/server/engine/option7-coordinator.ts'
export const AUDITOR_REQUIRED_TOOL = 'emit_blueprint'
const SKILL_TOOL_CALL_RE = /(?<![.\w$])([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\(/g

export type SeamRule =
  | 'pipeline_flag' | 'unregistered_tool' | 'unresolved_schema' | 'verdict_tool_orphan' | 'orphan_skill' | 'phantom_skill_tool'
  | 'code_auditor_surface' | 'missing_seam_file'
export interface SeamViolation { readonly rule: SeamRule; readonly file: string; readonly line: number; readonly detail: string }
export interface SeamBaseline { readonly pipelineFlags: readonly string[]; readonly orphanSkills: readonly string[]; readonly phantomSkillToolRefs: readonly string[] }
export interface SeamReport {
  readonly ok: boolean
  readonly violations: readonly SeamViolation[]
  /** Current ratcheted inventories (what `--update-baseline` would write). */
  readonly current: SeamBaseline
  /** Baseline entries that no longer occur (lower them with `--update-baseline`). */
  readonly lowerable: SeamBaseline
  readonly stats: { readonly flagFilesScanned: number; readonly schemaTools: number; readonly dispatchedTools: number; readonly skills: number }
}

const toPosix = (p: string): string => p.split('\\').join('/')
const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].sort()
const parse = (file: string, text: string): ts.SourceFile => ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
const lineOf = (sf: ts.SourceFile, n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
const literalText = (n: ts.Node | undefined): string | null => (n && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : null)

/** A `KOVO_*` token is a pipeline flag when it matches `PIPELINE_FLAG_RE` and is not operational config. */
export function isPipelineFlag(token: string): boolean {
  return PIPELINE_FLAG_RE.test(token) && !OPERATIONAL_FLAG_RE.test(token)
}

/** Pure scan of one source text: pipeline-flag tokens in string/template literals and `.KOVO_*` member reads. */
export function scanPipelineFlags(file: string, text: string): Array<{ flag: string; file: string; line: number }> {
  const out: Array<{ flag: string; file: string; line: number }> = []
  if (!text.includes('KOVO_')) return out
  const sf = parse(file, text)
  const add = (node: ts.Node, raw: string): void => {
    for (const m of raw.matchAll(KOVO_TOKEN_RE)) if (isPipelineFlag(m[0])) out.push({ flag: m[0], file, line: lineOf(sf, node) })
  }
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) add(node, node.text)
    else if (ts.isPropertyAccessExpression(node) && node.name.text.startsWith('KOVO_')) add(node.name, node.name.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

function walkSources(root: string, rel: string, out: string[]): void {
  const abs = join(root, rel)
  if (!existsSync(abs)) return
  for (const ent of readdirSync(abs, { withFileTypes: true })) {
    const childRel = `${rel}/${ent.name}`
    if (ent.isDirectory()) { if (!SKIP_DIRS.has(ent.name)) walkSources(root, childRel, out) }
    else if (ent.isFile() && SOURCE_EXT_RE.test(ent.name) && !TEST_FILE_RE.test(ent.name)) out.push(childRel)
  }
}

/** Every non-test source file under the flag scan roots (repo-relative, sorted). */
export function listScanFiles(root: string): string[] {
  const out: string[] = []
  for (const rel of FLAG_SCAN_ROOTS) walkSources(root, rel, out)
  return out.sort()
}

type Resolved = { name: string } | { error: string }

/** Find a top-level `const <name> = <init>` initializer in a source file. */
function findConstInit(sf: ts.SourceFile, name: string): ts.Expression | undefined {
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt)) continue
    for (const d of stmt.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === name && d.initializer) return d.initializer
  }
  return undefined
}

/** Module file that `sf` imports `name` from (relative specifiers only), or undefined. */
function importSourceOf(root: string, sfRel: string, sf: ts.SourceFile, name: string): string | undefined {
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
    const bindings = stmt.importClause?.namedBindings
    if (!bindings || !ts.isNamedImports(bindings) || !bindings.elements.some(e => e.name.text === name)) continue
    const spec = stmt.moduleSpecifier.text
    return spec.startsWith('.') ? toPosix(relative(root, resolve(root, dirname(sfRel), spec))) : undefined
  }
  return undefined
}

/** Resolve an expression to a string constant: literal, same-file const, or imported const (depth-bounded). */
function resolveString(ctx: SeamCtx, sfRel: string, expr: ts.Expression | undefined, depth = 0): string | null {
  const lit = literalText(expr)
  if (lit !== null || !expr || depth > 4) return lit
  if (ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isParenthesizedExpression(expr)) return resolveString(ctx, sfRel, expr.expression, depth + 1)
  if (!ts.isIdentifier(expr)) return null
  const located = locateConst(ctx, sfRel, expr.text)
  return located ? resolveString(ctx, located.file, located.init, depth + 1) : null
}

function locateConst(ctx: SeamCtx, sfRel: string, name: string): { file: string; init: ts.Expression } | undefined {
  const sf = ctx.source(sfRel)
  if (!sf) return undefined
  const local = findConstInit(sf, name)
  if (local) return { file: sfRel, init: local }
  const from = importSourceOf(ctx.root, sfRel, sf, name)
  const target = from ? ctx.source(from) : undefined
  const init = from && target ? findConstInit(target, name) : undefined
  return from && init ? { file: from, init } : undefined
}

/** Resolve one `OPTION7_PI_TOOLS` element (inline object literal or identifier of an imported/local `Tool` const). */
function resolveSchemaElement(ctx: SeamCtx, sfRel: string, el: ts.Expression): Resolved {
  let file = sfRel, obj: ts.Expression = el
  if (ts.isIdentifier(el)) {
    const located = locateConst(ctx, sfRel, el.text)
    if (!located) return { error: `cannot locate declaration of '${el.text}'` }
    file = located.file; obj = located.init
  }
  while (ts.isAsExpression(obj) || ts.isSatisfiesExpression(obj) || ts.isParenthesizedExpression(obj)) obj = obj.expression
  if (!ts.isObjectLiteralExpression(obj)) return { error: `element '${el.getText().slice(0, 60)}' is not an object literal` }
  const prop = obj.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === 'name')
  const name = prop ? resolveString(ctx, file, prop.initializer) : null
  return name !== null ? { name } : { error: `element '${el.getText().slice(0, 60)}' has no statically resolvable name` }
}

interface SeamCtx { readonly root: string; source(rel: string): ts.SourceFile | undefined }

function makeCtx(root: string): SeamCtx {
  const cache = new Map<string, ts.SourceFile | undefined>()
  return {
    root,
    source(rel) {
      if (!cache.has(rel)) { const abs = join(root, rel); cache.set(rel, existsSync(abs) ? parse(rel, readFileSync(abs, 'utf8')) : undefined) }
      return cache.get(rel)
    },
  }
}

/** Schema tool names offered by `OPTION7_PI_TOOLS` (+ how each element resolved). */
export function collectSchemaTools(root: string, ctx: SeamCtx = makeCtx(root)): { names: Map<string, string>; violations: SeamViolation[] } {
  const names = new Map<string, string>(), violations: SeamViolation[] = []
  const sf = ctx.source(SCHEMA_FILE)
  const init = sf ? findConstInit(sf, SCHEMA_CONST) : undefined
  if (!sf || !init || !ts.isArrayLiteralExpression(init)) {
    violations.push({ rule: 'missing_seam_file', file: SCHEMA_FILE, line: 0, detail: `cannot find array literal '${SCHEMA_CONST}'` })
    return { names, violations }
  }
  for (const el of init.elements) {
    const r = ts.isSpreadElement(el) ? { error: 'spread elements hide schema names from static review' } : resolveSchemaElement(ctx, SCHEMA_FILE, el)
    if ('name' in r) names.set(r.name, ts.isIdentifier(el) ? el.text : 'inline')
    else violations.push({ rule: 'unresolved_schema', file: SCHEMA_FILE, line: lineOf(sf, el), detail: `${SCHEMA_CONST}: ${r.error}` })
  }
  return { names, violations }
}

/** Tool literals dispatched by `executeInvestigatorAction`: `case '<tool>'` and `tool|x.tool ===/!== '<tool>'`. */
export function collectDispatchedTools(root: string, ctx: SeamCtx = makeCtx(root)): { tools: Map<string, number>; violations: SeamViolation[] } {
  const tools = new Map<string, number>()
  const sf = ctx.source(TOOLS_FILE)
  const fn = sf?.statements.find((s): s is ts.FunctionDeclaration => ts.isFunctionDeclaration(s) && s.name?.text === DISPATCH_FN)
  if (!sf || !fn?.body) return { tools, violations: [{ rule: 'missing_seam_file', file: TOOLS_FILE, line: 0, detail: `cannot find function '${DISPATCH_FN}'` }] }
  const isToolRef = (n: ts.Expression): boolean => (ts.isIdentifier(n) && n.text === 'tool') || (ts.isPropertyAccessExpression(n) && n.name.text === 'tool')
  const visit = (node: ts.Node): void => {
    const caseLit = ts.isCaseClause(node) ? literalText(node.expression) : null
    if (caseLit !== null && !tools.has(caseLit)) tools.set(caseLit, lineOf(sf, node))
    if (ts.isBinaryExpression(node) && (node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken || node.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken)) {
      for (const [ref, other] of [[node.left, node.right], [node.right, node.left]] as const) {
        const lit = literalText(other)
        if (lit !== null && isToolRef(ref) && !tools.has(lit)) tools.set(lit, lineOf(sf, node))
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(fn.body)
  return { tools, violations: [] }
}

/** C3a: the single verdict tool is offered, dispatched, and rendered in the prompt from the declaring module. */
function checkVerdictTool(ctx: SeamCtx, schema: Map<string, string>, dispatched: Map<string, number>): SeamViolation[] {
  const out: SeamViolation[] = [], push = (file: string, detail: string): void => { out.push({ rule: 'verdict_tool_orphan', file, line: 0, detail }) }
  if (!schema.has(VERDICT_TOOL)) push(SCHEMA_FILE, `'${VERDICT_TOOL}' has no schema in ${SCHEMA_CONST}`)
  else if (schema.get(VERDICT_TOOL) !== VERDICT_SCHEMA_CONST) push(SCHEMA_FILE, `'${VERDICT_TOOL}' schema must be the shared ${VERDICT_SCHEMA_CONST} (found ${schema.get(VERDICT_TOOL)})`)
  if (!dispatched.has(VERDICT_TOOL)) push(TOOLS_FILE, `'${VERDICT_TOOL}' is not dispatched by ${DISPATCH_FN}`)
  const schemaSf = ctx.source(SCHEMA_FILE), promptSf = ctx.source(PROMPT_FILE)
  const schemaFrom = schemaSf ? importSourceOf(ctx.root, SCHEMA_FILE, schemaSf, VERDICT_SCHEMA_CONST) : undefined
  const promptFrom = promptSf ? importSourceOf(ctx.root, PROMPT_FILE, promptSf, VERDICT_PROMPT_CONST) : undefined
  if (!promptSf) { push(PROMPT_FILE, 'prompt view file missing'); return out }
  if (!promptFrom) push(PROMPT_FILE, `must import ${VERDICT_PROMPT_CONST} (the '${VERDICT_TOOL}' operating rule)`)
  else if (schemaFrom && promptFrom !== schemaFrom) push(PROMPT_FILE, `${VERDICT_PROMPT_CONST} comes from ${promptFrom} but ${VERDICT_SCHEMA_CONST} from ${schemaFrom} (one declaring module)`)
  let used = false
  const visit = (node: ts.Node): void => {
    if (used || ts.isImportDeclaration(node)) return
    if (ts.isIdentifier(node) && node.text === VERDICT_PROMPT_CONST) used = true
    ts.forEachChild(node, visit)
  }
  visit(promptSf)
  if (promptFrom && !used) push(PROMPT_FILE, `${VERDICT_PROMPT_CONST} is imported but never rendered`)
  return out
}

/** Resolve a manifest element (`'x'`, `CONST`, or `X_TOOL.name`) to its tool name. */
function resolveToolNameRef(ctx: SeamCtx, sfRel: string, el: ts.Expression): string | null {
  if (ts.isPropertyAccessExpression(el) && el.name.text === 'name' && ts.isIdentifier(el.expression)) {
    const r = resolveSchemaElement(ctx, sfRel, el.expression)
    return 'name' in r ? r.name : null
  }
  return resolveString(ctx, sfRel, el)
}

/**
 * C4: the Code Auditor manifest always exposes `emit_blueprint` (direct element), every name it may return has a
 * provider schema, and the swarm launch builds it through the resolver + completeness assertion.
 */
function checkCodeAuditorSurface(ctx: SeamCtx, schema: ReadonlyMap<string, string>): SeamViolation[] {
  const out: SeamViolation[] = []
  const push = (file: string, line: number, detail: string): void => {
    out.push({ rule: 'code_auditor_surface', file, line, detail })
  }
  const sf = ctx.source(AUDITOR_FILE)
  const fn = sf?.statements.find(
    (s): s is ts.FunctionDeclaration => ts.isFunctionDeclaration(s) && s.name?.text === AUDITOR_MANIFEST_FN,
  )
  if (!sf || !fn?.body) {
    return [{ rule: 'missing_seam_file', file: AUDITOR_FILE, line: 0, detail: `cannot find function '${AUDITOR_MANIFEST_FN}'` }]
  }
  const arrays: ts.ArrayLiteralExpression[] = []
  const visit = (node: ts.Node): void => { if (ts.isArrayLiteralExpression(node)) arrays.push(node); ts.forEachChild(node, visit) }
  visit(fn.body)
  // The manifest is the outermost array literal; nested arrays only live inside conditional spreads.
  const manifest = arrays.find(a => !arrays.some(o => o !== a && o.pos <= a.pos && a.end <= o.end))
  if (!manifest) {
    push(AUDITOR_FILE, lineOf(sf, fn), `${AUDITOR_MANIFEST_FN} must return an array literal of tool names`)
    return out
  }
  const direct = manifest.elements.filter(e => !ts.isSpreadElement(e)).map(e => resolveToolNameRef(ctx, AUDITOR_FILE, e))
  if (!direct.includes(AUDITOR_REQUIRED_TOOL)) {
    const detail = `${AUDITOR_MANIFEST_FN} must list '${AUDITOR_REQUIRED_TOOL}' as a direct, unconditional element`
    push(AUDITOR_FILE, lineOf(sf, manifest), detail)
  }
  for (const arr of arrays) {
    for (const el of arr.elements) {
      if (ts.isSpreadElement(el)) continue
      const name = resolveToolNameRef(ctx, AUDITOR_FILE, el)
      const ref = el.getText().slice(0, 60)
      if (name === null) push(AUDITOR_FILE, lineOf(sf, el), `${AUDITOR_MANIFEST_FN}: element '${ref}' has no statically resolvable tool name`)
      else if (!schema.has(name)) {
        push(AUDITOR_FILE, lineOf(sf, el), `Code Auditor tool '${name}' has no schema in ${SCHEMA_CONST} (the live driver would drop it silently)`)
      }
    }
  }
  const launch = ctx.source(AUDITOR_LAUNCH_FILE)
  let built = false
  const scan = (node: ts.Node): void => {
    if (built) return
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === AUDITOR_ASSERT_FN) {
      const arg = node.arguments[0]
      built = arg !== undefined && ts.isCallExpression(arg) && ts.isIdentifier(arg.expression)
        && arg.expression.text === AUDITOR_MANIFEST_FN
    }
    ts.forEachChild(node, scan)
  }
  if (launch) scan(launch)
  if (!built) {
    push(AUDITOR_LAUNCH_FILE, 0, `the Code Auditor launch must build its surface via ${AUDITOR_ASSERT_FN}(${AUDITOR_MANIFEST_FN}(...))`)
  }
  return out
}

/** C3b: skill files referenced by no source (orphans) and bare tool calls no seam offers or dispatches (phantoms). */
function scanSkills(root: string, sourceTexts: readonly string[], knownTools: ReadonlySet<string>): { skills: string[]; orphans: string[]; phantoms: string[] } {
  const dir = join(root, SKILLS_DIR)
  const skills = existsSync(dir) ? readdirSync(dir).filter(f => f.endsWith('.md')).sort().map(f => `${SKILLS_DIR}/${f}`) : []
  const dirLoader = sourceTexts.some(t => t.includes(SKILLS_DIR))
  const orphans: string[] = [], phantoms: string[] = []
  for (const rel of skills) {
    const base = rel.slice(SKILLS_DIR.length + 1)
    if (!dirLoader && !sourceTexts.some(t => t.includes(base))) orphans.push(rel)
    for (const m of readFileSync(join(root, rel), 'utf8').matchAll(SKILL_TOOL_CALL_RE)) if (!knownTools.has(m[1]!)) phantoms.push(`${rel}#${m[1]}`)
  }
  return { skills, orphans, phantoms: sortedUnique(phantoms) }
}

export function readBaseline(path: string): SeamBaseline {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<Record<keyof SeamBaseline, unknown>>
  const list = (k: keyof SeamBaseline): string[] => {
    const v = raw[k]
    if (!Array.isArray(v) || v.some(x => typeof x !== 'string')) throw new Error(`${path}: '${k}' must be a string array`)
    return v as string[]
  }
  return { pipelineFlags: list('pipelineFlags'), orphanSkills: list('orphanSkills'), phantomSkillToolRefs: list('phantomSkillToolRefs') }
}

/** Run every seam check against `root` with the given baseline (pure w.r.t. the filesystem: read-only). */
export function checkSeamReachability(root: string = REPO_ROOT, baseline: SeamBaseline = readBaseline(join(root, BASELINE_REL))): SeamReport {
  const ctx = makeCtx(root), violations: SeamViolation[] = []
  const files = listScanFiles(root), texts: string[] = []
  const flagSites = new Map<string, { file: string; line: number }>()
  for (const rel of files) {
    const text = readFileSync(join(root, rel), 'utf8')
    texts.push(text)
    for (const hit of scanPipelineFlags(rel, text)) if (!flagSites.has(hit.flag)) flagSites.set(hit.flag, hit)
  }
  const allowedFlags = new Set(baseline.pipelineFlags)
  for (const [flag, site] of [...flagSites].sort(([a], [b]) => a.localeCompare(b))) {
    if (!allowedFlags.has(flag)) violations.push({ rule: 'pipeline_flag', file: site.file, line: site.line, detail: `new pipeline feature flag '${flag}' (Zero Pipeline Feature Flags: certify on an integration branch, never ship a default-OFF flag on main)` })
  }
  const schema = collectSchemaTools(root, ctx), dispatched = collectDispatchedTools(root, ctx)
  violations.push(...schema.violations, ...dispatched.violations)
  for (const [tool, line] of dispatched.tools) {
    if (!schema.names.has(tool)) violations.push({ rule: 'unregistered_tool', file: TOOLS_FILE, line, detail: `'${tool}' is dispatched by ${DISPATCH_FN} but has no schema in ${SCHEMA_CONST} (the model can never call it)` })
  }
  violations.push(...checkVerdictTool(ctx, schema.names, dispatched.tools))
  violations.push(...checkCodeAuditorSurface(ctx, schema.names))
  const known = new Set([...schema.names.keys(), ...dispatched.tools.keys()])
  const skills = scanSkills(root, texts, known)
  const allowedOrphans = new Set(baseline.orphanSkills), allowedPhantoms = new Set(baseline.phantomSkillToolRefs)
  for (const rel of skills.orphans) if (!allowedOrphans.has(rel)) violations.push({ rule: 'orphan_skill', file: rel, line: 0, detail: 'skill file is referenced by no src/server or worker source (wire a loader or delete it)' })
  for (const ref of skills.phantoms) if (!allowedPhantoms.has(ref)) violations.push({ rule: 'phantom_skill_tool', file: ref.split('#')[0]!, line: 0, detail: `skill calls '${ref.split('#')[1]}(' which no seam offers or dispatches` })
  const current: SeamBaseline = { pipelineFlags: sortedUnique(flagSites.keys()), orphanSkills: skills.orphans, phantomSkillToolRefs: skills.phantoms }
  const gone = (base: readonly string[], now: readonly string[]): string[] => base.filter(x => !now.includes(x))
  const lowerable: SeamBaseline = { pipelineFlags: gone(baseline.pipelineFlags, current.pipelineFlags), orphanSkills: gone(baseline.orphanSkills, current.orphanSkills), phantomSkillToolRefs: gone(baseline.phantomSkillToolRefs, current.phantomSkillToolRefs) }
  return { ok: violations.length === 0, violations, current, lowerable, stats: { flagFilesScanned: files.length, schemaTools: schema.names.size, dispatchedTools: dispatched.tools.size, skills: skills.skills.length } }
}

const countOf = (b: SeamBaseline): number => b.pipelineFlags.length + b.orphanSkills.length + b.phantomSkillToolRefs.length

/** Serialize a (lowered) baseline; the description documents the ratchet for readers of the JSON. */
export function renderBaseline(b: SeamBaseline): string {
  return `${JSON.stringify({
    version: 1,
    description: `Generated by scripts/${TAG}.ts --update-baseline. Monotone DOWNWARD ratchet: entries may only be removed (Plan M3 drives pipelineFlags to []); any token not listed fails CI.`,
    pipelineFlags: sortedUnique(b.pipelineFlags), orphanSkills: sortedUnique(b.orphanSkills), phantomSkillToolRefs: sortedUnique(b.phantomSkillToolRefs),
  }, null, 2)}\n`
}

function argValue(argv: readonly string[], flag: string): string | undefined {
  const i = argv.indexOf(flag)
  return i >= 0 ? argv[i + 1] : undefined
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export function main(argv: string[] = process.argv.slice(2)): number {
  if (argv.includes('--help')) { console.log(`usage: node scripts/${TAG}.ts [--json] [--root <repo>] [--baseline <file>] [--update-baseline]`); return 0 }
  const root = resolve(argValue(argv, '--root') ?? REPO_ROOT)
  const baselinePath = resolve(root, argValue(argv, '--baseline') ?? BASELINE_REL)
  if (!existsSync(baselinePath)) { console.error(`${TAG}: FAIL — baseline ${baselinePath} missing`); return 1 }
  const report = checkSeamReachability(root, readBaseline(baselinePath))
  if (argv.includes('--update-baseline')) {
    const raises = report.violations.filter(v => v.rule === 'pipeline_flag' || v.rule === 'orphan_skill' || v.rule === 'phantom_skill_tool')
    if (raises.length > 0) {
      console.error(`${TAG}: REFUSED — --update-baseline only lowers the baseline; ${raises.length} entr${raises.length === 1 ? 'y is' : 'ies are'} new:`)
      for (const v of raises) console.error(`  ${v.file}:${v.line} [${v.rule}] ${v.detail}`)
      return 1
    }
    writeFileSync(baselinePath, renderBaseline(report.current))
    console.log(`${TAG}: baseline lowered by ${countOf(report.lowerable)} entr${countOf(report.lowerable) === 1 ? 'y' : 'ies'} (${report.current.pipelineFlags.length} pipeline flag(s) remain)`)
    return 0
  }
  if (argv.includes('--json')) console.log(JSON.stringify(report, null, 2))
  else if (report.ok) {
    const lower = countOf(report.lowerable) > 0 ? `; ${countOf(report.lowerable)} baseline entr${countOf(report.lowerable) === 1 ? 'y' : 'ies'} lowerable (run --update-baseline): ${[...report.lowerable.pipelineFlags, ...report.lowerable.orphanSkills, ...report.lowerable.phantomSkillToolRefs].join(', ')}` : ''
    console.log(`${TAG}: PASS (${report.stats.flagFilesScanned} files; ${report.current.pipelineFlags.length} baselined pipeline flag(s) ratcheting to 0; ${report.stats.dispatchedTools} dispatched tools ⊆ ${report.stats.schemaTools} schemas; ${report.stats.skills} skill file(s))${lower}`)
  } else {
    console.error(`${TAG}: FAIL — ${report.violations.length} violation(s)`)
    for (const v of report.violations) console.error(`  ${v.file}:${v.line} [${v.rule}] ${v.detail}`)
  }
  return report.ok ? 0 : 1
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) process.exitCode = main()
