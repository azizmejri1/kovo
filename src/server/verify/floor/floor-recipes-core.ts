/**
 * Floor recipes — shared recipe primitives: the named abort, request/route helpers, receipt target
 * derivation, `defineRecipe`, and the setup/cleanup/burst step builders. Split out of `floor-recipes.ts`.
 */
import type { FloorRecipeFailureCode } from '../../kernel/floor/recipe-verdicts.ts'
import { floorStepOutcome, isDeniedRetestOutcome } from '../../retest-health.ts'
import type { ProofReceipt } from '../../proof-receipt.ts'
import type { FloorRequestSpec } from './floor-recipes.ts'
import type {
  ConservedBalanceStepSpec,
  FloorActor,
  FloorArm,
  FloorRecipeBaseArgs,
  FloorRecipeContext,
  FloorRecipeId,
  FloorRecipeStep,
} from './floor-recipes-types.ts'

export class FloorRecipeAbort extends Error {
  readonly code: FloorRecipeFailureCode
  readonly missingRoles: string[]

  constructor(code: FloorRecipeFailureCode, message: string, missingRoles: string[]) {
    super(message)
    this.name = 'FloorRecipeAbort'
    this.code = code
    this.missingRoles = missingRoles
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

export function deriveDifferingParam(controlPath: string, probePath: string): string | null {
  try {
    const control = new URL(controlPath, 'http://kovo.invalid').searchParams
    const probe = new URL(probePath, 'http://kovo.invalid').searchParams
    const keys = new Set([...control.keys(), ...probe.keys()])
    for (const key of keys) {
      if (control.get(key) !== probe.get(key)) return key
    }
  } catch {
    /* not URL-shaped */
  }
  return null
}

export function pathOnly(pathAndQuery: string): string {
  return pathAndQuery.split('?')[0]!.split('#')[0]!.replace(/\/+$/, '') || '/'
}

export function carrierTextOf(spec: FloorRequestSpec): string {
  const parts = [`${spec.method.toUpperCase()} ${spec.pathAndQuery}`]
  if (spec.headers && Object.keys(spec.headers).length > 0) {
    parts.push(
      Object.entries(spec.headers)
        .map(([name, value]) => `${name}: ${value}`)
        .join('\n'),
    )
  }
  if (spec.jsonBody !== undefined) parts.push(JSON.stringify(spec.jsonBody))
  if (spec.textBody !== undefined) parts.push(spec.textBody)
  return parts.join('\n')
}

/** C8-S2: semantic protocol outcome — a GraphQL/tRPC `200` denial envelope is a denial, never success; a login 3xx is a denial. */
export function isSuccess(step: Pick<FloorRecipeStep, 'request' | 'exchange'>): boolean {
  return floorStepOutcome(step) === 'served'
}
export function isDenied(step: Pick<FloorRecipeStep, 'request' | 'exchange'>): boolean {
  return isDeniedRetestOutcome(floorStepOutcome(step))
}

export function peerOf(actor: FloorActor, suffix = 'peer'): FloorActor {
  return { ...actor, handle: `${actor.handle}-${suffix}` }
}

function assertBoundedText(label: string, value: string, max: number): string {
  if (!value.trim() || value.length > max) {
    throw new FloorRecipeAbort('recipe_error', `${label} must be 1..${max} characters.`, [label])
  }
  return value
}

/** The probe/control actor is a fixture in tests; real runs resolve it at Layer 1. */
export const ANONYMOUS: FloorActor = { handle: 'anon' }

export function targetOf(args: FloorRecipeBaseArgs): ProofReceipt['target'] {
  return {
    origin: args.origin,
    method: args.method.toUpperCase(),
    pathAndQuery: assertBoundedText('pathAndQuery', args.pathAndQuery, 4096),
    ...(args.param ? { param: args.param } : {}),
  }
}

// ---------------------------------------------------------------------------
// Recipe definitions
// ---------------------------------------------------------------------------

export interface FloorRecipeDefinition<A extends FloorRecipeBaseArgs> {
  readonly id: FloorRecipeId
  run(args: A, ctx: FloorRecipeContext): Promise<ProofReceipt>
}

export function defineRecipe<A extends FloorRecipeBaseArgs>(
  id: string,
  run: (args: A, ctx: FloorRecipeContext) => Promise<ProofReceipt>,
): FloorRecipeDefinition<A> {
  return { id: id as FloorRecipeId, run }
}

function interpolateVarString(template: string, vars: Readonly<Record<string, string>>): string {
  return template.replace(/\{\{([A-Za-z0-9_.-]+)\}\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(vars, name) ? vars[name]! : match,
  )
}

function interpolateVarValue(value: unknown, vars: Readonly<Record<string, string>>): unknown {
  if (typeof value === 'string') return interpolateVarString(value, vars)
  if (Array.isArray(value)) return value.map(item => interpolateVarValue(item, vars))
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = interpolateVarValue(v, vars)
    }
    return out
  }
  return value
}

function extractVarPath(json: unknown, selector: string): string | null {
  if (!json || typeof json !== 'object') return null
  let cur: unknown = json
  for (const seg of selector.split('.')) {
    if (!cur || typeof cur !== 'object') return null
    cur = (cur as Record<string, unknown>)[seg]
  }
  if (typeof cur === 'string' && cur.length > 0) return cur
  if (typeof cur === 'number' && Number.isFinite(cur)) return String(cur)
  return null
}

export function buildStepRequest(
  step: ConservedBalanceStepSpec,
  arm: FloorArm,
  role: string,
  defaultActor: FloorActor,
  defaultHeaders: Record<string, string> | undefined,
  vars: Readonly<Record<string, string>>,
): FloorRequestSpec {
  const mergedHeaders = { ...(defaultHeaders ?? {}), ...(step.headers ?? {}) }
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(mergedHeaders)) headers[k] = interpolateVarString(v, vars)
  return {
    arm,
    role,
    method: step.method,
    pathAndQuery: interpolateVarString(step.pathAndQuery, vars),
    actor: step.actor ?? defaultActor,
    ...(step.jsonBody !== undefined ? { jsonBody: interpolateVarValue(step.jsonBody, vars) } : {}),
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
  }
}

export async function runSetupSequence(
  ctx: FloorRecipeContext,
  setupSteps: readonly ConservedBalanceStepSpec[] | undefined,
  defaultActor: FloorActor,
  defaultHeaders: Record<string, string> | undefined,
  vars: Record<string, string>,
): Promise<void> {
  for (let i = 0; i < (setupSteps?.length ?? 0); i += 1) {
    const spec = setupSteps![i]!
    const res = await ctx.send(
      buildStepRequest(spec, 'setup', `setup_${i + 1}`, defaultActor, defaultHeaders, vars),
    )
    for (const ex of spec.extract ?? []) {
      const parsed =
        res.exchange.json ??
        (typeof res.exchange.body === 'string'
          ? (() => {
              try {
                return JSON.parse(res.exchange.body)
              } catch {
                return undefined
              }
            })()
          : undefined)
      const val = extractVarPath(parsed, ex.selector)
      if (val !== null) vars[ex.varName] = val
    }
  }
}

export async function runCleanupSequence(
  ctx: FloorRecipeContext,
  cleanupSteps: readonly ConservedBalanceStepSpec[] | undefined,
  defaultActor: FloorActor,
  defaultHeaders: Record<string, string> | undefined,
  vars: Readonly<Record<string, string>>,
): Promise<void> {
  for (let i = 0; i < (cleanupSteps?.length ?? 0); i += 1) {
    try {
      await ctx.send(
        buildStepRequest(
          cleanupSteps![i]!,
          'cleanup',
          `cleanup_${i + 1}`,
          defaultActor,
          defaultHeaders,
          vars,
        ),
      )
    } catch {
      // Cleanup is best-effort and must never mask the primary verdict.
    }
  }
}

export function buildBurstSpecs(
  args: {
    method: string
    pathAndQuery: string
    actor: FloorActor
    body: unknown
    headers?: Record<string, string>
  },
  count: number,
  vars: Readonly<Record<string, string>>,
): FloorRequestSpec[] {
  const burstPath = interpolateVarString(args.pathAndQuery, vars)
  const burstBody = interpolateVarValue(args.body, vars)
  return Array.from({ length: count }, (_, index) => ({
    arm: 'probe' as const,
    role: `burst_${index + 1}`,
    method: args.method,
    pathAndQuery: burstPath,
    actor: args.actor,
    jsonBody: burstBody,
    ...(args.headers ? { headers: args.headers } : {}),
  }))
}
