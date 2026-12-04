/**
 * `prove_boundary` — 1-call host-choreographed boundary verification for Option 7 investigators.
 *
 * The model declares ONE boundary hypothesis (dialect + vulnClass + victim mint op + target op); the HOST runs the
 * `probeBoundary` two-pass transcript macro over the live broker transport (persona credentials injected by the broker,
 * never by the model), mints the per-pass `kovo_tc_` canaries into the run's tenancy mint ledger, records every step as a
 * run exchange (`ex_N`), and — only when the advisory screen reproduces on BOTH passes — hands the pass-2 exchanges to the
 * existing direct-oracle confirmation path (`verify_chain` / `verify_claim` seam -> untouched kernel -> persistence).
 *
 * Fail-closed by construction: anonymous 2xx parity, `text/html` SPA catchalls, clean-twin `401`/`403`/`404`, empty
 * attacker payloads, and pass-2 non-reproduction all stop at the screen (zero verify calls). The kernel stays the only
 * confirmation authority; the screen never confirms on its own.
 */
import type { CrownJewelAsset } from './asset-triage.ts'
import { assertPersonaOriginScope } from './broker-policy.ts'
import { coerceStringRecord, isPlainRecord, normalizeHttpOriginAndPath } from './option7-helpers.ts'
import { assertPrincipalAllowed } from './proxy-grid.ts'
import type { GridPrincipal, PrincipalScopePolicy } from './proxy-grid.ts'
import type { ArmScopedPrincipalPolicy, EngineHttpResponse, NonProbeArm } from './option7-coordinator.ts'
import type { Option7ToolContext } from './option7-tools.ts'
import { mintHostTenancyCanary } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import {
  extractBoundaryEntityId, ProbeBoundaryConfigError, probeBoundaryOverSender,
  type ProbeBoundaryDialect, type ProbeBoundaryRejectReason, type ProbeBoundaryRequestTemplate, type ProbeBoundaryStepName,
} from '../verify/inline/probe-boundary-macro.ts'

export const PROVE_BOUNDARY_DIALECTS: readonly ProbeBoundaryDialect[] = ['rest', 'graphql', 'trpc', 'rsc']
export const PROVE_BOUNDARY_VULN_CLASSES = ['bola', 'bfla', 'cross_tenant_write', 'secondary_fk_bola', 'field_scope_rls'] as const
export type ProveBoundaryVulnClass = typeof PROVE_BOUNDARY_VULN_CLASSES[number]

/** Host seams the dispatcher binds: the direct-oracle verify path and the redacted response-JSON parser. */
export interface ProveBoundaryIo {
  readonly verify: (action: Readonly<Record<string, unknown>>) => Promise<string>
  readonly responseJson: (response: EngineHttpResponse, origin: string) => unknown
  readonly isRunStop: (err: unknown) => boolean
}

const TOOL = 'prove_boundary'
const CANARY_RE = /^kovo_tc_[0-9a-f]{32}$/
/** Credentials are broker-injected per persona; model-supplied credential headers are dropped (an anon control must stay credential-free). */
const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'api-key', 'x-auth-token'])
const CROSS_TENANT_CLASSES: ReadonlySet<string> = new Set(['bola', 'cross_tenant_write', 'secondary_fk_bola'])
const STEP_ARM: Readonly<Record<ProbeBoundaryStepName, NonProbeArm | undefined>> = {
  victim_mint: 'setup', victim_readback: 'control', attacker_probe: undefined, victim_after_readback: 'control', anon_control: 'control',
}
const ROLE_TO_STEP: Readonly<Record<string, ProbeBoundaryStepName>> = {
  victim_setup: 'victim_mint', before_readback: 'victim_readback', probe: 'attacker_probe',
  after_readback: 'victim_after_readback', anon_control: 'anon_control',
}
const TIER_RANK: Readonly<Record<string, number>> = { anon: 0, low: 1, mid: 2, high: 3, service: 4 }
const isAnon = (id: string): boolean => ['', 'anon', 'anonymous'].includes(id.trim().toLowerCase())
const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const summary = (fields: Readonly<Record<string, unknown>>): string => JSON.stringify(fields)
const toolError = (errorCode: string, message: string, hint: string, extra?: Readonly<Record<string, unknown>>): string =>
  summary({ ok: false, tool: TOOL, errorCode, message: message.slice(0, 260), hint, wireSent: false, ...(extra ?? {}) })

const REJECT_HINTS: Readonly<Record<ProbeBoundaryRejectReason, string>> = {
  mint_failed: 'victimMint did not return 2xx: fix its path/body for this dialect (it must create a victim-owned entity carrying {{canary}}).',
  mint_spa_catchall: 'victimMint hit an HTML/SPA catch-all: point it at the real API operation.',
  entity_id_not_extracted: 'No entity id in the victimMint response: set idField to the created id key.',
  entity_id_reused: 'Pass 2 minted the same id as pass 1: the create is not producing fresh entities.',
  attacker_probe_denied: 'Boundary enforced (401/403/404 for the attacker): no finding here; pivot to another operation.',
  attacker_probe_failed: 'Attacker probe returned a non-2xx status: fix targetOp or pivot.',
  attacker_probe_empty: 'Attacker got 2xx without the victim canary (redacted/filtered/scoped): no finding; set canaryField if the canary is stored under another key.',
  attacker_probe_spa_catchall: 'Attacker probe hit an HTML/SPA catch-all, not the API.',
  anon_parity: 'Anonymous control also reads the object: public resource, not an authorization boundary bypass.',
  victim_readback_missing: "Victim readback did not show the canary: pass readbackOp (the victim's own read) or set canaryField.",
  stale_pass1_canary: 'Pass-1 canary resurfaced in pass 2: the response is not bound to the fresh entity.',
  pass2_canary_reused: 'Host canary minting repeated a token; retry.',
  pass2_not_reproduced: 'Did not reproduce on a fresh entity in pass 2: not a stable boundary bypass.',
  transport_error: 'A host transport step failed; retry once or pivot.',
}

function parseOp(raw: unknown, label: string): { readonly ok: true; readonly op: ProbeBoundaryRequestTemplate; readonly stripped: readonly string[] } | { readonly ok: false; readonly message: string } {
  if (!isPlainRecord(raw)) return { ok: false, message: `${label} must be an object { method, path, headers?, body? }` }
  const path = str(raw.path), method = (str(raw.method) || 'GET').toUpperCase()
  if (!path.startsWith('/')) return { ok: false, message: `${label}.path must be an origin-relative path starting with /` }
  const stripped: string[] = [], headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(coerceStringRecord(raw.headers))) { if (CREDENTIAL_HEADERS.has(k.trim().toLowerCase())) stripped.push(k.trim().toLowerCase()); else headers[k] = v }
  const body = typeof raw.body === 'string' ? raw.body : isPlainRecord(raw.body) || Array.isArray(raw.body) ? JSON.stringify(raw.body) : undefined
  return { ok: true, op: { method, path, ...(Object.keys(headers).length > 0 ? { headers } : {}), ...(body !== undefined ? { body } : {}) }, stripped }
}

/** Fill a missing victim/attacker from the roster: cross-tenant classes pair different tenants; intra-tenant classes pair a higher-privilege victim with a lower-privilege attacker. */
function pickPersonas(principals: readonly GridPrincipal[], allowed: ReadonlySet<string>, vulnClass: string, victimArg: string, attackerArg: string): { victim: string; attacker: string } {
  const pool = principals.filter(p => !isAnon(p.id) && p.authState === 'active')
  const byId = (id: string): GridPrincipal | undefined => pool.find(p => p.id === id)
  const rank = (p: GridPrincipal): number => TIER_RANK[p.privilegeTier] ?? 0
  const cross = CROSS_TENANT_CLASSES.has(vulnClass)
  let attacker = attackerArg, victim = victimArg
  if (!attacker) {
    const v = byId(victim)
    const cands = pool.filter(p => allowed.has(p.id) && p.id !== victim && (!v || (cross ? p.tenantId !== v.tenantId : p.tenantId === v.tenantId && rank(p) < rank(v))))
    attacker = [...cands].sort((a, b) => rank(a) - rank(b))[0]?.id ?? ''
  }
  if (!victim) {
    const a = byId(attacker)
    const cands = pool.filter(p => p.id !== attacker && (!a || (cross ? p.tenantId !== a.tenantId : p.tenantId === a.tenantId && rank(p) > rank(a))))
    victim = [...cands].sort((x, y) => rank(y) - rank(x))[0]?.id ?? ''
  }
  return { victim, attacker }
}

/** Victim/anon steps are non-probe arms: admit arm-only (high-privilege) personas there exactly like `http_send` `arm: setup|control`. */
function armScopedPolicy(base: PrincipalScopePolicy | readonly string[]): PrincipalScopePolicy | readonly string[] {
  if (!('allowedPrincipalIds' in base)) return base
  const scoped = base as ArmScopedPrincipalPolicy
  return { ...scoped, allowedPrincipalIds: [...new Set([...scoped.allowedPrincipalIds, ...(scoped.armOnlyPrincipalIds ?? [])])] }
}

async function mintRunCanary(ctx: Option7ToolContext, principalId: string, purpose: 'victim_seed' | 'attacker_mutation' = 'victim_seed'): Promise<string> {
  const minted = await ctx.deps.oracleHandlers?.mintCanary?.({ purpose, principalId, label: TOOL })
  return minted && CANARY_RE.test(minted.token) ? minted.token : mintHostTenancyCanary(principalId, purpose) // host intent registry binds it at egress record time
}

interface ProveBoundaryStep { readonly pass: 1 | 2; readonly step: ProbeBoundaryStepName; readonly exchangeId: string; readonly body: string }

/** Execute `prove_boundary`: validate, screen via the two-pass macro over the live broker, then adjudicate pass 2 through the kernel seam. */
export async function executeProveBoundary(ctx: Option7ToolContext, asset: CrownJewelAsset, action: Readonly<Record<string, unknown>>, io: ProveBoundaryIo): Promise<string> {
  const dialect = str(action.dialect).toLowerCase() as ProbeBoundaryDialect, vulnClass = str(action.vulnClass).toLowerCase()
  if (!PROVE_BOUNDARY_DIALECTS.includes(dialect)) return toolError('INVALID_TOOL_ARGS', `dialect must be one of ${PROVE_BOUNDARY_DIALECTS.join(' | ')}`, 'Pick the wire dialect of targetOp.')
  if (!(PROVE_BOUNDARY_VULN_CLASSES as readonly string[]).includes(vulnClass)) return toolError('INVALID_TOOL_ARGS', `vulnClass must be one of ${PROVE_BOUNDARY_VULN_CLASSES.join(' | ')}`, 'Pick the boundary class you are testing.')
  const mint = parseOp(action.victimMint, 'victimMint'), target = parseOp(action.targetOp, 'targetOp')
  const readback = action.readbackOp === undefined ? target : parseOp(action.readbackOp, 'readbackOp')
  for (const parsed of [mint, target, readback]) if (!parsed.ok) return toolError('INVALID_TOOL_ARGS', parsed.message, 'victimMint creates the victim entity with {{canary}} in its body; targetOp/readbackOp address it via {{entityId}}.')
  if (!mint.ok || !target.ok || !readback.ok) return toolError('INVALID_TOOL_ARGS', 'invalid ops', 'Fix the ops and retry.')
  const norm = normalizeHttpOriginAndPath(str(action.origin) || asset.origins[0] || ctx.allowedOrigins[0] || '', target.op.path)
  if (!norm.ok) return toolError(norm.errorCode, norm.message, norm.hint)
  const origin = norm.origin
  if (ctx.allowedOrigins.length > 0 && !ctx.allowedOrigins.includes(origin)) return toolError('ORIGIN_NOT_ALLOWED', `Origin '${origin}' is not in the approved live origins for this run.`, 'Retry using one of the approved live origins.', { allowedOrigins: [...ctx.allowedOrigins] })
  const anon = str(action.anonPersona) || 'anon'
  const { victim, attacker } = pickPersonas(ctx.deps.principals, new Set(ctx.allowedPrincipalIds()), vulnClass, str(action.victimPersona), str(action.attackerPersona))
  if (!victim || !attacker || isAnon(victim) || isAnon(attacker) || victim === attacker) {
    return toolError('INVALID_TOOL_ARGS', 'prove_boundary needs two distinct authenticated personas (victimPersona owns the entity, attackerPersona probes it)', CROSS_TENANT_CLASSES.has(vulnClass) ? 'Pass a victimPersona and an attackerPersona from DIFFERENT tenants.' : 'Pass a higher-privilege victimPersona and a lower-privilege attackerPersona from the SAME tenant.', { roster: ctx.deps.principals.filter(p => !isAnon(p.id)).map(p => ({ id: p.id, tenantId: p.tenantId, privilegeTier: p.privilegeTier })) })
  }
  // Scope admission BEFORE any wire traffic (the macro folds sender errors into a transport_error screen).
  const routeKey = `${origin} ${target.op.method} ${target.op.path}`
  assertPrincipalAllowed(attacker, ctx.principalPolicy(), { origin, routeKey })
  for (const id of [victim, anon]) assertPrincipalAllowed(id, armScopedPolicy(ctx.principalPolicy()), { origin, routeKey })
  for (const id of [victim, attacker]) assertPersonaOriginScope(ctx, id, origin)

  const isWriteMode = (vulnClass === 'cross_tenant_write' || vulnClass === 'secondary_fk_bola') && (target.op.method ?? 'GET').toUpperCase() !== 'GET'
  const canaries = [await mintRunCanary(ctx, victim, 'victim_seed'), await mintRunCanary(ctx, victim, 'victim_seed')]
  const mutationCanaries = isWriteMode
    ? [await mintRunCanary(ctx, attacker, 'attacker_mutation'), await mintRunCanary(ctx, attacker, 'attacker_mutation')]
    : []
  let mintIndex = 0, mutMintIndex = 0
  const steps: ProveBoundaryStep[] = []
  const sender = async (persona: string, req: { readonly role: string; readonly origin: string; readonly method: string; readonly path: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string }) => {
    const step = ROLE_TO_STEP[req.role] ?? 'victim_readback'
    const arm = STEP_ARM[step], principalId = isAnon(persona) ? 'anon' : persona
    const response = await ctx.deps.transport({ origin: req.origin, method: req.method, path: req.path, headers: { ...(req.headers ?? {}) }, ...(req.body !== undefined ? { body: req.body } : {}), principalId, ...(arm ? { arm } : {}) })
    const raw = ctx.rawCapture(response), headers = response.headers ?? raw?.headers ?? {}, body = raw?.body ?? response.bodyText ?? ''
    const responseJson = response.status >= 200 && response.status < 300 ? io.responseJson(response, req.origin) : undefined
    const exchangeId = ctx.recordExchange({ origin: req.origin, method: req.method, path: req.path, status: response.status, headers: { ...(req.headers ?? {}) }, ...(req.body !== undefined ? { body: req.body } : {}), principalId, ...(responseJson !== undefined ? { responseJson } : {}), ...(response.exchangeId ? { hostExchangeId: response.exchangeId } : {}) })
    if (req.method !== 'GET' && response.status >= 200 && response.status < 300) ctx.invalidateOriginGets(req.origin)
    steps.push({ pass: steps.filter(s => s.step === step).length === 0 ? 1 : 2, step, exchangeId, body })
    return { exchangeId, status: response.status, headers, body }
  }
  let result: Awaited<ReturnType<typeof probeBoundaryOverSender>>
  try {
    result = await probeBoundaryOverSender({
      dialect, origin, ...(str(action.idField) ? { idField: str(action.idField) } : {}), ...(str(action.canaryField) ? { canaryField: str(action.canaryField) } : {}),
      victim: { persona: victim, mint: mint.op, readback: readback.op }, attacker: { persona: attacker, probe: target.op }, anon: { persona: anon, probe: target.op },
      mintCanary: () => canaries[Math.min(mintIndex++, canaries.length - 1)]!,
      ...(isWriteMode ? {
        mode: 'write' as const,
        mintMutationCanary: () => mutationCanaries[Math.min(mutMintIndex++, mutationCanaries.length - 1)]!,
        ...(vulnClass === 'secondary_fk_bola' ? { sanitizeAnonMutationCanary: true } : {}),
      } : {}),
    }, sender, io.isRunStop)
  } catch (err) {
    if (err instanceof ProbeBoundaryConfigError) return toolError('INVALID_TOOL_ARGS', err.message, 'Embed {{canary}} in victimMint and {{entityId}} in targetOp (and readbackOp); keep paths origin-relative and dialect-native.')
    throw err
  }
  const { screen } = result, stripped = [...new Set([...mint.stripped, ...target.stripped, ...readback.stripped])]
  const ids = (pass: 1 | 2): Partial<Record<ProbeBoundaryStepName, string>> => Object.fromEntries(result.exchanges.filter(e => e.pass === pass).map(e => [e.step, e.exchangeId]))
  const pass2 = ids(2)
  const base = {
    tool: TOOL, dialect, vulnClass, victimPersona: victim, attackerPersona: attacker, anonPersona: anon, wireSent: steps.length > 0, reproduced: screen.reproduced,
    screen: { reason: screen.reason, rejectedAt: screen.rejectedAt, pass1: screen.pass1.steps.map(s => `${s.step}:${s.status}`), ...(screen.pass2 ? { pass2: screen.pass2.steps.map(s => `${s.step}:${s.status}`) } : {}) },
    exchangeIds: { pass1: ids(1), ...(screen.pass2 ? { pass2 } : {}) }, ...(stripped.length > 0 ? { strippedCredentialHeaders: stripped } : {}),
  }
  if (!screen.reproduced || !pass2.attacker_probe || !pass2.victim_mint || !pass2.anon_control || !pass2.victim_readback || (isWriteMode && !pass2.victim_after_readback)) {
    return summary({ ...base, verified: false, ...(screen.reason ? { nextActionHint: REJECT_HINTS[screen.reason] } : {}) })
  }
  const verdictRaw = await io.verify(buildVerifyAction(vulnClass as ProveBoundaryVulnClass, target.op.method ?? 'GET', pass2 as ProveBoundaryPass2Ids, {
    canary: canaries[1]!, objectId: extractBoundaryEntityId(steps.find(s => s.pass === 2 && s.step === 'victim_mint')?.body ?? '', str(action.idField) || 'id') ?? '', fieldPath: str(action.canaryField) || 'canary',
  }))
  let verdict: Record<string, unknown> = {}
  try { verdict = JSON.parse(verdictRaw) as Record<string, unknown> } catch { verdict = { verified: false, reason: 'verify_output_unparseable' } }
  const verified = verdict.verified === true || verdict.confirmed === true
  return summary({ ...base, verified, kernel: verdict })
}

export type ProveBoundaryPass2Ids = Readonly<Record<'victim_mint' | 'victim_readback' | 'attacker_probe' | 'anon_control', string> & { readonly victim_after_readback?: string }>

/** Pass-2 exchanges -> the direct-oracle verify action for the declared class (cross-tenant -> K1 tenancy_canary; bfla -> intra-tenant RBAC; field_scope_rls -> typed v11 claim). */
export function buildVerifyAction(vulnClass: ProveBoundaryVulnClass, targetMethod: string, pass2: ProveBoundaryPass2Ids, extra: { readonly canary: string; readonly objectId: string; readonly fieldPath: string }): Record<string, unknown> {
  const mutating = targetMethod.toUpperCase() !== 'GET'
  if (vulnClass === 'field_scope_rls') return { tool: 'verify_chain', oracle: 'field_scope_rls', terminalExchangeId: pass2.attacker_probe, canary: extra.canary, objectId: extra.objectId, fieldPath: extra.fieldPath, privilegedExchangeId: pass2.victim_readback, witnessExchangeId: pass2.attacker_probe, vulnClass }
  if (vulnClass === 'bfla') return { tool: 'verify_chain', oracle: 'intra_tenant_rbac_bfla', terminalExchangeId: pass2.attacker_probe, ownerExchangeId: pass2.victim_readback, controlExchangeId: pass2.anon_control }
  const mode = vulnClass === 'bola' ? 'read' : vulnClass === 'cross_tenant_write' ? 'write' : mutating ? undefined : 'read' // secondary_fk_bola writes: the kernel selects secondary_fk_write
  const ownerExchangeId = (vulnClass === 'cross_tenant_write' || (vulnClass === 'secondary_fk_bola' && mutating)) ? pass2.victim_readback : pass2.victim_mint
  return { tool: 'verify_chain', oracle: 'tenancy_canary', terminalExchangeId: pass2.attacker_probe, ownerExchangeId, controlExchangeId: pass2.anon_control, ...(mode ? { mode } : {}) }
}
