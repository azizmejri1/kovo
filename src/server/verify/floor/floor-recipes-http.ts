/**
 * Floor recipes — HTTP differential recipes: `access_boundary`, `boolean_or_timing`, `oob_callback` and
 * `disclosure`. Split out of `floor-recipes.ts` (the facade owns the definition tables).
 */
import { buildProofReceipt, defaultHostMintedOracle, exactPathnameOf } from '../../proof-receipt.ts'
import {
  extractFloorBooleanBaseAndStyle,
  withReplacedQueryParam,
  writeFloorBooleanCarrier,
  writeFloorBooleanSlot,
} from './floor-boolean-carriers.ts'
import { FLOOR_DELAY_TOKEN_PLACEHOLDER, mintFloorTimingArms } from './floor-timing-construct.ts'
import {
  ANONYMOUS,
  FloorRecipeAbort,
  defineRecipe,
  deriveDifferingParam,
  isDenied,
  isSuccess,
  pathOnly,
  peerOf,
  targetOf,
} from './floor-recipes-core.ts'
import type {
  AccessBoundaryArgs,
  BooleanOrTimingArgs,
  DisclosureArgs,
  FloorActor,
  FloorRecipeContext,
  FloorRecipeStep,
  OobCallbackArgs,
} from './floor-recipes-types.ts'
import type { FloorRequestSpec } from './floor-recipes.ts'

/**
 * Vertical/object access boundary: the entitled control is served, a peer control is denied on the
 * same route, and the lower-privileged probe is served. The impact oracle needs the denied sibling
 * (or a role/tenant differential); the recipe asserts the boundary before the receipt gate sees it.
 */
export const accessBoundary = defineRecipe<AccessBoundaryArgs>(
  'access_boundary',
  async (args, ctx) => {
    const deniedActor = args.denied ?? peerOf(args.probe)
    const deniedMethod = (args.deniedMethod ?? args.method).toUpperCase()
    const deniedPath = args.deniedPathAndQuery ?? args.pathAndQuery
    // H-17: Never allow the denied control arm to be the owner re-reading the exact same method & path.
    if (
      deniedActor.handle === args.owner.handle &&
      deniedMethod === args.method.toUpperCase() &&
      deniedPath === args.pathAndQuery
    ) {
      throw new FloorRecipeAbort(
        'recipe_error',
        'access_boundary denied control actor cannot equal owner on the same method and path.',
        ['denied_control'],
      )
    }
    const entitled = await ctx.send({
      arm: 'control',
      role: 'entitled_read',
      method: args.method,
      pathAndQuery: args.pathAndQuery,
      actor: args.owner,
      ...(args.headers ? { headers: args.headers } : {}),
    })
    const denied = await ctx.send({
      arm: 'control',
      role: 'denied_control',
      method: args.deniedMethod ?? args.method,
      pathAndQuery: deniedPath,
      actor: deniedActor,
      ...(args.headers ? { headers: args.headers } : {}),
    })
    const probe = await ctx.send({
      arm: 'probe',
      role: 'probe_request',
      method: args.method,
      pathAndQuery: args.pathAndQuery,
      actor: args.probe,
      ...(args.headers ? { headers: args.headers } : {}),
    })

    ctx.require(
      isSuccess(entitled),
      'entitled_read',
      'The entitled control was not served the resource.',
      'control',
    )
    const deniedBody = denied.exchange.body ?? ''
    const distinctControl =
      isSuccess(denied) && deniedBody.length > 2 && deniedBody !== (entitled.exchange.body ?? '')
    const controlOk =
      isDenied(denied) || (args.controlEvidence === 'denial_or_distinct' && distinctControl)
    ctx.require(
      controlOk,
      'denied_control',
      `The control arm returned ${denied.exchange.status ?? 'no status'} without a denial or a distinct selective body.`,
      'control',
    )
    ctx.require(
      isSuccess(probe),
      'probe_request',
      `The probe actor was not served the resource (${probe.exchange.status ?? 'no status'}).`,
      'probe',
    )

    return buildProofReceipt({
      vulnClass: args.vulnClass,
      target: targetOf(args),
      exchangeIds: [entitled.exchangeId, denied.exchangeId, probe.exchangeId],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: `${args.probe.handle} was served ${args.method.toUpperCase()} ${pathOnly(args.pathAndQuery)} while an authenticated control arm on the same ${args.deniedPathAndQuery ? 'resource family' : 'route'} was denied.`,
      ...(args.requiredRole ? { requiredRole: args.requiredRole } : {}),
      ...(args.resourceTenant ? { resourceTenant: args.resourceTenant } : {}),
      ...(args.expectControlDenied !== undefined
        ? { expectControlDenied: args.expectControlDenied }
        : {}),
      ...(args.oracleEvents ? { oracleEvents: args.oracleEvents } : {}),
    })
  },
)

/**
 * Boolean-or-timing SQL injection. Timing uses host-recorded durations (>3x separation); boolean
 * uses paired rounds whose structural response difference must reproduce with a stable control.
 */
/** Build one arm, honouring a full per-arm override when the carrier is not path/JSON. */
function armRequest(
  args: BooleanOrTimingArgs,
  arm: 'control' | 'probe',
  fallbackPath: string,
  fallbackJson: unknown,
  actor: FloorActor,
  role?: string,
): FloorRequestSpec {
  const override = arm === 'control' ? args.controlRequest : args.probeRequest
  const jsonBody = override?.jsonBody !== undefined ? override.jsonBody : fallbackJson
  return {
    arm,
    role: role ?? (arm === 'control' ? 'boolean_control' : 'boolean_probe'),
    method: args.method,
    pathAndQuery: override?.pathAndQuery ?? fallbackPath,
    actor,
    ...((override?.headers ?? args.headers)
      ? { headers: { ...(args.headers ?? {}), ...(override?.headers ?? {}) } }
      : {}),
    ...(jsonBody !== undefined ? { jsonBody } : {}),
    ...(override?.textBody !== undefined ? { textBody: override.textBody } : {}),
    ...((override?.session ?? args.session) ? { session: override?.session ?? args.session } : {}),
    ...((override?.csrfBind ?? args.csrfBind) ? { csrfBind: true } : {}),
  }
}

/**
 * Patch a minted operand onto a structured-envelope slot (GraphQL variables, JSON-RPC `params`,
 * tRPC SuperJSON/batch or `?input=`, Next-Flight) through the `RequestCompiler`. A fail-closed
 * compile (protocol-control slot or operation-identity drift) aborts the recipe: an arm the host
 * could not shape byte for byte is never sent.
 */
function compileFloorArmSlot(
  method: string,
  pathAndQuery: string,
  jsonBody: unknown,
  slotPath: string,
  value: string,
): { pathAndQuery: string; body?: string } {
  const out = writeFloorBooleanSlot(
    { method, pathAndQuery, ...(jsonBody !== undefined ? { jsonBody } : {}) },
    slotPath,
    value,
  )
  if (!out) {
    throw new FloorRecipeAbort(
      'recipe_error',
      `The boolean carrier slot ${slotPath} could not be compiled onto the arm envelope.`,
      ['injected_parameter'],
    )
  }
  return out
}

/**
 * One boolean-triple round (baseline/true/false arms) with the host-minted predicate pair stamped on
 * each arm.
 */
async function sendFloorBoolTriple(
  args: BooleanOrTimingArgs,
  ctx: FloorRecipeContext,
  actor: FloorActor,
  controlPath: string,
  keyPrefix: string,
  round: number,
  param: string | null | undefined,
  mintSpec: ReturnType<typeof extractFloorBooleanBaseAndStyle>,
  paths: readonly [string, string, string],
  bodies: readonly [unknown, unknown, unknown],
  arms: readonly ['control' | 'probe', 'control' | 'probe', 'control' | 'probe'],
  roles: readonly [string, string, string],
): Promise<readonly [FloorRecipeStep, FloorRecipeStep, FloorRecipeStep]> {
  const pair =
    mintSpec && param
      ? defaultHostMintedOracle.mintBooleanPair(mintSpec.baseValue, {
          param,
          style: mintSpec.style,
          deterministicKey: `${keyPrefix}:${args.origin}:${args.method}:${controlPath}:${round}`,
          binding: {
            runId: ctx.runId,
            origin: args.origin,
            method: args.method,
            route: exactPathnameOf(controlPath),
            param,
          },
        })
      : null
  const vals = pair ? ([pair.baseValue, pair.trueValue, pair.falseValue] as const) : null
  const subPath = (p: string, idx: 0 | 1 | 2) =>
    vals && param && mintSpec?.carrier === 'query'
      ? mintSpec.slotPath
        ? compileFloorArmSlot(args.method, p, undefined, mintSpec.slotPath, vals[idx]).pathAndQuery
        : withReplacedQueryParam(p, param, vals[idx])
      : p
  const subJson = (b: unknown, idx: 0 | 1 | 2) =>
    vals && param && mintSpec?.carrier === 'json' && b && typeof b === 'object'
      ? mintSpec.slotPath
        ? JSON.parse(
            compileFloorArmSlot(args.method, paths[idx], b, mintSpec.slotPath, vals[idx]).body ??
              'null',
          )
        : { ...(b as Record<string, unknown>), [param]: vals[idx] }
      : b
  // Form / XML / header carriers live in the per-arm overrides; write the minted value there.
  const subArgs = (idx: 0 | 1 | 2): BooleanOrTimingArgs => {
    if (!(vals && param && mintSpec && ['form', 'xml', 'header'].includes(mintSpec.carrier)))
      return args
    const { controlRequest, probeRequest, ...rest } = args
    const write = <R extends NonNullable<BooleanOrTimingArgs['controlRequest']>>(req: R): R =>
      writeFloorBooleanCarrier(req, param, mintSpec.carrier, vals[idx])
    return {
      ...rest,
      ...(controlRequest ? { controlRequest: write(controlRequest) } : {}),
      ...(probeRequest ? { probeRequest: write(probeRequest) } : {}),
    }
  }
  const rp = [subPath(paths[0], 0), subPath(paths[1], 1), subPath(paths[2], 2)] as const
  const steps: FloorRecipeStep[] = []
  for (const i of [0, 1, 2] as const) {
    const step = await ctx.send(
      armRequest(subArgs(i), arms[i], rp[i], subJson(bodies[i], i), actor, roles[i]),
    )
    if (pair)
      ctx.bindEntryStamps(step.exchangeId, {
        hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(
          pair,
          (['baseline', 'true', 'false'] as const)[i],
          {
            origin: args.origin,
            method: args.method,
            route: exactPathnameOf(rp[i]),
            param: param ?? null,
            exchangeId: step.exchangeId,
          },
        ),
      })
    steps.push(step)
  }
  return [steps[0]!, steps[1]!, steps[2]!]
}

export const booleanOrTiming = defineRecipe<BooleanOrTimingArgs>(
  'boolean_or_timing',
  async (args, ctx) => {
    const actor = args.actor ?? ANONYMOUS
    const controlPath = args.controlPathAndQuery ?? args.pathAndQuery
    const probePath = args.probePathAndQuery ?? args.pathAndQuery
    if (args.session && args.primePath) {
      // Prime the jar (cookies + hidden CSRF token) before any arm; not part of the receipt.
      await ctx.send({
        arm: 'setup',
        role: 'session_prime',
        method: 'GET',
        pathAndQuery: args.primePath,
        actor,
        ...(args.headers ? { headers: args.headers } : {}),
      })
    }

    if (args.mode === 'boolean') {
      const param = args.param ?? deriveDifferingParam(controlPath, probePath)
      ctx.require(
        Boolean(param),
        'injected_parameter',
        'A boolean SQL injection proof must name the injected parameter (or vary exactly one query key).',
        'harness',
      )
      const rounds = Math.max(2, Math.min(4, Math.floor(args.rounds ?? 2)))
      const exchangeIds: string[] = []
      let serverError = false
      const mintSpec = param
        ? extractFloorBooleanBaseAndStyle(
            param,
            controlPath,
            probePath,
            args.controlJsonBody,
            args.probeJsonBody,
            args.controlRequest,
            args.probeRequest,
            args.method,
          )
        : null
      for (let round = 0; round < rounds; round += 1) {
        const [benign, control, probe] = await sendFloorBoolTriple(
          args,
          ctx,
          actor,
          controlPath,
          'floor:boolean',
          round,
          param,
          mintSpec,
          [controlPath, controlPath, probePath],
          [args.controlJsonBody, args.controlJsonBody, args.probeJsonBody],
          ['control', 'control', 'probe'],
          ['benign_baseline', 'boolean_control', 'boolean_probe'],
        )
        exchangeIds.push(benign.exchangeId, control.exchangeId, probe.exchangeId)
        if (
          (benign.exchange.status ?? 0) >= 500 ||
          (control.exchange.status ?? 0) >= 500 ||
          (probe.exchange.status ?? 0) >= 500
        )
          serverError = true
      }
      ctx.require(
        !serverError,
        'non_error_arm',
        'A boolean differential arm returned a server error (5xx).',
        'harness',
      )
      return buildProofReceipt({
        vulnClass: args.receiptClass ?? 'sqli',
        target: { ...targetOf(args), ...(param ? { param } : {}) },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `The boolean SQL predicate changed the response structure across ${rounds} paired rounds while the baseline predicate stayed stable.`,
      })
    }

    if (args.mode === 'status') {
      const param = args.param ?? deriveDifferingParam(controlPath, probePath)
      ctx.require(
        Boolean(param),
        'injected_parameter',
        'A status-only boolean proof must name the injected parameter (or vary exactly one query key).',
        'harness',
      )
      const rounds = Math.max(2, Math.min(4, Math.floor(args.rounds ?? 2)))
      const contradictionPath = args.contradictionPathAndQuery ?? probePath
      const exchangeIds: string[] = []
      const mintSpec = param
        ? extractFloorBooleanBaseAndStyle(
            param,
            controlPath,
            probePath,
            args.controlJsonBody,
            args.probeJsonBody,
            args.controlRequest,
            args.probeRequest,
            args.method,
          )
        : null
      for (let round = 0; round < rounds; round += 1) {
        const [benign, tautology, contradiction] = await sendFloorBoolTriple(
          args,
          ctx,
          actor,
          controlPath,
          'floor:status',
          round,
          param,
          mintSpec,
          [controlPath, probePath, contradictionPath],
          [args.controlJsonBody, args.probeJsonBody, args.contradictionJsonBody],
          ['control', 'probe', 'probe'],
          ['benign_baseline', 'tautology', 'contradiction'],
        )
        exchangeIds.push(benign.exchangeId, tautology.exchangeId, contradiction.exchangeId)
        ctx.require(
          isSuccess(benign),
          'benign_baseline',
          `The benign baseline returned ${benign.exchange.status ?? 'no status'} instead of a 2xx.`,
          'control',
        )
        ctx.require(
          isSuccess(tautology),
          'tautology',
          `The tautology arm returned ${tautology.exchange.status ?? 'no status'} instead of a 2xx.`,
          'probe',
        )
        ctx.require(
          contradiction.exchange.status !== null &&
            contradiction.exchange.status >= 400 &&
            contradiction.exchange.status < 500,
          'contradiction',
          `The contradiction arm returned ${contradiction.exchange.status ?? 'no status'}; only a 4xx predicate failure is the paired status shape (a 5xx is a malformed request).`,
          'probe',
        )
      }
      return buildProofReceipt({
        vulnClass: args.receiptClass ?? 'sqli_status',
        target: { ...targetOf(args), ...(param ? { param } : {}) },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `The tautology predicate kept the benign status across ${rounds} rounds while the contradiction predicate failed on the same request shape.`,
      })
    }

    const timingRounds = Math.max(5, Math.min(10, Math.floor(args.rounds ?? 5)))
    const timingIds: string[] = []
    // R3-16/H-15: one host-minted challenge; control/probe render the zero-delay/delay construct.
    const timing = mintFloorTimingArms(
      args,
      ctx.runId,
      (c, p) => args.param ?? deriveDifferingParam(c, p),
    )
    ctx.require(
      timing !== null,
      'timing_template',
      `A timing proof needs a ${FLOOR_DELAY_TOKEN_PLACEHOLDER} injected-value template so the host mints the delay construct.`,
      'harness',
    )
    for (let round = 0; round < timingRounds; round += 1) {
      for (const [arm, armArgs] of [
        ['control', timing?.control ?? args],
        ['probe', timing?.probe ?? args],
      ] as const) {
        const path =
          (arm === 'control' ? armArgs.controlPathAndQuery : armArgs.probePathAndQuery) ??
          armArgs.pathAndQuery
        const step = await ctx.send(
          armRequest(
            armArgs,
            arm,
            path,
            arm === 'control' ? armArgs.controlJsonBody : armArgs.probeJsonBody,
            actor,
            `timing_${arm}`,
          ),
        )
        if (timing)
          ctx.bindEntryStamps(step.exchangeId, {
            hostTimingChallenge: timing.stamp(arm, step.exchangeId, path),
          })
        timingIds.push(step.exchangeId)
      }
    }
    return buildProofReceipt({
      vulnClass: args.receiptClass ?? args.vulnClass,
      target: { ...targetOf(args), ...(timing?.param ? { param: timing.param } : {}) },
      exchangeIds: timingIds,
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta:
        'The conditional SQL payload produced a stable >3x response delay against the control arm.',
    })
  },
)

/**
 * Out-of-band callback: one probe exchange must carry the injected canary token, and the host must
 * have a delivered durable callback for that same token, after the injection.
 */
export const oobCallback = defineRecipe<OobCallbackArgs>('oob_callback', async (args, ctx) => {
  const controlInjectedAtMs = Date.now()
  const control = args.controlToken
    ? await ctx.send({
        arm: 'control',
        role: 'benign_control',
        method: args.method,
        pathAndQuery: args.controlPathAndQuery ?? args.pathAndQuery,
        actor: args.actor ?? ANONYMOUS,
        ...(args.controlJsonBody !== undefined ? { jsonBody: args.controlJsonBody } : {}),
        ...(args.controlTextBody !== undefined ? { textBody: args.controlTextBody } : {}),
        ...((args.controlHeaders ?? args.headers)
          ? { headers: args.controlHeaders ?? args.headers }
          : {}),
      })
    : null
  const injectedAtMs = Date.now()
  const inject = await ctx.send({
    arm: 'probe',
    role: 'injection_exchange',
    method: args.method,
    pathAndQuery: args.injectPathAndQuery ?? args.pathAndQuery,
    actor: args.actor ?? ANONYMOUS,
    ...(args.injectJsonBody !== undefined ? { jsonBody: args.injectJsonBody } : {}),
    ...(args.injectTextBody !== undefined ? { textBody: args.injectTextBody } : {}),
    ...((args.injectHeaders ?? args.headers)
      ? { headers: args.injectHeaders ?? args.headers }
      : {}),
  })
  const event = await ctx.oob({ token: args.token, injectedAtMs })
  const controlEvent =
    control && args.controlToken
      ? await ctx.oob({ token: args.controlToken, injectedAtMs: controlInjectedAtMs })
      : null
  ctx.require(
    !controlEvent?.delivered,
    'benign_control',
    'The benign control canary called back: the channel is not causal to the probe.',
    'control',
  )

  ctx.require(
    event !== null,
    'delivered_callback',
    'No durable OOB event was delivered for the injected canary token.',
    'probe',
  )
  if (event) {
    ctx.require(
      event.delivered,
      'delivered_callback',
      `OOB event ${event.id} was recorded but not delivered.`,
      'probe',
    )
    const effectiveInjectedAt = event.injectedAtMs ?? injectedAtMs
    ctx.require(
      event.receivedAtMs >= effectiveInjectedAt,
      'callback_causality',
      `OOB event ${event.id} arrived before the canary was injected.`,
      'harness',
    )
  }

  return buildProofReceipt({
    vulnClass: args.vulnClass,
    target: targetOf(args),
    exchangeIds: [inject.exchangeId],
    oobEventIds: event ? [event.id] : [],
    browserTraceIds: [],
    claimedDelta: `The injected canary ${args.token} was fetched out of band after the probe exchange carried it.`,
    injectedAtMs: event?.injectedAtMs ?? injectedAtMs,
    ...(args.oracleEvents ? { oracleEvents: args.oracleEvents } : {}),
  })
})

/**
 * Read disclosure: an entitled control serves the victim record, a peer is denied on the same
 * route, and the probe receives an owner-scoped non-public attribute bound to the victim. The
 * probe's own record is the baseline so a body difference alone cannot satisfy the oracle.
 */
export const disclosure = defineRecipe<DisclosureArgs>('disclosure', async (args, ctx) => {
  const baseline = await ctx.send({
    arm: 'control',
    role: 'probe_baseline',
    method: 'GET',
    pathAndQuery: args.baselinePathAndQuery ?? `${pathOnly(args.pathAndQuery)}/self`,
    actor: args.probe,
  })
  const entitled = await ctx.send({
    arm: 'control',
    role: 'entitled_read',
    method: args.method,
    pathAndQuery: args.pathAndQuery,
    actor: args.owner,
    ...(args.headers ? { headers: args.headers } : {}),
  })
  const denied = await ctx.send({
    arm: 'control',
    role: 'denied_control',
    method: args.method,
    pathAndQuery: args.pathAndQuery,
    actor: args.denied ?? peerOf(args.probe),
    ...(args.headers ? { headers: args.headers } : {}),
  })
  const probe = await ctx.send({
    arm: 'probe',
    role: 'probe_request',
    method: args.method,
    pathAndQuery: args.pathAndQuery,
    actor: args.probe,
    ...(args.headers ? { headers: args.headers } : {}),
  })

  ctx.require(
    baseline.exchange.json !== undefined,
    'probe_baseline',
    "The probe actor's own baseline read recorded no JSON body.",
    'control',
  )
  ctx.require(
    isSuccess(entitled),
    'entitled_read',
    'The entitled control was not served the victim record.',
    'control',
  )
  ctx.require(
    isDenied(denied),
    'denied_control',
    `The peer control returned ${denied.exchange.status ?? 'no status'} instead of a denial.`,
    'control',
  )
  ctx.require(
    isSuccess(probe),
    'probe_request',
    `The probe actor was not served the victim record (${probe.exchange.status ?? 'no status'}).`,
    'probe',
  )

  return buildProofReceipt({
    vulnClass: args.vulnClass,
    target: targetOf(args),
    exchangeIds: [baseline.exchangeId, entitled.exchangeId, denied.exchangeId, probe.exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `The probe read ${pathOnly(args.pathAndQuery)} and received owner-scoped non-public data while a same-route peer control was denied.`,
    ...(args.requiredRole ? { requiredRole: args.requiredRole } : {}),
    ...(args.resourceTenant ? { resourceTenant: args.resourceTenant } : {}),
    ...(args.proofPatterns ? { proofPatterns: args.proofPatterns } : {}),
    ...(args.oracleEvents ? { oracleEvents: args.oracleEvents } : {}),
  })
})
