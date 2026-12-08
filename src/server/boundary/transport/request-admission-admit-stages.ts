/**
 * Context types and the `this`-free stages of `RequestAdmissionEngine.admit` (split from the
 * `request-admission.ts` facade; orchestrated by `RequestAdmissionAdmitBase` in `request-admission-admit.ts`):
 * destructive/multipart/auth-mutation payload screening (steps 5-6), the ScopePolicy + tier + approval policy +
 * lease + sandbox allowlist contract (step 9), and the Tier 3 state-change approval gate.
 */
import type { CapabilityTier } from '../../../domain.ts'
import { containsWebshellSignature } from '../../../replay-spec.ts'
import { computeApprovalHeadersDigest } from '../../approval-pattern.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import { evaluateScopeRequest } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { computeStateChangeBodyHash } from './approval-judge.ts'
import type {
  computeHostApprovalRiskFloor,
  detectMultipartRequest,
  StateChangeApprovalContext,
} from './approval-judge.ts'
import type { AdmissionGrant, classifyRequestMutation } from './request-admission.ts'
import {
  isSyntheticAuthMutation,
  resolveSyntheticApiKeyHeaderName,
} from './request-admission-headers.ts'
import { matchesSandboxWriteAllowlist } from './request-admission-scope.ts'
import type {
  AdmissionDecision,
  AdmissionOutcome,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionTier,
  GrantApprovalContext,
  RequestMutationClassification,
} from './request-admission-types.ts'

/** Facade-pinned primitives (`request-admission.ts`) the admission stages screen and classify through. */
export interface RequestAdmitHost {
  /** Clone-baselined destructive payload screen (decoded + `+`-decoded variants). */
  readonly hasDestructiveContent: (text: string) => boolean
  /** Mutation classifier bound to the facade's strict JSON validator. */
  readonly classifyRequestMutation: typeof classifyRequestMutation
  readonly MAX_ADMISSION_PATH_LENGTH: number
}

/** Internal `admit` options (batch pre-flight runs static checks without consuming hooks). */
export interface AdmitInternalOptions {
  evaluateConsumingHooks?: boolean
  budgetWeight?: number
}

export type AdmissionDecisionBuilder = (
  outcome: AdmissionOutcome,
  reasonCode: AdmissionReasonCode,
  matchedRule: string | null,
  reason: string,
  extra?: Partial<AdmissionDecision>,
) => AdmissionDecision

/** Parsed request, resolved grant, and effective scope after the prelude (steps 0-2). */
export interface AdmitTargetContext {
  readonly request: AdmissionRequest
  readonly grant: AdmissionGrant
  readonly internalOptions: AdmitInternalOptions
  readonly kind: AdmissionRequestKind
  readonly normalizedMethod: string
  readonly rawPath: string
  readonly capabilityTier: CapabilityTier
  readonly effectiveTier: AdmissionTier
  readonly build: AdmissionDecisionBuilder
  readonly env: ConfigEnv | undefined
  readonly localLab: boolean
  readonly initialOrigin: string
  readonly url: URL
  readonly normalizedPath: string
  readonly approvalMeta: GrantApprovalContext
  readonly effectiveScopePolicy: ScopePolicy | undefined
}

/** Adds the canonical path & query once path, origin scope, and explicit denylist checks pass (step 4). */
export interface AdmitUrlContext extends AdmitTargetContext {
  readonly canonical: string
}

/** Adds the validated, canonicalized caller header map (step 5). */
export interface AdmitCallerHeadersContext extends AdmitUrlContext {
  readonly normalizedHeaders: Record<string, string>
  readonly ephemeralObservedAuth: boolean
  readonly serializedHeaders: string
}

/** Adds the multipart shape once payload screening passes (step 6). */
export interface AdmitPayloadContext extends AdmitCallerHeadersContext {
  readonly hasMultipartParts: boolean
}

/** Adds mutation classification, host risk floor, and durable-lease context (steps 7-9 setup). */
export interface AdmitClassifiedContext extends AdmitPayloadContext {
  readonly decisionHeaders: Record<string, string>
  readonly confirmedGraphqlEndpoints: readonly string[] | undefined
  readonly classification: RequestMutationClassification
  readonly evaluateConsuming: boolean
  readonly multipartKind: ReturnType<typeof detectMultipartRequest>
  readonly hostFloor: ReturnType<typeof computeHostApprovalRiskFloor>
  readonly leaseMatchContext: LeaseMatchContext
  readonly leaseEligibleForRequest: boolean
}

/** ScopePolicy contract outcome handed to the state-change approval gate. */
export interface AdmitContractResult {
  readonly contractApproved: boolean
  readonly approvedReasonCode: AdmissionReasonCode
  readonly approvedRule: string
}

/** Stage results are either the final decision or the next (decision-free) context. */
export function isAdmissionDecision(step: object): step is AdmissionDecision {
  return 'outcome' in step
}

/** Destructive payload, auth-mutation, multipart, and persona tier screening (steps 5-6). */
export function admitRequestPayload(
  host: RequestAdmitHost,
  ctx: AdmitCallerHeadersContext,
): AdmissionDecision | AdmitPayloadContext {
  const { hasDestructiveContent } = host
  const {
    request,
    capabilityTier,
    build,
    localLab,
    initialOrigin,
    url,
    normalizedPath,
    canonical,
    normalizedHeaders,
    serializedHeaders,
  } = ctx
  if (
    hasDestructiveContent(canonical) ||
    hasDestructiveContent(serializedHeaders) ||
    (request.body !== undefined && hasDestructiveContent(request.body))
  ) {
    return build(
      'deny',
      'destructive_payload',
      'denylist:destructive_payload',
      'Request blocked by Kovo destructive-payload denylist.',
      {
        normalizedOrigin: initialOrigin,
        normalizedPath,
        localLab,
        parsedUrl: url,
        normalizedHeaders,
      },
    )
  }
  if (
    request.authMutation?.kind === 'kid_inject' &&
    hasDestructiveContent(request.authMutation.value)
  ) {
    return build(
      'deny',
      'destructive_payload',
      'denylist:auth_mutation_kid',
      'authMutation kid_inject blocked by Kovo destructive-payload denylist.',
      {
        normalizedOrigin: initialOrigin,
        normalizedPath,
        localLab,
        parsedUrl: url,
        normalizedHeaders,
      },
    )
  }
  if (request.authMutation?.kind === 'jku_x5u_canary') {
    const candidateUrl = request.authMutation.url ?? request.authMutation.value
    if (candidateUrl && (hasDestructiveContent(candidateUrl) || /[\r\n\0]/.test(candidateUrl))) {
      return build(
        'deny',
        'destructive_payload',
        'denylist:auth_mutation_jku',
        'authMutation jku_x5u_canary blocked by Kovo destructive-payload denylist.',
        {
          normalizedOrigin: initialOrigin,
          normalizedPath,
          localLab,
          parsedUrl: url,
          normalizedHeaders,
        },
      )
    }
  }

  const hasMultipartParts =
    Array.isArray(request.multipartParts) && request.multipartParts.length > 0
  if (hasMultipartParts && request.body !== undefined) {
    return build(
      'deny',
      'conflicting_body_multipart',
      'request:body_multipart_exclusive',
      'Specify either body or multipartParts, not both.',
      {
        normalizedOrigin: initialOrigin,
        normalizedPath,
        localLab,
        parsedUrl: url,
        normalizedHeaders,
      },
    )
  }
  if (hasMultipartParts) {
    for (const part of request.multipartParts!) {
      const serialized = `${part.name}\n${part.filename ?? ''}\n${part.contentType ?? ''}\n${part.content}`
      if (hasDestructiveContent(serialized)) {
        return build(
          'deny',
          'destructive_payload',
          'denylist:multipart_destructive',
          'Multipart upload blocked by Kovo destructive-payload denylist.',
          {
            normalizedOrigin: initialOrigin,
            normalizedPath,
            localLab,
            parsedUrl: url,
            normalizedHeaders,
          },
        )
      }
      if (containsWebshellSignature(serialized)) {
        return build(
          'deny',
          'webshell_signature',
          'denylist:multipart_webshell',
          'Multipart upload blocked by Kovo webshell signature filter.',
          {
            normalizedOrigin: initialOrigin,
            normalizedPath,
            localLab,
            parsedUrl: url,
            normalizedHeaders,
          },
        )
      }
    }
  }

  // 6. AuthMutation & Persona Tier gate
  if (request.authMutation) {
    if (capabilityTier < 2) {
      return build(
        'deny',
        'tier_insufficient',
        'tier:auth_mutation_requires_supervised',
        'Broker authMutation primitives require Tier 2 or higher.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }
    if (isSyntheticAuthMutation(request.authMutation)) {
      if (request.authMutation.kind === 'synthetic_invalid_api_key') {
        const resolvedHeader = resolveSyntheticApiKeyHeaderName(request.authMutation.headerName)
        if (!resolvedHeader) {
          return build(
            'deny',
            'invalid_header',
            'auth_mutation:invalid_synthetic_api_key_header',
            'synthetic_invalid_api_key headerName must be an allowlisted API-key header (X-API-Key, X-Auth-Token, X-Access-Token, or X-Session-Token).',
            { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
          )
        }
      }
    } else if (!request.personaHandle) {
      return build(
        'deny',
        'persona_required',
        'auth_mutation:persona_required',
        'authMutation requires an approved persona handle.',
        { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
      )
    }
  }
  if (request.personaHandle && capabilityTier < 2) {
    return build(
      'deny',
      'tier_insufficient',
      'tier:persona_requires_supervised',
      'Persona-authenticated requests require Tier 2 or higher.',
      { normalizedOrigin: initialOrigin, normalizedPath, localLab, parsedUrl: url },
    )
  }
  return { ...ctx, hasMultipartParts }
}

/** ScopePolicy + Tier + Approval Policy + Leases + SandboxWriteAllowlist contract (step 9). */
export function admitScopeContract(
  ctx: AdmitClassifiedContext,
): AdmissionDecision | AdmitContractResult {
  const {
    request,
    grant,
    kind,
    normalizedMethod,
    capabilityTier,
    build,
    localLab,
    initialOrigin,
    url,
    normalizedPath,
    approvalMeta,
    effectiveScopePolicy,
    canonical,
    normalizedHeaders,
    confirmedGraphqlEndpoints,
    classification,
    evaluateConsuming,
    leaseMatchContext,
    leaseEligibleForRequest,
  } = ctx
  let contractApproved = false
  let approvedReasonCode: AdmissionReasonCode = classification.isReadOnly
    ? 'allowed_read_only'
    : classification.isVerifiedGraphqlRead
      ? 'allowed_graphql_readonly'
      : 'allowed'
  let approvedRule = classification.isReadOnly
    ? 'method:read_only'
    : classification.isVerifiedGraphqlRead
      ? 'graphql:verified_readonly'
      : 'grant_scope'

  if (effectiveScopePolicy) {
    const derivedStaging =
      effectiveScopePolicy.mode === 'staging_isolated' && !approvalMeta.explicitEnvironmentMode
    const scopeDecision = evaluateScopeRequest(effectiveScopePolicy, {
      origin: initialOrigin,
      method: normalizedMethod,
      pathAndQuery: canonical,
      body: request.body ?? null,
      headers: normalizedHeaders,
      ...(confirmedGraphqlEndpoints !== undefined ? { confirmedGraphqlEndpoints } : {}),
      ...(derivedStaging ? { derivedEnvironmentMode: true } : {}),
      ...(request.redirectHop !== undefined ? { redirectHop: request.redirectHop } : {}),
      hook: request.scopeHook ?? null,
      surface: request.surface ?? (kind === 'browser' ? 'browser' : 'broker'),
    })
    const contractApplies = effectiveScopePolicy.mode !== 'ephemeral_lab'
    // R4-H-1: Single authoritative lease-eligibility predicate evaluated before calling
    // `grant.approvalLeases`; any deterministic high-risk, GraphQL, JSON-RPC, or body-destructive
    // classification is refused from lease bypass and routed to `isStateChangeApproved` / Judge.
    const checkLease = (): boolean =>
      leaseEligibleForRequest &&
      grant.approvalLeases?.(
        initialOrigin,
        classification.effectiveMethod,
        canonical,
        request.personaHandle ?? null,
        leaseMatchContext,
      ) === true

    const sandboxPostAllowed =
      !classification.hasMultipart &&
      !classification.hasCompressedBody &&
      !classification.hasOverrideRisk &&
      normalizedMethod === 'POST' &&
      capabilityTier === 2 &&
      grant.sandboxWriteAllowlist !== undefined &&
      matchesSandboxWriteAllowlist(
        initialOrigin,
        url.pathname,
        canonical,
        grant.sandboxWriteAllowlist,
      )

    if (scopeDecision.allowed) {
      if (classification.isReadOnly || classification.isVerifiedGraphqlRead) {
        contractApproved = contractApplies
        approvedReasonCode = classification.isVerifiedGraphqlRead
          ? 'allowed_graphql_readonly'
          : 'allowed_read_only'
        approvedRule = classification.isVerifiedGraphqlRead
          ? 'scope_policy:graphql_readonly'
          : 'scope_policy:read_only'
      } else if (approvalMeta.explicitEnvironmentMode) {
        // R3-H-1(b): Even on explicit staging_isolated, method-override carriers, over-cap
        // (>64 KiB) bodies, and unscannable bodies MUST escalate through `isStateChangeApproved`
        // (matching `approval-judge.ts`), unless policy is explicitly `yolo`.
        const allowExplicitContract =
          contractApplies &&
          (!classification.hasOverrideRisk || approvalMeta.effectivePolicy === 'yolo')
        contractApproved = allowExplicitContract || (evaluateConsuming && checkLease())
        if (contractApproved) {
          approvedReasonCode = allowExplicitContract
            ? 'allowed_environment_contract'
            : 'allowed_approval_lease'
          approvedRule = allowExplicitContract
            ? `scope_policy:${effectiveScopePolicy.mode}`
            : 'approval_lease'
        }
      } else if (!contractApplies) {
        contractApproved = evaluateConsuming && checkLease()
        if (contractApproved) {
          approvedReasonCode = 'allowed_approval_lease'
          approvedRule = 'approval_lease'
        }
      } else if (approvalMeta.effectivePolicy === 'yolo') {
        contractApproved = true
        approvedReasonCode = 'allowed_environment_contract'
        approvedRule = 'approval_policy:yolo'
      } else if (approvalMeta.effectivePolicy === 'strict') {
        contractApproved = evaluateConsuming && checkLease()
        if (contractApproved) {
          approvedReasonCode = 'allowed_approval_lease'
          approvedRule = 'approval_lease'
        }
      } else {
        // R3-H-1(a): Derived (non-explicit) staging_isolated under `auto_review` NEVER
        // auto-approves writes via tenant tags (neither headers nor host-injected
        // `stagingProbeTag` / `tagStagingEntityBody` body fields) or hooks. Every non-read-only
        // mutation without an eligible durable operator lease routes through `isStateChangeApproved`.
        contractApproved = evaluateConsuming && checkLease()
        if (contractApproved) {
          approvedReasonCode = 'allowed_approval_lease'
          approvedRule = 'approval_lease'
        }
      }
    } else {
      // R4-H-1: Approval leases NEVER override `readonly_environment` (`prod_readonly`).
      const leaseEligible =
        contractApplies &&
        leaseEligibleForRequest &&
        scopeDecision.code !== 'readonly_environment' &&
        scopeDecision.code !== 'out_of_scope' &&
        scopeDecision.code !== 'staging_denylist' &&
        scopeDecision.code !== 'invalid_path' &&
        scopeDecision.code !== 'auth_origin_active_probe' &&
        scopeDecision.code !== 'asset_origin_active_probe'
      const leased = leaseEligible && evaluateConsuming && checkLease()
      if (leased) {
        contractApproved = true
        approvedReasonCode = 'allowed_approval_lease'
        approvedRule = 'approval_lease:override'
      } else if (scopeDecision.code === 'readonly_environment' && sandboxPostAllowed) {
        // Tier-2 project sandboxWriteAllowlist explicitly authorizes this non-multipart POST.
        contractApproved = false
      } else if (
        scopeDecision.code === 'staging_untagged_mutation' &&
        !approvalMeta.explicitEnvironmentMode &&
        capabilityTier >= 3
      ) {
        contractApproved = approvalMeta.effectivePolicy === 'yolo'
        if (contractApproved) {
          approvedReasonCode = 'allowed_environment_contract'
          approvedRule = 'approval_policy:yolo'
        }
      } else if (
        !evaluateConsuming &&
        leaseEligible &&
        typeof grant.approvalLeases === 'function'
      ) {
        // Defer lease evaluation to the consuming phase of admitBatch so static pre-flight
        // doesn't reject a route that an active durable lease authorizes.
        contractApproved = false
      } else {
        const mappedCode: AdmissionReasonCode =
          scopeDecision.code === 'out_of_scope'
            ? 'out_of_scope'
            : scopeDecision.code === 'auth_origin_active_probe'
              ? 'auth_origin_active_probe'
              : scopeDecision.code === 'asset_origin_active_probe'
                ? 'asset_origin_active_probe'
                : scopeDecision.code === 'readonly_environment'
                  ? 'readonly_environment'
                  : scopeDecision.code === 'staging_denylist'
                    ? 'staging_denylist'
                    : scopeDecision.code === 'staging_untagged_mutation'
                      ? 'staging_untagged_mutation'
                      : scopeDecision.code === 'invalid_path'
                        ? 'malformed_path'
                        : 'out_of_scope'
        return build(
          'deny',
          mappedCode,
          `scope_policy:${scopeDecision.code}`,
          scopeDecision.reason,
          {
            normalizedOrigin: initialOrigin,
            normalizedPath,
            localLab,
            parsedUrl: url,
            classification,
          },
        )
      }
    }

    if (
      contractApproved &&
      !classification.isReadOnly &&
      !classification.isVerifiedGraphqlRead &&
      capabilityTier < 3
    ) {
      return build(
        'deny',
        'tier_insufficient',
        'tier:mutation_requires_autonomous',
        `Method ${normalizedMethod} requires Tier 3 (approval-gated state validation).`,
        {
          normalizedOrigin: initialOrigin,
          normalizedPath,
          localLab,
          parsedUrl: url,
          classification,
        },
      )
    }
  }
  return { contractApproved, approvedReasonCode, approvedRule }
}

/** Tier 3 state-change approval gate and the final allow decision (step 9 tail). */
export function admitStateChange(
  ctx: AdmitClassifiedContext,
  contract: AdmitContractResult,
): AdmissionDecision {
  const {
    request,
    grant,
    normalizedMethod,
    capabilityTier,
    build,
    localLab,
    initialOrigin,
    url,
    normalizedPath,
    canonical,
    ephemeralObservedAuth,
    hasMultipartParts,
    decisionHeaders,
    classification,
    evaluateConsuming,
    multipartKind,
    hostFloor,
  } = ctx
  const { contractApproved } = contract
  let { approvedReasonCode, approvedRule } = contract
  if (!contractApproved && (!classification.isReadOnly || classification.hasMultipart)) {
    const sandboxPostAllowed =
      !classification.hasMultipart &&
      !classification.hasCompressedBody &&
      !classification.hasOverrideRisk &&
      normalizedMethod === 'POST' &&
      capabilityTier === 2 &&
      (grant.sandboxWriteAllowlist !== undefined
        ? matchesSandboxWriteAllowlist(
            initialOrigin,
            url.pathname,
            canonical,
            grant.sandboxWriteAllowlist,
          )
        : localLab)

    if (sandboxPostAllowed) {
      approvedReasonCode =
        grant.sandboxWriteAllowlist !== undefined
          ? 'allowed_sandbox_allowlist'
          : 'allowed_local_lab'
      approvedRule =
        grant.sandboxWriteAllowlist !== undefined
          ? 'sandbox_write_allowlist'
          : 'local_lab:tier2_post'
    } else {
      if (capabilityTier < 3) {
        return build(
          'deny',
          'tier_insufficient',
          classification.hasMultipart
            ? 'tier:multipart_requires_autonomous'
            : 'tier:mutation_requires_autonomous',
          classification.hasMultipart
            ? 'Multipart uploads require Tier 3 (approval-gated state validation).'
            : `Method ${classification.effectiveMethod} requires Tier 3 (approval-gated state validation).`,
          {
            normalizedOrigin: initialOrigin,
            normalizedPath,
            localLab,
            parsedUrl: url,
            classification,
          },
        )
      }
      const approvalContext: StateChangeApprovalContext = {
        personaHandle: request.personaHandle ?? null,
        body: hasMultipartParts ? null : (request.body ?? null),
        bodyHash: computeStateChangeBodyHash(request.body, request.multipartParts),
        headers: decisionHeaders,
        headersDigest: computeApprovalHeadersDigest(decisionHeaders),
        hasMultipart: classification.hasMultipart,
        multipartKind,
        isRaceBurst: request.isRaceBurst === true,
        hasCompressedBody: classification.hasCompressedBody,
        hasMethodOverride: classification.hasMethodOverride,
        effectiveMethod: classification.effectiveMethod,
        hostFloor,
        ...(request.assignmentId ? { assignmentId: request.assignmentId } : {}),
      }
      if (evaluateConsuming) {
        const approved = grant.isStateChangeApproved
          ? grant.isStateChangeApproved(initialOrigin, normalizedMethod, canonical, approvalContext)
          : localLab
        if (!approved) {
          return build(
            'require_approval',
            'approval_required',
            request.redirectHop ? 'tier3_redirect_approval_required' : 'tier3_approval_required',
            request.redirectHop
              ? `Approval required for state-changing redirect ${classification.effectiveMethod} ${canonical}.`
              : `Tier 3 operator approval required for ${classification.effectiveMethod} ${initialOrigin}${canonical}`,
            {
              normalizedOrigin: initialOrigin,
              normalizedPath,
              localLab,
              parsedUrl: url,
              classification,
              approvalContext,
            },
          )
        }
        approvedReasonCode = grant.isStateChangeApproved
          ? 'allowed_state_change_approved'
          : 'allowed_local_lab'
        approvedRule = grant.isStateChangeApproved
          ? 'grant:is_state_change_approved'
          : 'local_lab:tier3_default'
      }
    }
  }

  return build('allow', approvedReasonCode, approvedRule, 'Request admitted.', {
    normalizedOrigin: initialOrigin,
    normalizedPath,
    localLab,
    parsedUrl: url,
    classification,
    normalizedHeaders: decisionHeaders,
    ...(ephemeralObservedAuth ? { ephemeralObservedAuth: true } : {}),
  })
}
