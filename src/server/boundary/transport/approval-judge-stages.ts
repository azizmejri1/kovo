import {
  evaluateLeaseEligibility,
  isPrefixApprovalPattern,
  matchesApprovedEndpointPattern,
} from '../../approval-pattern.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import { evaluateScopeRequest, isReadOnlyHttpMethod } from '../../core/scope/policy.ts'
import type { MethodOverrideDetection } from '../../core/scope/policy.ts'
import type { Tier3ApprovalInput } from './approval-judge.ts'
import type { ApprovalRequestFacts, Tier3ApprovalEvaluation } from './approval-judge-types.ts'
import {
  BENIGN_UNAUTH_ENDPOINT_PATTERN,
  detectNonOverridableEscalationReason,
  detectRouteStructuralEscalationReason,
  isEmptyOrTrivialBody,
  isGraphqlReadOnlyQuery,
  isReadOnlySearchPost,
} from './approval-judge-request-shape.ts'
import { filterPatternsForScopeRevision } from './approval-judge-state-change.ts'

function parseIpv4Host(host: string): [number, number, number, number] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
  if (!match) return null
  const octets = match.slice(1).map(Number) as [number, number, number, number]
  if (octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) return null
  return octets
}

/**
 * Zero-trust origin binding for local-lab auto-approval (invariant: a project labeled
 * `local-lab` must still never auto-approve probes against an external hostname).
 *
 * Accepted: loopback (127.0.0.0/8, localhost, ::1), RFC1918 lab/container subnets
 * (10/8, 172.16/12, 192.168/16), and single-label Docker/LabRunner service aliases
 * such as `app` or `kovo-lab-web-1a2b3c4d5e`.
 *
 * Rejected: public hostnames (`EVIL.example.com`), public IPs, link-local/metadata
 * addresses (169.254.0.0/16, fe80::/10), unspecified/other special-use ranges.
 */
export function isLocalLabAutoApprovalOrigin(origin: string): boolean {
  let url: URL
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(origin) ? origin : `http://${origin}`)
  } catch {
    return false
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
  if (url.username || url.password) return false
  const host = url.hostname.toLowerCase()
  if (!host) return false
  if (host === 'localhost' || host === '::1' || host === '[::1]') return true

  const v4 = parseIpv4Host(host)
  if (v4) {
    const [a, b] = v4
    if (a === 127) return true
    if (a === 10) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    // 169.254.0.0/16 is link-local (cloud metadata); never an authorized lab target.
    return false
  }

  // IPv6 lab containers would be ULA/link-local; only the explicit loopback form is allowed above.
  if (host.includes(':')) return false

  // Single-label hostname: Docker network alias / LabRunner container name. These are only
  // resolvable on the isolated lab network, never a public FQDN.
  return !host.includes('.') && /^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?$/.test(host)
}

/**
 * Stage 0 of `evaluateTier3Approval`: the v6 environment contract decides every non-ephemeral run.
 * Returns `null` when the run is ephemeral (legacy approval flow continues).
 */
export function evaluateEnvironmentContractStage(
  input: Tier3ApprovalInput,
  method: string,
  pathAndQuery: string,
  override: MethodOverrideDetection,
): Tier3ApprovalEvaluation | null {
  // 0. v6 environment contract — the primary safety decision for non-ephemeral runs.
  //    No keyword scan, no LLM, and no blocking human popup: the environment either permits the
  //    request shape or refuses it. Operator opt-in patterns are handled by durable leases at the
  //    broker boundary, not by re-opening a per-request popup here.
  if (input.mode && input.mode !== 'ephemeral_lab') {
    const decision = evaluateScopeRequest(
      {
        mode: input.mode,
        targetOrigins: [input.origin],
        routeDenylist: input.routeDenylist ?? [],
        ...(input.confirmedGraphqlEndpoints !== undefined
          ? { confirmedGraphqlEndpoints: input.confirmedGraphqlEndpoints }
          : {}),
        tenantTag: input.tenantTag ?? null,
      },
      {
        origin: input.origin,
        method,
        pathAndQuery,
        body: input.bodyPreview ?? null,
        ...(input.headers !== undefined ? { headers: input.headers } : {}),
        hook: input.hook ?? null,
      },
    )
    if (decision.allowed) {
      if (override.hasOverride && input.policy !== 'yolo') {
        return {
          decision: 'escalate_human',
          decidedBy: 'operator',
          riskLevel: 'high',
          reason: `HTTP method-override carriers (${override.carriers.join(', ')} -> ${override.effectiveMethod}) always require explicit human approval.`,
          usedLlm: false,
          stage: 'hard_escalation',
        }
      }
      const readOnly =
        !override.hasOverride &&
        isReadOnlyHttpMethod(override.effectiveMethod, input.bodyPreview ?? null)
      return {
        decision: 'approve',
        decidedBy: 'auto-review:environment',
        riskLevel: 'low',
        reason: readOnly
          ? 'Read-only request permitted by the environment contract.'
          : decision.reason,
        usedLlm: false,
        stage: 'environment_contract',
      }
    }
    return {
      decision: 'deny',
      decidedBy: 'auto-review:environment',
      riskLevel: input.mode === 'prod_readonly' ? 'high' : 'medium',
      reason: decision.reason,
      usedLlm: false,
      stage: 'environment_contract',
    }
  }
  return null
}

/** Stages 1-3a of `evaluateTier3Approval`: strict, yolo, and authorized local-lab policies. */
export function evaluatePolicyStage(input: Tier3ApprovalInput): Tier3ApprovalEvaluation | null {
  // 1. Strict policy: always escalate to human operator
  if (input.policy === 'strict') {
    return {
      decision: 'escalate_human',
      decidedBy: 'operator',
      riskLevel: 'medium',
      reason: 'Strict manual HITL policy enabled.',
      usedLlm: false,
      stage: 'strict',
    }
  }

  // 2. YOLO policy: auto-approve all in-scope Tier 3 probes (broker invariants still apply)
  if (input.policy === 'yolo') {
    return {
      decision: 'approve',
      decidedBy: 'auto-yolo',
      riskLevel: 'low',
      reason: 'YOLO autonomous mode (all hard broker invariants enforced).',
      usedLlm: false,
      stage: 'yolo',
    }
  }

  // 3. Auto-Review policy (Default — 2-Stage Hybrid Gate)

  // 3a. Authorized local-lab auto-approval — ONLY for environment === 'local-lab' AND a
  //     resolved loopback / lab-internal origin. The KOVO_ALLOW_LOCAL_LAB flag alone can
  //     never relax approvals for public or unspecified environments, and an external hostname
  //     mislabeled as local-lab falls through to the public hard-escalation rules below.
  //     Hard broker invariants (destructive denylist, webshell filter, private-IP/metadata SSRF
  //     guards, RPS/budget caps) stay fully enforced; this gate only replaces the human approval.
  if (input.environment === 'local-lab' && isLocalLabAutoApprovalOrigin(input.origin)) {
    return {
      decision: 'approve',
      decidedBy: 'auto-review:local-lab',
      riskLevel: 'medium',
      reason:
        'Authorized local-lab auto-approval for loopback/lab-internal origin (broker destructive-payload, webshell, SSRF metadata and RPS invariants still enforced).',
      usedLlm: false,
      stage: 'local_lab',
    }
  }
  return null
}

/**
 * Stages 1A (non-overridable) and 1B (active bounded operator approval lease) of
 * `evaluateTier3Approval`, evaluated over the canonical host-assembled request facts.
 */
export function evaluateOperatorLeaseStage(
  input: Tier3ApprovalInput,
  facts: ApprovalRequestFacts,
  method: string,
  pathAndQuery: string,
): Tier3ApprovalEvaluation | null {
  const effectiveHostFloor = facts.hostFloor

  // Stage 1A (non-overridable) — RCE proof, concurrent race bursts, method-override carriers,
  // compressed/over-cap bodies, and malformed multipart uploads ALWAYS escalate to a human
  // operator and can never be bypassed by an operator lease/pattern or Stage 2 normalization.
  const nonOverridableReason = detectNonOverridableEscalationReason({
    method,
    pathAndQuery,
    bodyPreview: input.bodyPreview,
    headers: input.headers,
    hasMultipart: facts.hasMultipart,
    isRceProof: facts.isRceProof,
    isRaceBurst: facts.isRaceBurst,
    hasCompressedBody: facts.hasCompressedBody,
    hasMethodOverride: facts.hasMethodOverride,
  })
  if (nonOverridableReason) {
    return {
      decision: 'escalate_human',
      decidedBy: 'operator',
      riskLevel: 'high',
      hostFloor: effectiveHostFloor,
      reason: nonOverridableReason,
      usedLlm: false,
      stage: 'hard_escalation',
    }
  }

  // Stage 1B — Active bounded operator approval lease (`R3-03` + `R4-H-1`).
  // Durable authorization is NEVER granted from an unbounded `approvedPatterns` list alone:
  // every match MUST validate through `leaseAuthorizes` (checking TTL expiry, `maxUses`,
  // persona binding, strict `scopeRevision`, and `evaluateLeaseEligibility`).
  if (
    !facts.isRceProof &&
    !facts.isRaceBurst &&
    !facts.hasMethodOverride &&
    input.leaseAuthorizes
  ) {
    const stage1bMatchContext: LeaseMatchContext = {
      origin: input.origin,
      body: facts.bodyPreview ?? null,
      ...(facts.headers !== undefined ? { headers: facts.headers } : {}),
      hasMultipart: facts.hasMultipart,
      multipartKind: facts.multipartKind,
      isRceProof: facts.isRceProof,
      isRaceBurst: facts.isRaceBurst,
      hasCompressedBody: facts.hasCompressedBody,
      hasMethodOverride: facts.hasMethodOverride,
      effectiveMethod: facts.effectiveMethod,
      ...(facts.isStructuralMutation !== undefined
        ? { isStructuralMutation: facts.isStructuralMutation }
        : {}),
      ...(facts.mutationKind !== undefined ? { mutationKind: facts.mutationKind } : {}),
      hostFloor: effectiveHostFloor,
      environmentMode: facts.environmentMode ?? input.mode ?? null,
      ...(facts.confirmedGraphqlEndpoints !== undefined
        ? { confirmedGraphqlEndpoints: facts.confirmedGraphqlEndpoints }
        : {}),
      allowExplicitRouteStructural: true,
    }
    if (input.approvedPatterns !== undefined) {
      const scopedPatterns = filterPatternsForScopeRevision(
        input.approvedPatterns,
        input.scopeRevision,
      )
      const matchedPattern = matchesApprovedEndpointPattern(
        { origin: input.origin, method: facts.effectiveMethod, pathAndQuery },
        scopedPatterns,
        stage1bMatchContext,
      )
      if (matchedPattern) {
        const patternScope = isPrefixApprovalPattern(matchedPattern.pathPattern)
          ? 'prefix'
          : 'route'
        const elig = evaluateLeaseEligibility({
          ...stage1bMatchContext,
          scope: patternScope,
          method: facts.effectiveMethod,
          pathAndQuery,
          routePattern: matchedPattern.pathPattern,
        })
        if (
          elig.eligible &&
          input.leaseAuthorizes(
            input.origin,
            facts.effectiveMethod,
            pathAndQuery,
            input.personaHandle ?? null,
            stage1bMatchContext,
          )
        ) {
          return {
            decision: 'approve',
            decidedBy: 'auto-review:rule',
            riskLevel: 'low',
            hostFloor: effectiveHostFloor,
            reason: `Matched run-scoped approved endpoint pattern (${matchedPattern.method} ${matchedPattern.pathPattern}).`,
            usedLlm: false,
            stage: 'approved_pattern',
          }
        }
      }
    } else if (
      input.leaseAuthorizes(
        input.origin,
        facts.effectiveMethod,
        pathAndQuery,
        input.personaHandle ?? null,
        stage1bMatchContext,
      )
    ) {
      return {
        decision: 'approve',
        decidedBy: 'auto-review:rule',
        riskLevel: 'low',
        hostFloor: effectiveHostFloor,
        reason: `Authorized by active bounded operator approval lease (${facts.effectiveMethod} ${pathAndQuery}).`,
        usedLlm: false,
        stage: 'approved_pattern',
      }
    }
  }
  return null
}

/**
 * Stage 1A (route-level) structural escalation and Stage 1C deterministic benign fast path of
 * `evaluateTier3Approval` (zero LLM cost).
 */
export function evaluateRouteAndFastPathStage(
  input: Tier3ApprovalInput,
  method: string,
  pathAndQuery: string,
  override: MethodOverrideDetection,
): Tier3ApprovalEvaluation | null {
  // Stage 1A (route-level) — Unapproved DELETE and multipart uploads escalate to a human operator
  // until the operator approves that route (or switches to Autonomous / yolo).
  const routeEscalationReason = detectRouteStructuralEscalationReason({
    method,
    pathAndQuery,
    bodyPreview: input.bodyPreview,
    headers: input.headers,
    hasMultipart: input.hasMultipart,
  })
  if (routeEscalationReason) {
    return {
      decision: 'escalate_human',
      decidedBy: 'operator',
      riskLevel: 'high',
      reason: routeEscalationReason,
      usedLlm: false,
      stage: 'hard_escalation',
    }
  }

  // Stage 1C — Deterministic Benign Fast-Path (zero LLM cost)
  if (method === 'POST' && !override.hasOverride && !input.isRaceBurst) {
    if (
      isGraphqlReadOnlyQuery(pathAndQuery, input.bodyPreview, input.headers, {
        ...(input.confirmedGraphqlEndpoints !== undefined
          ? { confirmedEndpoints: input.confirmedGraphqlEndpoints }
          : {}),
        origin: input.origin,
        method,
      })
    ) {
      return {
        decision: 'approve',
        decidedBy: 'auto-review:rule',
        riskLevel: 'low',
        reason: 'Auto-approved read-only GraphQL query/introspection probe.',
        usedLlm: false,
        stage: 'benign_fast_path',
      }
    }

    if (isReadOnlySearchPost(pathAndQuery, input.bodyPreview)) {
      return {
        decision: 'approve',
        decidedBy: 'auto-review:rule',
        riskLevel: 'low',
        reason: 'Auto-approved idempotent read-only search/filter POST probe.',
        usedLlm: false,
        stage: 'benign_fast_path',
      }
    }

    if (!input.personaHandle) {
      if (isEmptyOrTrivialBody(input.bodyPreview)) {
        return {
          decision: 'approve',
          decidedBy: 'auto-review:rule',
          riskLevel: 'low',
          reason: 'Auto-approved unauthenticated empty-body POST auth-enforcement probe.',
          usedLlm: false,
          stage: 'benign_fast_path',
        }
      }
      if (BENIGN_UNAUTH_ENDPOINT_PATTERN.test(pathAndQuery)) {
        return {
          decision: 'approve',
          decidedBy: 'auto-review:rule',
          riskLevel: 'low',
          reason: 'Auto-approved unauthenticated auth/inference boundary POST probe.',
          usedLlm: false,
          stage: 'benign_fast_path',
        }
      }
    }
  }
  return null
}
