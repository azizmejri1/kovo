import type { z } from 'zod'
import type { providerSettings } from '../../../domain.ts'
import {
  CONSERVATIVE_FALLBACK_PRICING,
  isDefaultFlashModel,
  resolveProfilePricing,
  type ProfilePricingInput,
} from '../../provider-runtime-policy.ts'

function assertNoNullOrNegativePricing(raw: Record<string, unknown>): void {
  for (const field of [
    'inputCostPerMtok',
    'cachedInputCostPerMtok',
    'outputCostPerMtok',
  ] as const) {
    if (!Object.prototype.hasOwnProperty.call(raw, field)) continue
    const val = raw[field]
    if (val === undefined) continue
    if (val === null || typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
      throw new Error(
        `Invalid ${field}: pricing must be a finite non-negative number (null pricing is forbidden because it would disable the hard USD cap).`,
      )
    }
  }
}

export function normalizeModelProfilePricingInput(
  input: z.input<typeof providerSettings>,
  opts: {
    existing?: ProfilePricingInput & { readonly model: string }
    requireExplicitPricing?: boolean
  } = {},
): z.input<typeof providerSettings> {
  const raw = input as Record<string, unknown>
  assertNoNullOrNegativePricing(raw)

  const model = typeof input.model === 'string' ? input.model.trim() : ''
  if (isDefaultFlashModel(model)) {
    return input
  }

  const hasExplicitInput = typeof input.inputCostPerMtok === 'number'
  const hasExplicitOutput = typeof input.outputCostPerMtok === 'number'
  const hasExplicitCached = typeof input.cachedInputCostPerMtok === 'number'

  if (hasExplicitInput && hasExplicitOutput) {
    return {
      ...input,
      cachedInputCostPerMtok: hasExplicitCached
        ? input.cachedInputCostPerMtok
        : input.inputCostPerMtok,
    }
  }

  const sameModelUpdate = Boolean(
    opts.existing && opts.existing.model.trim().toLowerCase() === model.toLowerCase(),
  )
  if (sameModelUpdate && opts.existing) {
    const preserved = resolveProfilePricing(opts.existing)
    return {
      ...input,
      inputCostPerMtok: hasExplicitInput ? input.inputCostPerMtok : preserved.inputCostPerMtok,
      cachedInputCostPerMtok: hasExplicitCached
        ? input.cachedInputCostPerMtok
        : preserved.cachedInputCostPerMtok,
      outputCostPerMtok: hasExplicitOutput ? input.outputCostPerMtok : preserved.outputCostPerMtok,
    }
  }

  if (opts.requireExplicitPricing) {
    throw new Error(
      `Explicit inputCostPerMtok and outputCostPerMtok are required for non-default model profile '${model || 'unknown'}'.`,
    )
  }

  // Non-default model without explicit pricing: apply conservatively high fallback pricing
  // instead of silently inheriting cheap Flash defaults (and never disable the USD cap).
  const fallbackInput = hasExplicitInput
    ? input.inputCostPerMtok!
    : CONSERVATIVE_FALLBACK_PRICING.inputCostPerMtok
  const fallbackOutput = hasExplicitOutput
    ? input.outputCostPerMtok!
    : CONSERVATIVE_FALLBACK_PRICING.outputCostPerMtok
  const fallbackCached = hasExplicitCached
    ? input.cachedInputCostPerMtok!
    : Math.min(fallbackInput, CONSERVATIVE_FALLBACK_PRICING.cachedInputCostPerMtok)

  return {
    ...input,
    inputCostPerMtok: fallbackInput,
    cachedInputCostPerMtok: fallbackCached,
    outputCostPerMtok: fallbackOutput,
  }
}
