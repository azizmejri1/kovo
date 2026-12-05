/** Run-scoped `DerivedCapabilityVault` helpers shared by every agent-script proof worker session. */
import type { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'

export function safeVaultRunId(runId: string): string {
  return /^[A-Za-z0-9._-]{1,128}$/.test(runId)
    ? runId
    : runId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 128) || 'run'
}

const REDACTED_CAP_PLACEHOLDER_RE = /^\[redacted:(cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+)\]$/
const guardedVaults = new WeakSet<DerivedCapabilityVault>()

/**
 * Prevent double-run / cross-worker re-sealing from overwriting a real derived secret with its own
 * Layer-1 redaction placeholder (`[redacted:cap:hop_<id>:<slot>]`).
 */
export function guardVaultAgainstPlaceholderReseal(
  vault: DerivedCapabilityVault,
): DerivedCapabilityVault {
  if (guardedVaults.has(vault)) return vault
  guardedVaults.add(vault)
  const origSeal = vault.seal.bind(vault)
  vault.seal = input => {
    const match =
      typeof input.rawValue === 'string'
        ? REDACTED_CAP_PLACEHOLDER_RE.exec(input.rawValue.trim())
        : null
    if (match?.[1]) {
      const existing = vault.getMeta(match[1])
      if (existing && vault.hasActive(existing.handle)) return existing
    }
    return origSeal(input)
  }
  return vault
}
