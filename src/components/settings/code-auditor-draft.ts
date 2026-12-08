/** Settings → Code Auditor backend: the card's draft model (pure, no React) over the persisted backend setting. */
import type {
  CodeAuditorBackendKind,
  CodeAuditorBackendSettings,
  CodeAuditorCliProvider,
  CodeAuditorEscalationSetting,
} from '../../shared/code-auditor-settings.ts'

/** Every mode's fields live in one draft, so switching modes never loses what the operator typed. */
export interface AuditorDraft {
  kind: CodeAuditorBackendKind
  profileId: string
  escalation: CodeAuditorEscalationSetting
  provider: CodeAuditorCliProvider
  model: string
  bridgeAddr: string
}

export type EditAuditorDraft = (patch: Partial<AuditorDraft>) => void

const BLANK: Omit<AuditorDraft, 'kind'> = {
  profileId: '',
  escalation: 'selective',
  provider: 'claude',
  model: '',
  bridgeAddr: '',
}
export const toAuditorDraft = (settings: CodeAuditorBackendSettings): AuditorDraft => ({
  ...BLANK,
  ...settings,
})

export function toAuditorSettings(d: AuditorDraft): CodeAuditorBackendSettings {
  if (d.kind === 'profile')
    return { kind: 'profile', profileId: d.profileId, escalation: d.escalation }
  if (d.kind === 'cli_bridge') {
    return {
      kind: 'cli_bridge',
      provider: d.provider,
      model: d.model.trim(),
      bridgeAddr: d.bridgeAddr.trim(),
      escalation: d.escalation,
    }
  }
  return { kind: 'default' }
}

/** Drafts compare by the settings they would save, so typing in a hidden mode's fields never marks the card dirty. */
export const sameAuditorDraft = (a: AuditorDraft, b: AuditorDraft) =>
  JSON.stringify(toAuditorSettings(a)) === JSON.stringify(toAuditorSettings(b))
