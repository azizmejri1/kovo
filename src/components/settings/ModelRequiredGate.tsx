import { useState } from 'react'
import type { ReactNode } from 'react'
import { listModels } from '../../actions.ts'
import type { PublicModelProfile } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { ModelProfileSheet } from './ModelProfileSheet.tsx'

/** Shared copy for every "no enabled model profile" scan gate (New run, Re-run, scope approval, resume). */
export const MODEL_REQUIRED_TITLE = 'Add an AI model provider to start scanning'
export const MODEL_REQUIRED_BODY =
  'Kovo requires an enabled LLM model profile (e.g. OpenRouter, OpenAI, Anthropic, or local Ollama/vLLM) to run scans.'
export const CONFIGURE_MODEL_LABEL = 'Configure a model'

/**
 * In-place Quick-Add Model flow: opens `ModelProfileSheet` over the current view (no navigation, so
 * the caller's form state survives) and runs `onConfigured` after a profile is saved so the caller can
 * refresh `hasModel` and unlock its scan CTA.
 */
export function useQuickAddModel(onConfigured: () => unknown) {
  const [open, setOpen] = useState(false)
  const [opening, setOpening] = useState(false)
  const [profiles, setProfiles] = useState<PublicModelProfile[]>([])

  async function openSheet() {
    if (open || opening) return
    setOpening(true)
    try {
      // Existing (possibly disabled) profiles only seed unique-name/priority suggestions; if the
      // list cannot be read, the sheet still opens and the save path reports any real error.
      setProfiles(await listModels())
    } catch (err) {
      console.warn('Quick-add model: could not load existing model profiles.', err)
      setProfiles([])
    } finally {
      setOpening(false)
    }
    setOpen(true)
  }

  const sheet = (
    <ModelProfileSheet
      open={open}
      editing={undefined}
      profiles={profiles}
      onClose={() => setOpen(false)}
      onSaved={async () => {
        setOpen(false)
        await onConfigured()
      }}
    />
  )

  return { open, opening, openSheet: () => void openSheet(), sheet }
}

/** Restrained amber inline callout explaining why scanning is blocked. */
export function ModelRequiredCallout({ className, action }: { className?: string; action?: ReactNode }) {
  return (
    <div
      role="status"
      data-testid="model-required-callout"
      className={cn(
        'flex items-start gap-2.5 rounded-lg border border-warn-line bg-warn-soft px-3 py-2.5 text-[12px] leading-[17px] text-fg',
        className,
      )}
    >
      <Icon name="alert" size={14} className="mt-0.5 flex-none text-warn" />
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="font-medium text-fg">{MODEL_REQUIRED_TITLE}</span>
        <span className="text-fg-muted">{MODEL_REQUIRED_BODY}</span>
      </div>
      {action != null && <div className="flex flex-none items-center self-center">{action}</div>}
    </div>
  )
}
