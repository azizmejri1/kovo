import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import type { PersonaCaptureSlotPreset } from './persona-capture-slots.ts'
import {
  nextPersonaCaptureSlot,
  personaSlotAction,
  personaSlotsProgressLabel,
} from './persona-capture-slots.ts'
import { personaSlotRows } from './persona-slots.ts'
import type { ProjectLoaderData } from './types.ts'

interface Props {
  slots: ProjectLoaderData['personaSlots']
  /** Open the persona wizard pre-seeded for an unfilled slot. */
  onCapture: (preset: PersonaCaptureSlotPreset) => void
  /** Open the filled account (by handle) whose only gap is an unknown tenant. */
  onSetTenant: (handle: string) => void
  disabled?: boolean
}

/** Owner A / Member A / Owner B readiness for cross-account checks, derived from the crawler's own selector. */
export function PersonaSlotsReadiness({ slots, onCapture, onSetTenant, disabled = false }: Props) {
  const rows = personaSlotRows(slots)
  const next = nextPersonaCaptureSlot(slots)
  return (
    <div data-slot="persona-slots-strip" className="mb-3 flex min-w-0 flex-col gap-1.5">
      <p
        data-slot="persona-slots-progress"
        className="m-0 text-[12px] text-fg-subtle [overflow-wrap:anywhere]"
      >
        {personaSlotsProgressLabel(slots)}
      </p>
      <div
        data-slot="persona-slots"
        aria-label="Cross-account readiness"
        className="grid grid-cols-3 gap-2 max-[720px]:grid-cols-1"
      >
        {rows.map(row => {
          const action = personaSlotAction(slots, row.key)
          const isNext = row.key === next
          return (
            <div
              key={row.key}
              data-slot="persona-slot"
              data-slot-key={row.key}
              data-slot-ready={row.ready ? 'true' : 'false'}
              data-slot-next={isNext ? 'true' : undefined}
              className={[
                'flex min-w-0 flex-col gap-1 rounded-[7px] border bg-sunk px-3 py-2',
                isNext ? 'border-accent-line' : 'border-line',
              ].join(' ')}
            >
              <div className="flex min-w-0 items-center justify-between gap-2">
                <span className="text-[12px] font-semibold text-fg">{row.label}</span>
                <Badge variant={row.ready ? 'ok' : 'warn'}>{row.ready ? 'Ready' : 'Missing'}</Badge>
              </div>
              <span
                className="min-w-0 truncate font-mono text-[11.5px] text-fg-muted"
                title={row.value}
              >
                {row.value}
              </span>
              {!row.ready && (
                <span className="text-[11.5px] text-fg-subtle [overflow-wrap:anywhere]">
                  {row.hint}
                </span>
              )}
              {action.kind !== 'ready' && (
                <Button
                  type="button"
                  variant="outline"
                  data-slot="persona-slot-capture"
                  className="mt-1 h-auto min-h-[26px] self-start whitespace-normal py-1 text-left shadow-none"
                  disabled={disabled}
                  onClick={() =>
                    action.kind === 'capture'
                      ? onCapture(action.preset)
                      : onSetTenant(action.handle)
                  }
                >
                  {action.buttonLabel}
                </Button>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
