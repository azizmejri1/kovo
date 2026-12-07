import { Badge } from '../ui/badge.tsx'
import { personaSlotRows } from './persona-slots.ts'
import type { ProjectLoaderData } from './types.ts'

/** Owner A / Member A / Owner B readiness for cross-account checks, derived from the crawler's own selector. */
export function PersonaSlotsReadiness({ slots }: { slots: ProjectLoaderData['personaSlots'] }) {
  const rows = personaSlotRows(slots)
  return (
    <div
      data-slot="persona-slots"
      aria-label="Cross-account readiness"
      className="mb-3 grid grid-cols-3 gap-2 max-[720px]:grid-cols-1"
    >
      {rows.map(row => (
        <div
          key={row.key}
          data-slot="persona-slot"
          data-slot-ready={row.ready ? 'true' : 'false'}
          className="flex min-w-0 flex-col gap-1 rounded-[7px] border border-line bg-sunk px-3 py-2"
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
        </div>
      ))}
    </div>
  )
}
