import { createFileRoute } from '@tanstack/react-router'
import { eventsResponse } from '../actions/run-events.ts'

export { eventsResponse }

export const Route = createFileRoute('/api/runs/$runId/events')({
  server: { handlers: { GET: ({ request, params }) => eventsResponse(request, params.runId) } },
})
