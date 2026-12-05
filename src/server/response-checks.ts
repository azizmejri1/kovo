import { registerResponseEvidenceBuilder } from './core/ports/runtime-execution-ports.ts'
import { responseEvidence } from './storage/store-session-check-rules.ts'

export { responseEvidence, responseReview } from './storage/store-session-check-rules.ts'

// Runtime prompt builders (`runtime/agent/agent-prompts.ts`) reach the projection through the core port.
registerResponseEvidenceBuilder(responseEvidence)
