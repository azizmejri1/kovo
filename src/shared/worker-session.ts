/**
 * Isomorphic worker-session transcript DTOs (`D3=A`) consumed by the run inspector UI without
 * importing `src/server/**`.
 *
 * Type-only mirrors of `src/server/worker-session-reader.ts`; structural parity is enforced at
 * compile time by `tests/golden-run-event-dto.test.ts`. Change both sides together.
 */

export interface WorkerSessionToolCall {
  id: string
  name: string
  argsPreview: string
  status: 'ok' | 'error' | 'finding' | 'pending'
  durationMs?: number
  resultPreview?: string
}

export interface WorkerSessionTurn {
  turn: number
  timestamp?: number
  durationMs?: number
  thinking?: string
  text?: string
  tools: WorkerSessionToolCall[]
}

export interface WorkerShellArtifact {
  id: string
  kind: string
  title: string
  createdAt: number
  command?: string
  exitStatus?: number
  stdout?: string
  stderr?: string
  preview?: string
}

export interface WorkerSessionData {
  workerId: string
  sessionId: string
  turns: WorkerSessionTurn[]
  artifacts: WorkerShellArtifact[]
}
