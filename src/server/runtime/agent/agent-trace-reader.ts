/**
 * Agentic trace reader for the metrics CLI. Split out of `agent-trace.ts`.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { traceSchemaVersion, type TraceEvent, type TraceManifest } from './agent-trace-schema.ts'

export interface ReadTraceResult {
  dir: string
  manifest: TraceManifest | null
  events: TraceEvent[]
  issues: string[]
}

function isTraceEvent(value: unknown): value is TraceEvent {
  if (!value || typeof value !== 'object') return false
  const record = value as Record<string, unknown>
  return (
    typeof record.seq === 'number' &&
    typeof record.ts === 'number' &&
    (record.type === 'turn' ||
      record.type === 'tool_result' ||
      record.type === 'planner_decision' ||
      record.type === 'lifecycle')
  )
}

/** Read a trace for the metrics CLI. Malformed lines are reported, never thrown. */
export function readTrace(dir: string): ReadTraceResult {
  const issues: string[] = []
  let manifest: TraceManifest | null = null
  try {
    const parsed = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')) as TraceManifest
    manifest = parsed
    if (parsed.traceSchemaVersion !== traceSchemaVersion) {
      issues.push(`manifest schema ${String(parsed.traceSchemaVersion)} != ${traceSchemaVersion}`)
    }
  } catch (error) {
    issues.push(`manifest unreadable: ${error instanceof Error ? error.message : String(error)}`)
  }
  const events: TraceEvent[] = []
  let raw = ''
  try {
    raw = readFileSync(join(dir, 'events.jsonl'), 'utf8')
  } catch (error) {
    issues.push(`events unreadable: ${error instanceof Error ? error.message : String(error)}`)
  }
  for (const [index, line] of raw.split('\n').entries()) {
    if (!line.trim()) continue
    try {
      const parsed: unknown = JSON.parse(line)
      if (!isTraceEvent(parsed)) {
        issues.push(`line ${index + 1}: not a trace event`)
        continue
      }
      events.push(parsed)
    } catch {
      issues.push(`line ${index + 1}: invalid JSON`)
    }
  }
  events.sort((a, b) => a.seq - b.seq)
  return { dir, manifest, events, issues }
}
