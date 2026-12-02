/**
 * Zero-LLM sim harness: the in-process stub `WorkerBackend` shared by the v9 live-wiring / e2e / cassette suites.
 *
 * Kill-v8 Stage 2 deleted the v8 flight simulator (`createFlightSim` seeded chain steps straight into
 * `investigation` to drive v8 specialist workers; pure v9 owns every live run, so that loop no longer exists).
 * v9 suites drive a REAL `Execution` with this stub backend + `tests/sim/mock-provider.ts` instead.
 */
import type { WorkerBackend, WorkerSession } from '../../src/server/runtime/sandbox/worker-backend.ts'

/** In-process no-op worker backend: Execution's HTTP tools go through the real broker; sandbox calls are inert. */
export function createStubWorkerBackend(): WorkerBackend {
  const staticAst = (req: { engine: string; repo: string; file: string; startLine: number; endLine: number }) => ({
    verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine,
    matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1,
  })
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async openSession(): Promise<WorkerSession> {
      return {
        stage: async name => `/evidence/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => staticAst(req) as Awaited<ReturnType<WorkerSession['verifyStaticAst']>>,
        close: async () => undefined,
      }
    },
    async verifyStaticAst(_aid, req) { return staticAst(req) as Awaited<ReturnType<WorkerBackend['verifyStaticAst']>> },
  }
}
