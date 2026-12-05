/**
 * Matrix-sweep slot transport: one request bounded by a per-request timeout and the run abort signal (split from
 * `matrix-sweep.ts`; the sweep's wall time is still governed by the caller deadline / `shouldStop`).
 */
import type {
  MatrixSweepHttpRequest,
  MatrixSweepHttpResponse,
  MatrixSweepTransport,
} from './matrix-sweep.ts'

export async function sendWithTimeout(
  transport: MatrixSweepTransport,
  req: MatrixSweepHttpRequest,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<MatrixSweepHttpResponse> {
  if (signal?.aborted)
    throw Object.assign(new Error('matrix sweep aborted'), { name: 'AbortError' })
  let timer: ReturnType<typeof setTimeout> | undefined, onAbort: (() => void) | undefined
  try {
    return await new Promise<MatrixSweepHttpResponse>((resolve, reject) => {
      timer = setTimeout(
        () =>
          reject(
            Object.assign(new Error(`matrix sweep request timed out after ${timeoutMs}ms`), {
              name: 'TimeoutError',
            }),
          ),
        timeoutMs,
      )
      timer.unref?.()
      if (signal) {
        onAbort = () =>
          reject(Object.assign(new Error('matrix sweep aborted'), { name: 'AbortError' }))
        signal.addEventListener('abort', onAbort, { once: true })
      }
      transport(req).then(resolve, reject)
    })
  } finally {
    if (timer !== undefined) clearTimeout(timer)
    if (signal && onAbort) signal.removeEventListener('abort', onAbort)
  }
}
