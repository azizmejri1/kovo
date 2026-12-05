import { resolveCname } from 'node:dns/promises'
import { normalizeHostname } from './subdomain-discovery-hosts.ts'

const MAX_CNAME_CHAIN_DEPTH = 5

export function combineSignals(signal: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs)
  return signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal
}

export async function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return
  await new Promise<void>(resolve => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    timer.unref?.()
    const onAbort = () => {
      clearTimeout(timer)
      resolve()
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  fallback: T,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      promise,
      new Promise<T>(resolve => {
        timer = setTimeout(() => resolve(fallback), timeoutMs)
        timer.unref?.()
      }),
    ])
  } catch {
    return fallback
  } finally {
    if (timer) clearTimeout(timer)
  }
}

export async function resolveCnameChain(
  hostname: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<string[]> {
  const chain: string[] = []
  const visited = new Set<string>([normalizeHostname(hostname)])
  let current = normalizeHostname(hostname)
  for (let depth = 0; depth < MAX_CNAME_CHAIN_DEPTH; depth += 1) {
    if (signal?.aborted) break
    const hops = await withTimeout(
      resolveCname(current).catch(() => [] as string[]),
      timeoutMs,
      [] as string[],
    )
    const next = hops.map(normalizeHostname).find(h => h && !visited.has(h))
    if (!next) break
    visited.add(next)
    chain.push(next)
    current = next
  }
  return chain
}

export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length)
  let nextIdx = 0
  const runners = Array.from(
    { length: Math.min(Math.max(1, concurrency), items.length) },
    async () => {
      while (nextIdx < items.length) {
        const idx = nextIdx
        nextIdx += 1
        results[idx] = await worker(items[idx]!)
      }
    },
  )
  await Promise.all(runners)
  return results
}
