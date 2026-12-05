/** Repo identity and per-repo operation locks (split from `github-repo-sync.ts`). */
import { resolve } from 'node:path'

const repoFullNamePattern = /^[a-zA-Z0-9_.-]{1,100}\/[a-zA-Z0-9_.-]{1,100}$/

const repoLockTails = new Map<string, Promise<void>>()
const activeRepoLockKeys = new Set<string>()

function repoLockKey(targetRootDir: string, fullName: string): string {
  return `${resolve(targetRootDir)}::${fullName.toLowerCase()}`
}

export function isRepoOperationLocked(targetRootDir: string, repoSlug: string): boolean {
  const { fullName } = parseRepoFullName(repoSlug)
  return activeRepoLockKeys.has(repoLockKey(targetRootDir, fullName))
}

/**
 * Serialize concurrent clone/resync/unlink operations for the same `(cloneRoot, owner/repo)` key.
 * Waiters observe `options.signal` while queued without breaking serialization for subsequent callers.
 */
export async function withRepoOperationLock<T>(
  targetRootDir: string,
  repoSlug: string,
  fn: () => Promise<T> | T,
  options: { signal?: AbortSignal } = {},
): Promise<T> {
  options.signal?.throwIfAborted()
  const { fullName } = parseRepoFullName(repoSlug)
  const key = repoLockKey(targetRootDir, fullName)
  const previous = repoLockTails.get(key)

  let release!: () => void
  const current = new Promise<void>(resolvePromise => {
    release = resolvePromise
  })
  const tail = (previous ?? Promise.resolve()).then(() => current)
  repoLockTails.set(key, tail)

  const waitForTurn = async (): Promise<void> => {
    if (!previous) return
    const signal = options.signal
    if (!signal) {
      await previous
      return
    }
    if (signal.aborted) {
      throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError')
    }
    await new Promise<void>((resolveWait, rejectWait) => {
      const onAbort = () => {
        rejectWait(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'))
      }
      signal.addEventListener('abort', onAbort, { once: true })
      previous.then(
        () => {
          signal.removeEventListener('abort', onAbort)
          resolveWait()
        },
        () => {
          signal.removeEventListener('abort', onAbort)
          resolveWait()
        },
      )
    })
  }

  let acquired = false
  try {
    await waitForTurn()
    options.signal?.throwIfAborted()
    acquired = true
    activeRepoLockKeys.add(key)
    return await fn()
  } finally {
    if (acquired) {
      activeRepoLockKeys.delete(key)
    }
    release()
    if (repoLockTails.get(key) === tail) {
      repoLockTails.delete(key)
    }
  }
}

export function parseRepoFullName(rawName: string): {
  fullName: string
  owner: string
  repo: string
} {
  const fullName = rawName.trim()
  if (!repoFullNamePattern.test(fullName) || fullName.includes('..')) {
    throw new Error(`Invalid GitHub repository name: "${fullName}". Expected "owner/repo".`)
  }
  const [owner, repo] = fullName.split('/')
  if (
    !owner ||
    !repo ||
    owner === '.' ||
    owner === '..' ||
    repo === '.' ||
    repo === '..' ||
    owner.startsWith('-') ||
    repo.startsWith('-')
  ) {
    throw new Error(`Invalid GitHub repository name: "${fullName}". Expected "owner/repo".`)
  }
  return { fullName, owner, repo }
}
