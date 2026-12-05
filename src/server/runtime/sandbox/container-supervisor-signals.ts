/**
 * Signal / crash reaping hooks for lab container supervisors. Supervisors that hold an active run
 * join `ACTIVE_SUPERVISORS`; SIGINT/SIGTERM/SIGHUP/exit synchronously reap them all.
 */

export const ACTIVE_SUPERVISORS = new Set<{ reapSyncAll(): void }>()
let supervisorSignalHooksInstalled = false

export interface LabSignalHookTarget {
  once(event: 'exit', listener: () => void): unknown
  prependOnceListener(event: 'SIGINT' | 'SIGTERM' | 'SIGHUP', listener: () => void): unknown
  listenerCount(event: 'SIGINT' | 'SIGTERM' | 'SIGHUP'): number
  removeListener(event: 'exit' | 'SIGINT' | 'SIGTERM' | 'SIGHUP', listener: () => void): unknown
}

export interface LabSignalHookOptions {
  reap?: () => void
  reraise?: (signal: 'SIGINT' | 'SIGTERM' | 'SIGHUP') => void
  target?: LabSignalHookTarget
}

export function bindLabSignalHooks(options: LabSignalHookOptions = {}): { dispose(): void } {
  const reap =
    options.reap ??
    (() => {
      for (const supervisor of ACTIVE_SUPERVISORS) supervisor.reapSyncAll()
    })
  const reraise =
    options.reraise ??
    ((signal: 'SIGINT' | 'SIGTERM' | 'SIGHUP') => {
      try {
        process.kill(process.pid, signal)
      } catch {
        // Ignore: the process is already exiting.
      }
    })
  const target = options.target ?? process
  const signalHandlers: Array<['SIGINT' | 'SIGTERM' | 'SIGHUP', () => void]> = []
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
    const handler = () => {
      reap()
      // Only re-deliver the signal when no sibling graceful-shutdown listener remains registered
      // (so HTTP server, SQLite WAL, and worker-backend cleanup handlers are never preempted).
      if (target.listenerCount(signal) === 0) {
        reraise(signal)
      }
    }
    signalHandlers.push([signal, handler])
    target.prependOnceListener(signal, handler)
  }
  const onExit = () => reap()
  target.once('exit', onExit)
  return {
    dispose() {
      for (const [signal, handler] of signalHandlers) {
        target.removeListener(signal, handler)
      }
      target.removeListener('exit', onExit)
    },
  }
}

export function installSupervisorSignalHooks(): void {
  if (supervisorSignalHooksInstalled) return
  supervisorSignalHooksInstalled = true
  bindLabSignalHooks()
}
