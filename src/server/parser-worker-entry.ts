/**
 * Isolated worker_threads entrypoint for untrusted CPU/memory-bound parsing tasks (H-33..H-39).
 *
 * Runs inside a V8 isolate bounded by `resourceLimits` and terminated on wall-clock timeout by
 * `UntrustedComputePool`. Never reads host `process.env` or executes dynamic code.
 */
import {
  ComposeParseError,
  parseComposeDocument,
  parseComposeEnvFile,
  type ComposeParseOptions,
} from './compose-parse.ts'
import {
  serializeComputeWorkerError,
  serveComputeWorkerTasks,
  type ComputeWorkerTaskError,
} from './core/ports/runtime-discovery.ts'

const MAX_JSON_BYTES = 2 * 1024 * 1024
const MAX_JS_BYTES = 2 * 1024 * 1024

interface ParseComposePayload {
  yamlText: string
  options?: ComposeParseOptions
}

interface ParseComposeEnvPayload {
  content: string
}

interface ParseJsonPayload {
  text: string
  maxBytes?: number
}

interface JsHarvestPayload {
  content: string
  sourceName?: string
  options?: Record<string, unknown>
}

async function executeTask(kind: string, payload: unknown): Promise<unknown> {
  switch (kind) {
    case 'parse_compose': {
      const req = (payload ?? {}) as ParseComposePayload
      if (typeof req.yamlText !== 'string') {
        throw new ComposeParseError('yamlText must be a string')
      }
      const safeOptions: ComposeParseOptions = {
        ...(req.options?.maxServices !== undefined ? { maxServices: req.options.maxServices } : {}),
        ...(req.options?.maxBytes !== undefined ? { maxBytes: req.options.maxBytes } : {}),
        env: req.options?.env && typeof req.options.env === 'object' ? req.options.env : {},
      }
      return parseComposeDocument(req.yamlText, safeOptions)
    }
    case 'parse_compose_env': {
      const req = (payload ?? {}) as ParseComposeEnvPayload
      if (typeof req.content !== 'string') {
        throw new ComposeParseError('compose env content must be a string')
      }
      return parseComposeEnvFile(req.content)
    }
    case 'parse_json': {
      const req = (payload ?? {}) as ParseJsonPayload
      if (typeof req.text !== 'string') {
        throw new Error('JSON input text must be a string')
      }
      const maxBytes = typeof req.maxBytes === 'number' && Number.isFinite(req.maxBytes) && req.maxBytes > 0
        ? Math.min(req.maxBytes, MAX_JSON_BYTES)
        : MAX_JSON_BYTES
      if (Buffer.byteLength(req.text, 'utf8') > maxBytes) {
        throw new Error(`JSON input exceeds maximum size of ${maxBytes} bytes`)
      }
      return JSON.parse(req.text) as unknown
    }
    case 'js_harvest': {
      const req = (payload ?? {}) as JsHarvestPayload
      if (typeof req.content !== 'string') {
        throw new Error('js_harvest content must be a string')
      }
      if (Buffer.byteLength(req.content, 'utf8') > MAX_JS_BYTES) {
        throw new Error(`JS input exceeds maximum size of ${MAX_JS_BYTES} bytes`)
      }
      const { jsHarvest } = await import('../../worker/analyzers.ts')
      return jsHarvest(req.content, typeof req.sourceName === 'string' ? req.sourceName : '', req.options)
    }
    default:
      throw new Error(`Unsupported untrusted compute task kind: ${String(kind)}`)
  }
}

function serializeWorkerError(err: unknown): ComputeWorkerTaskError {
  if (err instanceof ComposeParseError) {
    return {
      name: err.name,
      message: err.message,
      ...(err.lineNumber !== undefined ? { lineNumber: err.lineNumber } : {}),
    }
  }
  return serializeComputeWorkerError(err)
}

// Serves `worker_threads` isolates and disposable `child_process.fork` IPC children (`R2-H-23`),
// which isolate native crashes (e.g. SIGSEGV) and OOMs completely from the host Kovo process.
serveComputeWorkerTasks(executeTask, { serializeError: serializeWorkerError, ipc: true })
