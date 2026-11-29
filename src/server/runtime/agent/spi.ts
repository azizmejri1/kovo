/**
 * Agent-session SPI (Wave 2 stream W2-C): composable `TurnMiddleware` + the `AgentSessionEngine`
 * that `runAgentSession` delegates its harness lifecycle through.
 *
 * Lifecycle hooks and their exact semantics (stack order == registration order):
 *   - `beforeTurn`  : before every model request attempt (incl. recovery); middlewares append user
 *                     messages (turn budget / stall-watch / prompt-context / steering directives).
 *   - `afterTurn`   : after every assistant response (turn accounting, trace, settlement progress).
 *   - `onYield`     : on a final plain-text answer; the FIRST middleware returning a continuation wins.
 *   - `beforeTool`  : before a tool executes; the FIRST middleware returning a block reason
 *                     short-circuits the rest (malformed-args guard, settlement gating).
 *   - `afterTool`   : before a tool result commits; middlewares may replace the result (malformed-args
 *                     repair) and every later middleware sees the replacement (telemetry, trace,
 *                     proof settlement / wall-clock continuation).
 *
 * Errors: a middleware failure propagates and stops the remaining middlewares for that hook
 * (`onError: 'propagate'`, default) unless the middleware is an observer (`onError: 'isolate'`),
 * whose failures are swallowed so telemetry/tracing can never break an investigation run.
 * An empty stack registers no harness hooks at all (zero-overhead pass-through).
 */
import { GenerationTask, hook, ToolTask } from '@earendil-works/pi-durable'
import type { GenerationHooks, HookRegistration, SubmissionDraft, ToolExecutionResult, ToolHookCall } from '@earendil-works/pi-durable'

/** Model-context messages of one generation request (pi-durable `GenerationHooks.beforeRequest`). */
export type TurnRequestMessages = Parameters<GenerationHooks['beforeRequest']>[0]['messages']
/** The assistant message delivered to `afterResponse` / `onYield`. */
export type TurnAssistantMessage = Parameters<GenerationHooks['afterResponse']>[0]

export interface TurnUserMessage {
  readonly role: 'user'
  readonly content: string
  readonly timestamp: number
}

export interface BeforeTurnContext {
  /** The request's messages before any middleware appended to it. */
  readonly messages: TurnRequestMessages
  /** Messages appended so far by earlier middlewares (in order). */
  readonly appended: readonly TurnUserMessage[]
  /** Append one user message to this request only. */
  appendUserMessage(content: string): void
}

export interface AfterTurnContext {
  readonly message: TurnAssistantMessage
}

export interface YieldContext {
  readonly answer: TurnAssistantMessage
}

export interface BeforeToolContext {
  readonly call: ToolHookCall
}

export interface AfterToolContext {
  readonly call: ToolHookCall
  /** Current result: the executed result, or the latest middleware replacement. */
  readonly result: ToolExecutionResult
  /** True once any middleware replaced the result. */
  readonly replaced: boolean
  /** Replace the result committed for this call (later middlewares observe it). */
  replaceResult(result: ToolExecutionResult): void
  /** Joined text parts of the current result's output (cached until the next replacement). */
  resultText(): string
}

export interface TurnMiddleware {
  /** Unique, stable name (diagnostics + duplicate detection). */
  readonly name: string
  /** `propagate` (default): a throw aborts the hook; `isolate`: observer failures are swallowed. */
  readonly onError?: 'propagate' | 'isolate'
  beforeTurn?(ctx: BeforeTurnContext): void
  afterTurn?(ctx: AfterTurnContext): void
  /** Return a continuation user message to keep the run going. */
  onYield?(ctx: YieldContext): string | undefined
  /** Return a block reason to refuse the call (short-circuits later middlewares). */
  beforeTool?(ctx: BeforeToolContext): string | undefined
  afterTool?(ctx: AfterToolContext): void
}

/** A validated, frozen, ordered middleware stack. */
export interface TurnMiddlewareStack {
  readonly middleware: readonly TurnMiddleware[]
}

type TurnMiddlewareLayer = TurnMiddleware | readonly TurnMiddleware[] | TurnMiddlewareStack | false | null | undefined

/** Flattens layers (skipping falsy ones) in order and rejects duplicate middleware names. */
export function composeTurnMiddleware(...layers: readonly TurnMiddlewareLayer[]): TurnMiddlewareStack {
  const middleware: TurnMiddleware[] = []
  const names = new Set<string>()
  const add = (m: TurnMiddleware) => {
    if (names.has(m.name)) throw new Error(`Duplicate TurnMiddleware name "${m.name}".`)
    names.add(m.name)
    middleware.push(m)
  }
  for (const layer of layers) {
    if (!layer) continue
    if ('middleware' in layer) layer.middleware.forEach(add)
    else if (Array.isArray(layer)) (layer as readonly TurnMiddleware[]).forEach(add)
    else add(layer as TurnMiddleware)
  }
  return Object.freeze({ middleware: Object.freeze(middleware) })
}

function invoke<T>(m: TurnMiddleware, fn: () => T): T | undefined {
  if (m.onError !== 'isolate') return fn()
  try {
    return fn()
  } catch {
    return undefined
  }
}

/** Runs every `beforeTurn`; returns the full message list when any middleware appended, else undefined. */
export function runBeforeTurnMiddleware(stack: TurnMiddlewareStack, messages: TurnRequestMessages): TurnRequestMessages | undefined {
  const appended: TurnUserMessage[] = []
  const ctx: BeforeTurnContext = {
    messages,
    appended,
    appendUserMessage: content => { appended.push({ role: 'user', content, timestamp: Date.now() }) },
  }
  for (const m of stack.middleware) if (m.beforeTurn) invoke(m, () => m.beforeTurn!(ctx))
  return appended.length ? [...messages, ...appended] : undefined
}

export function runAfterTurnMiddleware(stack: TurnMiddlewareStack, message: TurnAssistantMessage): void {
  const ctx: AfterTurnContext = { message }
  for (const m of stack.middleware) if (m.afterTurn) invoke(m, () => m.afterTurn!(ctx))
}

export function runOnYieldMiddleware(stack: TurnMiddlewareStack, answer: TurnAssistantMessage): string | undefined {
  const ctx: YieldContext = { answer }
  for (const m of stack.middleware) {
    const next = m.onYield ? invoke(m, () => m.onYield!(ctx)) : undefined
    if (next !== undefined) return next
  }
  return undefined
}

export function runBeforeToolMiddleware(stack: TurnMiddlewareStack, call: ToolHookCall): string | undefined {
  const ctx: BeforeToolContext = { call }
  for (const m of stack.middleware) {
    const block = m.beforeTool ? invoke(m, () => m.beforeTool!(ctx)) : undefined
    if (block !== undefined) return block
  }
  return undefined
}

function outputText(output: unknown): string {
  if (typeof output === 'string') return output
  if (!Array.isArray(output)) return ''
  return output
    .filter((part): part is { type: 'text'; text: string } =>
      Boolean(part && typeof part === 'object' && (part as { type?: unknown }).type === 'text'))
    .map(part => part.text)
    .join('\n')
}

/** Runs every `afterTool`; returns the replacement result when any middleware replaced it, else undefined. */
export function runAfterToolMiddleware(stack: TurnMiddlewareStack, call: ToolHookCall, result: ToolExecutionResult): ToolExecutionResult | undefined {
  let current = result
  let replaced = false
  let text: string | undefined
  const ctx: AfterToolContext = {
    call,
    get result() { return current },
    get replaced() { return replaced },
    replaceResult: next => { current = next; replaced = true; text = undefined },
    resultText: () => (text ??= outputText(current.output)),
  }
  for (const m of stack.middleware) if (m.afterTool) invoke(m, () => m.afterTool!(ctx))
  return replaced ? current : undefined
}

/** Settled submission shape the engine's drive loop needs (pi-durable `SettledSubmissionRecord`). */
export interface DrivableSubmissionResult {
  /** Durable submission id (pi-durable brands it as a number). */
  readonly id: number | string
  readonly status: string
  readonly type?: string
  readonly reason?: string
}

export type SessionWaitOutcome<R> = { readonly rotated: true } | { readonly rotated: false; readonly value: R }

/** Host IO for one session drive: conversation submission + wall-clock-aware waiting. */
export interface SessionDriveIO<S, R extends DrivableSubmissionResult> {
  readonly requestId: string
  readonly input: { readonly type: 'input'; readonly content: string }
  submit(draft: SubmissionDraft): Promise<S>
  wait(submission: S): Promise<R>
  /** Races a pending wait against the session's wall-clock rotation / abort. */
  waitWithAbort(pending: Promise<R>): Promise<SessionWaitOutcome<R>>
  /** True once the hard wall-clock rotation fired (and the parent did not abort). */
  isRotated(): boolean
  throwIfAborted(): void
}

export interface AgentSessionEngine {
  readonly id: string
  /** Harness hook registrations for a composed stack (none for an empty stack). */
  createHooks(stack: TurnMiddlewareStack): HookRegistration[]
  /** Submit the initial input and resume interrupted/aborted runs until a terminal result or rotation. */
  drive<S, R extends DrivableSubmissionResult>(io: SessionDriveIO<S, R>): Promise<SessionWaitOutcome<R>>
}

const has = (stack: TurnMiddlewareStack, key: keyof TurnMiddleware) => stack.middleware.some(m => typeof m[key] === 'function')

function createHarnessHooks(stack: TurnMiddlewareStack): HookRegistration[] {
  const hooks: HookRegistration[] = []
  if (has(stack, 'beforeTurn') || has(stack, 'afterTurn') || has(stack, 'onYield')) {
    hooks.push(hook(GenerationTask, {
      beforeRequest(request) {
        const messages = runBeforeTurnMiddleware(stack, request.messages)
        return messages ? { messages } : undefined
      },
      afterResponse(message) { runAfterTurnMiddleware(stack, message) },
      onYield(answer) {
        const next = runOnYieldMiddleware(stack, answer)
        return next === undefined ? undefined : { continue: next }
      },
    }))
  }
  if (has(stack, 'beforeTool') || has(stack, 'afterTool')) {
    hooks.push(hook(ToolTask, {
      beforeTool(call) {
        const block = runBeforeToolMiddleware(stack, call)
        return block === undefined ? undefined : { block }
      },
      afterTool(call, result) { return runAfterToolMiddleware(stack, call, result) },
    }))
  }
  return hooks
}

async function driveSession<S, R extends DrivableSubmissionResult>(io: SessionDriveIO<S, R>): Promise<SessionWaitOutcome<R>> {
  const initial = await io.waitWithAbort(io.wait(await io.submit({ ...io.input, requestId: io.requestId })))
  if (initial.rotated) return initial
  let result = initial.value
  while (result.status === 'unanswered' && (result.reason === 'interrupted' || result.reason === 'aborted')) {
    if (io.isRotated()) return { rotated: true }
    io.throwIfAborted()
    const requestId = io.requestId + ':resume:' + result.id
    const continuation = result.reason === 'interrupted' || result.type === 'continue'
    const retry = await io.waitWithAbort(io.wait(await io.submit(continuation ? { type: 'continue', requestId } : { ...io.input, requestId })))
    if (retry.rotated) return retry
    result = retry.value
  }
  return { rotated: false, value: result }
}

/** Default engine: pi-durable `Harness` hooks + the durable submit/resume drive loop. */
export function createAgentSessionEngine(): AgentSessionEngine {
  return Object.freeze({ id: 'pi-durable-harness', createHooks: createHarnessHooks, drive: driveSession })
}
