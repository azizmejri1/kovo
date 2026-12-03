/**
 * Effect-Lite `Result<T, E>` — zero-dependency tagged success/failure values for boundary code.
 *
 * Use at seams where a failure is an expected, typed outcome (malformed envelope, disposed scope,
 * exhausted budget) instead of an exception. Exceptions remain correct for programmer errors.
 */

export type Ok<T> = { readonly ok: true; readonly value: T }
export type Err<E> = { readonly ok: false; readonly error: E }
export type Result<T, E> = Ok<T> | Err<E>

export function ok<T>(value: T): Ok<T> {
  return { ok: true, value }
}

export function err<E>(error: E): Err<E> {
  return { ok: false, error }
}

export function isErr<T, E>(result: Result<T, E>): result is Err<E> {
  return !result.ok
}

export function isOk<T, E>(result: Result<T, E>): result is Ok<T> {
  return !isErr(result)
}

/** Chain a fallible step; an `Err` short-circuits unchanged. */
export function flatMapResult<T, U, E, F = E>(result: Result<T, E>, fn: (value: T) => Result<U, F>): Result<U, E | F> {
  return isErr(result) ? result : fn(result.value)
}

/** Transform the success value; an `Err` passes through unchanged. */
export function mapResult<T, U, E>(result: Result<T, E>, fn: (value: T) => U): Result<U, E> {
  return flatMapResult(result, value => ok(fn(value)))
}

export function unwrapOr<T, E, D = T>(result: Result<T, E>, fallback: D): T | D {
  return isOk(result) ? result.value : fallback
}

/** Unwrap at a seam whose public signature throws: an `Err` is converted by `toError` and thrown. */
export function unwrapOrThrow<T, E>(result: Result<T, E>, toError: (error: E) => Error): T {
  if (isErr(result)) throw toError(result.error)
  return result.value
}

/** Run a throwing function, capturing any thrown value through `onError`. */
export function tryResult<T, E>(fn: () => T, onError: (cause: unknown) => E): Result<T, E> {
  try {
    return ok(fn())
  } catch (cause) {
    return err(onError(cause))
  }
}

/** Async variant of {@link tryResult}; rejections (and synchronous throws) become `Err`. */
export async function tryResultAsync<T, E>(fn: () => Promise<T> | T, onError: (cause: unknown) => E): Promise<Result<T, E>> {
  try {
    return ok(await fn())
  } catch (cause) {
    return err(onError(cause))
  }
}

/** Standard tagged boundary failure codes shared across seams. */
export type KovoBoundaryErrorCode =
  | 'budget_exhausted'
  | 'target_quarantined'
  | 'csrf_expired'
  | 'auth_refresh_failed'
  | 'transport_timeout'
  | 'scope_disposed'
  | 'invalid_envelope'
  | 'kernel_rejected'
  | 'path_denied'
  | 'internal_error'

export interface KovoBoundaryError {
  readonly code: KovoBoundaryErrorCode
  readonly message: string
  readonly cause?: unknown
  readonly meta?: Readonly<Record<string, unknown>>
}

export function boundaryError(
  code: KovoBoundaryErrorCode,
  message: string,
  extra: { readonly cause?: unknown; readonly meta?: Readonly<Record<string, unknown>> } = {},
): KovoBoundaryError {
  return {
    code,
    message,
    ...(extra.cause !== undefined ? { cause: extra.cause } : {}),
    ...(extra.meta !== undefined ? { meta: extra.meta } : {}),
  }
}
