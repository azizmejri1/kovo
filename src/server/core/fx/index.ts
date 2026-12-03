/** Effect-Lite core primitives: `Result<T, E>`, `RunScope`, and injectable `RuntimeEnv`. */
export {
  boundaryError,
  err,
  flatMapResult,
  isErr,
  isOk,
  mapResult,
  ok,
  tryResult,
  tryResultAsync,
  unwrapOr,
  type Err,
  type KovoBoundaryError,
  type KovoBoundaryErrorCode,
  type Ok,
  type Result,
} from './result.ts'
export { RunScope } from './run-scope.ts'
export { defaultRuntimeEnv, type RuntimeEnv } from './runtime-env.ts'
