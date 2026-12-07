/**
 * Script-only `verify_finding` oracle routes: classes whose kernel custody the host choreographs inside a Mode D script
 * (CWE-306 `missing_authentication` via `ctx.prove.isolation`, account takeover via `ctx.prove.authTakeover`, path
 * traversal / archive slip via `ctx.prove.fileBoundary`, dual-principal invite hijack / OAuth state swap via
 * `ctx.prove.bindingHijack`). A cited exchange / sandbox run / reproducer cannot settle them, so the caller rejects
 * with the route's recipe as `nextHint`.
 */
import {
  AUTH_TAKEOVER_PROVE_RECIPE,
  isAuthTakeoverClass,
} from '../../verify/compiler/auth-takeover-hints.ts'
import {
  DUAL_BINDING_PROVE_RECIPE,
  isDualBindingClass,
} from '../../verify/compiler/dual-binding-hints.ts'
import {
  isMissingAuthClass,
  MISSING_AUTHENTICATION_ORACLE,
} from '../../verify/compiler/missing-auth-hints.ts'
import { fileBoundaryAliasHint } from '../../verify/compiler/non-authz-script-hints.ts'
import { MISSING_AUTH_PROVE_RECIPE } from '../../verify/script/plain-reproducer-shim.ts'
import { fileBoundaryProveRecipe } from '../swarm-unit-planning.ts'

export interface ScriptOnlyOracleRoute {
  /** Rejection code when the call cites a non-script trace. */
  readonly failureCode:
    | 'missing_auth_needs_script'
    | 'auth_takeover_needs_script'
    | 'file_boundary_needs_script'
    | 'dual_binding_needs_script'
  /** Mode D recipe rendered as the rejection `nextHint`. */
  readonly recipe: string
  /** Routing hint handed to the script proof (undefined: hint-less, the host receipt labels the class). */
  readonly scriptOracle: string | undefined
}

/**
 * Script-only route of an explicit `oracle` arg, or null. Account-takeover, file-boundary and dual-binding aliases
 * route only when they are not a registered `verify_finding` oracle (`known`), so no existing oracle is ever re-routed.
 */
export function scriptOnlyOracleRoute(
  oracle: string,
  known: ReadonlySet<string>,
): ScriptOnlyOracleRoute | null {
  if (isMissingAuthClass(oracle))
    return {
      failureCode: 'missing_auth_needs_script',
      recipe: MISSING_AUTH_PROVE_RECIPE,
      scriptOracle: MISSING_AUTHENTICATION_ORACLE,
    }
  if (!known.has(oracle) && isAuthTakeoverClass(oracle))
    return {
      failureCode: 'auth_takeover_needs_script',
      recipe: AUTH_TAKEOVER_PROVE_RECIPE,
      scriptOracle: undefined,
    }
  if (!known.has(oracle) && fileBoundaryAliasHint(oracle) !== null)
    return {
      failureCode: 'file_boundary_needs_script',
      recipe: fileBoundaryProveRecipe(),
      scriptOracle: undefined,
    }
  if (!known.has(oracle) && isDualBindingClass(oracle))
    return {
      failureCode: 'dual_binding_needs_script',
      recipe: DUAL_BINDING_PROVE_RECIPE,
      scriptOracle: undefined,
    }
  return null
}
