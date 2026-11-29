/**
 * Server-side re-export shim (`D3=A`): the canonical isomorphic run-status classification now lives in
 * `src/shared/run-status.ts` so UI/routes never import `src/server/**`. Server callers keep this path.
 */
export * from '../shared/run-status.ts'
