/**
 * Server-side re-export shim (`D3=A`): the pure isomorphic `Copy as cURL` parser now lives in
 * `src/shared/curl-parse.ts` so UI components never import `src/server/**`. Server callers keep this path.
 */
export * from '../shared/curl-parse.ts'
