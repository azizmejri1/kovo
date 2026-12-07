/**
 * Unified `RouteGuardIR` contracts (Council 9, Wave 2A).
 *
 * One record per reachable operation (HTTP route, Next server action, tRPC procedure, GraphQL root field, Socket.IO event),
 * extracted syntax-only (`ts.createSourceFile`, never `ts.createProgram` / a type checker). Each record carries
 * its fully mounted path, the mount chain that produced it, the ordered structural middleware / guard chain
 * (identifiers as written, never classified by vocabulary), declared parameter slots, and a two-tier
 * provenance:
 *   - `proven`   — every path piece and mount edge was bound directly in the AST (literals or same-file consts,
 *                  imports resolved through the lexical `ImportGraph`);
 *   - `inferred` — at least one piece was dynamic or unresolved (variable path, unmounted router, transitive
 *                  server-action binding), so the record is a lead, not a fact.
 */

export type RouteIRProtocol = 'http' | 'server_action' | 'trpc' | 'graphql' | 'socketio'

export type RouteIRFramework =
  | 'next-app'
  | 'next-pages'
  | 'next-server-action'
  | 'express'
  | 'fastify'
  | 'hono'
  | 'nestjs'
  | 'trpc'
  | 'graphql'
  | 'socketio'
  // polyglot backends (`polyglot/`): Python, Go, Java, Ruby, PHP, Rust
  | 'fastapi' | 'django' | 'flask' | 'gin' | 'chi' | 'echo' | 'net-http' | 'spring' | 'jaxrs' | 'rails' | 'laravel' | 'axum' | 'actix'

export type RouteIRProvenance = 'proven' | 'inferred'

export type RouteIRParamLocation = 'path' | 'query' | 'body' | 'input'

export interface RouteIRParamSlot {
  readonly name: string
  readonly location: RouteIRParamLocation
}

/**
 * Where one `guardChain` label was written: its file / line and, for an inline middleware function, whether its body is a
 * syntactic passthrough (calls `next`, never throws, no `401` / `403` literal). Parallel to `guardChain` when present.
 */
export interface RouteIRGuardOrigin {
  readonly label: string
  readonly file: string
  readonly line: number
  readonly inlinePassthrough?: boolean
}

export interface RouteGuardIRRecord {
  /** Stable operation key: `<protocol>:<METHOD> <pathTemplate>` (server actions append `#action:<name>`). */
  readonly opKey: string
  readonly protocol: RouteIRProtocol
  readonly framework: RouteIRFramework
  /** Upper-case HTTP method, `ALL`, `QUERY` / `MUTATION` / `SUBSCRIPTION` for tRPC / GraphQL, or `EVENT` for Socket.IO. */
  readonly method: string
  /**
   * `/api/users/:id` for HTTP + server actions, `#trpc:<dotted.path>` for tRPC, `#gql:<field>` for GraphQL,
   * `/socket.io/#ns:<namespace>#event:<event>` for Socket.IO.
   */
  readonly pathTemplate: string
  /** Repo-relative POSIX path of the declaring file. */
  readonly sourceFile: string
  readonly line: number
  /** Mount prefixes applied outermost-first (`['/api', '/v1']`); empty for file-system routes. */
  readonly mountChain: readonly string[]
  /** Ordered middleware / guard identifiers as written (outermost mount first, route-level last). */
  readonly guardChain: readonly string[]
  /** Declaration site of each `guardChain` label (same order and length); absent when not tracked (non-HTTP-mount records). */
  readonly guardOrigins?: readonly RouteIRGuardOrigin[]
  readonly paramSlots: readonly RouteIRParamSlot[]
  /**
   * Handler body location when it lives apart from the declaration (a Rails `routes.rb` verb -> the resolved
   * `controller#action` method); absent when the record's own `sourceFile:line` declares the handler.
   */
  readonly handler?: { readonly file: string; readonly line: number }
  readonly provenance: RouteIRProvenance
  /** Prior confidence in `[0, 1]` (`proven` > `inferred`). */
  readonly confidence: number
}

/** Physical extraction ceilings (OOM / DoS guards). Every hit is reported in `RouteIRResult.truncated`. */
export interface RouteIRBudget {
  /** Source files parsed. */
  readonly maxFiles: number
  /** Per-file byte ceiling; larger files are skipped (generated bundles, vendored code). */
  readonly maxFileBytes: number
  /** Total source bytes read across the walk. */
  readonly maxTotalBytes: number
  /** Directory depth below the root the walker descends. */
  readonly maxDepth: number
  /** Records emitted. */
  readonly maxRecords: number
}

export type RouteIRBudgetName = keyof RouteIRBudget | 'mountDepth' | 'importDepth'

/** Structured truncation telemetry: which ceiling was hit and how much was left out (lower bound). */
export interface RouteIRTruncation {
  readonly budget: RouteIRBudgetName
  readonly limit: number
  readonly dropped: number
  readonly reason?: string
}

/** Bounded, value-free diagnostics (counts only; never file contents). */
export interface RouteIRDiagnostics {
  readonly unresolvedMounts: number
  /** Unimported `'use server'` actions that fell back to the root route. */
  readonly unboundServerActions: number
  /** Unimported `'use server'` actions bound `inferred` to their colocated (non-root) `app/` route. */
  readonly colocatedServerActions: number
  readonly unresolvedTrpcRefs: number
  readonly parseFailures: number
  /** Guard labels clipped at `ROUTE_IR_GUARD_LABEL_BUDGETS` in this extraction (per-call, never process-global). */
  readonly guardLabelClips: number
}

export interface RouteIRResult {
  readonly records: readonly RouteGuardIRRecord[]
  readonly filesScanned: number
  readonly truncated: readonly RouteIRTruncation[]
  readonly diagnostics: RouteIRDiagnostics
}

/** In-memory source file (repo-relative POSIX path + UTF-8 text). */
export interface RouteIRSourceFile {
  readonly path: string
  readonly content: string
}
