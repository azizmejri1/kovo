/**
 * Council 16 (Phase 1, Seam Edge C16-E1) — the single authoritative `HypothesisClassRegistry`.
 *
 * One bidirectional table maps every authz vuln-class spelling (Lead Market classes, `VULN_TAXONOMY` ids + aliases,
 * whitebox categories, oracle ids, canonical class names) onto the canonical `ProveHypothesisClass`, its confirmation
 * oracle id, its persisted vuln class, and the transcript adjudicator's bug class. Tenancy-family aliases are refined by
 * the shared protocol decoder's `isReadOperation` (never by raw HTTP method), so a GraphQL `POST` query resolves to
 * `tenancy_read` while a GraphQL mutation resolves to `tenancy_write`.
 *
 * Pure, synchronous, zero I/O (layer `core`): consumers are the `prove_hypothesis` parser, the Tier-2 lead hand-off and
 * the transcript adjudicator's class-hint classifier; none of them keeps a private alias map.
 */
import { VULN_TAXONOMY } from '../../vuln-taxonomy.ts'
import { decodeProtocolRequest } from './operation-ir.ts'

/** Canonical class -> [oracle id, persisted vuln class, adjudicator bug class, victim readback after the variant]. */
const CLASS_ROWS = {
  tenancy_read: ['tenancy_canary', 'bola', 'authz_tenancy', false],
  tenancy_write: ['tenancy_canary', 'cross_tenant_write', 'authz_tenancy', true],
  tenancy_delete: ['tenancy_canary', 'cross_tenant_write', 'authz_tenancy', true],
  secondary_fk_write: ['tenancy_canary', 'secondary_fk_bola', 'authz_tenancy', true],
  intra_tenant_rbac: ['intra_tenant_rbac_bfla', 'bfla', 'authz_rbac', false],
  field_scope_rls: ['field_scope_rls', 'field_scope_rls', null, true],
  identity_binding: ['identity_binding', 'identity_binding', null, false],
  anti_abuse_parity: ['anti_abuse_parity', 'anti_abuse_parity', null, false],
} as const satisfies Record<
  string,
  readonly [string, string, 'authz_tenancy' | 'authz_rbac' | null, boolean]
>

/** Hypothesis families the Proof Compiler can prove (control vs. variant differential probes). */
export type ProveHypothesisClass = keyof typeof CLASS_ROWS
/** Canonical class order (schema, prompt rule and tool description all render this list). */
export const PROVE_HYPOTHESIS_CLASSES = Object.freeze(
  Object.keys(CLASS_ROWS) as ProveHypothesisClass[],
)

/** Alias family: `tenancy` is refined per operation into read / write / delete; every other family is one class. */
type HypothesisFamily =
  | 'tenancy'
  | Exclude<ProveHypothesisClass, 'tenancy_read' | 'tenancy_write' | 'tenancy_delete'>
interface HypothesisClassSpec {
  readonly family: HypothesisFamily
  /** Confirmation oracle the compiler's verdict is attributed to. */
  readonly oracleId: string
  /** Persisted finding vuln class (a `VULN_TAXONOMY` id or alias). */
  readonly vulnClass: string
  /** Transcript-adjudicator bug class (`null`: no transcript adjudicator analog). */
  readonly bugClass: (typeof CLASS_ROWS)[ProveHypothesisClass][2]
  /** The attacker variant mutates victim state: the plan ends with a victim readback. */
  readonly readback: boolean
}

const familyOf = (cls: ProveHypothesisClass): HypothesisFamily =>
  cls.startsWith('tenancy_') ? 'tenancy' : (cls as HypothesisFamily)
/** Canonical class -> oracle / vuln class / adjudicator bug class / readback contract. */
export const HYPOTHESIS_CLASS_SPECS: Readonly<Record<ProveHypothesisClass, HypothesisClassSpec>> =
  Object.freeze(
    Object.fromEntries(
      PROVE_HYPOTHESIS_CLASSES.map(cls => {
        const [oracleId, vulnClass, bugClass, readback] = CLASS_ROWS[cls]
        return [
          cls,
          Object.freeze({ family: familyOf(cls), oracleId, vulnClass, bugClass, readback }),
        ]
      }),
    ) as Record<ProveHypothesisClass, HypothesisClassSpec>,
  )

/** Taxonomy entries whose id + every alias belong to one family (derived, so a new taxonomy alias is covered automatically). */
const TAXONOMY_FAMILIES: Readonly<Record<string, HypothesisFamily>> = {
  bola: 'tenancy',
  dual_tenant_abac: 'tenancy',
  cross_tenant_data_access: 'tenancy',
  bfla: 'intra_tenant_rbac',
  mass_assignment: 'intra_tenant_rbac',
}
/**
 * Curated spellings that each name ONE hypothesis (Lead Market / whitebox categories, oracle ids, canonical class names); they
 * win over taxonomy rows. `privileged_read_bola` = a privileged read reachable by a lower role (compiler sub-mode `read_bfla`).
 */
const CURATED_ALIASES: Readonly<Record<HypothesisFamily, string>> = {
  tenancy:
    'tenancy tenancy_read tenancy_write tenancy_delete tenancy_canary cross_tenant_read cross_tenant_write cross_tenant_delete bola idor',
  secondary_fk_write:
    'secondary_fk_write secondary_fk_bola secondary_fk fk_bola fk_write foreign_key_injection foreign_key_bola',
  intra_tenant_rbac:
    'intra_tenant_rbac intra_tenant_rbac_bfla rbac rbac_bypass bfla weak_guard_bfla privileged_read_bola',
  field_scope_rls: 'field_scope_rls field_scope field_level_rls',
  identity_binding: 'identity_binding',
  anti_abuse_parity: 'anti_abuse_parity',
}

const normAlias = (raw: string | null | undefined): string =>
  typeof raw === 'string'
    ? raw
        .trim()
        .toLowerCase()
        .replace(/[\s-]+/g, '_')
    : ''

/** alias -> [family, curated]; taxonomy-only spellings are umbrellas (provable, never adjudicator routing). */
const ALIAS_FAMILY: ReadonlyMap<string, readonly [HypothesisFamily, boolean]> = (() => {
  const out = new Map<string, readonly [HypothesisFamily, boolean]>()
  for (const entry of VULN_TAXONOMY) {
    const family = TAXONOMY_FAMILIES[entry.id]
    if (family)
      for (const alias of [entry.id, ...entry.aliases]) out.set(normAlias(alias), [family, false])
  }
  for (const [family, aliases] of Object.entries(CURATED_ALIASES) as [HypothesisFamily, string][])
    for (const a of aliases.split(' ')) out.set(a, [family, true])
  return out
})()

/** Canonical class names stated explicitly keep their mode; generic tenancy aliases are refined by the operation. */
const EXPLICIT_TENANCY: ReadonlySet<string> = new Set([
  'tenancy_read',
  'tenancy_write',
  'tenancy_delete',
])
const DELETE_OP_RE = /(?:^|[:.,|/_])(?:delete|remove|destroy|purge)(?=[A-Z_.]|$)/i

/** Operation view a tenancy alias is refined against (same shape the protocol decoder consumes). */
interface HypothesisOperationView {
  readonly origin?: string
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
}

interface HypothesisClassResolution extends HypothesisClassSpec {
  readonly hypothesisClass: ProveHypothesisClass
  /**
   * Taxonomy-only spelling (e.g. a broad access-control category or a storage-URL class): provable as a stated hypothesis
   * (the kernel still decides) but never used to ROUTE an adjudicator, where the first oracle rejection is final.
   */
  readonly umbrella: boolean
}

function refineTenancy(op: HypothesisOperationView | undefined): ProveHypothesisClass {
  if (!op) return 'tenancy_read'
  const method = op.method.trim().toUpperCase()
  const extra = {
    ...(op.origin ? { origin: op.origin } : {}),
    ...(op.headers ? { headers: op.headers } : {}),
    ...(op.body !== undefined ? { body: op.body } : {}),
  }
  const decoded = decodeProtocolRequest({ method, path: op.path, ...extra })
  if (decoded.isReadOperation) return 'tenancy_read'
  return method === 'DELETE' || (decoded.transport !== 'rest' && DELETE_OP_RE.test(decoded.opId))
    ? 'tenancy_delete'
    : 'tenancy_write'
}

/**
 * Resolve any authz class spelling to its canonical hypothesis class (+ oracle / vuln class / bug class), or `null` when
 * the spelling names no provable authz class. Generic tenancy aliases (`bola`, `idor`, `cross_tenant_write`, ...) are
 * refined by `op`'s decoded read/write semantics; without `op` they resolve to `tenancy_read` (family-level callers).
 */
export function resolveHypothesisClass(
  alias: string | null | undefined,
  op?: HypothesisOperationView,
): HypothesisClassResolution | null {
  const key = normAlias(alias),
    hit = ALIAS_FAMILY.get(key)
  if (!hit) return null
  const [family, curated] = hit
  const hypothesisClass: ProveHypothesisClass =
    family !== 'tenancy'
      ? family
      : EXPLICIT_TENANCY.has(key)
        ? (key as ProveHypothesisClass)
        : refineTenancy(op)
  return { hypothesisClass, umbrella: !curated, ...HYPOTHESIS_CLASS_SPECS[hypothesisClass] }
}
