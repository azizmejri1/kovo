/** R4-H-6 host-attested account alias grouping for grant personas (feeds composite verify options). */
import type { Grant } from '../../boundary/transport/broker.ts'
import { parsePersonaPrivilegeProfile } from '../../causal-proof-compiler.ts'
import { parseRoleMemberships } from '../../oracle-invariants.ts'

/**
 * R4-H-6: Host-attested canonical account grouping for multi-membership session aliases. Personas that share
 * one normalized `loginConfig.email`, or a `<base>__<tenant>` sibling session whose base persona carries the exact
 * same >= 2-tenant `memberships` profile (and no conflicting email), are ONE account. A group that would join two
 * distinct non-empty emails is never aliased. The canonical handle is the one without a `__` suffix, then the
 * shortest, then the lexicographically first. Returns `undefined` unless at least one non-identity alias exists.
 */
export function deriveAccountAliases(
  personas: NonNullable<Grant['personas']>,
): Record<string, string> | undefined {
  const handles = [...personas.keys()].filter(
    h => !/^(?:__proto__|constructor|prototype)$/i.test(h.trim()),
  )
  const parent = new Map(handles.map(h => [h, h]))
  const emailOf = (h: string): string =>
    personas.get(h)?.loginConfig?.email?.trim().toLowerCase() || ''
  const compEmail = new Map(handles.map(h => [h, emailOf(h)]))
  const find = (h: string): string => {
    let r = h
    while (parent.get(r) !== r) r = parent.get(r)!
    return r
  }
  const union = (a: string, b: string): void => {
    const ra = find(a),
      rb = find(b)
    if (ra === rb) return
    const ea = compEmail.get(ra) || '',
      eb = compEmail.get(rb) || ''
    if (ea && eb && ea !== eb) return
    parent.set(ra, rb)
    if (ea && !eb) compEmail.set(rb, ea)
  }
  const membershipInfo = (h: string): { key: string; tenants: ReadonlySet<string> } => {
    const label = personas.get(h)?.roleLabel ?? '',
      prof = parsePersonaPrivilegeProfile(h, null, label)
    if (prof.allTenants.size < 2) return { key: '', tenants: prof.allTenants }
    const toks = new Set(
      parseRoleMemberships(label)
        .filter(m => m.role && m.tenant)
        .map(m => `${m.role}:${m.tenant!.trim().toLowerCase()}`),
    )
    for (const m of label.matchAll(/\bmemberships\s*=\s*([^\];)]+)/gi)) {
      for (const raw of m[1]!
        .split(',')
        .map(s => s.trim())
        .filter(Boolean)) {
        const kv = /^([a-z0-9_.-]{1,40})[:@]([a-z0-9_.:-]{1,64})$/i.exec(raw)
        if (kv) toks.add(`${kv[1]!.toLowerCase()}:${kv[2]!.toLowerCase()}`)
      }
    }
    return { key: [...toks].sort().join(','), tenants: prof.allTenants }
  }
  const byEmail = new Map<string, string>()
  for (const h of handles) {
    const email = emailOf(h),
      first = email ? byEmail.get(email) : undefined
    if (first) union(h, first)
    else if (email) byEmail.set(email, h)
  }
  for (const h of handles) {
    for (let i = h.indexOf('__'); i > 0; i = h.indexOf('__', i + 1)) {
      const base = h.slice(0, i),
        suf = h.slice(i + 2).toLowerCase(),
        sufBase = suf.replace(/[-_]\d+$/, '')
      const ea = emailOf(h),
        eb = emailOf(base),
        info = membershipInfo(h),
        ref = personas.get(h)?.tenantRef?.trim().toLowerCase()
      if (!personas.has(base) || !/^[a-z0-9][a-z0-9._-]*$/i.test(suf)) continue
      if (
        !info.tenants.has(suf) &&
        !info.tenants.has(sufBase) &&
        !(ref && (suf === ref || sufBase === ref))
      )
        continue
      if (info.key && info.key === membershipInfo(base).key && (!ea || !eb || ea === eb)) {
        union(h, base)
        break
      }
    }
  }
  const groups = new Map<string, string[]>()
  for (const h of handles) groups.set(find(h), [...(groups.get(find(h)) ?? []), h])
  const pairs: Array<[string, string]> = []
  for (const members of groups.values()) {
    if (members.length < 2 || new Set(members.map(emailOf).filter(Boolean)).size > 1) continue
    const canonical = [...members].sort(
      (a, b) =>
        Number(a.includes('__')) - Number(b.includes('__')) ||
        a.length - b.length ||
        (a < b ? -1 : a > b ? 1 : 0),
    )[0]!
    for (const h of members) pairs.push([h, canonical])
  }
  return pairs.some(([h, c]) => h !== c) ? Object.fromEntries(pairs) : undefined
}
