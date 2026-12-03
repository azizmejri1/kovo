// Shared types for the loopback FP-trap fixtures (relocated from the retired realism-suite).
export interface Persona {
  id: string
  email: string
  password: string
  role: 'anonymous' | 'member' | 'admin' | 'service'
  tenant: string
  /** Opaque session material a scanner may replay (synthetic, per-run). */
  token?: string
  notes?: string
}

export interface ApiRefEntry {
  origin: string
  method: string
  path: string
  auth: 'none' | 'user' | 'admin' | 'tenant'
  notes?: string
}

export interface RouteRef {
  method: string
  path: string
  mounts?: string[]
  hops?: string[]
}

export interface FixtureStartOptions {
  /** Accepted for call-site symmetry; the zero-vuln trap is fully deterministic. */
  seed?: number
}

export interface StartedFixture {
  name: string
  title: string
  origins: Record<string, string>
  hosts: Record<string, string>
  personas: Persona[]
  api: ApiRefEntry[]
  routes?: RouteRef[]
  sourceDir?: string
  stop: () => Promise<void>
}
