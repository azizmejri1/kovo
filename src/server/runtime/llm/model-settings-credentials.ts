import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import {
  accessSync,
  chmodSync,
  constants,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import type { Stats } from 'node:fs'
import { join } from 'node:path'
import type { ProviderSettings } from '../../../domain.ts'

// M-15 credential endpoint pins + HMAC-authenticated pin ledger (filesystem-only; no storage imports).

export function normalizeModelEndpoint(endpoint: string): string {
  const trimmed = endpoint.trim()
  try {
    const url = new URL(trimmed)
    return `${url.origin.toLowerCase()}${url.pathname.replace(/\/+$/, '')}`
  } catch {
    return trimmed.replace(/\/+$/, '')
  }
}

/**
 * Compute a SHA-256 binding pin for `(normalizedEndpoint, protocol)` so a stored
 * API key cannot be silently redirected to another host or protocol (M-15).
 */
export function computeCredentialEndpointPin(
  endpoint: string,
  protocol: ProviderSettings['protocol'],
): string {
  const normalizedEndpoint = normalizeModelEndpoint(endpoint)
  return createHash('sha256')
    .update(`kovo.model-credential-pin.v1\0${normalizedEndpoint}\0${protocol}`, 'utf8')
    .digest('hex')
}

export function pinsEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a.toLowerCase(), 'utf8')
  const bb = Buffer.from(b.toLowerCase(), 'utf8')
  return ab.length === bb.length && timingSafeEqual(ab, bb)
}

const SAFE_CREDENTIAL_ID_RE = /^[A-Za-z0-9._-]{1,128}$/
const PIN_LEDGER_FILENAME = '.pin-ledger.json'
const PIN_HMAC_KEY_FILENAME = '.pin-hmac.key'

export function assertSafeCredentialId(credentialId: string): string {
  if (
    typeof credentialId !== 'string' ||
    !SAFE_CREDENTIAL_ID_RE.test(credentialId) ||
    credentialId === '.' ||
    credentialId === '..'
  ) {
    throw new Error('The workspace credential identifier is invalid.')
  }
  return credentialId
}

export function assertNotSymlinkIfExists(path: string, label: string): Stats | null {
  try {
    const st = lstatSync(path)
    if (st.isSymbolicLink()) {
      throw new Error(`The workspace ${label} must not be a symbolic link.`)
    }
    return st
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

export function ensureCredentialsDir(directory: string): string {
  const dir = join(directory, 'credentials')
  const existing = assertNotSymlinkIfExists(dir, 'credentials directory')
  if (existing && !existing.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
  const st = lstatSync(dir)
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error('The workspace credentials directory is invalid.')
  }
  return dir
}

function readPinHmacKeyFromDir(credDir: string): Buffer | null {
  const keyPath = join(credDir, PIN_HMAC_KEY_FILENAME)
  const st = assertNotSymlinkIfExists(keyPath, 'credential pin key')
  if (!st) return null
  if (!st.isFile() || (st.mode & 0o077) !== 0) {
    throw new Error('The workspace credential pin key has invalid permissions.')
  }
  const raw = readFileSync(keyPath, 'utf8').trim()
  if (!/^[0-9a-f]{64}$/i.test(raw)) {
    throw new Error('The workspace credential pin key is malformed.')
  }
  return Buffer.from(raw, 'hex')
}

function loadOrCreatePinHmacKey(directory: string, createIfMissing: boolean): Buffer | null {
  const dir = join(directory, 'credentials')
  const existing = readPinHmacKeyFromDir(dir)
  if (existing) return existing
  if (!createIfMissing) return null
  ensureCredentialsDir(directory)
  const keyPath = join(dir, PIN_HMAC_KEY_FILENAME)
  const secret = randomBytes(32)
  const tmpPath = `${keyPath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  try {
    writeFileSync(tmpPath, secret.toString('hex'), { mode: 0o600, flag: 'wx' })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, keyPath)
    chmodSync(keyPath, 0o600)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
  return secret
}

function computePinLedgerHmac(key: Buffer, pins: Record<string, string>): string {
  const sortedEntries = Object.keys(pins)
    .sort()
    .map(k => [k, pins[k]!.toLowerCase()])
  return createHmac('sha256', key)
    .update(`kovo.model-pin-ledger.v1\0${JSON.stringify(sortedEntries)}`, 'utf8')
    .digest('hex')
}

export function readPinLedgerFromDir(credDir: string): Map<string, string> {
  const dirSt = assertNotSymlinkIfExists(credDir, 'credentials directory')
  if (dirSt && !dirSt.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  const ledgerPath = join(credDir, PIN_LEDGER_FILENAME)
  const st = assertNotSymlinkIfExists(ledgerPath, 'credential pin ledger')
  if (!st) {
    return new Map()
  }
  if (!st.isFile() || (st.mode & 0o077) !== 0) {
    throw new Error('The workspace credential pin ledger has invalid permissions.')
  }
  const key = readPinHmacKeyFromDir(credDir)
  if (!key) {
    throw new Error('The workspace credential pin key is missing.')
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(ledgerPath, 'utf8'))
  } catch {
    throw new Error('The workspace credential pin ledger is unreadable.')
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('The workspace credential pin ledger is malformed.')
  }
  const rec = parsed as { version?: unknown; pins?: unknown; hmac?: unknown }
  if (
    rec.version !== 1 ||
    !rec.pins ||
    typeof rec.pins !== 'object' ||
    Array.isArray(rec.pins) ||
    typeof rec.hmac !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(rec.hmac)
  ) {
    throw new Error('The workspace credential pin ledger is malformed.')
  }
  const pinsObj: Record<string, string> = {}
  for (const [k, v] of Object.entries(rec.pins as Record<string, unknown>)) {
    if (!SAFE_CREDENTIAL_ID_RE.test(k) || typeof v !== 'string' || !/^[0-9a-f]{64}$/i.test(v)) {
      throw new Error('The workspace credential pin ledger contains invalid entries.')
    }
    pinsObj[k] = v.toLowerCase()
  }
  const expectedHmac = computePinLedgerHmac(key, pinsObj)
  if (!pinsEqual(rec.hmac, expectedHmac)) {
    throw new Error('The workspace credential pin ledger integrity check failed.')
  }
  return new Map(Object.entries(pinsObj))
}

export function updatePinLedger(
  directory: string,
  mutate: (pins: Map<string, string>) => void,
): void {
  const dir = ensureCredentialsDir(directory)
  const ledgerPath = join(dir, PIN_LEDGER_FILENAME)
  assertNotSymlinkIfExists(ledgerPath, 'credential pin ledger')
  const existing = readPinLedgerFromDir(dir)
  mutate(existing)
  const key = loadOrCreatePinHmacKey(directory, true)!
  const pinsObj: Record<string, string> = {}
  for (const [k, v] of existing.entries()) {
    pinsObj[k] = v.toLowerCase()
  }
  const payload = JSON.stringify({
    version: 1,
    pins: pinsObj,
    hmac: computePinLedgerHmac(key, pinsObj),
  })
  const tmpPath = `${ledgerPath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  try {
    writeFileSync(tmpPath, payload, { mode: 0o600, flag: 'wx' })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, ledgerPath)
    chmodSync(ledgerPath, 0o600)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
}

export function credentialPinPath(directory: string, credentialId: string): string {
  const safeId = assertSafeCredentialId(credentialId)
  return join(directory, 'credentials', `${safeId}.pin`)
}

export function readCredentialPinFromDir(
  credDir: string,
  credentialId: string,
): { present: false; pinSha256: null } | { present: true; pinSha256: string } {
  const dirSt = assertNotSymlinkIfExists(credDir, 'credentials directory')
  if (dirSt && !dirSt.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  const safeId = assertSafeCredentialId(credentialId)
  const path = join(credDir, `${safeId}.pin`)
  const st = assertNotSymlinkIfExists(path, 'credential pin metadata')
  if (!st) {
    return { present: false, pinSha256: null }
  }
  if (!st.isFile() || (st.mode & 0o077) !== 0) {
    throw new Error('The workspace credential pin metadata has invalid permissions.')
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    throw new Error('The workspace credential pin metadata is unreadable.')
  }
  const pinSha256 =
    parsed && typeof parsed === 'object' ? (parsed as { pinSha256?: unknown }).pinSha256 : null
  if (typeof pinSha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(pinSha256)) {
    throw new Error('The workspace credential pin metadata is malformed.')
  }
  return { present: true, pinSha256: pinSha256.toLowerCase() }
}

export function writeCredentialPin(
  directory: string,
  credentialId: string,
  endpoint: string,
  protocol: ProviderSettings['protocol'],
): string {
  ensureCredentialsDir(directory)
  const path = credentialPinPath(directory, credentialId)
  assertNotSymlinkIfExists(path, 'credential pin metadata')
  const pinSha256 = computeCredentialEndpointPin(endpoint, protocol)
  const payload = JSON.stringify({
    version: 1,
    pinSha256,
    pinnedAt: Date.now(),
  })
  const tmpPath = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  try {
    writeFileSync(tmpPath, payload, { mode: 0o600, flag: 'wx' })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, path)
    chmodSync(path, 0o600)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
  updatePinLedger(directory, pins => {
    pins.set(assertSafeCredentialId(credentialId), pinSha256)
  })
  return path
}

export function credentialPathInDir(credDir: string, credentialId: string): string {
  const safeId = assertSafeCredentialId(credentialId)
  const dirSt = assertNotSymlinkIfExists(credDir, 'credentials directory')
  if (dirSt && !dirSt.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  const path = join(credDir, safeId)
  const file = lstatSync(path)
  if (file.isSymbolicLink())
    throw new Error('The workspace credential must not be a symbolic link.')
  if ((file.mode & 0o077) !== 0)
    throw new Error('The workspace credential must have owner-only permissions.')
  if (!file.isFile() || file.size === 0) throw new Error('The workspace credential is unavailable.')
  accessSync(path, constants.R_OK)
  return path
}
