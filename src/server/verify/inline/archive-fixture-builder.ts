/**
 * C27 W0D — zero-dependency deterministic binary archive fixture builder (defensive QA upload canaries).
 *
 * Builds real ZIP (store method, CRC-32 local + central directory, EOCD) and USTAR TAR (POSIX 512-byte
 * headers, prefix split, two zero blocks) archives from host-chosen benign or relative-path entries. No npm
 * dependency, no compression (store only): the exact bytes are what a target's upload parser sees, so the
 * binary multipart transport can be proven bit-for-bit. Every entry is validated as a relative archive path
 * (no absolute path, no drive letter, no `.`/`..` segment, no control characters, no NUL); over-budget input
 * is never silently clipped — dropped entries/bytes are reported in `omitted` for the caller's telemetry.
 */
import { createHash } from 'node:crypto'
import { ARCHIVE_FIXTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-nonauthz.ts'

export interface ArchiveFixtureEntry {
  /** Relative POSIX archive path (`canary/verified.txt`); traversal / absolute paths are rejected. */
  readonly path: string
  /** Raw bytes; mutually exclusive with `text`. */
  readonly bytes?: Uint8Array
  /** UTF-8 text content; mutually exclusive with `bytes`. */
  readonly text?: string
}

export interface ArchiveFixtureOmission {
  readonly entries: number
  readonly bytes: number
  /** First rejected entry path (secret-free: the host chose it), for structured diagnostics. */
  readonly firstDroppedPath: string | null
}

export interface BuiltArchiveFixture {
  readonly kind: 'zip' | 'tar'
  readonly bytes: Buffer
  readonly contentBase64: string
  readonly sha256: string
  readonly crc32: number
  readonly entryCount: number
  readonly omitted: ArchiveFixtureOmission
}

const CRC32_TABLE: readonly number[] = (() => {
  const table = new Uint32Array(256)
  for (let n = 0; n < 256; n += 1) {
    let c = n
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    table[n] = c >>> 0
  }
  return [...table]
})()

/** Standard IEEE 802.3 CRC-32 (as used by ZIP local/central headers). */
function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff
  for (const b of bytes) c = CRC32_TABLE[(c ^ b) & 0xff]! ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/
const DRIVE_LETTER_RE = /^[a-z]:/i

/** Strict relative archive path validation (must match the exact predicates below). */
function isSafeArchivePath(raw: string): boolean {
  const name = raw.trim()
  if (!name || name.length > ARCHIVE_FIXTURE_BUDGETS.maxNameChars) return false
  if (CONTROL_CHARS_RE.test(name) || name.includes('\\') || DRIVE_LETTER_RE.test(name)) return false
  if (name.startsWith('/') || name.endsWith('/')) return false
  const segments = name.split('/')
  if (segments.length > ARCHIVE_FIXTURE_BUDGETS.maxPathDepth) return false
  return segments.every(seg => seg.length > 0 && seg !== '.' && seg !== '..')
}

interface NormalizedEntry {
  readonly path: string
  readonly data: Buffer
  readonly crc: number
}

function entryBytes(entry: ArchiveFixtureEntry): Buffer | null {
  if (entry.bytes !== undefined) return Buffer.from(entry.bytes)
  if (entry.text !== undefined) return Buffer.from(entry.text, 'utf8')
  return null
}

/** Validate + bound entries; over-cap entries are dropped and counted (never silently truncated mid-entry). */
function normalizeEntries(entries: readonly ArchiveFixtureEntry[]): {
  accepted: NormalizedEntry[]
  omitted: ArchiveFixtureOmission
} {
  const accepted: NormalizedEntry[] = []
  let total = 0
  let omittedEntries = 0
  let omittedBytes = 0
  let firstDroppedPath: string | null = null
  for (const entry of entries) {
    const data = entryBytes(entry)
    const bad =
      !data ||
      !isSafeArchivePath(entry.path) ||
      data.byteLength > ARCHIVE_FIXTURE_BUDGETS.maxEntryBytes
    const overEntryCap = accepted.length >= ARCHIVE_FIXTURE_BUDGETS.maxEntries
    const overTotalCap =
      data !== null && total + data.byteLength > ARCHIVE_FIXTURE_BUDGETS.maxTotalBytes
    if (bad || overEntryCap || overTotalCap) {
      omittedEntries += 1
      omittedBytes += data?.byteLength ?? 0
      firstDroppedPath ??= typeof entry.path === 'string' ? entry.path.slice(0, 120) : null
      continue
    }
    total += data.byteLength
    accepted.push({ path: entry.path, data, crc: crc32(data) })
  }
  return { accepted, omitted: { entries: omittedEntries, bytes: omittedBytes, firstDroppedPath } }
}

const u16 = (n: number): Buffer => {
  const b = Buffer.alloc(2)
  b.writeUInt16LE(n & 0xffff, 0)
  return b
}
const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(n >>> 0, 0)
  return b
}

/** DOS date/time for 1980-01-01 00:00:00 (the deterministic ZIP epoch). */
const DOS_TIME = 0
const DOS_DATE = 0x0021

/**
 * Build a valid store-method ZIP archive (local headers + central directory + EOCD) from relative entries.
 * UTF-8 filenames are flagged (`0x0800`); no data descriptors, no extra fields, no encryption.
 */
export function buildCanaryZip(entries: readonly ArchiveFixtureEntry[]): BuiltArchiveFixture {
  const { accepted, omitted } = normalizeEntries(entries)
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const entry of accepted) {
    const name = Buffer.from(entry.path, 'utf8')
    const local = Buffer.concat([
      u32(0x04034b50),
      u16(20), // version needed
      u16(0x0800), // UTF-8 filename flag
      u16(0), // store
      u16(DOS_TIME),
      u16(DOS_DATE),
      u32(entry.crc),
      u32(entry.data.byteLength),
      u32(entry.data.byteLength),
      u16(name.byteLength),
      u16(0), // extra length
      name,
    ])
    locals.push(local, entry.data)
    centrals.push(
      Buffer.concat([
        u32(0x02014b50),
        u16(20), // version made by
        u16(20), // version needed
        u16(0x0800),
        u16(0),
        u16(DOS_TIME),
        u16(DOS_DATE),
        u32(entry.crc),
        u32(entry.data.byteLength),
        u32(entry.data.byteLength),
        u16(name.byteLength),
        u16(0), // extra
        u16(0), // comment
        u16(0), // disk start
        u16(0), // internal attrs
        u32(0), // external attrs
        u32(offset),
        name,
      ]),
    )
    offset += local.byteLength + entry.data.byteLength
  }
  const central = Buffer.concat(centrals)
  const end = Buffer.concat([
    u32(0x06054b50),
    u16(0),
    u16(0),
    u16(accepted.length),
    u16(accepted.length),
    u32(central.byteLength),
    u32(offset),
    u16(0),
  ])
  const bytes = Buffer.concat([...locals, central, end])
  return builtFixture('zip', bytes, accepted.length, omitted)
}

function octal(n: number, width: number): string {
  return (
    n
      .toString(8)
      .padStart(width - 1, '0')
      .slice(-(width - 1)) + '\u0000'
  )
}

/** USTAR name split: `prefix` (<=155) + `/` + `name` (<=100) when the path does not fit the 100-byte field. */
function splitUstarName(path: string): { prefix: string; name: string } | null {
  if (Buffer.byteLength(path, 'utf8') <= 100) return { prefix: '', name: path }
  const segments = path.split('/')
  for (let i = segments.length - 1; i > 0; i -= 1) {
    const prefix = segments.slice(0, i).join('/')
    const name = segments.slice(i).join('/')
    if (Buffer.byteLength(prefix, 'utf8') <= 155 && Buffer.byteLength(name, 'utf8') <= 100) {
      return { prefix, name }
    }
  }
  return null
}

function ustarHeader(entry: NormalizedEntry): Buffer | null {
  const split = splitUstarName(entry.path)
  if (!split) return null
  const header = Buffer.alloc(512, 0)
  header.write(split.name, 0, 100, 'utf8')
  header.write(octal(0o644, 8), 100, 8, 'ascii') // mode
  header.write(octal(0, 8), 108, 8, 'ascii') // uid
  header.write(octal(0, 8), 116, 8, 'ascii') // gid
  header.write(octal(entry.data.byteLength, 12), 124, 12, 'ascii') // size
  header.write(octal(0, 12), 136, 12, 'ascii') // mtime (deterministic)
  header.write('        ', 148, 8, 'ascii') // checksum placeholder
  header.write('0', 156, 1, 'ascii') // regular file
  header.write('ustar\u0000', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  header.write(split.prefix, 345, 155, 'utf8')
  let sum = 0
  for (const byte of header) sum += byte
  header.write(`${octal(sum, 8).slice(0, 7)} `, 148, 8, 'ascii')
  return header
}

/** Build a valid USTAR TAR archive (regular files, 512-byte padding, two zero end blocks). */
export function buildCanaryTar(entries: readonly ArchiveFixtureEntry[]): BuiltArchiveFixture {
  const { accepted, omitted } = normalizeEntries(entries)
  const blocks: Buffer[] = []
  let written = 0
  for (const entry of accepted) {
    const header = ustarHeader(entry)
    if (!header) continue
    const pad = (512 - (entry.data.byteLength % 512)) % 512
    blocks.push(header, entry.data, Buffer.alloc(pad, 0))
    written += 1
  }
  blocks.push(Buffer.alloc(1024, 0))
  const bytes = Buffer.concat(blocks)
  return builtFixture('tar', bytes, written, omitted)
}

function builtFixture(
  kind: 'zip' | 'tar',
  bytes: Buffer,
  entryCount: number,
  omitted: ArchiveFixtureOmission,
): BuiltArchiveFixture {
  return Object.freeze({
    kind,
    bytes,
    contentBase64: bytes.toString('base64'),
    sha256: createHash('sha256').update(bytes).digest('hex'),
    crc32: crc32(bytes),
    entryCount,
    omitted: Object.freeze({ ...omitted }),
  })
}
