/**
 * Synchronized Last-Byte TCP-Barrier Concurrency Primitive (V9-A3).
 *
 * Opens N native TCP/TLS sockets concurrently with TCP_NODELAY enabled, drains
 * each raw HTTP/1.1 request minus its final 1 byte, and releases the final byte
 * synchronously in a tight loop across all sockets to test TOCTOU concurrency
 * boundaries deterministically while preserving raw request bytes verbatim.
 */
import { createHash } from 'node:crypto'
import * as net from 'node:net'
import { performance } from 'node:perf_hooks'
import * as tls from 'node:tls'

export interface RaceBurstRequest {
  readonly url: string
  readonly method?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string | Uint8Array
}

export interface RaceBurstOptions {
  /** Number of concurrent sockets (integer 2..20, default 8). */
  readonly count?: number
  /** Per-socket timeout in milliseconds (default 10_000). */
  readonly timeoutMs?: number
  /** Maximum decoded response body bytes per socket (default 1_048_576). */
  readonly maxBodyBytes?: number
  /** TLS rejectUnauthorized option for https:// URLs (default true). */
  readonly rejectUnauthorized?: boolean
  /**
   * Whether >=2 concurrent 2xx responses indicate a concurrency anomaly.
   * Defaults to true for mutating HTTP methods (POST, PUT, PATCH, DELETE)
   * and false for read-only methods (GET, HEAD, OPTIONS), unless set explicitly.
   */
  readonly expectSingleSuccess?: boolean
}

export interface RaceBurstSocketResponse {
  readonly index: number
  readonly status: number
  readonly statusText: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  readonly bodyBytes: number
  readonly bodyTruncated: boolean
  readonly bodyDigest: string
  readonly durationMs: number
  readonly error?: string
}

export interface RaceBurstResult {
  readonly count: number
  readonly spreadMs: number
  readonly responseSpreadMs: number
  readonly statusCounts: Readonly<Record<number, number>>
  readonly responses: readonly RaceBurstSocketResponse[]
  readonly successCount: number
  readonly duplicateSuccessCount: number
  readonly anomalyDetected: boolean
  readonly distinctBodyDigests: readonly string[]
}

interface SerializedRawHttp11Request {
  readonly wireBytes: Buffer
  readonly protocol: 'http:' | 'https:'
  readonly host: string
  readonly port: number
  readonly servername: string
  readonly method: string
}

interface ParsedHeaders {
  readonly status: number
  readonly statusText: string
  readonly headers: Record<string, string>
  readonly bodyOffset: number
}

interface DecodedBody {
  readonly buffer: Buffer
  readonly truncated: boolean
  readonly complete: boolean
}

interface SocketSlot {
  readonly index: number
  socket: net.Socket | null
  chunks: Buffer[]
  totalRawBytes: number
  releasedAtMs: number
  completedAtMs: number
  settled: boolean
  error?: string
  timer?: ReturnType<typeof setTimeout>
}

const DEFAULT_BURST_COUNT = 8
const MIN_BURST_COUNT = 2
const MAX_BURST_COUNT = 20
const DEFAULT_TIMEOUT_MS = 10_000
const DEFAULT_MAX_BODY_BYTES = 1_048_576
const HEADER_END = Buffer.from('\r\n\r\n', 'ascii')
const CRLF = Buffer.from('\r\n', 'ascii')
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
const HEX_RE = /^[0-9a-fA-F]+$/
const EMPTY_BODY_DIGEST = sha256Hex(Buffer.alloc(0))

function sha256Hex(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex')
}

function assertNoCrLf(value: string, label: string): void {
  if (value.includes('\r') || value.includes('\n')) {
    throw new RangeError(`${label} must not contain CR or LF characters`)
  }
}

export function buildDuplicateKeyJsonBody(entries: ReadonlyArray<readonly [string, unknown]>): string {
  const parts: string[] = []
  for (let i = 0; i < entries.length; i++) {
    const [key, value] = entries[i]!
    if (typeof key !== 'string') {
      throw new TypeError(`Duplicate-key JSON entry at index ${i} must have a string key`)
    }
    const serializedValue = JSON.stringify(value)
    if (serializedValue === undefined) {
      throw new TypeError(`Duplicate-key JSON entry "${key}" at index ${i} has a non-JSON-serializable value`)
    }
    parts.push(`${JSON.stringify(key)}:${serializedValue}`)
  }
  return `{${parts.join(',')}}`
}

function serializeRawHttp11Request(req: RaceBurstRequest): SerializedRawHttp11Request {
  const parsed = new URL(req.url)
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new RangeError(`Unsupported protocol "${parsed.protocol}"; expected http: or https:`)
  }
  const method = (req.method ?? 'POST').trim().toUpperCase()
  if (!HTTP_TOKEN_RE.test(method)) {
    throw new RangeError(`Invalid HTTP method "${method}"`)
  }
  const pathAndQuery = `${parsed.pathname || '/'}${parsed.search}`
  assertNoCrLf(pathAndQuery, 'request path')

  const bodyBuf =
    req.body === undefined
      ? Buffer.alloc(0)
      : typeof req.body === 'string'
        ? Buffer.from(req.body, 'utf8')
        : Buffer.from(req.body.buffer, req.body.byteOffset, req.body.byteLength)

  const headerLines: string[] = []
  let hasHost = false
  let hasConnection = false
  let hasContentLength = false
  let hasTransferEncoding = false

  if (req.headers) {
    for (const [rawName, rawValue] of Object.entries(req.headers)) {
      const name = rawName.trim()
      if (!HTTP_TOKEN_RE.test(name)) {
        throw new RangeError(`Invalid HTTP header name "${rawName}"`)
      }
      assertNoCrLf(rawValue, `header "${name}"`)
      const lower = name.toLowerCase()
      if (lower === 'host') hasHost = true
      if (lower === 'connection') hasConnection = true
      if (lower === 'content-length') hasContentLength = true
      if (lower === 'transfer-encoding') hasTransferEncoding = true
      headerLines.push(`${name}: ${rawValue}`)
    }
  }

  if (!hasHost) headerLines.unshift(`Host: ${parsed.host}`)
  if (!hasConnection) headerLines.push('Connection: close')
  if (!hasContentLength && !hasTransferEncoding && (bodyBuf.byteLength > 0 || MUTATING_METHODS.has(method))) {
    headerLines.push(`Content-Length: ${bodyBuf.byteLength}`)
  }

  const headBuf = Buffer.from(`${method} ${pathAndQuery} HTTP/1.1\r\n${headerLines.join('\r\n')}\r\n\r\n`, 'utf8')
  const wireBytes = bodyBuf.byteLength > 0 ? Buffer.concat([headBuf, bodyBuf]) : headBuf
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80

  return {
    wireBytes,
    protocol: parsed.protocol,
    host: parsed.hostname,
    port,
    servername: parsed.hostname,
    method,
  }
}

function parseHeadersFromRaw(raw: Buffer): ParsedHeaders | null {
  const headerEndIdx = raw.indexOf(HEADER_END)
  if (headerEndIdx === -1) return null

  const lines = raw.subarray(0, headerEndIdx).toString('latin1').split('\r\n')
  const statusLine = lines[0] ?? ''
  if (!statusLine.startsWith('HTTP/1.')) {
    throw new Error(`Invalid HTTP/1.1 status line: "${statusLine.slice(0, 64)}"`)
  }
  const firstSpace = statusLine.indexOf(' ')
  if (firstSpace === -1) {
    throw new Error(`Malformed HTTP/1.1 status line: "${statusLine.slice(0, 64)}"`)
  }
  const rest = statusLine.slice(firstSpace + 1).trimStart()
  const secondSpace = rest.indexOf(' ')
  const statusToken = secondSpace === -1 ? rest : rest.slice(0, secondSpace)
  const statusText = secondSpace === -1 ? '' : rest.slice(secondSpace + 1).trim()
  const status = Number.parseInt(statusToken, 10)
  if (!Number.isInteger(status) || status < 100 || status > 599) {
    throw new Error(`Invalid HTTP status code "${statusToken}"`)
  }

  const headers: Record<string, string> = {}
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    const key = line.slice(0, colon).trim().toLowerCase()
    const val = line.slice(colon + 1).trim()
    headers[key] = headers[key] !== undefined ? `${headers[key]}, ${val}` : val
  }

  return { status, statusText, headers, bodyOffset: headerEndIdx + HEADER_END.byteLength }
}

function decodeChunkedBody(rawBody: Buffer, maxBodyBytes: number): DecodedBody {
  const out: Buffer[] = []
  let collected = 0
  let truncated = false
  let offset = 0

  while (offset < rawBody.byteLength) {
    const lineEnd = rawBody.indexOf(CRLF, offset)
    if (lineEnd === -1) return { buffer: Buffer.concat(out), truncated, complete: false }

    const sizeLine = rawBody.subarray(offset, lineEnd).toString('ascii')
    const semi = sizeLine.indexOf(';')
    const sizeHex = (semi === -1 ? sizeLine : sizeLine.slice(0, semi)).trim()
    if (!HEX_RE.test(sizeHex)) throw new Error(`Invalid chunk size "${sizeHex}"`)
    const chunkSize = Number.parseInt(sizeHex, 16)
    offset = lineEnd + 2

    if (chunkSize === 0) {
      const complete = rawBody.indexOf(CRLF, offset) !== -1
      return { buffer: Buffer.concat(out), truncated, complete }
    }
    if (offset + chunkSize + 2 > rawBody.byteLength) {
      return { buffer: Buffer.concat(out), truncated, complete: false }
    }

    const chunkSlice = rawBody.subarray(offset, offset + chunkSize)
    offset += chunkSize + 2
    if (collected < maxBodyBytes) {
      const remaining = maxBodyBytes - collected
      if (chunkSlice.byteLength <= remaining) {
        out.push(chunkSlice)
        collected += chunkSlice.byteLength
      } else {
        out.push(chunkSlice.subarray(0, remaining))
        collected = maxBodyBytes
        truncated = true
      }
    } else {
      truncated = true
    }
  }

  return { buffer: Buffer.concat(out), truncated, complete: false }
}

function decodeBody(rawBody: Buffer, parsed: ParsedHeaders, method: string, maxBodyBytes: number): DecodedBody {
  if (method === 'HEAD' || parsed.status === 204 || parsed.status === 304 || (parsed.status >= 100 && parsed.status < 200)) {
    return { buffer: Buffer.alloc(0), truncated: false, complete: true }
  }
  if ((parsed.headers['transfer-encoding'] ?? '').toLowerCase().includes('chunked')) {
    return decodeChunkedBody(rawBody, maxBodyBytes)
  }
  const clHeader = parsed.headers['content-length']
  if (clHeader !== undefined) {
    const declared = Number.parseInt(clHeader.split(',')[0]!.trim(), 10)
    if (Number.isInteger(declared) && declared >= 0) {
      const truncated = declared > maxBodyBytes || rawBody.byteLength > maxBodyBytes
      const take = Math.min(rawBody.byteLength, declared, maxBodyBytes)
      return {
        buffer: rawBody.subarray(0, take),
        truncated,
        complete: rawBody.byteLength >= declared || rawBody.byteLength >= maxBodyBytes,
      }
    }
  }
  const take = Math.min(rawBody.byteLength, maxBodyBytes)
  return { buffer: rawBody.subarray(0, take), truncated: rawBody.byteLength > maxBodyBytes, complete: false }
}

function isResponseFrameComplete(raw: Buffer, method: string, maxBodyBytes: number): boolean {
  const parsed = parseHeadersFromRaw(raw)
  if (!parsed) return false
  const decoded = decodeBody(raw.subarray(parsed.bodyOffset), parsed, method, maxBodyBytes)
  return decoded.complete || decoded.truncated
}

function connectSocket(
  serialized: SerializedRawHttp11Request,
  timeoutMs: number,
  rejectUnauthorized: boolean,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    let done = false
    const socket: net.Socket =
      serialized.protocol === 'https:'
        ? tls.connect({
            host: serialized.host,
            port: serialized.port,
            servername: serialized.servername,
            rejectUnauthorized,
          })
        : net.connect({ host: serialized.host, port: serialized.port })

    socket.setNoDelay(true)
    const readyEvent = serialized.protocol === 'https:' ? 'secureConnect' : 'connect'

    const timer = setTimeout(() => {
      if (done) return
      done = true
      socket.destroy()
      reject(new Error(`Socket connect timed out after ${timeoutMs}ms`))
    }, timeoutMs)

    const onReady = () => {
      if (done) return
      done = true
      clearTimeout(timer)
      socket.setNoDelay(true)
      socket.off('error', onError)
      resolve(socket)
    }

    const onError = (err: Error) => {
      if (done) return
      done = true
      clearTimeout(timer)
      socket.off(readyEvent, onReady)
      socket.destroy()
      reject(err)
    }

    socket.once(readyEvent, onReady)
    socket.once('error', onError)
  })
}

function writeAndDrain(socket: net.Socket, payload: Buffer, timeoutMs: number): Promise<void> {
  return new Promise((resolve, reject) => {
    let done = false
    const finish = (err?: Error) => {
      if (done) return
      done = true
      clearTimeout(timer)
      socket.off('error', onError)
      socket.off('close', onClose)
      if (err) reject(err)
      else resolve()
    }
    const onError = (err: Error) => finish(err)
    const onClose = () => finish(new Error('Socket closed before prefix drain completed'))
    const timer = setTimeout(() => {
      socket.destroy()
      finish(new Error(`Socket prefix write timed out after ${timeoutMs}ms`))
    }, timeoutMs)

    socket.once('error', onError)
    socket.once('close', onClose)
    const flushed = socket.write(payload, err => {
      if (err) finish(err)
      else if (flushed) finish()
    })
    if (!flushed) socket.once('drain', () => finish())
  })
}

function attachResponseCollector(
  slot: SocketSlot,
  method: string,
  timeoutMs: number,
  maxBodyBytes: number,
): Promise<void> {
  return new Promise(resolve => {
    const socket = slot.socket
    if (!socket) {
      slot.settled = true
      resolve()
      return
    }
    const maxRawCap = maxBodyBytes + 65_536
    const finalize = (errMsg?: string) => {
      if (slot.settled) return
      slot.settled = true
      slot.completedAtMs = performance.now()
      if (slot.timer) {
        clearTimeout(slot.timer)
        slot.timer = undefined
      }
      if (errMsg && !slot.error) slot.error = errMsg
      socket.removeAllListeners()
      if (!socket.destroyed) socket.destroy()
      resolve()
    }

    slot.timer = setTimeout(() => finalize(`Socket response timed out after ${timeoutMs}ms`), timeoutMs)
    socket.on('data', (chunk: Buffer) => {
      if (slot.settled) return
      if (slot.totalRawBytes < maxRawCap) {
        const remaining = maxRawCap - slot.totalRawBytes
        const slice = chunk.byteLength <= remaining ? chunk : chunk.subarray(0, remaining)
        slot.chunks.push(slice)
        slot.totalRawBytes += slice.byteLength
      }
      try {
        if (isResponseFrameComplete(Buffer.concat(slot.chunks), method, maxBodyBytes)) finalize()
      } catch (err) {
        finalize(err instanceof Error ? err.message : String(err))
      }
    })
    socket.once('end', () => finalize())
    socket.once('close', () => finalize())
    socket.once('error', (err: Error) => finalize(slot.chunks.length > 0 ? undefined : err.message))
  })
}

function makeErrorResponse(index: number, durationMs: number, error: string): RaceBurstSocketResponse {
  return {
    index,
    status: 0,
    statusText: '',
    headers: {},
    body: '',
    bodyBytes: 0,
    bodyTruncated: false,
    bodyDigest: EMPTY_BODY_DIGEST,
    durationMs,
    error,
  }
}

function buildSocketResponse(slot: SocketSlot, method: string, maxBodyBytes: number): RaceBurstSocketResponse {
  const durationMs =
    slot.releasedAtMs > 0 && slot.completedAtMs >= slot.releasedAtMs
      ? slot.completedAtMs - slot.releasedAtMs
      : 0

  if (slot.error && slot.chunks.length === 0) {
    return makeErrorResponse(slot.index, durationMs, slot.error)
  }

  try {
    const raw = Buffer.concat(slot.chunks)
    const parsed = parseHeadersFromRaw(raw)
    if (!parsed) {
      return makeErrorResponse(slot.index, durationMs, slot.error ?? 'Incomplete HTTP/1.1 response headers')
    }
    const decoded = decodeBody(raw.subarray(parsed.bodyOffset), parsed, method, maxBodyBytes)
    return {
      index: slot.index,
      status: parsed.status,
      statusText: parsed.statusText,
      headers: parsed.headers,
      body: decoded.buffer.toString('utf8'),
      bodyBytes: decoded.buffer.byteLength,
      bodyTruncated: decoded.truncated,
      bodyDigest: sha256Hex(decoded.buffer),
      durationMs,
      ...(slot.error ? { error: slot.error } : {}),
    }
  } catch (err) {
    return makeErrorResponse(slot.index, durationMs, err instanceof Error ? err.message : String(err))
  }
}

function aggregateBurstResult(
  count: number,
  slots: readonly SocketSlot[],
  method: string,
  maxBodyBytes: number,
  expectSingleSuccess: boolean,
  spreadMs: number,
): RaceBurstResult {
  const responses = slots.map(slot => buildSocketResponse(slot, method, maxBodyBytes))
  const statusCounts: Record<number, number> = {}
  const digestSet = new Set<string>()
  let successCount = 0
  let minCompletedMs = Number.POSITIVE_INFINITY
  let maxCompletedMs = 0

  for (let i = 0; i < responses.length; i++) {
    const resp = responses[i]!
    const slot = slots[i]!
    if (resp.status <= 0) continue
    statusCounts[resp.status] = (statusCounts[resp.status] ?? 0) + 1
    digestSet.add(resp.bodyDigest)
    if (resp.status >= 200 && resp.status < 300) successCount += 1
    if (slot.completedAtMs > 0) {
      if (slot.completedAtMs < minCompletedMs) minCompletedMs = slot.completedAtMs
      if (slot.completedAtMs > maxCompletedMs) maxCompletedMs = slot.completedAtMs
    }
  }

  const responseSpreadMs =
    Number.isFinite(minCompletedMs) && maxCompletedMs >= minCompletedMs
      ? Math.max(0, maxCompletedMs - minCompletedMs)
      : 0
  const duplicateSuccessCount = successCount >= 2 ? successCount : 0
  return {
    count,
    spreadMs,
    responseSpreadMs,
    statusCounts,
    responses,
    successCount,
    duplicateSuccessCount,
    anomalyDetected: expectSingleSuccess && duplicateSuccessCount >= 2,
    distinctBodyDigests: [...digestSet].sort(),
  }
}

export async function executeSynchronizedRaceBurst(
  req: RaceBurstRequest,
  opts?: RaceBurstOptions,
): Promise<RaceBurstResult> {
  const count = opts?.count ?? DEFAULT_BURST_COUNT
  if (!Number.isInteger(count) || count < MIN_BURST_COUNT || count > MAX_BURST_COUNT) {
    throw new RangeError(`count must be an integer between ${MIN_BURST_COUNT} and ${MAX_BURST_COUNT}; got ${count}`)
  }
  const timeoutMs = opts?.timeoutMs ?? DEFAULT_TIMEOUT_MS
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError(`timeoutMs must be a positive finite number; got ${timeoutMs}`)
  }
  const maxBodyBytes = opts?.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 0) {
    throw new RangeError(`maxBodyBytes must be a non-negative integer; got ${maxBodyBytes}`)
  }

  const serialized = serializeRawHttp11Request(req)
  const rejectUnauthorized = opts?.rejectUnauthorized ?? true
  const expectSingleSuccess = opts?.expectSingleSuccess ?? MUTATING_METHODS.has(serialized.method)
  const prefix = serialized.wireBytes.subarray(0, serialized.wireBytes.byteLength - 1)
  const finalByte = serialized.wireBytes.subarray(serialized.wireBytes.byteLength - 1)
  const slots: SocketSlot[] = Array.from({ length: count }, (_, index) => ({
    index,
    socket: null,
    chunks: [],
    totalRawBytes: 0,
    releasedAtMs: 0,
    completedAtMs: 0,
    settled: false,
  }))

  try {
    // Phase 1: Connect all N sockets concurrently with TCP_NODELAY enabled.
    const connectResults = await Promise.allSettled(
      slots.map(() => connectSocket(serialized, timeoutMs, rejectUnauthorized)),
    )
    const connectedSlots: SocketSlot[] = []
    for (let i = 0; i < slots.length; i++) {
      const res = connectResults[i]!
      if (res.status === 'fulfilled') {
        slots[i]!.socket = res.value
        connectedSlots.push(slots[i]!)
      } else {
        slots[i]!.error = res.reason instanceof Error ? res.reason.message : String(res.reason)
      }
    }

    // Phase 2: Write headers + body minus the final 1 byte and wait for drain on every socket.
    const drainResults = await Promise.allSettled(
      connectedSlots.map(slot => writeAndDrain(slot.socket!, prefix, timeoutMs)),
    )
    const readySlots: SocketSlot[] = []
    for (let i = 0; i < connectedSlots.length; i++) {
      const slot = connectedSlots[i]!
      const res = drainResults[i]!
      if (res.status === 'fulfilled') {
        readySlots.push(slot)
      } else {
        slot.error = res.reason instanceof Error ? res.reason.message : String(res.reason)
        if (slot.socket && !slot.socket.destroyed) slot.socket.destroy()
        slot.socket = null
      }
    }

    const responsePromises = readySlots.map(slot =>
      attachResponseCollector(slot, serialized.method, timeoutMs, maxBodyBytes),
    )

    // Phase 3: Tight synchronous last-byte release across all ready sockets.
    let minReleaseMs = Number.POSITIVE_INFINITY
    let maxReleaseMs = 0
    for (let i = 0; i < readySlots.length; i++) {
      const slot = readySlots[i]!
      const now = performance.now()
      slot.releasedAtMs = now
      if (now < minReleaseMs) minReleaseMs = now
      if (now > maxReleaseMs) maxReleaseMs = now
      slot.socket!.write(finalByte)
    }

    await Promise.all(responsePromises)
    const spreadMs = readySlots.length >= 2 ? Math.max(0, maxReleaseMs - minReleaseMs) : 0
    return aggregateBurstResult(count, slots, serialized.method, maxBodyBytes, expectSingleSuccess, spreadMs)
  } finally {
    for (const slot of slots) {
      if (slot.timer) {
        clearTimeout(slot.timer)
        slot.timer = undefined
      }
      if (slot.socket && !slot.socket.destroyed) slot.socket.destroy()
    }
  }
}
