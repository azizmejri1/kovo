/** Turn-aware WebSocket session helper for the RequestBroker (split from `transport.ts`). */
import { createHash, randomBytes } from 'node:crypto'
import { connect as netConnect } from 'node:net'
import type { Socket as NetSocket } from 'node:net'
import { connect as tlsConnect, TLSSocket } from 'node:tls'
import type { PublicAddress } from './broker.ts'
import { isValidWebsocketSubprotocol } from './request-admission.ts'
import { canonicalizeUniqueHeaders, crlf, TransportConfigError } from './transport-config.ts'
import { SocketReader } from './transport-socket.ts'

// ---------------------------------------------------------------------------
// WebSocket turn-aware session
// ---------------------------------------------------------------------------

const wsGuid = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

export type WsSessionOptions = {
  headers?: Record<string, string>
  /** Convenience cookie attachment: appended as a `Cookie` header when no Cookie header is set. */
  cookie?: string
  subprotocols?: string[] | undefined
  rejectUnauthorized?: boolean
  timeoutMs?: number
  userAgent?: string
}

export type WsAssembledMessage = {
  opcode: 'text' | 'binary'
  data: Buffer
  text: string
  frames: number
  timestamp: number
}

type ParsedWsFrame = { fin: boolean; opcode: number; payload: Buffer }

function encodeClientFrame(opcode: number, payload: Buffer, fin = true): Buffer {
  const mask = randomBytes(4)
  const len = payload.length
  let header: Buffer
  if (len < 126) {
    header = Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | len])
  } else if (len < 65_536) {
    header = Buffer.alloc(4)
    header[0] = (fin ? 0x80 : 0) | opcode
    header[1] = 0x80 | 126
    header.writeUInt16BE(len, 2)
  } else {
    header = Buffer.alloc(10)
    header[0] = (fin ? 0x80 : 0) | opcode
    header[1] = 0x80 | 127
    header.writeBigUInt64BE(BigInt(len), 2)
  }
  const masked = Buffer.alloc(len)
  for (let i = 0; i < len; i += 1) masked[i] = payload.readUInt8(i) ^ mask.readUInt8(i % 4)
  return Buffer.concat([header, mask, masked])
}

export class WebSocketSession {
  private readonly socket: NetSocket | TLSSocket
  private buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0)
  private queue: ParsedWsFrame[] = []
  private waiters: Array<() => void> = []
  private closed = false
  private readonly fragments: Buffer[] = []
  private fragmentsOpcode: number | undefined
  readonly handshake: {
    status: number
    headers: Record<string, string>
    subprotocol: string | null
    accepted: boolean
  }

  private constructor(socket: NetSocket | TLSSocket, handshake: WebSocketSession['handshake']) {
    this.socket = socket
    this.handshake = handshake
    socket.on('data', (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk])
      this.drain()
      this.wake()
    })
    socket.once('close', () => {
      this.closed = true
      this.wake()
    })
    socket.once('error', () => {
      this.closed = true
      this.wake()
    })
  }

  static async connect(
    url: URL,
    address: PublicAddress,
    options: WsSessionOptions = {},
  ): Promise<WebSocketSession> {
    const subprotocols = options.subprotocols ?? []
    if (subprotocols.some(protocol => !isValidWebsocketSubprotocol(protocol))) {
      throw new TransportConfigError(
        'WebSocket subprotocols must be non-empty RFC token values without control characters',
      )
    }
    const isSecure = url.protocol === 'https:'
    const port = url.port ? Number(url.port) : isSecure ? 443 : 80
    const key = randomBytes(16).toString('base64')
    const expectedAccept = createHash('sha1')
      .update(key + wsGuid)
      .digest('base64')
    let socket: NetSocket | TLSSocket
    if (isSecure) {
      socket = tlsConnect({
        host: address.address,
        port,
        servername: url.hostname,
        rejectUnauthorized: options.rejectUnauthorized ?? true,
      })
    } else {
      socket = netConnect({ host: address.address, port })
    }

    try {
      await new Promise<void>((resolve, reject) => {
        const event = isSecure ? 'secureConnect' : 'connect'
        socket.once(event, () => resolve())
        socket.once('error', reject)
      })
    } catch (err) {
      socket.destroy()
      throw err
    }

    const headers = canonicalizeUniqueHeaders(
      {
        host: url.host,
        upgrade: 'websocket',
        connection: 'Upgrade',
        'sec-websocket-key': key,
        'sec-websocket-version': '13',
        'user-agent': options.userAgent ?? 'Kovo/3 defensive websocket probe',
      },
      'WebSocket headers',
    )
    if (subprotocols.length) headers['sec-websocket-protocol'] = subprotocols.join(', ')
    const callerHeaders = canonicalizeUniqueHeaders(options.headers ?? {}, 'WebSocket headers')
    for (const [k, v] of Object.entries(callerHeaders)) {
      if (
        /^(?:host|upgrade|connection|sec-websocket-key|sec-websocket-version|sec-websocket-protocol)$/.test(
          k,
        )
      )
        continue
      headers[k] = v
    }
    if (options.cookie && headers.cookie === undefined) {
      if (crlf.test(options.cookie))
        throw new TransportConfigError('WebSocket cookie contains CR/LF/NUL')
      headers.cookie = options.cookie
    }
    if (crlf.test(options.userAgent ?? ''))
      throw new TransportConfigError('WebSocket user agent contains CR/LF/NUL')
    const requestLines = [
      `GET ${url.pathname}${url.search} HTTP/1.1`,
      ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
      '',
      '',
    ]
    socket.write(requestLines.join('\r\n'))

    const reader = new SocketReader(socket)
    const deadline = AbortSignal.timeout(options.timeoutMs ?? 10_000)
    let head: string
    try {
      head = await reader.readUntil('\r\n\r\n', 64 * 1024, deadline)
    } catch (err) {
      socket.destroy()
      throw err
    }
    const lines = head.split('\r\n').filter(Boolean)
    const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/.exec(lines[0] ?? '')
    const status = statusMatch ? Number(statusMatch[1]) : 0
    const responseHeaders: Record<string, string> = {}
    for (const line of lines.slice(1)) {
      const idx = line.indexOf(':')
      if (idx <= 0) continue
      responseHeaders[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim()
    }
    const accepted = status === 101 && responseHeaders['sec-websocket-accept'] === expectedAccept
    const leftover = reader.takeBuffered()
    const session = new WebSocketSession(socket, {
      status,
      headers: responseHeaders,
      subprotocol: responseHeaders['sec-websocket-protocol'] ?? null,
      accepted,
    })
    if (leftover.length > 0) {
      session.buffer = leftover
      session.drain()
    }
    if (!accepted) session.close()
    return session
  }

  get isOpen(): boolean {
    return !this.closed && !this.socket.destroyed
  }

  async sendText(text: string): Promise<void> {
    this.writeFrame(0x1, Buffer.from(text, 'utf8'))
  }

  async sendBinary(data: Buffer): Promise<void> {
    this.writeFrame(0x2, data)
  }

  async ping(payload = Buffer.alloc(0)): Promise<void> {
    this.writeFrame(0x9, payload)
  }

  private writeFrame(opcode: number, payload: Buffer): void {
    if (!this.isOpen) throw new Error('WebSocket session is closed')
    this.socket.write(encodeClientFrame(opcode, payload))
  }

  private drain(): void {
    for (;;) {
      const frame = this.takeFrame()
      if (!frame) return
      if (frame.opcode === 0x9) {
        // Ping: answer immediately so the server's idle timers stay satisfied.
        try {
          this.socket.write(encodeClientFrame(0xa, frame.payload))
        } catch {
          /* ignore */
        }
        continue
      }
      if (frame.opcode === 0xa) continue
      if (frame.opcode === 0x8) {
        this.closed = true
        return
      }
      this.queue.push(frame)
    }
  }

  private takeFrame(): ParsedWsFrame | undefined {
    if (this.buffer.length < 2) return undefined
    const first = this.buffer[0]!
    const second = this.buffer[1]!
    const fin = (first & 0x80) !== 0
    const opcode = first & 0x0f
    const masked = (second & 0x80) !== 0
    let length = second & 0x7f
    let offset = 2
    if (length === 126) {
      if (this.buffer.length < 4) return undefined
      length = this.buffer.readUInt16BE(2)
      offset = 4
    } else if (length === 127) {
      if (this.buffer.length < 10) return undefined
      const big = this.buffer.readBigUInt64BE(2)
      if (big > 8n * 1024n * 1024n) throw new Error('WebSocket frame exceeds the session cap')
      length = Number(big)
      offset = 10
    }
    const maskOffset = masked ? 4 : 0
    if (this.buffer.length < offset + maskOffset + length) return undefined
    let payload = this.buffer.subarray(offset + maskOffset, offset + maskOffset + length)
    if (masked) {
      const mask = this.buffer.subarray(offset, offset + 4)
      const unmasked = Buffer.alloc(length)
      for (let i = 0; i < length; i += 1) unmasked[i] = payload[i]! ^ mask[i % 4]!
      payload = unmasked
    }
    this.buffer = this.buffer.subarray(offset + maskOffset + length)
    return { fin, opcode, payload: Buffer.from(payload) }
  }

  private wake(): void {
    const waiters = this.waiters
    this.waiters = []
    for (const wake of waiters) wake()
  }

  private waitForActivity(timeoutMs: number): Promise<boolean> {
    return new Promise(resolve => {
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter(w => w !== onWake)
        resolve(false)
      }, timeoutMs)
      const onWake = () => {
        clearTimeout(timer)
        resolve(true)
      }
      this.waiters.push(onWake)
    })
  }

  /** Read one raw frame (control frames included), or null on timeout/close. */
  async nextFrame(timeoutMs = 5_000): Promise<ParsedWsFrame | null> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      while (this.queue.length === 0) {
        const remaining = deadline - Date.now()
        if (this.closed || remaining <= 0) return null
        const active = await this.waitForActivity(remaining)
        if (!active) return null
        this.drain()
      }
      return this.queue.shift() ?? null
    }
  }

  /**
   * Await one complete application message, reassembling continuation frames. Control frames
   * (ping/pong/close) are handled transparently by the drain loop.
   */
  async nextMessage(timeoutMs = 5_000): Promise<WsAssembledMessage | null> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      const frame = await this.nextFrame(Math.max(1, deadline - Date.now()))
      if (!frame) return null
      if (frame.opcode === 0x0) {
        if (this.fragmentsOpcode === undefined) continue
        this.fragments.push(frame.payload)
        if (!frame.fin) continue
        const data = Buffer.concat(this.fragments)
        const opcode = this.fragmentsOpcode === 0x2 ? 'binary' : 'text'
        this.fragments.length = 0
        this.fragmentsOpcode = undefined
        return { opcode, data, text: data.toString('utf8'), frames: 0, timestamp: Date.now() }
      }
      if (frame.opcode !== 0x1 && frame.opcode !== 0x2) continue
      if (frame.fin) {
        const opcode = frame.opcode === 0x2 ? 'binary' : 'text'
        return {
          opcode,
          data: frame.payload,
          text: frame.payload.toString('utf8'),
          frames: 1,
          timestamp: Date.now(),
        }
      }
      this.fragmentsOpcode = frame.opcode
      this.fragments.length = 0
      this.fragments.push(frame.payload)
    }
  }

  async nextJson<T = unknown>(timeoutMs = 5_000): Promise<T | null> {
    const message = await this.nextMessage(timeoutMs)
    if (!message) return null
    try {
      return JSON.parse(message.text) as T
    } catch {
      return null
    }
  }

  close(code = 1000, reason = ''): void {
    if (!this.closed && !this.socket.destroyed) {
      const payload = Buffer.alloc(2 + Buffer.byteLength(reason))
      payload.writeUInt16BE(code, 0)
      payload.write(reason, 2)
      try {
        this.socket.write(encodeClientFrame(0x8, payload))
      } catch {
        /* ignore */
      }
    }
    this.closed = true
    this.socket.destroy()
  }
}
