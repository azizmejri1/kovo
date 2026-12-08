/**
 * Proxy / mTLS socket plumbing for the RequestBroker Layer-1 transport (split from `transport.ts`):
 * TCP dialing, SOCKS5 and HTTP CONNECT tunnels, and TLS stream setup.
 */
import { connect as netConnect } from 'node:net'
import type { Socket as NetSocket } from 'node:net'
import { connect as tlsConnect, TLSSocket } from 'node:tls'
import type { ConnectionOptions as TlsConnectionOptions } from 'node:tls'
import ipaddr from 'ipaddr.js'
import type { PublicAddress } from './broker.ts'
import { TransportConfigError } from './transport-config.ts'
import type { EgressProxy, MtlsMaterial } from './transport-config.ts'
import { H2UnavailableError } from './transport-h2.ts'

// ---------------------------------------------------------------------------
// Proxy / mTLS socket plumbing
// ---------------------------------------------------------------------------

export class SocketReader {
  private buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0)
  private pending: (() => void) | undefined
  private ended = false
  private error: Error | undefined

  constructor(socket: NetSocket) {
    socket.on('data', (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk])
      this.pending?.()
    })
    socket.once('end', () => {
      this.ended = true
      this.pending?.()
    })
    socket.once('close', () => {
      this.ended = true
      this.pending?.()
    })
    socket.once('error', err => {
      this.error = err
      this.pending?.()
    })
  }

  async readExactly(count: number, signal: AbortSignal): Promise<Buffer> {
    while (this.buffer.length < count) {
      this.throwIfFailed(signal)
      if (this.ended) throw new Error('proxy closed the connection during handshake')
      await this.wait(signal)
    }
    const out = this.buffer.subarray(0, count)
    this.buffer = this.buffer.subarray(count)
    return out
  }

  async readUntil(marker: string, maxBytes: number, signal: AbortSignal): Promise<string> {
    for (;;) {
      const idx = this.buffer.indexOf(marker)
      if (idx >= 0) {
        const out = this.buffer.subarray(0, idx + marker.length).toString('latin1')
        this.buffer = this.buffer.subarray(idx + marker.length)
        return out
      }
      if (this.buffer.length > maxBytes) throw new Error('proxy handshake response too large')
      this.throwIfFailed(signal)
      if (this.ended) throw new Error('proxy closed the connection during handshake')
      await this.wait(signal)
    }
  }

  takeBuffered(): Buffer<ArrayBufferLike> {
    const out = this.buffer
    this.buffer = Buffer.alloc(0)
    return out
  }

  private throwIfFailed(signal: AbortSignal): void {
    if (signal.aborted) throw signal.reason ?? new Error('aborted')
    if (this.error) throw this.error
  }

  private wait(signal: AbortSignal): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const cleanup = () => {
        signal.removeEventListener('abort', onAbort)
        if (this.pending === wake) this.pending = undefined
      }
      const wake = () => {
        cleanup()
        resolve()
      }
      const onAbort = () => {
        cleanup()
        reject(signal.reason ?? new Error('aborted'))
      }
      this.pending = wake
      signal.addEventListener('abort', onAbort, { once: true })
    })
  }
}

export function connectTcp(host: string, port: number, signal: AbortSignal): Promise<NetSocket> {
  return new Promise((resolve, reject) => {
    const socket = netConnect({ host, port })
    const onAbort = () => {
      socket.destroy()
      reject(signal.reason ?? new Error('aborted'))
    }
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    socket.once('connect', () => {
      signal.removeEventListener('abort', onAbort)
      resolve(socket)
    })
    socket.once('error', err => {
      signal.removeEventListener('abort', onAbort)
      reject(err)
    })
  })
}

export async function socks5Tunnel(
  socket: NetSocket,
  target: { host: string; port: number; address?: string },
  proxy: EgressProxy,
  signal: AbortSignal,
): Promise<NetSocket> {
  const reader = new SocketReader(socket)
  const wantsAuth = Boolean(proxy.username || proxy.password)
  socket.write(Buffer.from([0x05, wantsAuth ? 0x02 : 0x01, 0x00, ...(wantsAuth ? [0x02] : [])]))
  const greeting = await reader.readExactly(2, signal)
  if (greeting[0] !== 0x05) throw new Error('SOCKS5 proxy returned an invalid version')
  const method = greeting[1]
  if (method === 0xff) throw new Error('SOCKS5 proxy rejected all authentication methods')
  if (method === 0x02) {
    const user = Buffer.from(proxy.username ?? '', 'utf8')
    const pass = Buffer.from(proxy.password ?? '', 'utf8')
    if (user.length > 255 || pass.length > 255) throw new Error('SOCKS5 credentials are too long')
    socket.write(
      Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]),
    )
    const auth = await reader.readExactly(2, signal)
    if (auth[0] !== 0x01 || auth[1] !== 0x00) throw new Error('SOCKS5 proxy authentication failed')
  } else if (method !== 0x00) {
    throw new Error(`SOCKS5 proxy selected unsupported auth method ${method}`)
  }

  const useRemoteDns = proxy.protocol === 'socks5h:'
  let addressBytes: Buffer
  let atyp: number
  if (useRemoteDns) {
    addressBytes = Buffer.from(target.host, 'utf8')
    if (addressBytes.length > 255) throw new Error('SOCKS5 target hostname is too long')
    atyp = 0x03
  } else {
    const literal = target.address ?? target.host
    if (literal.includes(':')) {
      const bare = literal.replace(/^\[|\]$/g, '').split('%', 1)[0]!
      if (!ipaddr.isValid(bare)) throw new Error('invalid IPv6 address')
      const parsed = ipaddr.parse(bare)
      if (parsed.kind() !== 'ipv6') throw new Error('invalid IPv6 address')
      addressBytes = Buffer.from(parsed.toByteArray())
      atyp = 0x04
    } else {
      const parts = literal.split('.').map(p => Number(p))
      if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) {
        throw new Error('invalid IPv4 address')
      }
      addressBytes = Buffer.from(parts)
      atyp = 0x01
    }
  }
  const portBytes = Buffer.alloc(2)
  portBytes.writeUInt16BE(target.port)
  socket.write(
    Buffer.concat([
      Buffer.from([0x05, 0x01, 0x00, atyp]),
      ...(atyp === 0x03 ? [Buffer.from([addressBytes.length])] : []),
      addressBytes,
      portBytes,
    ]),
  )
  const head = await reader.readExactly(4, signal)
  if (head[0] !== 0x05) throw new Error('SOCKS5 proxy returned an invalid connect reply')
  if (head[1] !== 0x00) throw new Error(`SOCKS5 proxy rejected CONNECT (reply ${head[1]})`)
  const boundAtyp = head[3]
  const boundLen =
    boundAtyp === 0x01
      ? 4
      : boundAtyp === 0x04
        ? 16
        : (await reader.readExactly(1, signal)).readUInt8(0)
  await reader.readExactly(boundLen + 2, signal)
  const buffered = reader.takeBuffered()
  if (buffered.length > 0) socket.unshift(buffered)
  return socket
}

export async function httpProxyTunnel(
  socket: NetSocket,
  target: { host: string; port: number },
  proxy: EgressProxy,
  signal: AbortSignal,
): Promise<NetSocket> {
  const reader = new SocketReader(socket)
  const authority = `${target.host}:${target.port}`
  const lines = [
    `CONNECT ${authority} HTTP/1.1`,
    `Host: ${authority}`,
    'Proxy-Connection: keep-alive',
    ...(proxy.authorization ? [`Proxy-Authorization: ${proxy.authorization}`] : []),
    '',
    '',
  ]
  socket.write(lines.join('\r\n'))
  const head = await reader.readUntil('\r\n\r\n', 16 * 1024, signal)
  const statusLine = head.split('\r\n')[0] ?? ''
  const match = /^HTTP\/1\.[01]\s+(\d{3})/.exec(statusLine)
  if (!match) throw new Error('HTTP proxy returned a malformed CONNECT response')
  const status = Number(match[1])
  if (status < 200 || status > 299) throw new Error(`HTTP proxy refused CONNECT (status ${status})`)
  const buffered = reader.takeBuffered()
  if (buffered.length > 0) socket.unshift(buffered)
  return socket
}

export function tlsOptions(
  url: URL,
  rejectUnauthorized: boolean,
  mtls: MtlsMaterial | undefined,
  socket?: NetSocket,
): TlsConnectionOptions {
  return {
    ...(socket ? { socket } : { host: url.hostname, port: url.port ? Number(url.port) : 443 }),
    servername: url.hostname,
    rejectUnauthorized,
    ...(mtls ? { cert: mtls.cert, key: mtls.key, ...(mtls.ca ? { ca: mtls.ca } : {}) } : {}),
  }
}

/** Open a raw TCP/TLS stream to `address` (pinned) or through the configured egress proxy. */
export async function openStream(
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  opts: {
    rejectUnauthorized: boolean
    proxy?: EgressProxy
    mtls?: MtlsMaterial
    alpn?: string[]
  },
): Promise<NetSocket | TLSSocket> {
  const isHttps = url.protocol === 'https:'
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80
  const proxy = opts.proxy
  let base: NetSocket

  if (proxy && (proxy.protocol === 'socks5:' || proxy.protocol === 'socks5h:')) {
    base = await connectTcp(proxy.host, proxy.port, signal)
    base = await socks5Tunnel(
      base,
      { host: url.hostname.replace(/^\[|\]$/g, ''), port, address: address.address },
      proxy,
      signal,
    )
  } else if (proxy && proxy.protocol === 'http:' && isHttps) {
    base = await connectTcp(proxy.host, proxy.port, signal)
    base = await httpProxyTunnel(base, { host: url.hostname, port }, proxy, signal)
  } else if (proxy && proxy.protocol === 'https:' && isHttps) {
    const raw = await connectTcp(proxy.host, proxy.port, signal)
    const proxyTls = tlsConnect({
      ...tlsOptions(new URL(`https://${proxy.host}`), opts.rejectUnauthorized, undefined, raw),
    })
    await waitForTls(proxyTls, signal)
    base = await httpProxyTunnel(proxyTls, { host: url.hostname, port }, proxy, signal)
  } else if (proxy) {
    // Every configured proxy must carry the traffic; never silently bypass it.
    throw new TransportConfigError(
      `egress proxy ${proxy.protocol} cannot transport ${url.protocol}:// targets`,
    )
  } else {
    base = await connectTcp(address.address, port, signal)
  }

  if (!isHttps) return base
  const tlsSocket = tlsConnect({
    ...tlsOptions(url, opts.rejectUnauthorized, opts.mtls, base),
    ...(opts.alpn ? { ALPNProtocols: opts.alpn } : {}),
  })
  tlsSocket.setTimeout(0)
  await waitForTls(tlsSocket, signal)
  if (opts.alpn && tlsSocket.alpnProtocol !== 'h2') {
    tlsSocket.destroy()
    throw new H2UnavailableError('peer did not negotiate h2 via ALPN', true)
  }
  return tlsSocket
}

export function waitForTls(socket: TLSSocket, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      socket.destroy()
      reject(signal.reason ?? new Error('aborted'))
    }
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    socket.once('secureConnect', () => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    })
    socket.once('error', err => {
      signal.removeEventListener('abort', onAbort)
      reject(err)
    })
  })
}
