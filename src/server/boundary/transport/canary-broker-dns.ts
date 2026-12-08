/** Canary DNS wire codec: first-question parsing and authoritative answer encoding (RFC 1035). */
import type { CanaryDnsAnswer } from './canary-broker-types.ts'

export const dnsTypeNames: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  255: 'ANY',
}

function parseIpv4Bytes(ip: string): Buffer {
  const parts = ip.trim().split('.').map(Number)
  if (parts.length === 4 && parts.every(n => Number.isInteger(n) && n >= 0 && n <= 255)) {
    return Buffer.from(parts)
  }
  return Buffer.from([127, 0, 0, 1])
}

export interface ParsedDnsQuestion {
  id: number
  flags: number
  qname: string
  qtype: number
  qclass: number
  questionEndOffset: number
}

export function parseDnsQuery(msg: Buffer): ParsedDnsQuestion | null {
  if (msg.length < 12) return null
  const id = msg.readUInt16BE(0)
  const flags = msg.readUInt16BE(2)
  const qr = (flags >> 15) & 1
  if (qr !== 0) return null // Not a query
  const qdcount = msg.readUInt16BE(4)
  if (qdcount < 1) return null

  const labels: string[] = []
  let offset = 12
  let safety = 0
  while (offset < msg.length && safety < 128) {
    safety += 1
    const len = msg.readUInt8(offset)
    if (len === 0) {
      offset += 1
      break
    }
    if ((len & 0xc0) !== 0) {
      // Compression pointers should not appear in the first question QNAME; reject malformed packets.
      return null
    }
    if (offset + 1 + len > msg.length) return null
    labels.push(msg.subarray(offset + 1, offset + 1 + len).toString('ascii'))
    offset += 1 + len
  }
  if (offset + 4 > msg.length) return null
  const qtype = msg.readUInt16BE(offset)
  const qclass = msg.readUInt16BE(offset + 2)
  const questionEndOffset = offset + 4
  const qname = labels.join('.').toLowerCase()
  return { id, flags, qname, qtype, qclass, questionEndOffset }
}

export function buildDnsResponse(
  rawQuery: Buffer,
  parsed: ParsedDnsQuestion,
  hasValidToken: boolean,
  sinkIp: string,
): Buffer {
  const rd = parsed.flags & 0x0100
  const questionSection = rawQuery.subarray(12, parsed.questionEndOffset)

  if (!hasValidToken) {
    // Authoritative NXDOMAIN (QR=1, AA=1, RCODE=3)
    const header = Buffer.alloc(12)
    header.writeUInt16BE(parsed.id, 0)
    header.writeUInt16BE(0x8403 | rd, 2)
    header.writeUInt16BE(1, 4) // QDCOUNT
    header.writeUInt16BE(0, 6) // ANCOUNT
    header.writeUInt16BE(0, 8)
    header.writeUInt16BE(0, 10)
    return Buffer.concat([header, questionSection])
  }

  let rdata: Buffer | null = null
  let answerType = parsed.qtype
  if (parsed.qtype === 1 || parsed.qtype === 255) {
    // A record -> 127.0.0.1 (or configured sink IP)
    answerType = 1
    rdata = parseIpv4Bytes(sinkIp)
  } else if (parsed.qtype === 16) {
    // TXT record -> "kovo-canary-ok"
    const txt = Buffer.from('kovo-canary-ok', 'utf8')
    rdata = Buffer.concat([Buffer.from([txt.length]), txt])
  } else if (parsed.qtype === 28) {
    // AAAA record -> ::1
    rdata = Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
  }

  const header = Buffer.alloc(12)
  header.writeUInt16BE(parsed.id, 0)
  header.writeUInt16BE(0x8400 | rd, 2) // QR=1, AA=1, RCODE=0
  header.writeUInt16BE(1, 4) // QDCOUNT
  header.writeUInt16BE(rdata ? 1 : 0, 6) // ANCOUNT
  header.writeUInt16BE(0, 8)
  header.writeUInt16BE(0, 10)

  if (!rdata) {
    return Buffer.concat([header, questionSection])
  }

  // Answer RR using compression pointer 0xc00c to QNAME at offset 12
  const answerPrefix = Buffer.alloc(12)
  answerPrefix.writeUInt16BE(0xc00c, 0)
  answerPrefix.writeUInt16BE(answerType, 2)
  answerPrefix.writeUInt16BE(1, 4) // CLASS IN
  answerPrefix.writeUInt32BE(60, 6) // TTL 60s
  answerPrefix.writeUInt16BE(rdata.length, 10)
  return Buffer.concat([header, questionSection, answerPrefix, rdata])
}

function encodeDnsName(name: string): Buffer {
  const labels = name.replace(/\.+$/, '').split('.').filter(Boolean)
  const parts: Buffer[] = []
  for (const label of labels) {
    const bytes = Buffer.from(label, 'ascii').subarray(0, 63)
    parts.push(Buffer.from([bytes.length]), bytes)
  }
  parts.push(Buffer.from([0]))
  return Buffer.concat(parts)
}

function answerToRdata(answer: CanaryDnsAnswer): { type: number; rdata: Buffer } | null {
  switch (answer.type) {
    case 'A':
      return { type: 1, rdata: parseIpv4Bytes(answer.value) }
    case 'AAAA': {
      const groups = answer.value.split(':')
      if (groups.length < 3) return null
      const buf = Buffer.alloc(16)
      // Minimal expansion for full-form IPv6 answers; compressed forms fall back to ::1.
      if (groups.length === 8) {
        groups.forEach((group, index) => buf.writeUInt16BE(parseInt(group, 16) || 0, index * 2))
        return { type: 28, rdata: buf }
      }
      return { type: 28, rdata: Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) }
    }
    case 'TXT': {
      const text = Buffer.from(answer.value, 'utf8').subarray(0, 255)
      return { type: 16, rdata: Buffer.concat([Buffer.from([text.length]), text]) }
    }
    case 'CNAME':
      return { type: 5, rdata: encodeDnsName(answer.value) }
    case 'NS':
      return { type: 2, rdata: encodeDnsName(answer.value) }
    default:
      return null
  }
}

/** Build a DNS response from an authoritative provider answer (TXT/A/AAAA/CNAME/NS). */
export function buildDnsResponseWithAnswer(
  rawQuery: Buffer,
  parsed: ParsedDnsQuestion,
  answer: CanaryDnsAnswer,
): Buffer {
  const rd = parsed.flags & 0x0100
  const questionSection = rawQuery.subarray(12, parsed.questionEndOffset)
  const encoded = answerToRdata(answer)
  const header = Buffer.alloc(12)
  header.writeUInt16BE(parsed.id, 0)
  header.writeUInt16BE(0x8400 | rd, 2) // QR=1, AA=1, RCODE=0
  header.writeUInt16BE(1, 4)
  header.writeUInt16BE(encoded ? 1 : 0, 6)
  header.writeUInt16BE(0, 8)
  header.writeUInt16BE(0, 10)
  if (!encoded) return Buffer.concat([header, questionSection])
  const answerPrefix = Buffer.alloc(12)
  answerPrefix.writeUInt16BE(0xc00c, 0)
  answerPrefix.writeUInt16BE(encoded.type, 2)
  answerPrefix.writeUInt16BE(1, 4)
  answerPrefix.writeUInt32BE(Math.max(0, Math.min(86_400, answer.ttl ?? 60)), 6)
  answerPrefix.writeUInt16BE(encoded.rdata.length, 10)
  return Buffer.concat([header, questionSection, answerPrefix, encoded.rdata])
}
