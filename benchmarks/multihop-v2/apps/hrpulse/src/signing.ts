/**
 * HMAC signing helpers for webhook signatures and signed export URLs.
 * Verification is constant-time over the digest bytes.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export function hmacSha256Hex(key: string, data: string | Buffer): string {
  return createHmac('sha256', key).update(data).digest('hex');
}

export function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

/** Constant-time comparison of two hex digests. */
export function digestsEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function base64UrlEncode(data: string | Buffer): string {
  return Buffer.from(data).toString('base64url');
}

export function base64UrlDecode(text: string): Buffer {
  return Buffer.from(text, 'base64url');
}

/** Extract `<scheme>=<value>` or a bare value from a signature header. */
export function parseSignatureHeader(raw: string | undefined): string | null {
  if (typeof raw !== 'string' || raw.trim().length === 0) return null;
  const trimmed = raw.trim();
  const m = /^sha256=(?<hex>[0-9a-f]{64})$/i.exec(trimmed);
  if (m?.groups?.hex) return m.groups.hex.toLowerCase();
  if (/^[0-9a-f]{64}$/i.test(trimmed)) return trimmed.toLowerCase();
  return null;
}

export interface SignedTokenPayload {
  [key: string]: unknown;
}

/** Mint `base64url(payload).base64url(hmac)` tokens (expiry checked by callers). */
export function mintSignedToken(payload: SignedTokenPayload, key: string): string {
  const body = base64UrlEncode(JSON.stringify(payload));
  const sig = base64UrlEncode(hmacSha256Hex(key, body));
  return `${body}.${sig}`;
}

export function verifySignedToken(token: string, key: string): SignedTokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (body === undefined || sig === undefined) return null;
  const expected = base64UrlEncode(hmacSha256Hex(key, body));
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length) return null;
  if (!timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const payload = JSON.parse(base64UrlDecode(body).toString('utf8')) as unknown;
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return null;
    return payload as SignedTokenPayload;
  } catch {
    return null;
  }
}

/** Deterministic non-cryptographic PRNG (mulberry32) for seeded per-boot values. */
export function seededRandom(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a += 0x6d2b79f5;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function randomToken(prefix: string): string {
  return `${prefix}_${randomBytes(16).toString('hex')}`;
}
