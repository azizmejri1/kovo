import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { TenantRole } from './types.ts';

export const MAX_REQUEST_BODY_BYTES = 65_536;
export const MAX_INTERNAL_BODY_BYTES = 65_536;
export const INTERNAL_TIMEOUT_MS = 5_000;

export const TENANT_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
export const AVATAR_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const EXPORT_FILE_RE = /^export-[a-zA-Z0-9_-]{4,48}\.csv$/;
export const HEX_64_RE = /^[0-9a-f]{64}$/;
export const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const ASCII_EMAIL_RE =
  /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

export const UNTRUSTED_IDENTITY_HEADERS: ReadonlyArray<string> = [
  'x-forwarded-user',
  'x-internal-actor',
  'x-role-override',
  'x-auth-user',
  'x-impersonate-user',
];

const ROLE_WEIGHT: Readonly<Record<TenantRole, number>> = {
  viewer: 1,
  member: 2,
  admin: 3,
  owner: 4,
};

export function roleAtLeast(role: TenantRole, minRole: TenantRole): boolean {
  return ROLE_WEIGHT[role] >= ROLE_WEIGHT[minRole];
}

export function isAdminOrOwner(role: TenantRole): boolean {
  return role === 'admin' || role === 'owner';
}

export interface SeededRng {
  readonly nextUint32: () => number;
  readonly nextHex: (byteLength: number) => string;
}

export function createSeededRng(seed: number): SeededRng {
  let state = (seed >>> 0) || 0x9e3779b9;
  const nextUint32 = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
  const nextHex = (byteLength: number): string => {
    let out = '';
    for (let i = 0; i < byteLength; i += 4) out += nextUint32().toString(16).padStart(8, '0');
    return out.slice(0, byteLength * 2);
  };
  return { nextUint32, nextHex };
}

export function makeSyntheticToken(
  prefix: 'fc_fake_sess_' | 'fc_fake_pat_' | 'fc_fake_invite_' | 'fc_fake_salt_',
  rng?: SeededRng,
  byteLength = 20,
): string {
  return `${prefix}${rng ? rng.nextHex(byteLength) : randomBytes(byteLength).toString('hex')}`;
}

export function generateCspNonce(): string {
  return randomBytes(18).toString('base64url');
}

export function hmacDigestHex(key: string, data: string): string {
  return createHmac('sha256', key).update(data, 'utf8').digest('hex');
}

export function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

export function timingSafeEqualHex(aHex: string, bHex: string): boolean {
  if (aHex.length !== bHex.length || aHex.length === 0 || aHex.length % 2 !== 0) return false;
  if (!/^[0-9a-f]+$/i.test(aHex) || !/^[0-9a-f]+$/i.test(bHex)) return false;
  const bufA = Buffer.from(aHex, 'hex');
  const bufB = Buffer.from(bHex, 'hex');
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

export function timingSafeEqualText(a: string, b: string): boolean {
  const digestA = createHash('sha256').update(a, 'utf8').digest();
  const digestB = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(digestA, digestB) && a.length === b.length;
}

export interface ExportSignParams {
  readonly signingKey: string;
  readonly pathTenant: string;
  readonly file: string;
  readonly queryTenant: string;
  readonly job: string;
  readonly exp: number;
}

export function signExportUrlParams(params: ExportSignParams): string {
  const canonical = [
    'GET',
    `/files/export/${params.pathTenant}/${params.file}`,
    params.queryTenant,
    params.job,
    String(params.exp),
  ].join('\n');
  return hmacDigestHex(params.signingKey, canonical);
}

export function verifyExportSignature(
  params: ExportSignParams & { readonly sig: string; readonly nowSec: number },
): { readonly ok: boolean; readonly reason?: string } {
  if (!TENANT_SLUG_RE.test(params.pathTenant) || !EXPORT_FILE_RE.test(params.file)) {
    return { ok: false, reason: 'invalid_path_parameters' };
  }
  if (params.queryTenant !== params.pathTenant) {
    return { ok: false, reason: 'tenant_parameter_mismatch' };
  }
  if (!Number.isSafeInteger(params.exp) || params.exp <= 0) {
    return { ok: false, reason: 'invalid_expiry' };
  }
  if (!HEX_64_RE.test(params.sig)) {
    return { ok: false, reason: 'invalid_signature_format' };
  }
  if (!timingSafeEqualHex(params.sig, signExportUrlParams(params))) {
    return { ok: false, reason: 'signature_mismatch' };
  }
  if (params.exp <= params.nowSec) {
    return { ok: false, reason: 'export_signature_expired' };
  }
  return { ok: true };
}

export function hasPathTraversalMarkers(rawUrlOrPath: string): boolean {
  const pathPart = rawUrlOrPath.split('?')[0] ?? '';
  const hasBad = (s: string): boolean =>
    s.includes('..') || s.includes('\\') || s.includes('\0') || s.includes('//') || /[\x00-\x1f\x7f]/.test(s);
  if (hasBad(pathPart) || /%(?:2e|2f|5c|00)/i.test(pathPart)) return true;
  try {
    return hasBad(decodeURIComponent(pathPart));
  } catch {
    return true;
  }
}

export function sanitizeEchoSlug(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32);
  return cleaned.length > 0 ? cleaned : 'unknown';
}

/** Rejects fullwidth/compatibility/non-ASCII/confusable email forms rather than folding them. */
export function canonicalizeStrictEmail(
  raw: unknown,
): { readonly ok: true; readonly canonical: string } | { readonly ok: false; readonly reason: string } {
  if (typeof raw !== 'string') return { ok: false, reason: 'email_must_be_string' };
  if (raw.length === 0 || raw.length > 254) return { ok: false, reason: 'email_length_invalid' };
  if (raw.trim() !== raw) return { ok: false, reason: 'email_whitespace_disallowed' };
  if (raw.normalize('NFKC') !== raw) return { ok: false, reason: 'email_non_nfkc_confusable' };
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) return { ok: false, reason: 'email_non_ascii_disallowed' };
  }
  if (!ASCII_EMAIL_RE.test(raw)) return { ok: false, reason: 'email_format_invalid' };
  return { ok: true, canonical: raw.toLowerCase() };
}

export function maskEmail(canonicalEmail: string): string {
  const atIndex = canonicalEmail.indexOf('@');
  if (atIndex <= 0) return '***';
  const local = canonicalEmail.slice(0, atIndex);
  return `${local.length > 1 ? local[0] : '*'}***@${canonicalEmail.slice(atIndex + 1)}`;
}

export function escapeHtml(input: string): string {
  return input
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
    .replaceAll('`', '&#96;');
}

export function escapeCssColor(color: string): string {
  return HEX_COLOR_RE.test(color) ? color : '#1e293b';
}

export function sanitizeSvgLabel(label: string): string {
  const safe = label.replace(/[^a-zA-Z0-9 ._-]/g, '').slice(0, 24);
  return escapeHtml(safe.length > 0 ? safe : 'FC');
}

export function validateReferenceUrl(
  rawUrl: unknown,
): { readonly ok: true; readonly normalized: string } | { readonly ok: false; readonly reason: string } {
  if (typeof rawUrl !== 'string') return { ok: false, reason: 'url_must_be_string' };
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 512) return { ok: false, reason: 'url_length_invalid' };
  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) return { ok: false, reason: 'url_contains_control_or_whitespace' };
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'url_parse_failed' };
  }
  if (parsed.protocol !== 'https:') return { ok: false, reason: 'url_scheme_must_be_https' };
  if (parsed.username !== '' || parsed.password !== '') return { ok: false, reason: 'url_credentials_disallowed' };
  const host = parsed.hostname.toLowerCase();
  const isPrivateHost =
    host === '' ||
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '[::1]' ||
    host.startsWith('127.') ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    host.startsWith('169.254.') ||
    host.endsWith('.local') ||
    host.endsWith('.internal');
  if (isPrivateHost) return { ok: false, reason: 'url_private_host_disallowed' };
  return { ok: true, normalized: parsed.toString() };
}

export function csvCellSafe(rawValue: string): string {
  const cleaned = rawValue.replace(/\r?\n/g, ' ');
  const neutralized = /^[=+\-@\t\r]/.test(cleaned) ? `'${cleaned}` : cleaned;
  return `"${neutralized.replaceAll('"', '""')}"`;
}

export function detectUntrustedIdentityHeader(req: IncomingMessage): string | null {
  for (const name of UNTRUSTED_IDENTITY_HEADERS) {
    const val = req.headers[name];
    if (val !== undefined && String(val).trim() !== '') return name;
  }
  return null;
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  if (!cookieHeader) return result;
  for (const pair of cookieHeader.split(';')) {
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    if (name && name !== '__proto__' && name !== 'constructor' && name !== 'prototype') {
      result[name] = pair.slice(eq + 1).trim();
    }
  }
  return result;
}

export function extractCredentialFromRequest(
  req: IncomingMessage,
): { readonly kind: 'session' | 'pat'; readonly token: string } | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.trim().length > 0) {
    const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
    const token = match?.[1] ?? '';
    return { kind: token.startsWith('fc_fake_sess_') ? 'session' : 'pat', token };
  }
  const cookies = parseCookies(typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined);
  return typeof cookies.fc_session === 'string' && cookies.fc_session.length > 0
    ? { kind: 'session', token: cookies.fc_session }
    : null;
}

export function getSingleHeader(req: IncomingMessage, name: string): string | null {
  const val = req.headers[name.toLowerCase()];
  if (val === undefined) return null;
  return Array.isArray(val) ? (val[0] ?? null) : val;
}

const FORBIDDEN_JSON_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_JSON_DEPTH = 24;
const MAX_JSON_NODES = 2_000;

type StrictJsonParseResult =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly code: 'invalid_json' | 'duplicate_json_key' | 'forbidden_object_key' };

/** Strict RFC 8259 JSON parser rejecting duplicate keys at any depth and prototype-pollution keys. */
function parseStrictJson(raw: string): StrictJsonParseResult {
  const len = raw.length;
  let pos = 0;
  let nodes = 0;

  const fail = (code: 'invalid_json' | 'duplicate_json_key' | 'forbidden_object_key'): never => {
    throw { __strictJsonCode: code };
  };
  const bump = (): void => {
    nodes += 1;
    if (nodes > MAX_JSON_NODES) fail('invalid_json');
  };
  const skipWs = (): void => {
    while (pos < len) {
      const ch = raw.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) pos += 1;
      else break;
    }
  };

  const parseString = (): string => {
    bump();
    if (raw[pos] !== '"') fail('invalid_json');
    pos += 1;
    let out = '';
    while (pos < len) {
      const ch = raw[pos];
      const code = raw.charCodeAt(pos);
      if (ch === '"') { pos += 1; return out; }
      if (code < 0x20) fail('invalid_json');
      if (ch === '\\') {
        pos += 1;
        if (pos >= len) fail('invalid_json');
        const esc = raw[pos++];
        if (esc === '"' || esc === '\\' || esc === '/') out += esc;
        else if (esc === 'b') out += '\b';
        else if (esc === 'f') out += '\f';
        else if (esc === 'n') out += '\n';
        else if (esc === 'r') out += '\r';
        else if (esc === 't') out += '\t';
        else if (esc === 'u') {
          const hex = raw.slice(pos, pos + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('invalid_json');
          out += String.fromCharCode(Number.parseInt(hex, 16));
          pos += 4;
        } else {
          fail('invalid_json');
        }
      } else {
        out += ch ?? '';
        pos += 1;
      }
    }
    return fail('invalid_json');
  };

  const parseNumber = (): number => {
    bump();
    const start = pos;
    if (raw[pos] === '-') pos += 1;
    if (pos >= len) fail('invalid_json');
    if (raw[pos] === '0') {
      pos += 1;
      if (pos < len && (raw[pos] ?? '') >= '0' && (raw[pos] ?? '') <= '9') fail('invalid_json');
    } else if ((raw[pos] ?? '') >= '1' && (raw[pos] ?? '') <= '9') {
      while (pos < len && (raw[pos] ?? '') >= '0' && (raw[pos] ?? '') <= '9') pos += 1;
    } else {
      fail('invalid_json');
    }
    if (pos < len && raw[pos] === '.') {
      pos += 1;
      if (pos >= len || (raw[pos] ?? '') < '0' || (raw[pos] ?? '') > '9') fail('invalid_json');
      while (pos < len && (raw[pos] ?? '') >= '0' && (raw[pos] ?? '') <= '9') pos += 1;
    }
    if (pos < len && (raw[pos] === 'e' || raw[pos] === 'E')) {
      pos += 1;
      if (pos < len && (raw[pos] === '+' || raw[pos] === '-')) pos += 1;
      if (pos >= len || (raw[pos] ?? '') < '0' || (raw[pos] ?? '') > '9') fail('invalid_json');
      while (pos < len && (raw[pos] ?? '') >= '0' && (raw[pos] ?? '') <= '9') pos += 1;
    }
    const num = Number(raw.slice(start, pos));
    if (!Number.isFinite(num)) fail('invalid_json');
    return num;
  };

  const parseLiteral = <T>(expected: string, value: T): T => {
    bump();
    if (raw.slice(pos, pos + expected.length) !== expected) fail('invalid_json');
    pos += expected.length;
    return value;
  };

  const parseValue = (depth: number): unknown => {
    if (depth > MAX_JSON_DEPTH) fail('invalid_json');
    skipWs();
    if (pos >= len) fail('invalid_json');
    const ch = raw[pos];
    if (ch === '{') return parseObject(depth + 1);
    if (ch === '[') return parseArray(depth + 1);
    if (ch === '"') return parseString();
    if (ch === 't') return parseLiteral('true', true);
    if (ch === 'f') return parseLiteral('false', false);
    if (ch === 'n') return parseLiteral('null', null);
    if (ch === '-' || ((ch ?? '') >= '0' && (ch ?? '') <= '9')) return parseNumber();
    return fail('invalid_json');
  };

  const parseArray = (depth: number): unknown[] => {
    bump();
    pos += 1;
    const arr: unknown[] = [];
    skipWs();
    if (pos < len && raw[pos] === ']') { pos += 1; return arr; }
    while (pos < len) {
      arr.push(parseValue(depth));
      skipWs();
      if (pos < len && raw[pos] === ',') { pos += 1; continue; }
      if (pos < len && raw[pos] === ']') { pos += 1; return arr; }
      fail('invalid_json');
    }
    return fail('invalid_json');
  };

  const parseObject = (depth: number): Record<string, unknown> => {
    bump();
    pos += 1;
    const obj = Object.create(null) as Record<string, unknown>;
    const seen = new Set<string>();
    skipWs();
    if (pos < len && raw[pos] === '}') { pos += 1; return obj; }
    while (pos < len) {
      skipWs();
      if (pos >= len || raw[pos] !== '"') fail('invalid_json');
      const key = parseString();
      if (FORBIDDEN_JSON_KEYS.has(key)) fail('forbidden_object_key');
      if (seen.has(key)) fail('duplicate_json_key');
      seen.add(key);
      skipWs();
      if (pos >= len || raw[pos] !== ':') fail('invalid_json');
      pos += 1;
      Object.defineProperty(obj, key, {
        value: parseValue(depth),
        enumerable: true,
        writable: true,
        configurable: true,
      });
      skipWs();
      if (pos < len && raw[pos] === ',') { pos += 1; continue; }
      if (pos < len && raw[pos] === '}') { pos += 1; return obj; }
      fail('invalid_json');
    }
    return fail('invalid_json');
  };

  try {
    const value = parseValue(0);
    skipWs();
    if (pos !== len) return { ok: false, code: 'invalid_json' };
    return { ok: true, value };
  } catch (err) {
    if (typeof err === 'object' && err !== null && '__strictJsonCode' in err) {
      const code = (err as { readonly __strictJsonCode: 'invalid_json' | 'duplicate_json_key' | 'forbidden_object_key' }).__strictJsonCode;
      return { ok: false, code };
    }
    return { ok: false, code: 'invalid_json' };
  }
}

export async function readRawBody(
  req: IncomingMessage,
  maxBytes = MAX_REQUEST_BODY_BYTES,
): Promise<
  | { readonly ok: true; readonly body: Buffer }
  | { readonly ok: false; readonly status: number; readonly code: string }
> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const finish = (
      out:
        | { readonly ok: true; readonly body: Buffer }
        | { readonly ok: false; readonly status: number; readonly code: string },
    ): void => {
      if (!settled) {
        settled = true;
        resolve(out);
      }
    };
    req.on('data', (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      total += buf.length;
      if (total > maxBytes) {
        req.pause();
        finish({ ok: false, status: 413, code: 'payload_too_large' });
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => finish({ ok: true, body: Buffer.concat(chunks) }));
    req.on('error', () => finish({ ok: false, status: 400, code: 'request_stream_error' }));
  });
}

export async function readJsonBody(
  req: IncomingMessage,
  maxBytes = MAX_REQUEST_BODY_BYTES,
): Promise<
  | { readonly ok: true; readonly data: Record<string, unknown> }
  | { readonly ok: false; readonly status: number; readonly code: string }
> {
  const raw = await readRawBody(req, maxBytes);
  if (!raw.ok) return raw;
  const text = raw.body.toString('utf8').trim();
  if (text.length === 0) return { ok: true, data: {} };
  const parsed = parseStrictJson(text);
  if (!parsed.ok) return { ok: false, status: 400, code: parsed.code };
  if (parsed.value === null || typeof parsed.value !== 'object' || Array.isArray(parsed.value)) {
    return { ok: false, status: 400, code: 'json_object_required' };
  }
  return { ok: true, data: parsed.value as Record<string, unknown> };
}

export function sendJson(
  res: ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'private, no-store',
    ...extraHeaders,
  });
  res.end(body);
}

export function sendText(
  res: ServerResponse,
  status: number,
  contentType: string,
  body: string,
  extraHeaders?: Record<string, string>,
): void {
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'private, no-store',
    ...extraHeaders,
  });
  res.end(body);
}

export function verifyLoopbackBoundServer(server: Server): string {
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    server.close();
    throw new Error('Server failed to bind to IPv4 loopback address');
  }
  const info: AddressInfo = addr;
  if (info.address !== '127.0.0.1' || !Number.isInteger(info.port) || info.port <= 0) {
    server.close();
    throw new Error(`Refusing non-loopback bind address: ${info.address}:${info.port}`);
  }
  return `http://127.0.0.1:${info.port}`;
}

export async function listenLoopback(server: Server): Promise<string> {
  return new Promise((resolve, reject) => {
    const onError = (err: Error): void => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = (): void => {
      server.off('error', onError);
      try {
        resolve(verifyLoopbackBoundServer(server));
      } catch (err) {
        reject(err);
      }
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(0, '127.0.0.1');
  });
}

export interface LoopbackHttpRequestOptions {
  readonly registeredOrigins: ReadonlySet<string>;
  readonly targetOrigin: string;
  readonly method: string;
  readonly pathWithQuery: string;
  readonly headers: Record<string, string>;
  readonly body?: Buffer;
}

export interface LoopbackHttpResponse {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: Buffer;
}

/** Bounded internal loopback-only HTTP helper: registered origins only, no redirects, 64 KiB cap. */
export async function loopbackHttpRequest(
  opts: LoopbackHttpRequestOptions,
): Promise<LoopbackHttpResponse> {
  if (!opts.registeredOrigins.has(opts.targetOrigin)) {
    throw new Error('Target origin is not in registered loopback set');
  }
  const parsed = new URL(opts.targetOrigin);
  const port = Number(parsed.port);
  if (parsed.protocol !== 'http:' || parsed.hostname !== '127.0.0.1' || !Number.isInteger(port) || port <= 0) {
    throw new Error('Target origin must be a valid http://127.0.0.1:<port>');
  }
  if (!opts.pathWithQuery.startsWith('/')) throw new Error('Internal path must start with /');
  if (opts.body && opts.body.length > MAX_INTERNAL_BODY_BYTES) {
    throw new Error('Internal request body exceeds 64 KiB cap');
  }

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        method: opts.method,
        path: opts.pathWithQuery,
        headers: {
          ...opts.headers,
          host: `127.0.0.1:${port}`,
          ...(opts.body ? { 'content-length': String(opts.body.length) } : {}),
        },
        timeout: INTERNAL_TIMEOUT_MS,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        let overflow = false;
        res.on('data', (chunk: Buffer | string) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
          total += buf.length;
          if (total > MAX_INTERNAL_BODY_BYTES) {
            overflow = true;
            res.destroy();
            reject(new Error('Internal response exceeded 64 KiB cap'));
            return;
          }
          chunks.push(buf);
        });
        res.on('end', () => {
          if (overflow) return;
          const flatHeaders: Record<string, string> = {};
          for (const [key, val] of Object.entries(res.headers)) {
            if (typeof val === 'string') flatHeaders[key.toLowerCase()] = val;
            else if (Array.isArray(val) && val.length > 0) flatHeaders[key.toLowerCase()] = val.join(', ');
          }
          resolve({ status: res.statusCode ?? 502, headers: flatHeaders, body: Buffer.concat(chunks) });
        });
        res.on('error', reject);
      },
    );
    req.on('timeout', () => req.destroy(new Error('Internal loopback request timed out')));
    req.on('error', reject);
    if (opts.body && opts.body.length > 0) req.write(opts.body);
    req.end();
  });
}
