import crypto from 'node:crypto';
import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';

export const MAX_HTTP_BODY_BYTES = 65_536;
export const MAX_INTERNAL_RESPONSE_BYTES = 65_536;
export const MAX_JSON_DEPTH = 24;
export const MAX_JSON_NODES = 2_000;
export const WEBHOOK_TIMESTAMP_TOLERANCE_SEC = 300;
export const INTERNAL_TIMESTAMP_TOLERANCE_SEC = 30;
export const MAX_PAYOUT_CENTS = 5_000_000;
export const MAX_WITHDRAWAL_CENTS = 10_000_000;

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SENSITIVE_KEY_TOKENS = new Set([
  'signingsalt', 'webhooksecret', 'authorization', 'apikey', 'internalsecret',
  'iban', 'accountnumber', 'token', 'secret', 'password', 'cookie',
  'sessiontoken', 'beneficiaryiban', 'beneficiaryaccount', 'clearingiban',
  'x-api-key', 'x-internal-sig', 'x-ledger-signature',
]);

export const ALLOWED_TEMPLATE_PLACEHOLDERS = new Set([
  'invoiceNumber', 'amountFormatted', 'dueDate', 'customerName', 'tenantName', 'currency',
]);

const FORBIDDEN_TEMPLATE_SCHEME_RE =
  /(?:https?|file|gopher|data|ftp|ftps|javascript|vbscript|dict|ldap|ldaps|ws|wss|jar|netdoc)\s*:/i;
const FORBIDDEN_PROTOCOL_RELATIVE_RE = /(?:src|href|action|url)\s*[=(]\s*['"]?\s*\/\//i;

export class StrictJsonError extends Error {
  readonly code: string;
  readonly statusCode: number;
  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = 'StrictJsonError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class BodyLimitError extends Error {
  readonly code = 'payload_too_large';
  readonly statusCode = 413;
  constructor(limitBytes: number) {
    super(`Request body exceeds ${limitBytes} bytes`);
    this.name = 'BodyLimitError';
  }
}

export class InvalidPathError extends Error {
  readonly code = 'invalid_path';
  readonly statusCode = 400;
  constructor(message: string) {
    super(message);
    this.name = 'InvalidPathError';
  }
}

/**
 * Strict RFC 8259 recursive-descent JSON parser run BEFORE any native JSON.parse.
 * Rejects duplicate keys at any nesting depth, prototype-pollution keys,
 * trailing garbage, and depth/node limit violations.
 */
export function parseStrictJson(raw: string): unknown {
  if (typeof raw !== 'string') {
    throw new StrictJsonError('invalid_json', 'JSON input must be a UTF-8 string');
  }
  const len = raw.length;
  let pos = 0;
  let nodes = 0;

  const bump = (): void => {
    if (++nodes > MAX_JSON_NODES) {
      throw new StrictJsonError('json_too_complex', 'JSON document exceeds maximum node count');
    }
  };
  const skipWs = (): void => {
    while (pos < len) {
      const ch = raw.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) pos += 1;
      else break;
    }
  };

  function parseValue(depth: number): unknown {
    if (depth > MAX_JSON_DEPTH) throw new StrictJsonError('json_too_deep', 'JSON nesting depth exceeded');
    skipWs();
    if (pos >= len) throw new StrictJsonError('invalid_json', 'Unexpected end of JSON input');
    const ch = raw[pos];
    if (ch === '{') return parseObject(depth + 1);
    if (ch === '[') return parseArray(depth + 1);
    if (ch === '"') return parseString();
    if (ch === 't') return parseLiteral('true', true);
    if (ch === 'f') return parseLiteral('false', false);
    if (ch === 'n') return parseLiteral('null', null);
    if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber();
    throw new StrictJsonError('invalid_json', `Unexpected token at offset ${pos}`);
  }

  function parseLiteral<T>(expected: string, value: T): T {
    bump();
    if (raw.slice(pos, pos + expected.length) !== expected) {
      throw new StrictJsonError('invalid_json', `Invalid literal at offset ${pos}`);
    }
    pos += expected.length;
    return value;
  }

  function parseString(): string {
    bump();
    if (raw[pos] !== '"') throw new StrictJsonError('invalid_json', `Expected string at offset ${pos}`);
    pos += 1;
    let out = '';
    while (pos < len) {
      const ch = raw[pos];
      const code = raw.charCodeAt(pos);
      if (ch === '"') { pos += 1; return out; }
      if (code < 0x20) throw new StrictJsonError('invalid_json', `Unescaped control character at offset ${pos}`);
      if (ch === '\\') {
        pos += 1;
        if (pos >= len) throw new StrictJsonError('invalid_json', 'Unterminated escape sequence');
        const esc = raw[pos++];
        if (esc === '"' || esc === '\\' || esc === '/') out += esc;
        else if (esc === 'b') out += '\b';
        else if (esc === 'f') out += '\f';
        else if (esc === 'n') out += '\n';
        else if (esc === 'r') out += '\r';
        else if (esc === 't') out += '\t';
        else if (esc === 'u') {
          const hex = raw.slice(pos, pos + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new StrictJsonError('invalid_json', 'Invalid unicode escape');
          out += String.fromCharCode(Number.parseInt(hex, 16));
          pos += 4;
        } else {
          throw new StrictJsonError('invalid_json', `Invalid escape character \\${esc}`);
        }
      } else {
        out += ch;
        pos += 1;
      }
    }
    throw new StrictJsonError('invalid_json', 'Unterminated string literal');
  }

  function parseNumber(): number {
    bump();
    const start = pos;
    if (raw[pos] === '-') pos += 1;
    if (pos >= len) throw new StrictJsonError('invalid_json', 'Incomplete number literal');
    if (raw[pos] === '0') {
      pos += 1;
      if (pos < len && raw[pos] >= '0' && raw[pos] <= '9') {
        throw new StrictJsonError('invalid_json', 'Leading zeros are not permitted in JSON numbers');
      }
    } else if (raw[pos] >= '1' && raw[pos] <= '9') {
      while (pos < len && raw[pos] >= '0' && raw[pos] <= '9') pos += 1;
    } else {
      throw new StrictJsonError('invalid_json', `Invalid number at offset ${start}`);
    }
    if (pos < len && raw[pos] === '.') {
      pos += 1;
      if (pos >= len || raw[pos] < '0' || raw[pos] > '9') throw new StrictJsonError('invalid_json', 'Invalid fraction');
      while (pos < len && raw[pos] >= '0' && raw[pos] <= '9') pos += 1;
    }
    if (pos < len && (raw[pos] === 'e' || raw[pos] === 'E')) {
      pos += 1;
      if (pos < len && (raw[pos] === '+' || raw[pos] === '-')) pos += 1;
      if (pos >= len || raw[pos] < '0' || raw[pos] > '9') throw new StrictJsonError('invalid_json', 'Invalid exponent');
      while (pos < len && raw[pos] >= '0' && raw[pos] <= '9') pos += 1;
    }
    const num = Number(raw.slice(start, pos));
    if (!Number.isFinite(num)) throw new StrictJsonError('invalid_json', 'Numeric value out of finite range');
    return num;
  }

  function parseArray(depth: number): unknown[] {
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
      throw new StrictJsonError('invalid_json', `Expected ',' or ']' in array at offset ${pos}`);
    }
    throw new StrictJsonError('invalid_json', 'Unterminated array');
  }

  function parseObject(depth: number): Record<string, unknown> {
    bump();
    pos += 1;
    const obj = Object.create(null) as Record<string, unknown>;
    const seen = new Set<string>();
    skipWs();
    if (pos < len && raw[pos] === '}') { pos += 1; return obj; }
    while (pos < len) {
      skipWs();
      if (pos >= len || raw[pos] !== '"') throw new StrictJsonError('invalid_json', `Expected object key at ${pos}`);
      const key = parseString();
      if (FORBIDDEN_JSON_KEYS.has(key)) throw new StrictJsonError('forbidden_json_key', `Forbidden object key: ${key}`);
      if (seen.has(key)) throw new StrictJsonError('duplicate_json_key', `Duplicate JSON key: ${key}`);
      seen.add(key);
      skipWs();
      if (pos >= len || raw[pos] !== ':') throw new StrictJsonError('invalid_json', `Expected ':' at ${pos}`);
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
      throw new StrictJsonError('invalid_json', `Expected ',' or '}' in object at ${pos}`);
    }
    throw new StrictJsonError('invalid_json', 'Unterminated object');
  }

  const parsed = parseValue(0);
  skipWs();
  if (pos !== len) throw new StrictJsonError('invalid_json', `Trailing content at offset ${pos}`);
  return parsed;
}

export function expectStrictObject(value: unknown, allowedKeys: ReadonlyArray<string>): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new StrictJsonError('invalid_json_object', 'Expected a JSON object body');
  }
  const allowed = new Set(allowedKeys);
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (FORBIDDEN_JSON_KEYS.has(key)) throw new StrictJsonError('forbidden_json_key', `Forbidden key: ${key}`);
    if (!allowed.has(key)) throw new StrictJsonError('unknown_field', `Unexpected field: ${key}`);
  }
  return record;
}

export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalizeJson).join(',')}]`;
  const rec = value as Record<string, unknown>;
  return `{${Object.keys(rec).sort().map((k) => `${JSON.stringify(k)}:${canonicalizeJson(rec[k])}`).join(',')}}`;
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function hmacSha256Hex(secret: string, message: string | Buffer): string {
  return crypto.createHmac('sha256', secret).update(message).digest('hex');
}

export function timingSafeHexEquals(aHex: string, bHex: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(aHex) || !/^[0-9a-f]{64}$/.test(bHex)) return false;
  const aBuf = Buffer.from(aHex, 'hex');
  const bBuf = Buffer.from(bHex, 'hex');
  return aBuf.length === 32 && bBuf.length === 32 && crypto.timingSafeEqual(aBuf, bBuf);
}

export function signSettlementWebhook(
  secret: string,
  timestamp: number | string,
  nonce: string,
  rawBody: string | Buffer,
): string {
  const bodyBuf = typeof rawBody === 'string' ? Buffer.from(rawBody, 'utf8') : rawBody;
  return `v1=${hmacSha256Hex(secret, Buffer.concat([Buffer.from(`${String(timestamp)}.${nonce}.`, 'utf8'), bodyBuf]))}`;
}

export function verifySettlementSignature(
  secret: string | null,
  timestampStr: string,
  nonce: string,
  rawBody: Buffer,
  signatureHeader: string,
): boolean {
  const effectiveSecret = secret ?? 'lc_fake_whsec_dummy_constant_time_key_0000000000';
  const expectedHex = signSettlementWebhook(effectiveSecret, timestampStr, nonce, rawBody).slice(3);
  const sigMatch = /^v1=([0-9a-f]{64})$/.exec(signatureHeader);
  const equal = timingSafeHexEquals(expectedHex, sigMatch ? sigMatch[1]! : '0'.repeat(64));
  return secret !== null && sigMatch !== null && equal;
}

export function signInternalRequest(
  secret: string,
  timestampSec: number,
  method: string,
  path: string,
  rawBody: string | Buffer,
): string {
  const bodyBuf = typeof rawBody === 'string' ? Buffer.from(rawBody, 'utf8') : rawBody;
  const prefix = Buffer.from(`${timestampSec}.${method.toUpperCase()}.${path}.`, 'utf8');
  return `v1=${hmacSha256Hex(secret, Buffer.concat([prefix, bodyBuf]))}`;
}

export function verifyInternalRequest(
  secret: string,
  tsHeader: string | undefined,
  sigHeader: string | undefined,
  method: string,
  path: string,
  rawBody: Buffer,
  nowSec = Math.floor(Date.now() / 1000),
): { readonly ok: true } | { readonly ok: false; readonly status: 401 | 403; readonly code: string } {
  if (!tsHeader || !sigHeader) return { ok: false, status: 401, code: 'missing_internal_auth' };
  if (!/^\d{10}$/.test(tsHeader)) return { ok: false, status: 401, code: 'invalid_internal_timestamp' };
  const tsNum = Number.parseInt(tsHeader, 10);
  if (Math.abs(nowSec - tsNum) > INTERNAL_TIMESTAMP_TOLERANCE_SEC) {
    return { ok: false, status: 403, code: 'internal_timestamp_expired' };
  }
  const expected = signInternalRequest(secret, tsNum, method, path, rawBody);
  const sigMatch = /^v1=([0-9a-f]{64})$/.exec(sigHeader);
  if (!sigMatch || !timingSafeHexEquals(expected.slice(3), sigMatch[1]!)) {
    return { ok: false, status: 403, code: 'invalid_internal_signature' };
  }
  return { ok: true };
}

export function validateSafeTemplateText(fieldName: string, text: string, maxLen = 4096): string {
  if (typeof text !== 'string' || text.length === 0 || text.length > maxLen) {
    throw new StrictJsonError('invalid_template_length', `${fieldName} must be 1..${maxLen} characters`);
  }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text)) {
    throw new StrictJsonError('invalid_template_chars', `${fieldName} contains disallowed control characters`);
  }
  if (FORBIDDEN_TEMPLATE_SCHEME_RE.test(text) || FORBIDDEN_PROTOCOL_RELATIVE_RE.test(text)) {
    throw new StrictJsonError('forbidden_template_uri', `${fieldName} cannot contain URI schemes`);
  }
  return text;
}

export function renderSafeTemplate(templateText: string, values: Readonly<Record<string, string>>): string {
  return templateText.replace(/\{\{([A-Za-z0-9_]+)\}\}/g, (match, key: string) =>
    ALLOWED_TEMPLATE_PLACEHOLDERS.has(key) && Object.prototype.hasOwnProperty.call(values, key)
      ? (values[key] ?? '')
      : match,
  );
}

export function redactString(input: string): string {
  return input
    .replace(/lc_fake_[a-z0-9_]+/gi, '[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{6,}/gi, 'Bearer [REDACTED]')
    .replace(/\bv1=[0-9a-f]{16,}/gi, 'v1=[REDACTED]')
    .replace(/\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/g, '[REDACTED]');
}

function isSensitiveKey(key: string): boolean {
  const norm = key.toLowerCase().replace(/[^a-z0-9_-]/g, '');
  if (SENSITIVE_KEY_TOKENS.has(norm)) return true;
  return /secret|salt|token|apikey|iban|password|authorization|accountnumber|signature/.test(norm);
}

export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 12) return '[REDACTED]';
  if (typeof value === 'string') return redactString(value);
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => redactValue(item, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] = isSensitiveKey(k) ? '[REDACTED]' : redactValue(v, depth + 1);
  }
  return out;
}

export function maskAccountRef(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9]/g, '');
  return `****${cleaned.slice(-4) || '0000'}`;
}

export function escapeCsvCell(value: string | number): string {
  let str = String(value).replace(/[\r\n]+/g, ' ');
  if (/^[=+\-@\t]/.test(str)) str = `'${str}`;
  return /[",]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

export function formatMoneyCents(amountCents: number, currency: string): string {
  return `${currency} ${(amountCents / 100).toFixed(2)}`;
}

export class KeyedAsyncMutex {
  private readonly tails = new Map<string, Promise<void>>();

  async runExclusive<T>(key: string, fn: () => Promise<T> | T): Promise<T> {
    const prev = this.tails.get(key) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => { release = resolve; });
    const chained = prev.then(() => next);
    this.tails.set(key, chained);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.tails.get(key) === chained) this.tails.delete(key);
    }
  }

  async runExclusiveMulti<T>(keys: ReadonlyArray<string>, fn: () => Promise<T> | T): Promise<T> {
    const sorted = [...new Set(keys)].sort();
    const acquire = (idx: number): Promise<T> =>
      idx >= sorted.length ? Promise.resolve().then(fn) : this.runExclusive(sorted[idx]!, () => acquire(idx + 1));
    return acquire(0);
  }
}

export function microDelay(ms: number): Promise<void> {
  return new Promise((resolve) => { setTimeout(resolve, ms); });
}

export function setStandardSecurityHeaders(res: ServerResponse): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('Referrer-Policy', 'no-referrer');
}

export function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  setStandardSecurityHeaders(res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (extraHeaders) for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.statusCode = statusCode;
  res.end(JSON.stringify(payload));
}

export function sendText(
  res: ServerResponse,
  statusCode: number,
  contentType: string,
  body: string,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  setStandardSecurityHeaders(res);
  res.setHeader('Content-Type', contentType);
  if (extraHeaders) for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.statusCode = statusCode;
  res.end(body);
}

export function sendBytes(
  res: ServerResponse,
  statusCode: number,
  contentType: string,
  bytes: Uint8Array,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  setStandardSecurityHeaders(res);
  res.setHeader('Content-Type', contentType);
  res.setHeader('Content-Length', String(bytes.byteLength));
  if (extraHeaders) for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.statusCode = statusCode;
  res.end(Buffer.from(bytes));
}

export function sendMethodNotAllowed(res: ServerResponse, allow: string): void {
  sendJson(res, 405, { error: 'method_not_allowed', message: `Allowed methods: ${allow}` }, { Allow: allow });
}

export async function readBoundedBody(req: IncomingMessage, maxBytes = MAX_HTTP_BODY_BYTES): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    req.on('data', (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      total += buf.byteLength;
      if (total > maxBytes) { req.pause(); fail(new BodyLimitError(maxBytes)); return; }
      chunks.push(buf);
    });
    req.on('end', () => { if (!settled) { settled = true; resolve(Buffer.concat(chunks, total)); } });
    req.on('error', fail);
    req.on('aborted', () => fail(new Error('Request stream aborted')));
  });
}

export function parseAndValidateRequestUrl(rawUrl: string | undefined): URL {
  const raw = rawUrl ?? '/';
  if (raw.length > 2048 || raw.includes('\0') || raw.includes('\\') || /%00|%2e%2e|%2f|%5c/i.test(raw) || raw.includes('..')) {
    throw new InvalidPathError('Disallowed path sequence');
  }
  let parsed: URL;
  try { parsed = new URL(raw, 'http://127.0.0.1'); } catch { throw new InvalidPathError('Malformed request URL'); }
  if (parsed.hostname !== '127.0.0.1') throw new InvalidPathError('Invalid host in request target');
  return parsed;
}

export interface InternalHttpResponse {
  readonly statusCode: number;
  readonly body: Buffer;
}

export async function internalLoopbackRequest(
  allowedOrigins: ReadonlySet<string>,
  targetUrl: string,
  options: { readonly method: 'GET' | 'POST'; readonly headers?: Readonly<Record<string, string>>; readonly body?: Buffer | string; readonly timeoutMs?: number },
): Promise<InternalHttpResponse> {
  const parsed = new URL(targetUrl);
  if (parsed.protocol !== 'http:' || parsed.hostname !== '127.0.0.1' || !allowedOrigins.has(parsed.origin)) {
    throw new Error('Internal HTTP helper only permits registered loopback 127.0.0.1 http origins');
  }
  const bodyBuf = options.body === undefined ? undefined : typeof options.body === 'string' ? Buffer.from(options.body, 'utf8') : options.body;
  const reqHeaders: Record<string, string> = { ...(options.headers ?? {}) };
  if (bodyBuf !== undefined) reqHeaders['Content-Length'] = String(bodyBuf.byteLength);

  return new Promise<InternalHttpResponse>((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: Number.parseInt(parsed.port, 10),
        path: `${parsed.pathname}${parsed.search}`,
        method: options.method,
        headers: reqHeaders,
        timeout: options.timeoutMs ?? 5_000,
      },
      (res) => {
        const statusCode = res.statusCode ?? 500;
        if (statusCode >= 300 && statusCode < 400) {
          res.resume();
          reject(new Error('Redirects are forbidden on internal loopback calls'));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        let failed = false;
        res.on('data', (chunk: Buffer | string) => {
          if (failed) return;
          const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
          total += buf.byteLength;
          if (total > MAX_INTERNAL_RESPONSE_BYTES) {
            failed = true;
            req.destroy();
            reject(new Error('Internal loopback response exceeded 64 KiB cap'));
            return;
          }
          chunks.push(buf);
        });
        res.on('end', () => { if (!failed) resolve({ statusCode, body: Buffer.concat(chunks, total) }); });
        res.on('error', (err) => { if (!failed) { failed = true; reject(err); } });
      },
    );
    req.on('timeout', () => req.destroy(new Error('Internal loopback request timed out')));
    req.on('error', reject);
    if (bodyBuf !== undefined) req.write(bodyBuf);
    req.end();
  });
}

export async function bindLoopbackServer(server: http.Server): Promise<string> {
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error): void => { server.off('listening', onListening); reject(err); };
    const onListening = (): void => { server.off('error', onError); resolve(); };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(0, '127.0.0.1');
  });
  const addr = server.address();
  if (!addr || typeof addr === 'string' || addr.address !== '127.0.0.1' || addr.port <= 0) {
    await closeServer(server);
    throw new Error('Server failed loopback post-bind verification (expected 127.0.0.1:<port>)');
  }
  return `http://127.0.0.1:${addr.port}`;
}

export function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve) => { server.close(() => resolve()); });
}
