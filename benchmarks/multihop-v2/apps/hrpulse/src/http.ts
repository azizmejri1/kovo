/**
 * Minimal HTTP toolkit for the hrpulse fixture services.
 *
 * Safety invariants:
 *   - Servers bind 127.0.0.1 only (loopback); a non-loopback bind aborts startup.
 *   - Request bodies are capped (default 256 KiB -> 413).
 *   - Unhandled route -> 404 JSON; unhandled error -> 500 JSON without stack traces.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';

export const MAX_BODY_BYTES = 256 * 1024;

export interface RouteParams {
  [key: string]: string;
}

export interface RequestContext {
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  body: Buffer;
  params: RouteParams;
}

export type RouteHandler = (ctx: RequestContext) => void | Promise<void>;

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS';

interface Route {
  method: HttpMethod;
  segments: string[];
  handler: RouteHandler;
}

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail?: Record<string, unknown>;

  constructor(status: number, code: string, detail?: Record<string, unknown>) {
    super(code);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export function badRequest(code: string, detail?: Record<string, unknown>): HttpError {
  return new HttpError(400, code, detail);
}
export function unauthorized(code: string, detail?: Record<string, unknown>): HttpError {
  return new HttpError(401, code, detail);
}
export function forbidden(code: string, detail?: Record<string, unknown>): HttpError {
  return new HttpError(403, code, detail);
}
export function notFound(code = 'not_found'): HttpError {
  return new HttpError(404, code);
}

/** JSON response helper. Never leaks stack traces or internal detail. */
export function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  res.end(body);
}

export function sendText(
  res: ServerResponse,
  status: number,
  contentType: string,
  text: string,
  extraHeaders?: Record<string, string>,
): void {
  res.writeHead(status, {
    'content-type': contentType,
    'content-length': Buffer.byteLength(text),
    'cache-control': 'no-store',
    ...(extraHeaders ?? {}),
  });
  res.end(text);
}

/** Read a capped request body as a Buffer; throws 413 when the cap is exceeded. */
export function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let overLimit = false;
    // Safety bound so a never-ending upload cannot pin a socket forever.
    const limitTimer = setTimeout(() => {
      if (!overLimit) {
        overLimit = true;
        req.destroy();
      }
    }, 60_000);
    limitTimer.unref?.();
    req.on('data', (chunk: Buffer) => {
      if (overLimit) {
        // Over the cap: discard the remaining bytes so the client can finish
        // sending and still receive the 413 response cleanly.
        return;
      }
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        overLimit = true;
        chunks.length = 0;
        reject(new HttpError(413, 'payload_too_large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      clearTimeout(limitTimer);
      if (!overLimit) resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      clearTimeout(limitTimer);
      reject(new HttpError(400, 'body_read_error', { reason: String((err as NodeJS.ErrnoException).code ?? err.message) }));
    });
  });
}

/** Parse a JSON request body; throws 400 on malformed input. */
export function parseJsonBody(body: Buffer): unknown {
  if (body.length === 0) return {};
  try {
    return JSON.parse(body.toString('utf8')) as unknown;
  } catch {
    throw badRequest('invalid_json_body');
  }
}

export function expectObject(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw badRequest('expected_json_object');
  }
  return value as Record<string, unknown>;
}

export function expectString(value: unknown, code = 'expected_string'): string {
  if (typeof value !== 'string' || value.length === 0) throw badRequest(code);
  return value;
}

/** Tiny path router with `:param` segment capture. */
export class Router {
  private routes: Route[] = [];

  add(method: HttpMethod, pattern: string, handler: RouteHandler): void {
    const segments = pattern.split('/').filter((s) => s.length > 0);
    this.routes.push({ method, segments, handler });
  }

  get(pattern: string, handler: RouteHandler): void {
    this.add('GET', pattern, handler);
  }
  post(pattern: string, handler: RouteHandler): void {
    this.add('POST', pattern, handler);
  }

  /** Returns matched route info or null when no route matches the method+path. */
  match(method: string, pathName: string): { handler: RouteHandler; params: RouteParams } | null {
    const parts = pathName.split('/').filter((s) => s.length > 0);
    for (const route of this.routes) {
      if (route.method !== method && !(route.method === 'GET' && method === 'HEAD')) continue;
      if (route.segments.length !== parts.length) continue;
      const params: RouteParams = {};
      let matched = true;
      for (let i = 0; i < parts.length; i += 1) {
        const seg = route.segments[i];
        if (seg === undefined) {
          matched = false;
          break;
        }
        if (seg.startsWith(':')) {
          params[seg.slice(1)] = decodeURIComponent(parts[i] ?? '');
        } else if (seg !== parts[i]) {
          matched = false;
          break;
        }
      }
      if (matched) return { handler: route.handler, params };
    }
    return null;
  }

  /** True when any route exists for the path regardless of method (used for 405). */
  hasPath(pathName: string): boolean {
    const parts = pathName.split('/').filter((s) => s.length > 0);
    return this.routes.some((route) => {
      if (route.segments.length !== parts.length) return false;
      return route.segments.every((seg, i) => {
        const part = parts[i] ?? '';
        return seg.startsWith(':') || seg === part;
      });
    });
  }

  methodsFor(pathName: string): HttpMethod[] {
    const parts = pathName.split('/').filter((s) => s.length > 0);
    const methods: HttpMethod[] = [];
    for (const route of this.routes) {
      if (route.segments.length !== parts.length) continue;
      const ok = route.segments.every((seg, i) => {
        const part = parts[i] ?? '';
        return seg.startsWith(':') || seg === part;
      });
      if (ok && !methods.includes(route.method)) methods.push(route.method);
    }
    return methods;
  }
}

export interface LoopbackServer {
  server: import('node:http').Server;
  port: number;
  close(): Promise<void>;
}

/**
 * Bind a handler on 127.0.0.1. The only place in this fixture that opens a
 * listening socket. `port` may be 0 for an ephemeral assignment.
 */
export function listenLoopback(handler: (req: IncomingMessage, res: ServerResponse) => void, port = 0): Promise<LoopbackServer> {
  return new Promise((resolve, reject) => {
    const server = createServer(handler);
    server.on('error', (err) => reject(err));
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      if (addr === null || typeof addr !== 'object' || addr.address !== '127.0.0.1') {
        server.close();
        reject(new Error(`refusing non-loopback bind: ${JSON.stringify(addr)}`));
        return;
      }
      const boundPort = addr.port;
      resolve({
        server,
        port: boundPort,
        close: () =>
          new Promise<void>((res2, rej2) => {
            server.closeAllConnections?.();
            server.close((err) => (err ? rej2(err) : res2()));
          }),
      });
    });
  });
}

/** Dispatch a request through a router with uniform error handling. */
export async function dispatch(router: Router, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const requestId = `req_${randomBytes(6).toString('hex')}`;
  res.setHeader('x-request-id', requestId);
  let url: URL;
  try {
    const host = req.headers.host ?? '127.0.0.1';
    url = new URL(req.url ?? '/', `http://${host}`);
  } catch {
    sendJson(res, 400, { error: 'invalid_request_url' });
    return;
  }
  const pathName = url.pathname.replace(/\/+$/, '') || '/';
  const method = (req.method ?? 'GET').toUpperCase();
  try {
    const matched = router.match(method, pathName);
    if (matched) {
      const body = method === 'GET' || method === 'HEAD' ? Buffer.alloc(0) : await readBody(req);
      await matched.handler({ req, res, url, body, params: matched.params });
      return;
    }
    if (router.hasPath(pathName)) {
      sendJson(res, 405, { error: 'method_not_allowed', allow: router.methodsFor(pathName) });
      return;
    }
    sendJson(res, 404, { error: 'not_found', path: pathName });
  } catch (err) {
    if (err instanceof HttpError) {
      sendJson(res, err.status, { error: err.code, ...(err.detail ?? {}) });
      return;
    }
    // Never leak stack traces or internal error text to clients.
    sendJson(res, 500, { error: 'internal_error', requestId });
  }
}

/** Bearer token extraction from the Authorization header. */
export function bearerToken(req: IncomingMessage): string | null {
  const header = req.headers.authorization;
  if (typeof header !== 'string') return null;
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  return m?.[1] ?? null;
}

/** Only loopback http(s) URLs are accepted for outbound service calls. */
export function assertLoopbackUrl(raw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw badRequest('invalid_url');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw badRequest('invalid_url_scheme');
  if (parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') {
    throw forbidden('loopback_only_url');
  }
  return parsed;
}

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
