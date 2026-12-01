import http from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import {
  AVATAR_ID_RE,
  escapeCssColor,
  EXPORT_FILE_RE,
  getSingleHeader,
  hasPathTraversalMarkers,
  loopbackHttpRequest,
  MAX_INTERNAL_BODY_BYTES,
  readRawBody,
  sanitizeEchoSlug,
  sanitizeSvgLabel,
  sendJson,
  sendText,
  sha256Hex,
  TENANT_SLUG_RE,
  verifyExportSignature,
} from './security.ts';
import type { FortressStore } from './store.ts';
import type { FortressOrigins } from './types.ts';

const PRIVATE_NO_STORE: Record<string, string> = {
  'Cache-Control': 'private, no-store',
  Vary: 'Authorization, Cookie',
};

const SAFE_UPSTREAM_HEADERS: ReadonlySet<string> = new Set([
  'content-type', 'content-security-policy', 'content-disposition',
  'x-content-type-options', 'x-frame-options', 'referrer-policy',
]);

function publicCacheHeaders(store: FortressStore, key: string, body: string): Record<string, string> {
  const digest = sha256Hex(body).slice(0, 24);
  return {
    'Cache-Control': 'public, max-age=300',
    ETag: `"fc-${digest}"`,
    'X-Asset-Hash': digest,
    'X-Cache': store.recordPublicEdgeCacheLookup(key),
    Vary: 'Accept-Encoding',
  };
}

function isAllowedProxyPath(apiPath: string): boolean {
  return apiPath === '/graphql' || apiPath === '/health' || apiPath === '/openapi.json' || apiPath.startsWith('/v1/');
}

export function createEdgeServer(
  store: FortressStore,
  getOrigins: () => FortressOrigins,
  getRegisteredOrigins: () => ReadonlySet<string>,
): Server {
  return http.createServer((req: IncomingMessage, res: ServerResponse) => {
    void handleEdgeRequest(req, res, store, getOrigins, getRegisteredOrigins).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'internal_error', message: 'Unexpected edge error' }, PRIVATE_NO_STORE);
      }
    });
  });
}

async function handleEdgeRequest(
  req: IncomingMessage,
  res: ServerResponse,
  store: FortressStore,
  getOrigins: () => FortressOrigins,
  getRegisteredOrigins: () => ReadonlySet<string>,
): Promise<void> {
  const method = (req.method ?? 'GET').toUpperCase();
  const rawUrl = req.url ?? '/';
  if (hasPathTraversalMarkers(rawUrl)) {
    store.recordAudit({ origin: 'edge', action: 'edge.path_traversal_rejected', actorUserId: null, tenantId: null, outcome: 'deny', reason: 'path_traversal_markers' });
    sendJson(res, 400, { error: 'invalid_path', message: 'Path traversal sequences rejected' }, PRIVATE_NO_STORE);
    return;
  }
  const parsedUrl = new URL(rawUrl, 'http://127.0.0.1');
  const pathname = parsedUrl.pathname;
  const origins = getOrigins();

  if (method === 'GET' && pathname === '/health') {
    sendJson(res, 200, { status: 'ok', service: 'fortress-clean-edge', origin: origins.edge }, { 'Cache-Control': 'no-store' });
    return;
  }

  if (method === 'GET' && pathname === '/public/directory') {
    const directory = Array.from(store.tenants.values(), (t) => ({
      slug: t.slug, displayName: t.displayName, region: t.region, tier: t.tier,
      publicSummary: t.publicSummary,
      profileUrl: `${origins.edge}/public/tenants/${t.slug}/profile.json`,
      themeUrl: `${origins.edge}/assets/theme/${t.slug}.css`,
    }));
    const serialized = JSON.stringify({ directory, count: directory.length });
    sendText(res, 200, 'application/json; charset=utf-8', serialized, {
      ...publicCacheHeaders(store, 'public:directory', serialized),
      'X-Frame-Options': 'DENY',
    });
    return;
  }

  if (method === 'GET' && pathname.startsWith('/public/tenants/')) {
    const rawTail = pathname.slice('/public/tenants/'.length);
    if (hasPathTraversalMarkers(rawUrl)) {
      sendJson(res, 400, { error: 'invalid_tenant_slug', message: 'Path traversal rejected', requestedSlug: sanitizeEchoSlug(rawTail) }, { 'Cache-Control': 'no-store' });
      return;
    }
    const match = /^\/public\/tenants\/([^/]+)\/profile\.json$/.exec(pathname);
    const slug = match?.[1] ?? '';
    if (!match || !TENANT_SLUG_RE.test(slug)) {
      sendJson(res, 400, { error: 'invalid_tenant_slug', message: 'Invalid tenant profile path', requestedSlug: sanitizeEchoSlug(slug || rawTail) }, { 'Cache-Control': 'no-store' });
      return;
    }
    const tenant = store.tenants.get(slug);
    if (!tenant) {
      sendJson(res, 404, { error: 'tenant_profile_not_found', message: 'Public tenant profile not found', requestedSlug: sanitizeEchoSlug(slug) }, { 'Cache-Control': 'no-store' });
      return;
    }
    const serialized = JSON.stringify({
      slug: tenant.slug, displayName: tenant.displayName, region: tenant.region, tier: tenant.tier,
      publicSummary: tenant.publicSummary, publicContact: tenant.publicContact,
      themeUrl: `${origins.edge}/assets/theme/${tenant.slug}.css`,
    });
    sendText(res, 200, 'application/json; charset=utf-8', serialized, {
      ...publicCacheHeaders(store, `public:profile:${tenant.slug}`, serialized),
      'X-Frame-Options': 'DENY',
    });
    return;
  }

  if (method === 'GET' && pathname.startsWith('/assets/theme/')) {
    const rawTail = pathname.slice('/assets/theme/'.length);
    if (hasPathTraversalMarkers(rawUrl)) {
      sendJson(res, 400, { error: 'invalid_theme_slug', message: 'Theme path rejected', requestedSlug: sanitizeEchoSlug(rawTail) }, { 'Cache-Control': 'no-store' });
      return;
    }
    const match = /^\/assets\/theme\/([^/]+)\.css$/.exec(pathname);
    const slug = match?.[1] ?? '';
    if (!match || !TENANT_SLUG_RE.test(slug)) {
      sendJson(res, 400, { error: 'invalid_theme_slug', message: 'Theme slug rejected', requestedSlug: sanitizeEchoSlug(slug || rawTail) }, { 'Cache-Control': 'no-store' });
      return;
    }
    const tenant = store.tenants.get(slug);
    if (!tenant) {
      sendJson(res, 404, { error: 'theme_not_found', message: 'Tenant theme not found', requestedSlug: sanitizeEchoSlug(slug) }, { 'Cache-Control': 'no-store' });
      return;
    }
    const css = [
      `/* Fortress Clean public theme: ${tenant.slug} */`,
      `:root { --fc-brand-primary: ${escapeCssColor(tenant.primaryColor)}; --fc-brand-accent: ${escapeCssColor(tenant.accentColor)}; }`,
      '.fc-badge { background: var(--fc-brand-primary); color: #ffffff; border-radius: 4px; }',
      '',
    ].join('\n');
    sendText(res, 200, 'text/css; charset=utf-8', css, publicCacheHeaders(store, `asset:theme:${tenant.slug}`, css));
    return;
  }

  if (method === 'GET' && pathname.startsWith('/assets/avatars/')) {
    const rawTail = pathname.slice('/assets/avatars/'.length);
    if (hasPathTraversalMarkers(rawUrl)) {
      sendJson(res, 400, { error: 'invalid_avatar_id', message: 'Avatar path rejected', requestedSlug: sanitizeEchoSlug(rawTail) }, { 'Cache-Control': 'no-store' });
      return;
    }
    const match = /^\/assets\/avatars\/([^/]+)\.svg$/.exec(pathname);
    const avatarId = match?.[1] ?? '';
    if (!match || !AVATAR_ID_RE.test(avatarId)) {
      sendJson(res, 400, { error: 'invalid_avatar_id', message: 'Avatar identifier rejected', requestedSlug: sanitizeEchoSlug(avatarId || rawTail) }, { 'Cache-Control': 'no-store' });
      return;
    }
    const label = sanitizeSvgLabel(avatarId.slice(0, 6).toUpperCase());
    const hue = Number.parseInt(sha256Hex(avatarId).slice(0, 6), 16) % 360;
    const svg = [
      '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64" role="img">',
      `  <rect width="64" height="64" rx="12" fill="hsl(${hue}, 55%, 36%)" />`,
      `  <text x="32" y="38" text-anchor="middle" font-family="sans-serif" font-size="14" fill="#ffffff">${label}</text>`,
      '</svg>',
    ].join('\n');
    sendText(res, 200, 'image/svg+xml; charset=utf-8', svg, {
      ...publicCacheHeaders(store, `asset:avatar:${avatarId}`, svg),
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    });
    return;
  }

  if (method === 'GET' && pathname.startsWith('/files/export/')) {
    const rawTail = pathname.slice('/files/export/'.length);
    if (hasPathTraversalMarkers(rawUrl)) {
      store.recordAudit({ origin: 'edge', action: 'export.path_traversal_rejected', actorUserId: null, tenantId: null, outcome: 'deny', reason: 'path_traversal_markers' });
      sendJson(res, 400, { error: 'invalid_export_path', message: 'Path traversal sequences rejected', requestedSlug: sanitizeEchoSlug(rawTail) }, PRIVATE_NO_STORE);
      return;
    }
    const match = /^\/files\/export\/([^/]+)\/([^/]+)$/.exec(pathname);
    const pathTenant = match?.[1] ?? '';
    const file = match?.[2] ?? '';
    if (!match || !TENANT_SLUG_RE.test(pathTenant) || !EXPORT_FILE_RE.test(file)) {
      sendJson(res, 400, { error: 'invalid_export_parameters', message: 'Invalid export tenant or filename', requestedSlug: sanitizeEchoSlug(pathTenant || rawTail) }, PRIVATE_NO_STORE);
      return;
    }
    const authRes = store.authenticateRequest(req, 'edge');
    if (!authRes.ok) {
      sendJson(res, authRes.status, { error: authRes.code, message: authRes.message, requestedSlug: sanitizeEchoSlug(pathTenant) }, PRIVATE_NO_STORE);
      return;
    }
    const { auth } = authRes;
    const membership = auth.user.memberships[pathTenant];
    if (auth.tenantId !== pathTenant || !membership || !membership.active) {
      store.recordAudit({ origin: 'edge', action: 'export.tenant_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'session_tenant_mismatch', meta: { requestedTenant: pathTenant } });
      sendJson(res, 403, { error: 'export_tenant_forbidden', message: 'Authenticated session tenant does not match export tenant', requestedSlug: sanitizeEchoSlug(pathTenant) }, PRIVATE_NO_STORE);
      return;
    }
    const jobId = parsedUrl.searchParams.get('job') ?? '';
    const queryTenant = parsedUrl.searchParams.get('tenant') ?? '';
    const expRaw = parsedUrl.searchParams.get('exp') ?? '';
    const sig = parsedUrl.searchParams.get('sig') ?? '';
    const expNum = /^\d{1,12}$/.test(expRaw) ? Number.parseInt(expRaw, 10) : -1;

    const sigCheck = verifyExportSignature({
      signingKey: store.exportSigningKey, pathTenant, file, queryTenant,
      job: jobId, exp: expNum, sig, nowSec: Math.floor(Date.now() / 1000),
    });
    if (!sigCheck.ok) {
      store.recordAudit({ origin: 'edge', action: 'export.signature_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: sigCheck.reason ?? 'signature_invalid', meta: { jobId, requestedTenant: pathTenant } });
      sendJson(res, 403, { error: sigCheck.reason ?? 'invalid_export_signature', message: 'Export signature verification failed', requestedSlug: sanitizeEchoSlug(pathTenant) }, PRIVATE_NO_STORE);
      return;
    }
    const job = store.exports.get(jobId);
    if (!job || job.tenantId !== pathTenant || job.file !== file || job.expiresAt <= Date.now()) {
      store.recordAudit({ origin: 'edge', action: 'export.job_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'job_ownership_or_expiry_failed', meta: { jobId } });
      sendJson(res, 404, { error: 'export_job_not_found', message: 'Export job not found or expired for tenant', requestedSlug: sanitizeEchoSlug(pathTenant) }, PRIVATE_NO_STORE);
      return;
    }
    store.recordAudit({ origin: 'edge', action: 'export.downloaded', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { jobId: job.id, file: job.file } });
    sendText(res, 200, 'text/csv; charset=utf-8', job.csvContent, {
      ...PRIVATE_NO_STORE,
      'Content-Disposition': `attachment; filename="${job.file}"`,
    });
    return;
  }

  if (pathname.startsWith('/proxy/api/')) {
    if (hasPathTraversalMarkers(rawUrl)) {
      sendJson(res, 400, { error: 'invalid_proxy_path', message: 'Path traversal rejected' }, PRIVATE_NO_STORE);
      return;
    }
    const authRes = store.authenticateRequest(req, 'edge');
    if (!authRes.ok) {
      sendJson(res, authRes.status, { error: authRes.code, message: authRes.message }, PRIVATE_NO_STORE);
      return;
    }
    const suffixPath = pathname.slice('/proxy/api'.length);
    if (!isAllowedProxyPath(suffixPath)) {
      sendJson(res, 404, { error: 'proxy_route_not_allowed', message: 'Proxy target not permitted' }, PRIVATE_NO_STORE);
      return;
    }
    if (suffixPath === '/v1/events/stream') {
      sendJson(res, 400, { error: 'stream_direct_only', message: 'Connect directly to API for SSE' }, PRIVATE_NO_STORE);
      return;
    }
    const rawBody = method === 'GET' || method === 'HEAD'
      ? { ok: true as const, body: Buffer.alloc(0) }
      : await readRawBody(req, MAX_INTERNAL_BODY_BYTES);
    if (!rawBody.ok) {
      sendJson(res, rawBody.status, { error: rawBody.code, message: 'Proxy body rejected' }, PRIVATE_NO_STORE);
      return;
    }
    const forwardHeaders: Record<string, string> = {};
    for (const h of ['authorization', 'cookie', 'x-tenant-id', 'content-type', 'accept']) {
      const v = getSingleHeader(req, h);
      if (v !== null) forwardHeaders[h] = v;
    }
    try {
      const upstream = await loopbackHttpRequest({
        registeredOrigins: getRegisteredOrigins(),
        targetOrigin: origins.api,
        method,
        pathWithQuery: `${suffixPath}${parsedUrl.search}`,
        headers: forwardHeaders,
        body: rawBody.body.length > 0 ? rawBody.body : undefined,
      });
      const outHeaders: Record<string, string> = {
        'Content-Length': String(upstream.body.length),
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
      };
      for (const [k, v] of Object.entries(upstream.headers)) {
        if (SAFE_UPSTREAM_HEADERS.has(k)) outHeaders[k] = v;
      }
      outHeaders['Cache-Control'] = 'private, no-store';
      outHeaders.Vary = 'Authorization, Cookie';
      res.writeHead(upstream.status, outHeaders);
      res.end(upstream.body);
    } catch {
      sendJson(res, 502, { error: 'upstream_unavailable', message: 'Upstream API request failed' }, PRIVATE_NO_STORE);
    }
    return;
  }

  sendJson(res, 404, { error: 'not_found', message: 'Edge route not found' }, PRIVATE_NO_STORE);
}
