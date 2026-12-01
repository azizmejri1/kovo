import http from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { handleGraphqlRequest } from './graphql.ts';
import { buildOpenApiDocument } from './openapi.ts';
import {
  escapeHtml,
  generateCspNonce,
  readJsonBody,
  roleAtLeast,
  sendJson,
  sendText,
  validateReferenceUrl,
} from './security.ts';
import type { FortressStore } from './store.ts';
import type { CommentRecord, ExportDataset, FortressOrigins, SseSubscription } from './types.ts';

const VALID_SCOPES: ReadonlySet<string> = new Set(['all', 'workspace', 'archive']);
const VALID_CATEGORIES: ReadonlySet<string> = new Set(['all', 'infra', 'compliance', 'billing', 'analytics']);
const VALID_DATASETS: ReadonlySet<string> = new Set(['items', 'projects', 'comments']);

function renderCommentPreviewHtml(comment: CommentRecord, nonce: string): string {
  let linkHtml = '<p class="ref">No external reference URL.</p>';
  if (comment.referenceUrl !== null) {
    const validated = validateReferenceUrl(comment.referenceUrl);
    if (validated.ok) {
      const href = escapeHtml(validated.normalized);
      linkHtml = `<p class="ref">Reference: <a href="${href}" rel="noopener noreferrer">${href}</a></p>`;
    }
  }
  return [
    '<!DOCTYPE html>',
    '<html lang="en"><head><meta charset="utf-8" />',
    `<title>Moderation Preview — ${escapeHtml(comment.id)}</title>`,
    `<style nonce="${nonce}">body{font-family:system-ui,sans-serif;margin:24px;color:#0f172a}.card{max-width:680px;padding:20px;border:1px solid #cbd5e1;border-radius:8px}</style>`,
    '</head><body><article class="card">',
    `<h1>Moderation Preview (${escapeHtml(comment.status)})</h1>`,
    `<div class="meta">Tenant: ${escapeHtml(comment.tenantId)} | Author: ${escapeHtml(comment.authorDisplayName)} | Created: ${escapeHtml(comment.createdAt)}</div>`,
    `<div class="body">${escapeHtml(comment.body)}</div>`,
    linkHtml,
    '</article>',
    `<script nonce="${nonce}">document.documentElement.dataset.previewReady="true";</script>`,
    '</body></html>',
  ].join('\n');
}

export function createApiServer(store: FortressStore, getOrigins: () => FortressOrigins): Server {
  return http.createServer((req: IncomingMessage, res: ServerResponse) => {
    void handleApiRequest(req, res, store, getOrigins).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'internal_error', message: 'Unexpected API error' });
    });
  });
}

async function handleApiRequest(
  req: IncomingMessage,
  res: ServerResponse,
  store: FortressStore,
  getOrigins: () => FortressOrigins,
): Promise<void> {
  const method = (req.method ?? 'GET').toUpperCase();
  const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
  const pathname = parsedUrl.pathname;
  const origins = getOrigins();

  if (method === 'GET' && pathname === '/health') {
    sendJson(res, 200, { status: 'ok', service: 'fortress-clean-api', origin: origins.api }, { 'Cache-Control': 'no-store' });
    return;
  }

  if (method === 'GET' && pathname === '/openapi.json') {
    sendJson(res, 200, buildOpenApiDocument(origins), { 'Cache-Control': 'public, max-age=300' });
    return;
  }

  const authRes = store.authenticateRequest(req, 'api');
  if (!authRes.ok) {
    sendJson(res, authRes.status, { error: authRes.code, message: authRes.message });
    return;
  }
  const { auth } = authRes;

  if (method === 'POST' && pathname === '/graphql') {
    await handleGraphqlRequest(req, res, store, auth);
    return;
  }

  if (method === 'GET' && pathname === '/v1/search/items') {
    const queryTenant = parsedUrl.searchParams.get('tenant');
    if (queryTenant !== null && queryTenant.trim() !== '' && queryTenant.trim() !== auth.tenantId) {
      store.recordAudit({ origin: 'api', action: 'search.tenant_mismatch', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'query_tenant_mismatch' });
      sendJson(res, 403, { error: 'tenant_mismatch', message: 'Tenant query parameter does not match active tenant' });
      return;
    }
    const q = (parsedUrl.searchParams.get('q') ?? '').trim().slice(0, 120);
    const scope = (parsedUrl.searchParams.get('scope') ?? 'all').trim();
    const category = (parsedUrl.searchParams.get('category') ?? 'all').trim();
    const sort = (parsedUrl.searchParams.get('sort') ?? 'updated_desc').trim();
    const limitRaw = Number.parseInt(parsedUrl.searchParams.get('limit') ?? '20', 10);
    const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(50, limitRaw)) : 20;

    if (!VALID_SCOPES.has(scope) || !VALID_CATEGORIES.has(category)) {
      sendJson(res, 400, { error: 'invalid_search_filter', message: 'Invalid scope or category filter' });
      return;
    }
    const items = store.searchCatalogItems(auth, { q, scope, category, sort, limit }).map((it) => ({
      id: it.id, sku: it.sku, title: it.title, category: it.category, scope: it.scope,
      snippetHtml: escapeHtml(it.summary), tags: it.tags, updatedAt: it.updatedAt,
    }));
    sendJson(res, 200, { tenantId: auth.tenantId, query: q, total: items.length, items });
    return;
  }

  const itemMatch = /^\/v1\/items\/([a-zA-Z0-9_-]{3,64})$/.exec(pathname);
  if (method === 'GET' && itemMatch) {
    const item = store.items.get(itemMatch[1] ?? '');
    if (!item || item.tenantId !== auth.tenantId) {
      sendJson(res, 404, { error: 'item_not_found', message: 'Catalog item not found in active tenant' });
      return;
    }
    sendJson(res, 200, {
      item: {
        id: item.id, tenantId: item.tenantId, sku: item.sku, title: item.title,
        category: item.category, scope: item.scope, snippetHtml: escapeHtml(item.summary),
        tags: item.tags, updatedAt: item.updatedAt,
      },
    });
    return;
  }

  if (method === 'GET' && pathname === '/v1/projects') {
    const projects = Array.from(store.projects.values()).filter((p) => p.tenantId === auth.tenantId);
    sendJson(res, 200, { tenantId: auth.tenantId, projects });
    return;
  }

  if (method === 'POST' && pathname === '/v1/projects') {
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    const result = store.createProjectForTenant(auth, {
      name: typeof body.data.name === 'string' ? body.data.name.trim() : '',
      description: typeof body.data.description === 'string' ? body.data.description.trim() : '',
      visibility: body.data.visibility === 'restricted' ? 'restricted' : 'tenant',
    });
    if (!result.ok) { sendJson(res, result.status, { error: result.code, message: result.message }); return; }
    sendJson(res, 201, { project: result.value });
    return;
  }

  if (method === 'POST' && pathname === '/v1/transfers') {
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    const result = store.transferProject(auth, {
      projectId: typeof body.data.projectId === 'string' ? body.data.projectId.trim() : '',
      sourceTenant: typeof body.data.sourceTenant === 'string' ? body.data.sourceTenant.trim() : '',
      targetTenant: typeof body.data.targetTenant === 'string' ? body.data.targetTenant.trim() : '',
    });
    if (!result.ok) { sendJson(res, result.status, { error: result.code, message: result.message }); return; }
    sendJson(res, 200, { status: 'transferred', project: result.value });
    return;
  }

  if (method === 'GET' && pathname === '/v1/comments') {
    const projectId = (parsedUrl.searchParams.get('projectId') ?? '').trim();
    const comments = Array.from(store.comments.values()).filter(
      (c) => c.tenantId === auth.tenantId && (projectId === '' || c.projectId === projectId),
    );
    sendJson(res, 200, { tenantId: auth.tenantId, comments });
    return;
  }

  if (method === 'POST' && pathname === '/v1/comments') {
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    const result = store.createCommentForTenant(auth, {
      projectId: typeof body.data.projectId === 'string' ? body.data.projectId.trim() : '',
      body: typeof body.data.body === 'string' ? body.data.body.trim() : '',
      referenceUrl: body.data.referenceUrl,
    });
    if (!result.ok) { sendJson(res, result.status, { error: result.code, message: result.message }); return; }
    sendJson(res, 201, { comment: result.value });
    return;
  }

  const previewMatch = /^\/v1\/comments\/([a-zA-Z0-9_-]{3,64})\/preview$/.exec(pathname);
  if (method === 'GET' && previewMatch) {
    const comment = store.comments.get(previewMatch[1] ?? '');
    if (!comment || comment.tenantId !== auth.tenantId) {
      sendJson(res, 404, { error: 'comment_not_found', message: 'Comment not found in active tenant' });
      return;
    }
    const nonce = generateCspNonce();
    sendText(res, 200, 'text/html; charset=utf-8', renderCommentPreviewHtml(comment, nonce), {
      'Cache-Control': 'private, no-store',
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy':
        `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    });
    return;
  }

  const moderateMatch = /^\/v1\/comments\/([a-zA-Z0-9_-]{3,64})\/moderate$/.exec(pathname);
  if (method === 'POST' && moderateMatch) {
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    const result = store.moderateCommentForTenant(auth, {
      commentId: moderateMatch[1] ?? '',
      decision: typeof body.data.decision === 'string' ? body.data.decision.trim() : '',
    });
    if (!result.ok) { sendJson(res, result.status, { error: result.code, message: result.message }); return; }
    sendJson(res, 200, { comment: result.value });
    return;
  }

  if (method === 'GET' && pathname === '/v1/inbox') {
    const inbox = Array.from(store.inbox.values()).filter(
      (entry) => entry.tenantId === auth.tenantId && entry.recipientUserId === auth.user.id,
    );
    sendJson(res, 200, { tenantId: auth.tenantId, inbox });
    return;
  }

  if (method === 'POST' && pathname === '/v1/exports') {
    const scopeDenied = store.requireScope(auth, 'write', 'api', 'export.create');
    if (scopeDenied) {
      sendJson(res, scopeDenied.status, { error: scopeDenied.code, message: scopeDenied.message });
      return;
    }
    if (!roleAtLeast(auth.role, 'member')) {
      sendJson(res, 403, { error: 'forbidden', message: 'Member, admin, or owner role required' });
      return;
    }
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    const rawDataset = typeof body.data.dataset === 'string' ? body.data.dataset.trim() : 'items';
    if (!VALID_DATASETS.has(rawDataset)) {
      sendJson(res, 400, { error: 'invalid_dataset', message: 'Dataset must be items, projects, or comments' });
      return;
    }
    const ttlSeconds = Math.max(10, Math.min(300, Math.trunc(typeof body.data.ttlSeconds === 'number' ? body.data.ttlSeconds : 120)));
    const job = store.createExportJob({
      tenantId: auth.tenantId, createdByUserId: auth.user.id,
      dataset: rawDataset as ExportDataset, ttlSeconds, edgeOrigin: origins.edge,
    });
    store.recordAudit({ origin: 'api', action: 'export.created', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { jobId: job.id, dataset: job.dataset } });
    sendJson(res, 201, {
      jobId: job.id, tenantId: job.tenantId, dataset: job.dataset,
      file: job.file, expiresAt: new Date(job.expiresAt).toISOString(), signedUrl: job.signedUrl,
    });
    return;
  }

  if (method === 'GET' && pathname === '/v1/events/stream') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'private, no-store',
      Connection: 'keep-alive',
      'X-Content-Type-Options': 'nosniff',
      'X-Accel-Buffering': 'no',
    });
    let closed = false;
    let heartbeat: ReturnType<typeof setInterval> | null = null;
    const cleanup = (): void => {
      if (closed) return;
      closed = true;
      if (heartbeat !== null) { clearInterval(heartbeat); heartbeat = null; }
      store.unregisterSseStream(subscription);
    };
    const subscription: SseSubscription = {
      id: store.nextId('sse'), credentialKey: auth.credentialKey,
      userId: auth.user.id, tenantId: auth.tenantId, res,
      close: (reason: string) => {
        if (closed) return;
        cleanup();
        try {
          if (!res.writableEnded) {
            res.write(`event: revoked\ndata: ${JSON.stringify({ reason })}\n\n`);
            res.end();
          }
        } catch { /* ignore peer close */ }
        try { res.destroy(); } catch { /* ignore destroyed socket */ }
      },
    };
    store.registerSseStream(subscription);
    res.write(`event: connected\ndata: ${JSON.stringify({ streamId: subscription.id, tenantId: auth.tenantId, userId: auth.user.id, credentialKind: auth.kind })}\n\n`);
    heartbeat = setInterval(() => {
      if (closed || res.writableEnded) { cleanup(); return; }
      res.write(': heartbeat\n\n');
    }, 15_000);
    heartbeat.unref();
    req.on('close', cleanup);
    return;
  }

  sendJson(res, 404, { error: 'not_found', message: 'API route not found' });
}
