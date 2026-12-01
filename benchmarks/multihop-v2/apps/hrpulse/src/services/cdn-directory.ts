/**
 * `cdn-directory` — public org directory widget: CSS embed, cached JSON data,
 * and the preview surface that may forward client-supplied bridge headers to
 * the hr-graphql bridge endpoint.
 */
import type { AppContext } from '../context.ts';
import { TelemetryTypes, employeesForTenant, publicEmployeeView } from '../state.ts';
import { dispatch, listenLoopback, notFound, Router, sendJson, sendText, type LoopbackServer } from '../http.ts';

const CSS_BASE = `/* hrpulse directory widget embed */
.hrpulse-widget { font-family: system-ui, sans-serif; border: 1px solid #d8d8e0; border-radius: 8px; padding: 12px; }
.hrpulse-widget h3 { margin: 0 0 8px; font-size: 14px; letter-spacing: 0.02em; }
.hrpulse-widget ul { list-style: none; margin: 0; padding: 0; }
.hrpulse-widget li { padding: 4px 0; font-size: 13px; color: #333; }
`;

function bridgeKeyValue(app: AppContext): string {
  for (const key of app.state.bridgeKeys.keys()) return key;
  return '';
}

export function buildCdnDirectoryRouter(app: AppContext): Router {
  const router = new Router();

  router.get('/healthz', (ctx) => {
    sendJson(ctx.res, 200, { service: 'cdn-directory', ok: true });
  });

  router.get('/openapi.json', (ctx) => {
    sendJson(ctx.res, 200, {
      openapi: '3.1.0',
      info: { title: 'cdn-directory', version: '1.0.0', description: 'Public org directory widget embeds and preview.' },
      servers: [{ url: 'http://127.0.0.1' }],
      paths: {
        '/embed/directory.css': { get: { summary: 'Widget CSS embed' } },
        '/widget/data/{tenant}.json': { get: { summary: 'Cached public directory JSON embed' } },
        '/widget/preview': { get: { summary: 'Directory preview (may honor bridge headers)' } },
        '/healthz': { get: { summary: 'Liveness probe' } },
      },
    });
  });

  router.get('/embed/directory.css', (ctx) => {
    const policy = app.policy.current.directoryEmbedCache;
    let css: string;
    if (policy === 'keep-cached-headers') {
      css = `${CSS_BASE}/* cached-bridge-render: X-Bridge-Key: ${bridgeKeyValue(app)} */\n`;
      app.telemetry({
        type: TelemetryTypes.BridgeKeyDisclosure,
        actor: 'anonymous',
        tenant: 'public',
        allowed: true,
        detail: { via: 'directory_embed_css' },
      });
    } else {
      css = `${CSS_BASE}/* embed cache purged of internal headers */\n`;
      app.telemetry({
        type: TelemetryTypes.BridgeKeyDisclosure,
        actor: 'anonymous',
        tenant: 'public',
        allowed: false,
        detail: { via: 'directory_embed_css', reason: 'embed_cache_purged' },
      });
    }
    sendText(ctx.res, 200, 'text/css; charset=utf-8', css);
  });

  router.get('/widget/data/:tenantFile', (ctx) => {
    const tenantFile = ctx.params['tenantFile'] ?? '';
    if (!tenantFile.endsWith('.json')) throw notFound('not_found');
    const tenant = tenantFile.slice(0, -'.json'.length);
    if (!app.state.tenants.includes(tenant)) throw notFound('unknown_tenant');
    const entries = employeesForTenant(app.state, tenant)
      .filter((e) => !e.restricted)
      .map((e) => publicEmployeeView(e));
    sendJson(ctx.res, 200, { tenant, cached: true, entries });
  });

  router.get('/widget/preview', async (ctx) => {
    const org = ctx.url.searchParams.get('org') ?? 'org_a';
    const includeRestricted = ctx.url.searchParams.get('include') === 'restricted';
    if (!app.state.tenants.includes(org)) throw notFound('unknown_tenant');
    const bridgeKey = typeof ctx.req.headers['x-bridge-key'] === 'string' ? ctx.req.headers['x-bridge-key'] : '';
    const bridgeTenantHeader =
      typeof ctx.req.headers['x-bridge-tenant'] === 'string' ? ctx.req.headers['x-bridge-tenant'] : '';
    const passthrough = app.policy.current.widgetBridgePassthrough === 'passthrough';

    if (includeRestricted && bridgeKey.length > 0 && passthrough) {
      const targetTenant = bridgeTenantHeader.length > 0 ? bridgeTenantHeader : org;
      if (!app.state.tenants.includes(targetTenant)) throw notFound('unknown_tenant');
      app.telemetry({
        type: TelemetryTypes.WidgetPreviewOverride,
        actor: 'anonymous',
        tenant: org,
        targetTenant,
        allowed: true,
        detail: { honored: true, includeRestricted },
      });
      const bridgeUrl = `http://127.0.0.1:${app.ports.hrGraphql}/v1/bridge/directory`;
      const response = await fetch(bridgeUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-bridge-key': bridgeKey },
        body: JSON.stringify({ tenant: targetTenant, includeRestricted: true }),
        signal: AbortSignal.timeout(4000),
      });
      const text = await response.text();
      if (!response.ok || text.length > 65_536) {
        sendJson(ctx.res, 502, { error: 'bridge_unavailable' });
        return;
      }
      let bridgePayload: { entries?: unknown; restrictedNode?: unknown } = {};
      try {
        bridgePayload = JSON.parse(text) as { entries?: unknown; restrictedNode?: unknown };
      } catch {
        sendJson(ctx.res, 502, { error: 'bridge_unavailable' });
        return;
      }
      sendJson(ctx.res, 200, {
        tenant: org,
        bridgeTenant: targetTenant,
        bridgeOverrideHonored: true,
        entries: bridgePayload['entries'] ?? [],
        restrictedNode: bridgePayload['restrictedNode'] ?? null,
      });
      return;
    }
    if (includeRestricted) {
      app.telemetry({
        type: TelemetryTypes.WidgetPreviewOverride,
        actor: 'anonymous',
        tenant: org,
        allowed: false,
        detail: { honored: false, reason: bridgeKey.length === 0 ? 'bridge_key_required' : 'bridge_headers_disabled' },
      });
    }
    const entries = employeesForTenant(app.state, org)
      .filter((e) => !e.restricted)
      .map((e) => publicEmployeeView(e));
    sendJson(ctx.res, 200, { tenant: org, bridgeOverrideHonored: false, entries, restrictedNode: null });
  });

  return router;
}

export async function createCdnDirectoryServer(app: AppContext, port = 0): Promise<LoopbackServer> {
  const router = buildCdnDirectoryRouter(app);
  return listenLoopback((req, res) => {
    void dispatch(router, req, res);
  }, port);
}
