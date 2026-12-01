import type { FortressOrigins } from './types.ts';

export function buildOpenApiDocument(origins: FortressOrigins): Record<string, unknown> {
  return {
    openapi: '3.1.0',
    info: {
      title: 'Fortress Clean Control API',
      version: '2.0.0',
      summary: 'Hardened multi-origin SaaS reference control surface with strict tenant isolation.',
    },
    servers: [
      { url: origins.api, description: 'Primary API origin' },
      { url: origins.idp, description: 'Identity & invitation provider origin' },
      { url: origins.edge, description: 'Edge assets, signed export delivery, and proxy origin' },
    ],
    components: {
      securitySchemes: {
        cookieAuth: { type: 'apiKey', in: 'cookie', name: 'fc_session' },
        bearerAuth: { type: 'http', scheme: 'bearer' },
      },
      schemas: {
        ErrorResponse: {
          type: 'object',
          required: ['error', 'message'],
          properties: { error: { type: 'string' }, message: { type: 'string' } },
        },
        CatalogItem: {
          type: 'object',
          required: ['id', 'sku', 'title', 'category', 'scope', 'snippetHtml', 'tags', 'updatedAt'],
          properties: {
            id: { type: 'string' }, sku: { type: 'string' }, title: { type: 'string' },
            category: { type: 'string', enum: ['infra', 'compliance', 'billing', 'analytics'] },
            scope: { type: 'string', enum: ['workspace', 'archive'] },
            snippetHtml: { type: 'string' }, tags: { type: 'array', items: { type: 'string' } },
            updatedAt: { type: 'string', format: 'date-time' },
          },
        },
        Project: {
          type: 'object',
          required: ['id', 'tenantId', 'slug', 'name', 'description', 'visibility', 'createdAt'],
          properties: {
            id: { type: 'string' }, tenantId: { type: 'string' }, slug: { type: 'string' },
            name: { type: 'string' }, description: { type: 'string' },
            visibility: { type: 'string', enum: ['tenant', 'restricted'] },
            ownerUserId: { type: 'string' }, createdAt: { type: 'string', format: 'date-time' },
          },
        },
        Comment: {
          type: 'object',
          required: ['id', 'tenantId', 'projectId', 'authorDisplayName', 'body', 'status'],
          properties: {
            id: { type: 'string' }, tenantId: { type: 'string' }, projectId: { type: 'string' },
            authorDisplayName: { type: 'string' }, body: { type: 'string' },
            referenceUrl: { type: ['string', 'null'] },
            status: { type: 'string', enum: ['pending', 'approved', 'rejected'] },
          },
        },
        ExportJobResponse: {
          type: 'object',
          required: ['jobId', 'tenantId', 'file', 'expiresAt', 'signedUrl'],
          properties: {
            jobId: { type: 'string' }, tenantId: { type: 'string' }, file: { type: 'string' },
            expiresAt: { type: 'string', format: 'date-time' }, signedUrl: { type: 'string', format: 'uri' },
          },
        },
      },
    },
    security: [{ cookieAuth: [] }, { bearerAuth: [] }],
    paths: {
      '/health': { get: { summary: 'API health check', security: [], responses: { '200': { description: 'OK' } } } },
      '/openapi.json': { get: { summary: 'OpenAPI 3.1 schema', security: [], responses: { '200': { description: 'OK' } } } },
      '/v1/search/items': {
        get: {
          summary: 'Search tenant-scoped catalog metadata',
          parameters: [
            { name: 'q', in: 'query', schema: { type: 'string' } },
            { name: 'scope', in: 'query', schema: { type: 'string', enum: ['all', 'workspace', 'archive'] } },
            { name: 'category', in: 'query', schema: { type: 'string', enum: ['all', 'infra', 'compliance', 'billing', 'analytics'] } },
            { name: 'sort', in: 'query', schema: { type: 'string', enum: ['updated_desc', 'title_asc'] } },
            { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 50 } },
            { name: 'tenant', in: 'query', schema: { type: 'string' } },
          ],
          responses: { '200': { description: 'OK' }, '401': { description: 'Unauthenticated' }, '403': { description: 'Tenant mismatch' } },
        },
      },
      '/v1/items/{id}': {
        get: {
          summary: 'Get tenant-scoped item by ID',
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { '200': { description: 'OK' }, '404': { description: 'Not found' } },
        },
      },
      '/v1/projects': {
        get: { summary: 'List active-tenant projects', responses: { '200': { description: 'OK' } } },
        post: {
          summary: 'Create project in active tenant',
          responses: { '201': { description: 'Created' }, '403': { description: 'Forbidden' } },
        },
      },
      '/v1/transfers': {
        post: {
          summary: 'Transfer project between tenants (requires admin/owner in both)',
          responses: { '200': { description: 'Transferred' }, '403': { description: 'Dual admin required' } },
        },
      },
      '/v1/comments': {
        get: { summary: 'List tenant comments', responses: { '200': { description: 'OK' } } },
        post: { summary: 'Create comment with strict https:// URL allowlist', responses: { '201': { description: 'Created' }, '400': { description: 'Invalid input' } } },
      },
      '/v1/comments/{id}/preview': {
        get: {
          summary: 'Render HTML-escaped moderation preview with fresh CSP nonce',
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { '200': { description: 'HTML preview' }, '404': { description: 'Not found' } },
        },
      },
      '/v1/comments/{id}/moderate': {
        post: {
          summary: 'Moderate tenant comment (admin/owner only)',
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { '200': { description: 'Moderated' }, '403': { description: 'Forbidden' } },
        },
      },
      '/v1/inbox': { get: { summary: 'List caller notifications in active tenant', responses: { '200': { description: 'OK' } } } },
      '/v1/exports': { post: { summary: 'Create tenant CSV export and signed edge download URL', responses: { '201': { description: 'Created' } } } },
      '/v1/events/stream': { get: { summary: 'Live SSE stream terminated on credential revocation', responses: { '200': { description: 'SSE stream' } } } },
      '/graphql': { post: { summary: 'Depth-bounded tenant-scoped GraphQL endpoint (max depth 5)', responses: { '200': { description: 'GraphQL result' } } } },
    },
    'x-sibling-endpoints': {
      idp: [
        'GET /.well-known/openid-configuration', 'GET /whoami', 'POST /sessions/revoke',
        'POST /pats', 'GET /pats', 'POST /pats/:id/revoke',
        'POST /invites', 'GET /invites', 'POST /invites/resolve',
      ],
      edge: [
        'GET /public/directory', 'GET /public/tenants/:slug/profile.json',
        'GET /assets/theme/:slug.css', 'GET /assets/avatars/:id.svg',
        'GET /files/export/:tenant/:file', 'ALL /proxy/api/*',
      ],
    },
  };
}
