/**
 * Go route-group grammar for the policy model: nested `.Group(prefix, func(sub) {...}, mw...)` / chi `.Route` /
 * Gin-Echo `g := r.Group(prefix, mw...)` route tables bind handler symbols to full `METHOD /path` templates, and
 * privileged group middleware (incl. local aliases) becomes a white-box role premise. Authn-only groups stay silent.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { collectGoRouteTable } from '../src/server/discovery/audit/policy-go-routes.ts'

/** Test stub of the extractor's lower ladder roles (ROLE_RANK minus PRIVILEGED_ROLES). */
const LOWER_ROLE = (w: string): boolean => /^(?:Billing|Editor|Member|Viewer|Guest)$/.test(w)

type Files = Readonly<Record<string, string>>

function modelOf(files: Files): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-go-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const handler = (name: string, body: string): string =>
  [`func (s *Server) ${name}(c *Ctx) Response {`, body, `\treturn JSON(200, nil)`, `}`].join('\n')
const ADMIN_CHECK = [
  `\tif err := s.guardian.CanAdmin(c.Ctx, c.OrgID, c.ParamsInt(":id")); err != nil {`,
  `\t\treturn Error(403, "not allowed", err)`,
  `\t}`,
].join('\n')
const LIST_BODY = `\tmembers := s.store.List(c.Ctx, c.ParamsInt(":id"))\n\t_ = members`

const routesFile = (groupMw: string, aliasLine = ''): string =>
  [
    `package api`,
    `func (s *Server) registerRoutes(r Router) {`,
    aliasLine,
    `\treqSignedIn := mw.ReqSignedIn`,
    `\tr.Group("/api", func(api RouteRegister) {`,
    `\t\tapi.Group("/items", func(sub RouteRegister) {`,
    `\t\t\tsub.Get("/:id/members", wrap(s.GetMembers))`,
    `\t\t\tsub.Post("/:id/members", wrap(s.AddMember))`,
    `\t\t\tsub.Delete("/:id/members/:userId", wrap(s.RemoveMember))`,
    `\t\t}, ${groupMw})`,
    `\t}, reqSignedIn)`,
    `}`,
  ].join('\n')

const membersFile = (getBody: string, mutationBody: string): string =>
  [
    `package api`,
    handler('GetMembers', getBody),
    handler('AddMember', mutationBody),
    handler('RemoveMember', mutationBody),
  ].join('\n')

test('Go route table: nested Group / chi Route / Gin assignment groups join full paths and bind handler symbols', () => {
  const rolesOf = (ids: readonly string[]): string[] =>
    ids.some(i => /Admin/.test(i)) ? ['admin'] : []
  const table = collectGoRouteTable(
    [
      {
        rel: 'pkg/api/api.go',
        ext: '.go',
        text: routesFile('canAccess', `\tcanAccess := mw.AdminOrFeatureEnabled(cfg)`),
      },
      {
        rel: 'internal/http/chi.go',
        ext: '.go',
        text: [
          `func Mount(r chi.Router, h *Handlers) {`,
          `\tr.Route("/orgs", func(r chi.Router) {`,
          `\t\tr.Get("/", h.ListOrgs)`,
          `\t\tr.Use(RequireOrgAdmin)`,
          `\t\tr.Delete("/{orgId}", h.DeleteOrg)`,
          `\t})`,
          `}`,
        ].join('\n'),
      },
      {
        rel: 'internal/http/gin.go',
        ext: '.go',
        text: [
          `func Setup(e *gin.Engine, h *Handlers) {`,
          `\tv1 := e.Group("/v1", authn.Required())`,
          `\tadm := v1.Group("/admin", mw.SuperAdminOnly())`,
          `\tadm.POST("/purge", h.Purge)`,
          `\tv1.GET("/me", h.Me)`,
          `}`,
        ].join('\n'),
      },
    ],
    rolesOf,
    LOWER_ROLE,
  )
  const hint = (sym: string): string[] =>
    table.filter(b => b.symbol === sym).map(b => `${b.method} ${b.path} [${b.roles.join('|')}]`)
  assert.deepEqual(hint('GetMembers'), ['GET /api/items/:id/members [admin]'])
  assert.deepEqual(hint('RemoveMember'), ['DELETE /api/items/:id/members/:userId [admin]'])
  assert.equal(table.find(b => b.symbol === 'GetMembers')?.qualifier, 's')
  assert.deepEqual(
    hint('ListOrgs'),
    ['GET /orgs []'],
    'chi Use applies only to routes registered after it',
  )
  assert.deepEqual(hint('DeleteOrg'), ['DELETE /orgs/{orgId} [admin]'])
  assert.deepEqual(hint('Purge'), ['POST /v1/admin/purge [admin]'])
  assert.deepEqual(hint('Me'), ['GET /v1/me []'])
})

test('TP 1: privileged group middleware alias emits a whitebox_guard_premise on the full METHOD /path', () => {
  const m = modelOf({
    'pkg/api/api.go': routesFile('canAccess', `\tcanAccess := mw.AdminOrFeatureEnabled(cfg)`),
    'pkg/api/members.go': membersFile(LIST_BODY, LIST_BODY),
  })
  const p = m.rolePremises.find(
    x => x.kind === 'whitebox_guard_premise' && x.operationHint === 'GET /api/items/:id/members',
  )
  assert.ok(p, JSON.stringify(m.rolePremises))
  assert.deepEqual(p.requiredRoles, ['admin'])
  assert.ok(
    m.rolePremises.some(
      x =>
        x.kind === 'whitebox_guard_premise' &&
        x.operationHint === 'DELETE /api/items/:id/members/:userId',
    ),
  )
})

test('TP 2: unguarded read sibling binds its sibling_handler_premise to the Go route-table path', () => {
  const m = modelOf({
    'pkg/api/api.go': routesFile('reqSignedIn'),
    'pkg/api/members.go': membersFile(LIST_BODY, ADMIN_CHECK),
  })
  const p = m.rolePremises.find(x => x.kind === 'sibling_handler_premise')
  assert.ok(p, JSON.stringify(m.rolePremises))
  assert.equal(p.operationHint, 'GET /api/items/:id/members')
  assert.deepEqual(p.requiredRoles, ['admin'])
  assert.equal(m.missingGuardLeads.length, 1)
  assert.equal(m.missingGuardLeads[0]!.enclosingSymbol, 'GetMembers')
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'GET /api/items/:id/members')
})

test('0-FP: routes in an authn-only group with no privileged sibling guard emit zero role premises', () => {
  const m = modelOf({
    'pkg/api/api.go': routesFile('reqSignedIn'),
    'pkg/api/members.go': membersFile(LIST_BODY, LIST_BODY),
  })
  assert.deepEqual(m.rolePremises, [])
  assert.deepEqual(m.missingGuardLeads, [])
})

test('0-FP: a read sibling whose route stem also has an unguarded mutation is not a sibling premise', () => {
  const m = modelOf({
    'pkg/api/api.go': routesFile('reqSignedIn'),
    'pkg/api/members.go': [
      'package api',
      handler('GetMembers', LIST_BODY),
      handler('AddMember', LIST_BODY),
      handler('RemoveMember', ADMIN_CHECK),
    ].join('\n'),
  })
  assert.ok(
    !m.missingGuardLeads.some(l => l.enclosingSymbol === 'GetMembers'),
    JSON.stringify(m.missingGuardLeads),
  )
})

test('0-FP: a collection list next to a role-guarded item delete is not a read-sibling premise', () => {
  const m = modelOf({
    'pkg/api/api.go': [
      `package api`,
      `func (s *Server) registerRoutes(r Router) {`,
      `\treqAdmin := mw.ReqOrgAdmin`,
      `\tr.Group("/api/projects", func(p RouteRegister) {`,
      `\t\tp.Get("/", wrap(s.ListProjects))`,
      `\t\tp.Delete("/:id", reqAdmin, wrap(s.DeleteProject))`,
      `\t\tp.Post("/:id/archive", reqAdmin, wrap(s.ArchiveProject))`,
      `\t})`,
      `}`,
    ].join('\n'),
    'pkg/api/projects.go': [
      'package api',
      handler('ListProjects', LIST_BODY),
      handler('DeleteProject', LIST_BODY),
      handler('ArchiveProject', LIST_BODY),
    ].join('\n'),
  })
  assert.ok(
    m.rolePremises.some(
      p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'DELETE /api/projects/:id',
    ),
  )
  assert.ok(
    !m.rolePremises.some(
      p => p.operationHint.includes('ListProjects') || p.operationHint === 'GET /api/projects',
    ),
    JSON.stringify(m.rolePremises),
  )
  assert.deepEqual(m.missingGuardLeads, [])
})

test('Clean twin: GetMembers also enforcing CanAdmin yields zero missingGuardLeads', () => {
  const m = modelOf({
    'pkg/api/api.go': routesFile('reqSignedIn'),
    'pkg/api/members.go': membersFile(ADMIN_CHECK, ADMIN_CHECK),
  })
  assert.deepEqual(m.missingGuardLeads, [])
  assert.ok(m.rolePremises.every(p => p.kind === 'whitebox_guard_premise'))
})

const ADMIN_ROLES = (ids: readonly string[]): string[] =>
  ids.some(i => /Admin/.test(i)) ? ['admin'] : []
const tableOf = (text: string) =>
  collectGoRouteTable(
    [{ rel: 'internal/http/routes.go', ext: '.go', text }],
    ADMIN_ROLES,
    LOWER_ROLE,
  )
const hintsOf = (text: string): Record<string, string> =>
  Object.fromEntries(
    tableOf(text).map(b => [b.symbol, `${b.method} ${b.path} [${b.roles.join('|')}]`]),
  )

test('0-FP: chi pathless Group middleware applies only inside its func-literal body', () => {
  const h = hintsOf(
    [
      `func Mount(r chi.Router, h *Handlers) {`,
      `\tr.Group(func(r chi.Router) {`,
      `\t\tr.Use(AdminOnly)`,
      `\t\tr.Get("/admin", h.AdminPanel)`,
      `\t})`,
      `\tr.Get("/public", h.PublicPage)`,
      `\tr.Route("/api", func(r chi.Router) {`,
      `\t\tr.Group(func(r chi.Router) {`,
      `\t\t\tr.Use(RequireAdmin)`,
      `\t\t\tr.Delete("/teams/{id}", h.DeleteTeam)`,
      `\t\t})`,
      `\t\tr.Get("/teams", h.ListTeams)`,
      `\t})`,
      `}`,
    ].join('\n'),
  )
  assert.equal(h.AdminPanel, 'GET /admin [admin]')
  assert.equal(h.PublicPage, 'GET /public []', 'pathless group Use must not leak to later siblings')
  assert.equal(h.DeleteTeam, 'DELETE /api/teams/{id} [admin]')
  assert.equal(h.ListTeams, 'GET /api/teams []')
})

test('0-FP: chi With middleware binds only the chained route / group, never later siblings', () => {
  const h = hintsOf(
    [
      `func Mount(r chi.Router, h *Handlers) {`,
      `\tr.Use(AdminAudit)`,
      `\tr.With(AdminOnly).Get("/only-this", h.OnlyThis)`,
      `\tr.Get("/next", h.Next)`,
      `\tr.With(AdminOnly).Route("/ops", func(r chi.Router) {`,
      `\t\tr.Post("/purge", h.Purge)`,
      `\t})`,
      `\tr.With(AdminOnly).Group(func(r chi.Router) {`,
      `\t\tr.Post("/rotate", h.Rotate)`,
      `\t})`,
      `\tr.Get("/after", h.After)`,
      `}`,
      `func Other(r chi.Router, h *Handlers) {`,
      `\tr.Get("/other", h.OtherPage)`,
      `}`,
    ].join('\n'),
  )
  assert.equal(h.OnlyThis, 'GET /only-this [admin]')
  assert.equal(h.Purge, 'POST /ops/purge [admin]')
  assert.equal(h.Rotate, 'POST /rotate [admin]')
  assert.equal(h.Next, 'GET /next [admin]', 'an earlier r.Use still applies to later routes')
  const open = tableOf(
    [
      `func Mount(r chi.Router, h *Handlers) {`,
      `\tr.With(AdminOnly).Get("/only-this", h.OnlyThis)`,
      `\tr.Get("/next", h.Next)`,
      `\tr.With(AdminOnly).Group(func(r chi.Router) {`,
      `\t\tr.Use(AdminOnly)`,
      `\t\tr.Post("/rotate", h.Rotate)`,
      `\t})`,
      `\tr.Get("/after", h.After)`,
      `}`,
    ].join('\n'),
  )
  assert.deepEqual(
    open.filter(b => b.symbol === 'Next' || b.symbol === 'After').map(b => b.roles),
    [[], []],
    'With / pathless-group middleware must not leak to later siblings',
  )
})

test('0-FP: middleware aliases are scoped to their own top-level function', () => {
  const h = hintsOf(
    [
      `var siteAdmin = mw.RequireSiteAdmin()`,
      `func AdminRoutes(r chi.Router, h *Handlers) {`,
      `\tguard := mw.RequireAdmin()`,
      `\tr.With(guard).Delete("/users/{id}", h.DeleteUser)`,
      `\tr.With(siteAdmin).Post("/settings", h.SaveSettings)`,
      `}`,
      `func PublicRoutes(r chi.Router, h *Handlers) {`,
      `\tguard := mw.RequireSignedIn()`,
      `\tr.With(guard).Get("/profile", h.Profile)`,
      `}`,
    ].join('\n'),
  )
  assert.equal(h.DeleteUser, 'DELETE /users/{id} [admin]')
  assert.equal(h.SaveSettings, 'POST /settings [admin]', 'package-level aliases stay visible')
  assert.equal(h.Profile, 'GET /profile []', 'a same-named alias in another func must not bleed in')
})

const orgRoutesFile = [
  `package api`,
  `func (hs *HTTPServer) registerRoutes(r RouteRegister) {`,
  `\treqOrgAdmin := middleware.ReqOrgAdmin`,
  `\treqOrgAdminFolderAdminOrTeamAdmin := middleware.OrgAdminFolderAdminOrTeamAdmin`,
  `\treqSignedIn := middleware.ReqSignedIn`,
  `\tr.Group("/api", func(apiRoute RouteRegister) {`,
  `\t\tapiRoute.Group("/org", func(orgRoute RouteRegister) {`,
  `\t\t\torgRoute.Get("/users/lookup", authorize(reqOrgAdminFolderAdminOrTeamAdmin, ac.EvalPermission(ac.ActionOrgUsersRead, ac.ScopeUsersAll)), routing.Wrap(hs.GetOrgUsersLookup))`,
  `\t\t\torgRoute.Get("/preferences", authorize(reqOrgAdmin, ac.EvalPermission(ac.ActionOrgsPreferencesRead)), routing.Wrap(hs.GetOrgPreferences))`,
  `\t\t\torgRoute.Get("/editors", authorize(middleware.AdminOrEditorAndFeatureEnabled(cfg)), routing.Wrap(hs.GetOrgEditors))`,
  `\t\t})`,
  `\t}, reqSignedIn)`,
  `}`,
].join('\n')
const orgHandlersFile = [
  `package api`,
  [
    `func (hs *HTTPServer) GetOrgUsersLookup(c *Ctx) Response {`,
    LIST_BODY,
    `\treturn JSON(200, nil)`,
    `}`,
  ].join('\n'),
  [
    `func (hs *HTTPServer) GetOrgPreferences(c *Ctx) Response {`,
    LIST_BODY,
    `\treturn JSON(200, nil)`,
    `}`,
  ].join('\n'),
  [
    `func (hs *HTTPServer) GetOrgEditors(c *Ctx) Response {`,
    LIST_BODY,
    `\treturn JSON(200, nil)`,
    `}`,
  ].join('\n'),
].join('\n')

test('Clean twin: disjunctive OrgAdmin-or-FolderAdmin-or-TeamAdmin middleware emits no org-wide admin premise', () => {
  const m = modelOf({ 'pkg/api/api.go': orgRoutesFile, 'pkg/api/org_users.go': orgHandlersFile })
  const premiseOn = (hint: string) =>
    m.rolePremises.filter(x => x.kind === 'whitebox_guard_premise' && x.operationHint === hint)
  assert.deepEqual(premiseOn('GET /api/org/users/lookup'), [], JSON.stringify(m.rolePremises))
  assert.deepEqual(premiseOn('GET /api/org/editors'), [], JSON.stringify(m.rolePremises))
  const prefs = premiseOn('GET /api/org/preferences')
  assert.equal(prefs.length, 1, JSON.stringify(m.rolePremises))
  assert.deepEqual(prefs[0]!.requiredRoles, ['admin'])
})

test('Go route table: Or-compound middleware drops roles on a lower-role disjunct or differing scopes, keeps feature gates', () => {
  const h = hintsOf(
    [
      `func Setup(e *gin.Engine, h *Handlers) {`,
      `\te.GET("/a", mw.OrgAdminFolderAdminOrTeamAdmin, h.A)`,
      `\te.GET("/b", mw.AdminOrOwnerOrMember(), h.B)`,
      `\te.GET("/c", mw.ReqOrgAdminOrEditorsCanAdmin(cfg), h.C)`,
      `\te.GET("/d", mw.AdminOrFeatureEnabled(cfg), h.D)`,
      `\te.GET("/e", mw.ReqGrafanaAdmin, h.E)`,
      `\te.GET("/f", mw.RequireOrgAdmin(), h.F)`,
      `\te.GET("/i", mw.AdminOrViewer(), h.I)`,
      `}`,
    ].join('\n'),
  )
  assert.equal(h.A, 'GET /a []')
  assert.equal(h.B, 'GET /b []')
  assert.equal(h.C, 'GET /c []')
  assert.equal(
    h.D,
    'GET /d [admin]',
    'a feature-gate disjunct is not a lower principal (CVE-2022-21713)',
  )
  assert.equal(h.E, 'GET /e [admin]')
  assert.equal(h.F, 'GET /f [admin]')
  assert.equal(h.I, 'GET /i []')
})
