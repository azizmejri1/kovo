/**
 * Go callback-scoped nested `Group` / `Route` prefix propagation in BOTH Go route extractors (route-IR polyglot
 * token walker and the program-graph Go walker): chi shadowed `r` params, `routing.RouteRegister`-style
 * `Group("/api", func(apiRoute R) {..}, mw)`, gin / echo variable-assigned + callback-scoped mixes, middleware on
 * either side of the callback, and braces inside strings / raw strings / runes / comments (no scope drift).
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import { extractProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'

const CHI = `package main

import "github.com/go-chi/chi/v5"

func main() {
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) {
		r.Route("/v1", func(r chi.Router) {
			r.Route("/items", func(r chi.Router) {
				r.Get("/{id}", getItem)
			})
			r.Get("/", listV1)
		})
		r.Get("/health", health)
	})
	r.Get("/root", root)
}
`

const REGISTER = `package api

import "example.com/app/pkg/api/routing"

func (hs *HTTPServer) registerRoutes() {
	r := hs.RouteRegister
	r.Get("/login", hs.LoginView)
	r.Group("/api", func(apiRoute routing.RouteRegister) {
		// a comment with an unbalanced brace { and apiRoute.Get("/commented", x)
		/* block comment } apiRoute.Get("/blocked", y) */
		apiRoute.Group("/user", func(userRoute routing.RouteRegister) {
			userRoute.Get("/teams", routing.Wrap(hs.GetSignedInUserTeamList))
		})
		apiRoute.Group("/teams", func(teamsRoute routing.RouteRegister) {
			teamsRoute.Get("/search", routing.Wrap(hs.SearchTeams))
			teamsRoute.Get("/:teamId", routing.Wrap(hs.GetTeamByID))
		}, reqSignedIn)
		apiRoute.Group("/users", authMiddleware, func(usersRoute routing.RouteRegister) {
			s := "}{ ) usersRoute.Get(\\"/in-string\\", z)"
			raw := \`}}}{ usersRoute.Get("/in-raw", z)\`
			_ = '}'
			usersRoute.Get("/:id", routing.Wrap(hs.GetUserByID))
		})
		apiRoute.Get("/frontend/settings/", hs.GetFrontendSettings)
	}, reqSignedIn)
	r.Get("/logout", hs.Logout)
}
`

const GIN = `package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	api := r.Group("/api")
	v1 := api.Group("/v1")
	v1.GET("/users/:id", getUser)
	api.Group("/admin", func(adm *gin.RouterGroup) {
		reports := adm.Group("/reports")
		reports.GET("/daily", daily)
		adm.GET("/stats", stats)
	})
	v1.GET("/after", after)
}
`

const ECHO = `package main

import "github.com/labstack/echo/v4"

func routes(e *echo.Echo) {
	api := e.Group("/api")
	api.Group("/orgs", func(orgs *echo.Group) {
		orgs.GET("/:org/members", members)
	})
}
`

/** Non-router selector calls with route-shaped strings: never emitted as routes. */
const NOT_ROUTER = `package cache

func warm(c *Cache) {
	c.Get("/key", nil)
}
`

const FILES: Record<string, string> = {
  'chi/main.go': CHI,
  'register/api.go': REGISTER,
  'gin/main.go': GIN,
  'echo/main.go': ECHO,
  'cache/warm.go': NOT_ROUTER,
}

const EXPECTED: ReadonlyArray<readonly [string, string, string]> = [
  ['chi/main.go', 'GET', '/api/v1/items/:id'],
  ['chi/main.go', 'GET', '/api/v1'],
  ['chi/main.go', 'GET', '/api/health'],
  ['chi/main.go', 'GET', '/root'],
  ['register/api.go', 'GET', '/login'],
  ['register/api.go', 'GET', '/logout'],
  ['register/api.go', 'GET', '/api/user/teams'],
  ['register/api.go', 'GET', '/api/teams/search'],
  ['register/api.go', 'GET', '/api/teams/:teamId'],
  ['register/api.go', 'GET', '/api/users/:id'],
  ['register/api.go', 'GET', '/api/frontend/settings'],
  ['gin/main.go', 'GET', '/api/v1/users/:id'],
  ['gin/main.go', 'GET', '/api/admin/reports/daily'],
  ['gin/main.go', 'GET', '/api/admin/stats'],
  ['gin/main.go', 'GET', '/api/v1/after'],
  ['echo/main.go', 'GET', '/api/orgs/:org/members'],
]

/** Paths that would only appear through comment / string scope drift or non-router calls. */
const LEAKS = ['/commented', '/blocked', '/in-string', '/in-raw', '/key']

describe('Go nested route groups: route-IR polyglot extractor', () => {
  const res = extractRouteGuardIR({ files: new Map(Object.entries(FILES)) })
  const ops = new Set(res.records.map(r => `${r.sourceFile}|${r.opKey}`))

  test('callback-scoped + variable-assigned prefixes propagate through every nesting level', () => {
    for (const [file, method, path] of EXPECTED) {
      assert.ok(
        ops.has(`${file}|http:${method} ${path}`),
        `missing ${file} ${method} ${path}; have ${[...ops].join(', ')}`,
      )
    }
  })

  test('group middleware around the callback is inherited; comment / string braces never drift scope', () => {
    const users = res.records.find(r => r.opKey === 'http:GET /api/users/:id')
    assert.deepEqual(users?.guardChain.slice(0, 2), ['reqSignedIn', 'authMiddleware'])
    for (const leak of LEAKS) assert.ok(!res.records.some(r => r.opKey.endsWith(leak)), leak)
  })
})

describe('Go nested route groups: program-graph extractor', () => {
  const graph = extractProgramGraph({
    files: Object.entries(FILES).map(([path, content]) => ({ path, content })),
  })
  const routes = new Set(graph.routes.map(r => `${r.file}|${r.method} ${r.path}`))

  test('callback-scoped + variable-assigned prefixes propagate through every nesting level', () => {
    for (const [file, method, path] of EXPECTED) {
      assert.ok(
        routes.has(`${file}|${method} ${path}`),
        `missing ${file} ${method} ${path}; have ${[...routes].join(', ')}`,
      )
    }
    assert.equal(graph.routes.find(r => r.path === '/api/v1/items/:id')?.framework, 'chi')
    assert.equal(graph.routes.find(r => r.path === '/api/admin/stats')?.framework, 'gin')
  })

  test('group middleware around the callback is inherited; comment / string braces never drift scope', () => {
    const users = graph.routes.find(r => r.path === '/api/users/:id')
    assert.deepEqual(users?.middleware, ['reqSignedIn', 'authMiddleware'])
    assert.equal(users?.handler, 'GetUserByID')
    for (const leak of LEAKS) assert.ok(!graph.routes.some(r => r.path.endsWith(leak)), leak)
  })

  test('callbacks larger than the call-args scan window still walk their body', () => {
    const filler = Array.from(
      { length: 400 },
      (_, i) => `\t\t_ = fmt.Sprintf("pad %d", ${i})`,
    ).join('\n')
    const content = [
      'package main',
      'import "github.com/go-chi/chi/v5"',
      'func main() {',
      '\tr := chi.NewRouter()',
      '\tr.Route("/big", func(r chi.Router) {',
      filler,
      '\t\tr.Post("/tail", tail)',
      '\t})',
      '}',
    ].join('\n')
    const big = extractProgramGraph({ files: [{ path: 'big/main.go', content }] })
    assert.ok(big.routes.some(r => r.method === 'POST' && r.path === '/big/tail'))
  })
})
