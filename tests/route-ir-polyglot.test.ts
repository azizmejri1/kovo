/**
 * Unified RouteGuardIR — polyglot extractors (Python / Go / Java / Ruby / PHP / Rust) over the zero-addon lexical
 * backend: route + param-slot + guard-chain recall (>= 95%) on synthetic FastAPI, Flask, Django, Gin, Chi, Echo,
 * net/http, Spring Boot, Rails, Laravel, Axum and Actix apps; cross-file mount prefix chaining; two-tier
 * provenance; one walk for TS + polyglot sources; and the fail-closed SHA-256 grammar manifest.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { describe } from 'node:test'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord, RouteIRResult } from '../src/server/discovery/route-ir/index.ts'

/** Every polyglot fixture this suite extracts (re-used by the truncation / unbalanced-bracket robustness guard). */
const corpus = new Map<string, string>()
const run = (files: Record<string, string>): RouteIRResult => {
  for (const [path, body] of Object.entries(files)) if (!path.endsWith('.ts')) corpus.set(path, body)
  return extractRouteGuardIR({ files: new Map(Object.entries(files)) })
}
const find = (res: RouteIRResult, opKey: string): RouteGuardIRRecord => {
  const hit = res.records.find(r => r.opKey === opKey)
  assert.ok(hit, `missing ${opKey}; have: ${res.records.map(r => r.opKey).join(', ')}`)
  return hit
}
interface Expected { readonly op: string; readonly params?: readonly string[]; readonly guards?: readonly string[] }
/** Fraction of expected ops present with exactly the expected (sorted) param slots and ordered guard chain. */
const recall = (res: RouteIRResult, expected: readonly Expected[]): number => {
  const misses: string[] = []
  for (const e of expected) {
    const r = res.records.find(x => x.opKey === e.op)
    const params = r?.paramSlots.map(p => `${p.location}:${p.name}`).sort()
    if (!r) misses.push(`${e.op} (missing)`)
    else if (e.params && JSON.stringify(params) !== JSON.stringify([...e.params].sort())) misses.push(`${e.op} params=${JSON.stringify(params)}`)
    else if (e.guards && JSON.stringify(r.guardChain) !== JSON.stringify(e.guards)) misses.push(`${e.op} guards=${JSON.stringify(r.guardChain)}`)
  }
  if (misses.length > 0) console.error(`recall misses:\n  ${misses.join('\n  ')}`)
  return (expected.length - misses.length) / expected.length
}

describe('Python', () => {
  test('FastAPI: APIRouter prefixes + dependencies across files, include_router chaining, Depends guards, query/body slots', () => {
    const res = run({
      'app/main.py': `
from fastapi import FastAPI, Depends
from app.routers import users
from .routers.items import router as items_router
from app.auth import verify_token

app = FastAPI()
app.include_router(users.router, prefix="/api/v1")
app.include_router(items_router, prefix="/api/v1", dependencies=[Depends(verify_token)])

@app.get("/health")
async def health():
    return {"ok": True}
`,
      'app/routers/users.py': `
from typing import Optional
from fastapi import APIRouter, Depends, Query, Security
from pydantic import BaseModel
from app.auth import get_current_user, require_admin

router = APIRouter(prefix="/users", tags=["users"], dependencies=[Depends(get_current_user)])

class UserIn(BaseModel):
    name: str

@router.get("/{user_id}")
async def read_user(user_id: int, expand: Optional[str] = None):
    """Fetch one user."""
    return {}

@router.get("")
async def list_users(limit: int = Query(20), q: str = ""):
    return []

@router.post("/", status_code=201)
async def create_user(body: UserIn):
    return body

@router.delete("/{user_id}", dependencies=[Depends(require_admin)])
async def delete_user(user_id: int, admin=Security(require_admin, scopes=["users:write"])):
    return None

@router.api_route("/{user_id}/avatar", methods=["PUT", "PATCH"])
async def avatar(user_id: int, file: bytes = File(...)):
    return None
`,
      'app/routers/items.py': `
from fastapi import APIRouter
router = APIRouter(prefix="/items")

@router.get("/{item_id:path}")
def get_item(item_id: str):
    return {}
`,
    })
    assert.ok(recall(res, [
      { op: 'http:GET /health', guards: [] },
      { op: 'http:GET /api/v1/users/:user_id', params: ['path:user_id', 'query:expand'], guards: ['get_current_user'] },
      { op: 'http:GET /api/v1/users', params: ['query:limit', 'query:q'], guards: ['get_current_user'] },
      { op: 'http:POST /api/v1/users', params: ['body:body'], guards: ['get_current_user'] },
      { op: 'http:DELETE /api/v1/users/:user_id', params: ['path:user_id'], guards: ['get_current_user', 'require_admin'] },
      { op: 'http:PUT /api/v1/users/:user_id/avatar', params: ['path:user_id', 'body:file'], guards: ['get_current_user'] },
      { op: 'http:PATCH /api/v1/users/:user_id/avatar', params: ['path:user_id', 'body:file'], guards: ['get_current_user'] },
      { op: 'http:GET /api/v1/items/:item_id*', params: ['path:item_id'], guards: ['verify_token'] },
    ]) >= 0.95)
    const read = find(res, 'http:GET /api/v1/users/:user_id')
    assert.equal(read.framework, 'fastapi')
    assert.equal(read.provenance, 'proven')
    assert.deepEqual(read.mountChain, ['/api/v1', '/users'])
    assert.equal(read.sourceFile, 'app/routers/users.py')
  })

  test('Flask: blueprints, register_blueprint url_prefix override, decorator + before_request guards, factory app', () => {
    const res = run({
      'shop/__init__.py': `
from flask import Flask
from .orders import bp as orders_bp
from shop.admin import admin

def create_app():
    app = Flask(__name__)
    app.register_blueprint(orders_bp, url_prefix="/api/orders")
    app.register_blueprint(admin)
    return app
`,
      'shop/orders.py': `
from flask import Blueprint, request
from flask_login import login_required
bp = Blueprint("orders", __name__, url_prefix="/ignored")

@bp.route("/<int:order_id>", methods=["GET", "DELETE"])
@login_required
def order(order_id):
    return {}

@bp.post("/")
@login_required
@roles_required("manager")
def create():
    return {}
`,
      'shop/admin.py': `
from flask import Blueprint
admin = Blueprint("admin", __name__, url_prefix="/admin")

@admin.before_request
def require_staff():
    pass

@admin.route("/reports/<path:name>")
def report(name):
    return ""

admin.add_url_rule("/stats", view_func=stats_view, methods=["GET"])
`,
    })
    assert.ok(recall(res, [
      { op: 'http:GET /api/orders/:order_id', params: ['path:order_id'], guards: ['login_required'] },
      { op: 'http:DELETE /api/orders/:order_id', params: ['path:order_id'], guards: ['login_required'] },
      { op: 'http:POST /api/orders', guards: ['login_required', 'roles_required("manager")'] },
      { op: 'http:GET /admin/reports/:name*', params: ['path:name'], guards: ['require_staff'] },
      { op: 'http:GET /admin/stats', guards: ['require_staff'] },
    ]) >= 0.95)
    assert.equal(find(res, 'http:GET /admin/stats').framework, 'flask')
    assert.equal(find(res, 'http:POST /api/orders').provenance, 'proven')
  })

  test('Django: ROOT_URLCONF root, include() chains, path converters, re_path groups, view wrappers, CBV mixins + permission_classes', () => {
    const res = run({
      'proj/settings.py': `ROOT_URLCONF = 'proj.urls'\nDEBUG = False\n`,
      'proj/urls.py': `
from django.contrib import admin
from django.urls import include, path
from django.contrib.auth.decorators import login_required
from . import views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', views.home, name='home'),
    path('api/', include('blog.urls')),
    path('me/', login_required(views.profile)),
]
`,
      'proj/views.py': `
def home(request):
    return None

def profile(request):
    return None
`,
      'blog/urls.py': `
from django.urls import path, re_path
from . import views

urlpatterns = [
    path('posts/<int:pk>/', views.post_detail, name='post-detail'),
    path('posts/<slug:slug>/edit/', views.PostEdit.as_view()),
    re_path(r'^archive/(?P<year>[0-9]{4})/$', views.archive),
]
urlpatterns += [
    path('feed/', views.FeedView.as_view()),
]
`,
      'blog/views.py': `
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.mixins import LoginRequiredMixin
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated, IsAdminUser

@login_required
def post_detail(request, pk):
    return None

@permission_required('blog.view_archive')
def archive(request, year):
    return None

class PostEdit(LoginRequiredMixin, UpdateView):
    model = Post

class FeedView(APIView):
    permission_classes = [IsAuthenticated, IsAdminUser]
`,
    })
    assert.ok(recall(res, [
      { op: 'http:ALL /', guards: [] },
      { op: 'http:ALL /me', guards: ['login_required'] },
      { op: 'http:ALL /api/posts/:pk', params: ['path:pk'], guards: ['login_required'] },
      { op: 'http:ALL /api/posts/:slug/edit', params: ['path:slug'], guards: ['LoginRequiredMixin'] },
      { op: 'http:ALL /api/archive/:year', params: ['path:year'], guards: ['permission_required("blog.view_archive")'] },
      { op: 'http:ALL /api/feed', guards: ['IsAuthenticated', 'IsAdminUser'] },
    ]) >= 0.95)
    const detail = find(res, 'http:ALL /api/posts/:pk')
    assert.equal(detail.framework, 'django')
    assert.equal(detail.provenance, 'proven')
    assert.deepEqual(detail.mountChain, ['/api'])
  })
})

describe('Go', () => {
  test('Gin: nested groups with middleware args, Use ordering, router hand-off functions across files', () => {
    const res = run({
      'cmd/server/main.go': `
package main

import (
	"github.com/gin-gonic/gin"
	"example.com/app/routes"
)

func main() {
	r := gin.Default()
	r.GET("/ping", func(c *gin.Context) { c.String(200, "pong") })
	api := r.Group("/api", RequestID())
	api.Use(AuthRequired())
	{
		v1 := api.Group("/v1")
		v1.GET("/users/:id", RateLimit(), handlers.GetUser)
		v1.POST("/users", handlers.CreateUser)
		routes.RegisterAdmin(v1)
	}
	r.Run(":8080")
}
`,
      'routes/admin.go': `
package routes

import "github.com/gin-gonic/gin"

func RegisterAdmin(rg *gin.RouterGroup) {
	admin := rg.Group("/admin", AdminOnly())
	admin.DELETE("/users/:id", deleteUser)
	admin.Handle("PATCH", "/settings/*path", patchSettings)
}
`,
    })
    assert.ok(recall(res, [
      { op: 'http:GET /ping', guards: [] },
      { op: 'http:GET /api/v1/users/:id', params: ['path:id'], guards: ['RequestID()', 'AuthRequired()', 'RateLimit()'] },
      { op: 'http:POST /api/v1/users', guards: ['RequestID()', 'AuthRequired()'] },
      { op: 'http:DELETE /api/v1/admin/users/:id', params: ['path:id'], guards: ['RequestID()', 'AuthRequired()', 'AdminOnly()'] },
      { op: 'http:PATCH /api/v1/admin/settings/:path*', params: ['path:path'], guards: ['RequestID()', 'AuthRequired()', 'AdminOnly()'] },
    ]) >= 0.95)
    assert.equal(find(res, 'http:GET /api/v1/users/:id').framework, 'gin')
    assert.equal(find(res, 'http:DELETE /api/v1/admin/users/:id').sourceFile, 'routes/admin.go')
  })

  test('Chi: Route / Group / With / Mount subrouters; Echo: groups with trailing route middleware; net/http 1.22 patterns', () => {
    const res = run({
      'chi/main.go': `
package main

import "github.com/go-chi/chi/v5"

func main() {
	r := chi.NewRouter()
	r.Use(middleware.Logger)
	r.Get("/", index)
	r.Route("/articles", func(r chi.Router) {
		r.With(paginate).Get("/", listArticles)
		r.Route("/{articleID}", func(r chi.Router) {
			r.Use(ArticleCtx)
			r.Get("/", getArticle)
			r.Put("/", updateArticle)
		})
	})
	r.Group(func(r chi.Router) {
		r.Use(jwtauth.Authenticator)
		r.Post("/logout", logout)
	})
	r.Mount("/admin", adminRouter())
	http.ListenAndServe(":3333", r)
}

func adminRouter() http.Handler {
	r := chi.NewRouter()
	r.Use(AdminOnly)
	r.Get("/accounts/{accountID}", adminGetAccount)
	return r
}
`,
      'echo/main.go': `
package main

import "github.com/labstack/echo/v4"

func main() {
	e := echo.New()
	g := e.Group("/admin", middleware.BasicAuth(func(u, p string, c echo.Context) (bool, error) { return true, nil }))
	g.GET("/users/:id", getUser, audit)
	e.Match([]string{"GET", "HEAD"}, "/status", status)
}
`,
      'std/main.go': `
package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", getItem)
	mux.Handle("DELETE /items/{id}", requireAuth(http.HandlerFunc(deleteItem)))
	http.HandleFunc("/healthz", healthz)
}
`,
    })
    assert.ok(recall(res, [
      { op: 'http:GET /', guards: ['middleware.Logger'] },
      { op: 'http:GET /articles', guards: ['middleware.Logger', 'paginate'] },
      { op: 'http:GET /articles/:articleID', params: ['path:articleID'], guards: ['middleware.Logger', 'ArticleCtx'] },
      { op: 'http:PUT /articles/:articleID', params: ['path:articleID'], guards: ['middleware.Logger', 'ArticleCtx'] },
      { op: 'http:POST /logout', guards: ['middleware.Logger', 'jwtauth.Authenticator'] },
      { op: 'http:GET /admin/accounts/:accountID', params: ['path:accountID'], guards: ['middleware.Logger', 'AdminOnly'] },
      { op: 'http:GET /admin/users/:id', params: ['path:id'], guards: ['middleware.BasicAuth', 'audit'] },
      { op: 'http:GET /status' },
      { op: 'http:HEAD /status' },
      { op: 'http:GET /items/:id', params: ['path:id'], guards: [] },
      { op: 'http:DELETE /items/:id', params: ['path:id'], guards: ['requireAuth'] },
      { op: 'http:ALL /healthz', guards: [] },
    ]) >= 0.95)
    assert.equal(find(res, 'http:GET /admin/accounts/:accountID').framework, 'chi')
    assert.equal(find(res, 'http:GET /admin/users/:id').framework, 'echo')
    assert.equal(find(res, 'http:DELETE /items/:id').framework, 'net-http')
  })
})

describe('Java', () => {
  test('Spring Boot: class @RequestMapping prefix, verb mappings, method + class security annotations, param slots', () => {
    const res = run({
      'src/main/java/com/acme/web/InvoiceController.java': `
package com.acme.web;

import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;

@RestController
@RequestMapping("/api/v1/invoices")
@PreAuthorize("isAuthenticated()")
public class InvoiceController {
    private final InvoiceService service;

    public InvoiceController(InvoiceService service) { this.service = service; }

    @GetMapping("/{id}")
    public Invoice get(@PathVariable Long id, @RequestParam(value = "expand", required = false) String expand) {
        return service.find(id);
    }

    @PostMapping
    @PreAuthorize("hasRole('BILLING')")
    public Invoice create(@RequestBody InvoiceDto dto) { return service.create(dto); }

    @RequestMapping(value = {"/{id}/void", "/{id}/cancel"}, method = {RequestMethod.POST, RequestMethod.PUT})
    @Secured("ROLE_ADMIN")
    public void voidInvoice(@PathVariable("id") Long invoiceId) { }

    @DeleteMapping(path = "/{id}")
    public void delete(@PathVariable Long id) { Class<?> c = Invoice.class; }

    private void helper() { }
}
`,
      'src/main/java/com/acme/web/HealthController.java': `
@RestController
public class HealthController {
    @GetMapping("/healthz")
    public String health(@RequestParam String probe) { return "ok"; }
}
`,
    })
    const cls = 'PreAuthorize("isAuthenticated()")'
    assert.ok(recall(res, [
      { op: 'http:GET /api/v1/invoices/:id', params: ['path:id', 'query:expand'], guards: [cls] },
      { op: 'http:POST /api/v1/invoices', params: ['body:dto'], guards: [cls, `PreAuthorize("hasRole('BILLING')")`] },
      { op: 'http:POST /api/v1/invoices/:id/void', params: ['path:id'], guards: [cls, 'Secured("ROLE_ADMIN")'] },
      { op: 'http:PUT /api/v1/invoices/:id/cancel', params: ['path:id'], guards: [cls, 'Secured("ROLE_ADMIN")'] },
      { op: 'http:DELETE /api/v1/invoices/:id', params: ['path:id'], guards: [cls] },
      { op: 'http:GET /healthz', params: ['query:probe'], guards: [] },
    ]) >= 0.95)
    const get = find(res, 'http:GET /api/v1/invoices/:id')
    assert.equal(get.framework, 'spring')
    assert.deepEqual(get.mountChain, ['/api/v1/invoices'])
    assert.equal(res.records.filter(r => r.framework === 'spring').length, 8)
  })
})

describe('Rails', () => {
  const app = {
    'config/routes.rb': `
Rails.application.routes.draw do
  root 'home#index'
  post '/login' => 'sessions#create'
  get 'health', to: 'health#show'
  namespace :api do
    namespace :v1 do
      resources :users, only: [:index, :show, :update] do
        resources :posts, except: [:new, :edit]
        member do
          post :activate
        end
        collection do
          get :search
        end
      end
      resource :profile, only: [:show]
    end
  end
  authenticate :user do
    match 'reports/:year', to: 'reports#show', via: [:get, :post]
  end
end`,
    'app/controllers/application_controller.rb': `
class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end`,
    'app/controllers/api/v1/users_controller.rb': `
module Api
  module V1
    class UsersController < ApplicationController
      before_action :require_admin, only: [:update, :activate]
      skip_before_action :authenticate_user!, only: [:index]
      def index; end
      def show
        if params[:x]
          render json: {}
        end
      end
    end
  end
end`,
    'app/controllers/home_controller.rb': `class HomeController < ApplicationController\n  skip_before_action :authenticate_user!\nend`,
  }
  test('routes.rb DSL: namespaces, nested resources, member/collection, verb + root routes, controller guard chains', () => {
    const res = run(app)
    const expected = [
      { op: 'http:GET /', guards: [] },
      { op: 'http:POST /login', guards: [] },
      { op: 'http:GET /health', guards: [] },
      { op: 'http:GET /api/v1/users', guards: [] },
      { op: 'http:GET /api/v1/users/:id', params: ['path:id'], guards: ['authenticate_user!'] },
      { op: 'http:PATCH /api/v1/users/:id', params: ['path:id'], guards: ['authenticate_user!', 'require_admin'] },
      { op: 'http:PUT /api/v1/users/:id', params: ['path:id'], guards: ['authenticate_user!', 'require_admin'] },
      { op: 'http:GET /api/v1/users/:user_id/posts', params: ['path:user_id'] },
      { op: 'http:POST /api/v1/users/:user_id/posts', params: ['path:user_id'] },
      { op: 'http:DELETE /api/v1/users/:user_id/posts/:id', params: ['path:id', 'path:user_id'] },
      { op: 'http:POST /api/v1/users/:id/activate', params: ['path:id'], guards: ['authenticate_user!', 'require_admin'] },
      { op: 'http:GET /api/v1/users/search', guards: ['authenticate_user!'] },
      { op: 'http:GET /api/v1/profile' },
      { op: 'http:GET /reports/:year', params: ['path:year'], guards: ['authenticate(:user)'] },
      { op: 'http:POST /reports/:year', params: ['path:year'], guards: ['authenticate(:user)'] },
    ]
    assert.ok(recall(res, expected) >= 0.95, `recall ${recall(res, expected)}`)
    assert.equal(res.records.some(r => r.opKey === 'http:DELETE /api/v1/users/:id'), false, 'only: filter')
    assert.equal(res.records.some(r => r.opKey === 'http:GET /api/v1/users/:user_id/posts/new'), false, 'except: filter')
    const show = find(res, 'http:GET /api/v1/users/:id')
    assert.equal(show.framework, 'rails')
    assert.equal(show.provenance, 'proven')
    assert.deepEqual(show.mountChain, ['/api', '/v1'])
    assert.equal(show.sourceFile, 'config/routes.rb')
  })
})

describe('Laravel', () => {
  const app = {
    'routes/web.php': `<?php
use App\\Http\\Controllers\\UserController;
use App\\Http\\Controllers\\PhotoController;
Route::get('/', function () { return view('welcome'); });
Route::get('/users/{id}', [UserController::class, 'show'])->middleware('verified');
Route::match(['get', 'post'], '/contact', [ContactController::class, 'handle']);
Route::post('/users', 'App\\Http\\Controllers\\UserController@store');
Route::prefix('admin')->middleware(['auth', 'can:admin'])->group(function () {
    Route::resource('photos', PhotoController::class)->only(['index', 'show', 'destroy']);
    Route::group(['prefix' => 'reports', 'middleware' => 'throttle:10'], function () {
        Route::any('/export/{format?}', 'ReportController@export');
    });
});
Route::controller(OrderController::class)->group(function () {
    Route::get('/orders/{order}', 'show');
});`,
    'routes/api.php': `<?php
Route::middleware('auth:sanctum')->group(function () {
    Route::apiResource('users.posts', PostController::class);
});`,
    'app/Http/Controllers/UserController.php': `<?php
namespace App\\Http\\Controllers;
class UserController extends Controller {
    public function __construct() { $this->middleware('auth')->except(['index']); $this->middleware('log'); }
    public function show($id) {}
}`,
  }
  test('Route:: chains, nested prefix/middleware groups, resources, controller middleware', () => {
    const res = run(app)
    const expected = [
      { op: 'http:GET /', guards: [] },
      { op: 'http:GET /users/:id', params: ['path:id'], guards: ['verified', 'auth', 'log'] },
      { op: 'http:GET /contact' },
      { op: 'http:POST /users', guards: ['auth', 'log'] },
      { op: 'http:POST /contact' },
      { op: 'http:GET /admin/photos', guards: ['auth', 'can:admin'] },
      { op: 'http:GET /admin/photos/:photo', params: ['path:photo'], guards: ['auth', 'can:admin'] },
      { op: 'http:DELETE /admin/photos/:photo', params: ['path:photo'] },
      { op: 'http:ALL /admin/reports/export/:format', params: ['path:format'], guards: ['auth', 'can:admin', 'throttle:10'] },
      { op: 'http:GET /orders/:order', params: ['path:order'] },
      { op: 'http:GET /api/users/:user/posts', params: ['path:user'], guards: ['api', 'auth:sanctum'] },
      { op: 'http:PUT /api/users/:user/posts/:post', params: ['path:post', 'path:user'] },
      { op: 'http:PATCH /api/users/:user/posts/:post', params: ['path:post', 'path:user'] },
    ]
    assert.ok(recall(res, expected) >= 0.95, `recall ${recall(res, expected)}`)
    assert.equal(res.records.some(r => r.opKey === 'http:GET /admin/photos/create'), false, 'only() filter')
    assert.equal(res.records.some(r => r.opKey === 'http:GET /api/users/:user/posts/create'), false, 'apiResource has no create')
    assert.equal(find(res, 'http:GET /api/users/:user/posts').provenance, 'inferred', 'api.php prefix is framework convention')
    assert.equal(find(res, 'http:GET /users/:id').provenance, 'proven')
    assert.deepEqual(find(res, 'http:GET /admin/photos').mountChain, ['/admin'])
  })
})

describe('Axum', () => {
  const app = {
    'src/main.rs': `
use axum::{routing::{get, post}, Router, middleware};
mod api;
#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/health", get(health))
        .nest("/api", api::routes())
        .layer(TraceLayer::new_for_http())
        .route("/public/{*rest}", get(assets))
        .merge(admin_routes());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
fn admin_routes() -> Router {
    Router::new().route("/admin/stats", get(stats)).route_layer(middleware::from_fn(require_admin))
}`,
    'src/api.rs': `
use axum::{routing::{get, post, delete}, Router, middleware::from_fn_with_state};
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/users/:id", get(show_user).put(update_user).delete(delete_user))
        .route("/users", post(create_user))
        .layer(from_fn_with_state(state, require_auth))
        .route("/login", post(login))
        .route("/items", on(MethodFilter::PATCH, patch_items))
}
fn orphan() -> Router { Router::new().route("/orphan", get(o)) }`,
  }
  test('Router chains: nest/merge across files, layer applies only to earlier routes', () => {
    const res = run(app)
    const expected = [
      { op: 'http:GET /health', guards: ['TraceLayer::new_for_http'] },
      { op: 'http:GET /public/:rest*', params: ['path:rest'], guards: [] },
      { op: 'http:GET /api/users/:id', params: ['path:id'], guards: ['TraceLayer::new_for_http', 'require_auth'] },
      { op: 'http:PUT /api/users/:id', params: ['path:id'], guards: ['TraceLayer::new_for_http', 'require_auth'] },
      { op: 'http:DELETE /api/users/:id', params: ['path:id'] },
      { op: 'http:POST /api/users', guards: ['TraceLayer::new_for_http', 'require_auth'] },
      { op: 'http:POST /api/login', guards: ['TraceLayer::new_for_http'] },
      { op: 'http:PATCH /api/items', guards: ['TraceLayer::new_for_http'] },
      { op: 'http:GET /admin/stats', guards: ['require_admin'] },
    ]
    assert.ok(recall(res, expected) >= 0.95, `recall ${recall(res, expected)}`)
    assert.equal(find(res, 'http:GET /api/users/:id').provenance, 'proven')
    assert.equal(find(res, 'http:GET /api/users/:id').framework, 'axum')
    assert.deepEqual(find(res, 'http:GET /api/users/:id').mountChain, ['/api'])
    assert.equal(find(res, 'http:GET /orphan').provenance, 'inferred', 'never mounted')
  })
})

describe('Actix', () => {
  const app = {
    'src/main.rs': `
use actix_web::{get, post, web, App, HttpServer, middleware::Logger};
mod users;
#[get("/health")]
async fn health() -> impl Responder { "ok" }
#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new()
            .wrap(Logger::default())
            .service(health)
            .service(web::scope("/api").wrap(HttpAuthentication::bearer(validator)).configure(users::config).service(web::resource("/items/{id}").route(web::get().to(get_item)).route(web::delete().to(del_item))))
            .route("/login", web::post().to(login))
    }).bind(("127.0.0.1", 8080))?.run().await
}`,
    'src/users.rs': `
use actix_web::{get, route, web};
#[get("/users/{id}")]
async fn show(path: web::Path<u32>) -> String { String::new() }
#[route("/users", method = "GET", method = "POST")]
async fn users() -> String { String::new() }
#[post("/never")]
async fn never_registered() -> String { String::new() }
pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(show).service(users);
    cfg.service(web::scope("/admin").wrap(AdminOnly).route("/stats", web::get().to(stats)));
}`,
  }
  test('App service tree: scope/wrap/resource/configure + attribute routes', () => {
    const res = run(app)
    const expected = [
      { op: 'http:GET /health', guards: ['Logger::default'] },
      { op: 'http:POST /login', guards: ['Logger::default'] },
      { op: 'http:GET /api/items/:id', params: ['path:id'], guards: ['Logger::default', 'HttpAuthentication::bearer'] },
      { op: 'http:DELETE /api/items/:id', params: ['path:id'] },
      { op: 'http:GET /api/users/:id', params: ['path:id'], guards: ['Logger::default', 'HttpAuthentication::bearer'] },
      { op: 'http:GET /api/users', guards: ['Logger::default', 'HttpAuthentication::bearer'] },
      { op: 'http:POST /api/users' },
      { op: 'http:GET /api/admin/stats', guards: ['Logger::default', 'HttpAuthentication::bearer', 'AdminOnly'] },
    ]
    assert.ok(recall(res, expected) >= 0.95, `recall ${recall(res, expected)}`)
    assert.equal(find(res, 'http:GET /api/users/:id').framework, 'actix')
    assert.equal(find(res, 'http:GET /api/users/:id').provenance, 'proven')
    assert.equal(find(res, 'http:POST /never').provenance, 'inferred', 'attribute route never registered via service()')
  })
})

describe('provenance, single walk, backend integrity', () => {
  test('every fixture survives truncation + unbalanced brackets / quotes without hanging or throwing', () => {
    assert.ok(corpus.size >= 25, `fixture corpus ${corpus.size}`)
    const started = performance.now()
    const noise = ['((({{[', '"""\'`', ')}]', '#[', 'do do do']
    let runs = 0
    for (const [path, body] of corpus) {
      for (let cut = 0; cut < body.length; cut += 17) {
        for (const variant of [body.slice(0, cut), body.slice(cut), ...noise.map(n => `${body.slice(0, cut)}${n}${body.slice(cut)}`)]) {
          const res = extractRouteGuardIR({ files: new Map([[path, variant]]) })
          assert.equal(res.diagnostics.parseFailures, 0, `${path} @${cut}`)
          runs++
        }
      }
    }
    assert.ok(runs > 1000 && performance.now() - started < 5000, `runs=${runs}`)
  })

  test('scale: 3,000 polyglot files in one pass, linear and bounded', () => {
    const files = new Map<string, string>()
    const py = (k: number): string => `from fastapi import APIRouter\nrouter = APIRouter(prefix="/r${k}")\n` + [0, 1, 2, 3, 4].map(j => `@router.get("/i${j}/{id}")\nasync def h${j}(id: int, q: str = None):\n    return {}\n`).join('')
    const go = (k: number): string => `package m\nimport "github.com/gin-gonic/gin"\nfunc R${k}(rg *gin.RouterGroup) {\n` + [0, 1, 2, 3, 4].map(j => `\trg.GET("/g${k}/${j}/:id", mw, h)\n`).join('') + '}\n'
    for (let k = 0; k < 2000; k++) files.set(`svc${k % 40}/r${k}.py`, py(k))
    for (let k = 0; k < 1000; k++) files.set(`go${k % 20}/m${k}.go`, go(k))
    const started = performance.now()
    const res = extractRouteGuardIR({ files })
    assert.equal(res.filesScanned, 3000)
    assert.equal(res.records.length, 15_000)
    assert.ok(performance.now() - started < 3000, `took ${Math.round(performance.now() - started)}ms`)
  })

  test('unmounted routers are inferred leads; unresolved include_router is counted, never guessed', () => {
    const res = run({
      'svc/orphan.py': `from fastapi import APIRouter\nrouter = APIRouter(prefix="/orphan")\n@router.get("/x")\ndef x():\n    pass\n`,
      'svc/main.py': `from fastapi import FastAPI\nfrom svc.missing import router as missing\napp = FastAPI()\napp.include_router(missing, prefix="/m")\n`,
      'svc/helpers.go': `package svc\n\nimport "github.com/gin-gonic/gin"\n\nfunc Register(rg *gin.RouterGroup) {\n\trg.GET("/never-mounted", h)\n}\n`,
    })
    assert.equal(find(res, 'http:GET /orphan/x').provenance, 'inferred')
    assert.equal(find(res, 'http:GET /never-mounted').provenance, 'inferred')
    assert.equal(res.diagnostics.unresolvedMounts, 1)
  })

  test('one gitignore-aware walk extracts TS + polyglot sources; vendored / virtualenv trees are pruned', () => {
    const root = mkdtempSync(join(tmpdir(), 'route-ir-polyglot-'))
    const write = (rel: string, body: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), body) }
    try {
      write('.gitignore', 'generated/\n')
      write('web/server.ts', `import express from 'express'\nconst app = express()\napp.get('/ts', (q, s) => s.end())\napp.listen(3000)\n`)
      write('api/main.py', `from fastapi import FastAPI\napp = FastAPI()\n@app.get("/py")\ndef py():\n    pass\n`)
      write('svc/main.go', `package main\n\nimport "net/http"\n\nfunc main() {\n\thttp.HandleFunc("GET /go", h)\n}\n`)
      write('vendor/github.com/x/y.go', `package y\n\nimport "net/http"\n\nfunc init() {\n\thttp.HandleFunc("/vendored", h)\n}\n`)
      write('.venv/lib/site.py', `from fastapi import FastAPI\napp = FastAPI()\n@app.get("/venv")\ndef v():\n    pass\n`)
      write('generated/gen.py', `from fastapi import FastAPI\napp = FastAPI()\n@app.get("/generated")\ndef g():\n    pass\n`)
      const res = extractRouteGuardIR({ root })
      const ops = res.records.map(r => r.opKey).sort()
      assert.deepEqual(ops, ['http:GET /go', 'http:GET /py', 'http:GET /ts'])
      assert.equal(res.filesScanned, 3)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('SHA-256 grammar manifest: verified blobs load, a mismatched or unreadable blob fails closed', () => {
    const blob = new TextEncoder().encode('\0asm fake python grammar')
    const sha256 = createHash('sha256').update(blob).digest('hex')
    const files = { 'a/main.py': `from fastapi import FastAPI\napp = FastAPI()\n@app.get("/ok")\ndef ok():\n    pass\n` }
    const verified = extractRouteGuardIR({ files: new Map(Object.entries(files)), polyglot: { manifest: { version: 1, grammars: [{ language: 'python', file: 'grammars/python.wasm', sha256 }] }, readGrammar: () => blob } })
    assert.ok(find(verified, 'http:GET /ok'))
    let instantiated = 0
    extractRouteGuardIR({ files: new Map(), polyglot: { manifest: { version: 1, grammars: [{ language: 'python', file: 'g.wasm', sha256 }] }, readGrammar: () => blob, instantiate: () => { instantiated++; return () => ({ language: 'python', toks: [], close: new Int32Array(0) }) } } })
    assert.equal(instantiated, 1)
    const tampered = new Uint8Array([...blob, 0])
    let instantiatedTampered = 0
    assert.throws(
      () => extractRouteGuardIR({ files: new Map(Object.entries(files)), polyglot: { manifest: { version: 1, grammars: [{ language: 'python', file: 'g.wasm', sha256 }] }, readGrammar: () => tampered, instantiate: () => { instantiatedTampered++; return () => ({ language: 'python', toks: [], close: new Int32Array(0) }) } } }),
      (err: Error) => err.message.includes('sha256 mismatch') && err.message.includes('refusing to load'),
    )
    assert.equal(instantiatedTampered, 0)
    assert.throws(() => extractRouteGuardIR({ files: new Map(), polyglot: { manifest: { version: 1, grammars: [{ language: 'go', file: 'g.wasm', sha256 }] } } }), /no readGrammar/)
    assert.throws(() => extractRouteGuardIR({ files: new Map(), polyglot: { manifest: { version: 1, grammars: [{ language: 'go', file: 'g.wasm', sha256: 'abc' }] }, readGrammar: () => blob } }), /64-char hex/)
    assert.throws(() => extractRouteGuardIR({ files: new Map(), polyglot: { manifest: { version: 1, grammars: [{ language: 'go', file: 'g.wasm', sha256 }] }, readGrammar: () => { throw new Error('ENOENT') } } }), /unreadable/)
  })
})
