import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  compileSinkHypotheses,
  type CompiledSinkReport,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { expandPolyglotRecord } from '../src/server/discovery/audit/sink-entry-records.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function compile(files: Readonly<Record<string, string>>): CompiledSinkReport {
  const root = mkdtempSync(join(tmpdir(), 'sink-py-go-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return compileSinkHypotheses({ repoDir: root, routeIr: extractRouteGuardIR({ root }).records })
}
const pick = (r: CompiledSinkReport, kind: string, op: string) =>
  r.hypotheses.find(h => h.kind === kind && h.operationKey === op)

const DJANGO_URLS = `
from django.urls import include, path
from rest_framework.routers import DefaultRouter
from . import api

router = DefaultRouter()
router.register(r'notes', api.NoteViewSet, basename='note')

_api_urlpatterns = [
    path('projects/<int:pk>/', api.ProjectDetailAPI.as_view(), name='project-detail'),
    path('previews/', api.fetch_preview, name='fetch-preview'),
    path('imports/', api.ImportAPI.as_view()),
]

urlpatterns = [
    path('api/', include((_api_urlpatterns, 'app'), namespace='api')),
    path('api/', include(router.urls)),
]
`

const DJANGO_VULN_API = `
import requests
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.viewsets import ModelViewSet
from .models import Note, Project


class ProjectDetailAPI(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        project = Project.objects.get(pk=pk)
        return Response({"name": project.name})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def fetch_preview(request):
    url = request.POST.get("url")
    resp = requests.get(url, timeout=5)
    return Response({"status": resp.status_code})


class ImportAPI(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        return Response({"queued": True})


class NoteViewSet(ModelViewSet):
    permission_classes = [IsAuthenticated]

    def destroy(self, request, pk=None):
        Note.objects.filter(id=pk).delete()
        return Response(status=204)
`

const DJANGO_CLEAN_API = `
import requests
from django.shortcuts import get_object_or_404
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.viewsets import ModelViewSet
from .models import Note, Project
from .net import is_allowed_host


class ProjectDetailAPI(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        project = get_object_or_404(Project, pk=pk)
        self.check_object_permissions(request, project)
        return Response({"name": project.name})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def fetch_preview(request):
    url = request.POST.get("url")
    if not is_allowed_host(url):
        return Response(status=400)
    resp = requests.get(url, timeout=5)
    return Response({"status": resp.status_code})


class ImportAPI(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        return Response({"queued": True})


class NoteViewSet(ModelViewSet):
    permission_classes = [IsAuthenticated]

    def destroy(self, request, pk=None):
        Note.objects.filter(id=pk, organization=request.user.active_organization).delete()
        return Response(status=204)
`

describe('sink compiler: Python / Django / DRF entrypoints bind to their view bodies', () => {
  it('binds unscoped lookups, the URL fetcher and the AllowAny mutation through urls.py lists and a DRF router', () => {
    const r = compile({ 'app/urls.py': DJANGO_URLS, 'app/api.py': DJANGO_VULN_API })
    const orm = pick(r, 'unscoped_orm_access', 'http:GET /api/projects/:pk')
    assert.ok(orm, 'CBV get: Project.objects.get(pk=pk) with no tenant predicate')
    assert.equal(orm.file, 'app/api.py')
    assert.equal(orm.entrypointFile, 'app/urls.py')
    assert.deepEqual(orm.unboundParams, ['pk'])
    const viewset = pick(r, 'unscoped_orm_access', 'http:DELETE /api/notes/:pk')
    assert.ok(viewset, 'DRF viewset destroy action on the router detail route')
    const ssrf = pick(r, 'outbound_ssrf_sink', 'http:POST /api/previews')
    assert.ok(ssrf, 'function view: request.POST url -> requests.get')
    assert.equal(ssrf.suggestedOracle, 'ssrf')
    assert.deepEqual(ssrf.unboundParams, ['url'])
    assert.ok(
      pick(r, 'missing_authentication', 'http:POST /api/imports'),
      'explicit AllowAny on a mutation',
    )
    const scoped = r.hypotheses.filter(h => h.entrypointKind === 'polyglot_controller')
    assert.ok(scoped.length >= 2)
  })

  it('stays silent on the guarded / scoped clean twin (0 FP)', () => {
    const r = compile({ 'app/urls.py': DJANGO_URLS, 'app/api.py': DJANGO_CLEAN_API })
    assert.deepEqual(
      r.hypotheses.map(h => `${h.kind} ${h.operationKey}`),
      [],
    )
    assert.ok(r.entrypoints >= 5, 'every view resolved (per-verb CBV records + router routes)')
  })

  it('a CBV get is not a mutation: a read-only signed-in view never binds missing_authentication', () => {
    const r = compile({
      'app/urls.py': `
from django.urls import path
from . import views

urlpatterns = [
    path('a/', views.ReadAPI.as_view()),
    path('b/', views.WriteAPI.as_view()),
]
`,
      'app/views.py': `
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated


class ReadAPI(APIView):
    def get(self, request):
        return None


class WriteAPI(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        return None
`,
    })
    assert.equal(r.hypotheses.filter(h => h.kind === 'missing_authentication').length, 0)
  })
})

describe('sink compiler: Django authorization evidence is exact framework API, never English substrings', () => {
  const urls = `
from django.urls import path
from . import views

urlpatterns = [
    path('logged/<int:pk>/', views.LoggedAPI.as_view()),
    path('counted/<int:pk>/', views.CountedAPI.as_view()),
    path('perm/<int:pk>/', views.PermAPI.as_view()),
]
`
  const views = `
from rest_framework.response import Response
from rest_framework.views import APIView
from .audit import log_access_event
from .models import Project


class LoggedAPI(APIView):
    def get(self, request, pk):
        project = Project.objects.get(pk=pk)
        log_access_event(request, project)
        return Response({"name": project.name})


class CountedAPI(APIView):
    def get(self, request, pk):
        project = Project.objects.get(pk=pk)
        member_count = project.member_count
        return Response({"members": member_count})


class PermAPI(APIView):
    def get(self, request, pk):
        project = Project.objects.get(pk=pk)
        if not request.user.has_perm("view_project", project):
            return Response(status=403)
        return Response({"name": project.name})
`
  it('a helper / field named with `access` or `member` does not suppress an unscoped lookup; has_perm does', () => {
    const r = compile({ 'app/urls.py': urls, 'app/views.py': views })
    const ops = r.hypotheses.filter(h => h.kind === 'unscoped_orm_access').map(h => h.operationKey)
    assert.deepEqual(ops.sort(), ['http:GET /counted/:pk', 'http:GET /logged/:pk'])
  })
})

describe('sink compiler: Django / DRF class-based view inheritance walks the whole chain', () => {
  const urls = `
from django.urls import path
from . import views

urlpatterns = [
    path('exports/<int:pk>/', views.ExportView.as_view()),
    path('loops/', views.LoopA.as_view()),
    path('self/', views.SelfLoop.as_view()),
]
`
  const views = `
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import Project


class BaseView(APIView):
    def post(self, request, pk):
        project = Project.objects.get(pk=pk)
        return Response({"name": project.name})


class OrgView(BaseView):
    pass


class ProjectView(OrgView):
    pass


class ExportView(ProjectView):
    pass


class LoopA(LoopB):
    pass


class LoopB(LoopA):
    pass


class SelfLoop(SelfLoop):
    pass
`
  const records = () => {
    const root = mkdtempSync(join(tmpdir(), 'sink-py-go-'))
    roots.push(root)
    mkdirSync(join(root, 'app'), { recursive: true })
    writeFileSync(join(root, 'app/urls.py'), urls)
    writeFileSync(join(root, 'app/views.py'), views)
    const files = new Map([
      ['app/urls.py', urls],
      ['app/views.py', views],
    ])
    return extractRouteGuardIR({ root }).records.flatMap(r => expandPolyglotRecord(r, files))
  }

  it('a 3-level ancestor post resolves to POST at the ancestor method (no GET fallback)', () => {
    const exp = records().filter(r => r.pathTemplate === '/exports/:pk')
    assert.deepEqual(
      exp.map(r => r.method),
      ['POST'],
    )
    assert.equal(
      exp[0]!.handler?.line,
      views.split('\n').indexOf('    def post(self, request, pk):') + 1,
    )
    const r = compile({ 'app/urls.py': urls, 'app/views.py': views })
    assert.ok(pick(r, 'unscoped_orm_access', 'http:POST /exports/:pk'))
  })

  it('terminates on a synthetic inheritance cycle with a read record', () => {
    const recs = records()
    for (const path of ['/loops', '/self'])
      assert.deepEqual(
        recs.filter(r => r.pathTemplate === path).map(r => r.method),
        ['GET'],
      )
  })
})

const goRoutes = (adminOnPut: boolean): string => `
package api

import (
	"github.com/acme/app/pkg/routing"
)

func (hs *HTTPServer) registerRoutes(r routing.RouteRegister) {
	r.Group("/api/teams", func(teams routing.RouteRegister) {
		teams.Get("/:id", reqSignedIn, routing.Wrap(hs.GetTeam))
		teams.Get("/:id/avatar-preview", reqSignedIn, routing.Wrap(hs.PreviewAvatar))
		teams.Post("/:id/members", reqSignedIn, reqOrgAdmin, routing.Wrap(hs.AddTeamMember))
		teams.Delete("/:id/members/:userId", reqSignedIn, reqOrgAdmin, routing.Wrap(hs.RemoveTeamMember))
		teams.Put("/:id", reqSignedIn, ${adminOnPut ? 'reqOrgAdmin, ' : ''}routing.Wrap(hs.UpdateTeam))
	})
}
`
const goHandlers = (clean: boolean): string => `
package api

import (
	"net/http"
	"strconv"
)

func (hs *HTTPServer) GetTeam(c *ReqContext) Response {
	id, err := strconv.ParseInt(c.Param(":id"), 10, 64)
	if err != nil {
		return Error(400)
	}
	var t Team
	err = hs.db.QueryRow(${clean ? '"SELECT id, name FROM team WHERE id = ? AND org_id = ?", id, c.SignedInUser.OrgID' : '"SELECT id, name FROM team WHERE id = ?", id'}).Scan(&t.ID, &t.Name)
	return JSON(200, t)
}

func (hs *HTTPServer) PreviewAvatar(c *ReqContext) Response {
	u := c.Query("url")
	${clean ? 'if !hs.isAllowedHost(u) {\n\t\treturn Error(400)\n\t}' : ''}
	resp, err := http.Get(u)
	if err != nil {
		return Error(502)
	}
	return JSON(200, resp.StatusCode)
}

func (hs *HTTPServer) AddTeamMember(c *ReqContext) Response {
	return JSON(200, nil)
}

func (hs *HTTPServer) RemoveTeamMember(c *ReqContext) Response {
	return JSON(200, nil)
}

func (hs *HTTPServer) UpdateTeam(c *ReqContext) Response {
	id, _ := strconv.ParseInt(c.Param(":id"), 10, 64)
	_, err := hs.db.Exec("UPDATE team SET name = ? WHERE id = ? AND org_id = ?", c.Query("name"), id, c.SignedInUser.OrgID)
	if err != nil {
		return Error(500)
	}
	return JSON(200, nil)
}
`

describe('sink compiler: DRF global authentication default', () => {
  const urls = `
from django.urls import path
from . import views

urlpatterns = [
    path('a/', views.GuardedA.as_view()),
    path('b/', views.GuardedB.as_view()),
    path('c/', views.Unannotated.as_view()),
    path('d/', views.OptedOut.as_view()),
]
`
  const views = `
from rest_framework.views import APIView
from rest_framework.permissions import AllowAny, IsAuthenticated


class GuardedA(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        return None


class GuardedB(APIView):
    permission_classes = [IsAuthenticated]

    def delete(self, request):
        return None


class Unannotated(APIView):
    def post(self, request):
        return None


class OptedOut(APIView):
    authentication_classes = []
    permission_classes = (AllowAny,)

    def post(self, request):
        return None
`
  const settings = `
REST_FRAMEWORK = {
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
    ],
}
`
  it('a view inheriting a non-AllowAny DEFAULT_PERMISSION_CLASSES is authenticated; only the explicit opt-out binds', () => {
    const r = compile({ 'app/urls.py': urls, 'app/views.py': views, 'proj/settings.py': settings })
    assert.deepEqual(
      r.hypotheses.filter(h => h.kind === 'missing_authentication').map(h => h.operationKey),
      ['http:POST /d'],
    )
  })

  it('without the global default, the unannotated mutation binds by sibling divergence', () => {
    const r = compile({ 'app/urls.py': urls, 'app/views.py': views })
    const ops = r.hypotheses
      .filter(h => h.kind === 'missing_authentication')
      .map(h => h.operationKey)
    assert.deepEqual(ops.sort(), ['http:POST /c', 'http:POST /d'])
  })
})

describe('sink compiler: Go route registrations bind to their handler functions', () => {
  it('binds the unscoped SQL lookup, the URL fetcher and the role-tier divergence in one route group', () => {
    const r = compile({ 'pkg/api/api.go': goRoutes(false), 'pkg/api/teams.go': goHandlers(false) })
    const orm = pick(r, 'unscoped_orm_access', 'http:GET /api/teams/:id')
    assert.ok(orm, 'QueryRow by caller id with no org predicate')
    assert.equal(orm.file, 'pkg/api/teams.go')
    assert.deepEqual(orm.unboundParams, ['id'])
    const ssrf = pick(r, 'outbound_ssrf_sink', 'http:GET /api/teams/:id/avatar-preview')
    assert.ok(ssrf, 'c.Query url -> http.Get')
    assert.equal(ssrf.suggestedOracle, 'ssrf')
    const role = pick(r, 'weak_or_missing_role_guard', 'http:PUT /api/teams/:id')
    assert.ok(
      role,
      'PUT carries only reqSignedIn while its admin-guarded sibling mutations carry reqOrgAdmin',
    )
    assert.equal(role.file, 'pkg/api/teams.go')
    assert.equal(r.hypotheses.filter(h => h.operationKey.startsWith('http:POST')).length, 0)
  })

  it('stays silent on the org-scoped / role-guarded / allowlisted clean twin (0 FP)', () => {
    const r = compile({ 'pkg/api/api.go': goRoutes(true), 'pkg/api/teams.go': goHandlers(true) })
    assert.deepEqual(
      r.hypotheses.map(h => `${h.kind} ${h.operationKey}`),
      [],
    )
    assert.equal(r.entrypoints, 5)
  })

  it('keeps every middleware of a variadic registration in the guard chain (not just the first argument)', () => {
    const ir = (() => {
      const root = mkdtempSync(join(tmpdir(), 'sink-py-go-'))
      roots.push(root)
      mkdirSync(join(root, 'pkg/api'), { recursive: true })
      writeFileSync(join(root, 'pkg/api/api.go'), goRoutes(true))
      return extractRouteGuardIR({ root }).records
    })()
    const put = ir.find(x => x.opKey === 'http:PUT /api/teams/:id')
    assert.deepEqual(put?.guardChain, ['reqSignedIn', 'reqOrgAdmin', 'routing.Wrap'])
  })
})

describe('sink compiler: Django views reaching an imported URL-fetcher helper (cross-file SSRF)', () => {
  const urls = `
from django.urls import path
from projects import api

urlpatterns = [
    path('api/projects/<int:pk>/import', api.ProjectImportAPI.as_view()),
    path('api/projects/<int:pk>/reimport', api.ProjectReimportAPI.as_view()),
]
`
  const views = `
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from data_import.uploader import fetch_remote_data
from data_import import uploader


class ProjectImportAPI(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, pk):
        tasks = fetch_remote_data(request.POST.get("url"))
        return Response({"count": len(tasks)})


class ProjectReimportAPI(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, pk):
        return Response(self._load(request))

    def _load(self, request):
        return uploader.load_tasks(request)
`
  const vulnUploader = `
import requests
from urllib.request import urlopen


def fetch_remote_data(url):
    resp = requests.get(url, timeout=10)
    return resp.json()


def load_tasks(request):
    target = request.data.get("url")
    return _download(target)


def _download(link):
    with urlopen(link) as fh:
        return fh.read()
`
  const guardedUploader = `
import ipaddress
import socket
from urllib.parse import urlparse
import requests
from urllib.request import urlopen

ALLOWED_HOSTS = {"files.example.org"}


def _check_host(url):
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS or ipaddress.ip_address(socket.gethostbyname(host)).is_private:
        raise ValueError("blocked")


def fetch_remote_data(url):
    _check_host(url)
    resp = requests.get(url, timeout=10)
    return resp.json()


def load_tasks(request):
    target = request.data.get("url")
    validate_url(target)
    return _download(target)


def _download(link):
    with urlopen(link) as fh:
        return fh.read()
`
  const ssrf = (r: CompiledSinkReport) =>
    r.hypotheses
      .filter(h => h.kind === 'outbound_ssrf_sink')
      .map(h => `${h.operationKey} ${h.file}:${h.line} hops=${h.hops}`)

  it('binds outbound_ssrf_sink on the real urls.py route, not the helper module path', () => {
    const r = compile({
      'projects/urls.py': urls,
      'projects/api.py': views,
      'data_import/uploader.py': vulnUploader,
    })
    const direct = pick(r, 'outbound_ssrf_sink', 'http:POST /api/projects/:pk/import')
    assert.ok(direct, `imported helper fetch binds the view route: ${ssrf(r).join(' | ')}`)
    assert.equal(direct.suggestedOracle, 'ssrf')
    assert.equal(direct.file, 'data_import/uploader.py')
    assert.equal(direct.entrypointFile, 'projects/urls.py')
    assert.equal(direct.hops, 1)
    assert.deepEqual(direct.unboundParams, ['url'])
    const deep = pick(r, 'outbound_ssrf_sink', 'http:POST /api/projects/:pk/reimport')
    assert.ok(deep, 'self method -> module helper -> helper chain reaches urlopen')
    assert.equal(deep.hops, 2)
    assert.deepEqual(deep.unboundParams, ['link'])
    assert.ok(
      r.hypotheses.every(h => !/\/[\w]+\.[\w]+\.[\w]+/.test(h.operationKey)),
      'no dotted module pseudo-path ever becomes an operation key',
    )
  })

  it('stays silent when the helper chain enforces a host allowlist / private-address block (0 FP)', () => {
    const r = compile({
      'projects/urls.py': urls,
      'projects/api.py': views,
      'data_import/uploader.py': guardedUploader,
    })
    assert.deepEqual(ssrf(r), [])
    assert.ok(r.entrypoints >= 2)
  })

  it('a helper fed only a path id or server-side request state never binds', () => {
    const r = compile({
      'projects/urls.py': urls,
      'projects/api.py': views
        .replace('fetch_remote_data(request.POST.get("url"))', 'fetch_remote_data(pk)')
        .replace('uploader.load_tasks(request)', 'uploader.load_tasks(request.user)'),
      'data_import/uploader.py': vulnUploader,
    })
    assert.deepEqual(ssrf(r), [])
  })

  it('resolves helper chains of any depth (no hop cap) and terminates on a cyclic helper pair', () => {
    const chainViews = views
      .replace('from data_import import uploader', 'from data_import.chain import h1, c1')
      .replace('uploader.load_tasks(request)', 'c1(request.data.get("url"))')
      .replace('fetch_remote_data(request.POST.get("url"))', 'h1(request.POST.get("url"))')
    // view -> h1 -> h2 -> h3 -> requests.get: three cross-function hops (past the retired 2-hop literal).
    // view -> c1 -> c2 -> c1 (cycle) -> c2 reaches urlopen once; the visited set ends the recursion.
    const chain = `
import requests
from urllib.request import urlopen


def h1(url):
    return h2(url)


def h2(target):
    return h3(target)


def h3(link):
    return requests.get(link, timeout=10).json()


def c1(url):
    return c2(url)


def c2(link):
    if link.startswith("again:"):
        return c1(link)
    with urlopen(link) as fh:
        return fh.read()
`
    const r = compile({
      'projects/urls.py': urls,
      'projects/api.py': chainViews,
      'data_import/chain.py': chain,
    })
    const deep = pick(r, 'outbound_ssrf_sink', 'http:POST /api/projects/:pk/import')
    assert.ok(deep, `3-hop helper chain reaches requests.get: ${ssrf(r).join(' | ')}`)
    assert.equal(deep.file, 'data_import/chain.py')
    assert.equal(deep.hops, 3)
    assert.deepEqual(deep.unboundParams, ['link'])
    const cyclic = r.hypotheses.filter(
      h =>
        h.kind === 'outbound_ssrf_sink' &&
        h.operationKey === 'http:POST /api/projects/:pk/reimport',
    )
    assert.equal(cyclic.length, 1, `cyclic helper pair binds exactly once: ${ssrf(r).join(' | ')}`)
    assert.equal(cyclic[0]!.hops, 2)
  })
})

describe('sink compiler: DRF create() behind a super() passthrough reaches a multi-line helper fetch', () => {
  // `urlpatterns` forward-references the local `_api_urlpatterns` list (declaration order must not matter).
  const urls = `
from django.urls import include, path
from projects import api

urlpatterns = [
    path('api/', include((_api_urlpatterns, 'projects'), namespace='api')),
]

_api_urlpatterns = [
    path('projects/<int:pk>/import', api.ProjectImportAPI.as_view(), name='project-import'),
]
`
  const views = `
from rest_framework import generics
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from data_import.functions import load_tasks  # noqa: F401 (tasks loader)


class ProjectImportAPI(generics.CreateAPIView):
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(tags=['Import'])
    def post(self, *args, **kwargs):
        """Schema wrapper only."""
        return super(ProjectImportAPI, self).post(*args, **kwargs)

    def create(self, request, *args, **kwargs):
        project = self.get_object()
        tasks, file_upload_ids = load_tasks(
            request,
            project,
        )
        return Response({'count': len(tasks), 'ids': file_upload_ids})
`
  const functions = `
import data_import.uploader


def load_tasks(request, project):
    file_upload_ids = []
    url = request.data['url'].strip()
    tasks = data_import.uploader.tasks_from_url(
        file_upload_ids,
        project,
        user=request.user,
        url=url,
    )
    return tasks, file_upload_ids
`
  const vulnUploader = `
import requests


def validate_upload_url(url):
    # TODO: SSRF allowlist / is_private block belongs here
    return url


def tasks_from_url(file_upload_ids, project, user, url):
    validate_upload_url(url)  # ALLOWED_HOSTS check happens upstream?
    response = requests.get(
        url,
        verify=False,
        timeout=10,
    )
    return response.json()
`
  const cleanUploader = `
import ipaddress
import socket
from urllib.parse import urlparse
import requests

ALLOWED_HOSTS = {'files.example.org'}


def validate_upload_url(url):
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS or ipaddress.ip_address(socket.gethostbyname(host)).is_private:
        raise ValueError('blocked')


def tasks_from_url(file_upload_ids, project, user, url):
    validate_upload_url(url)
    response = requests.get(
        url,
        verify=False,
        timeout=10,
    )
    return response.json()
`
  const ssrf = (r: CompiledSinkReport) =>
    r.hypotheses
      .filter(h => h.kind === 'outbound_ssrf_sink')
      .map(h => `${h.operationKey} ${h.file}:${h.line} hops=${h.hops}`)
  const files = (uploader: string) => ({
    'projects/urls.py': urls,
    'projects/api.py': views,
    'data_import/__init__.py': '',
    'data_import/functions.py': functions,
    'data_import/uploader.py': uploader,
  })

  it('the forward-referenced local URL list resolves the real mounted route', () => {
    const root = mkdtempSync(join(tmpdir(), 'sink-py-fwd-'))
    roots.push(root)
    for (const [rel, text] of Object.entries(files(vulnUploader))) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const paths = extractRouteGuardIR({ root }).records.map(r => r.pathTemplate)
    assert.ok(paths.includes('/api/projects/:pk/import'), paths.join(' | '))
  })

  it('binds outbound_ssrf_sink on POST /api/projects/:pk/import through create(), not the super() wrapper', () => {
    const r = compile(files(vulnUploader))
    const hit = pick(r, 'outbound_ssrf_sink', 'http:POST /api/projects/:pk/import')
    assert.ok(hit, `multi-line helper chain reaches requests.get: ${ssrf(r).join(' | ')}`)
    assert.equal(hit.suggestedOracle, 'ssrf')
    assert.equal(hit.file, 'data_import/uploader.py')
    assert.equal(hit.line, vulnUploader.split('\n').indexOf('    response = requests.get(') + 1)
    assert.deepEqual(hit.unboundParams, ['url'])
    assert.equal(hit.hops, 2)
  })

  it('the CBV record binds the concrete create() method, falling back to the wrapper only alone', () => {
    const rec = {
      method: 'ALL',
      pathTemplate: '/api/projects/:pk/import',
      framework: 'django',
      protocol: 'http',
      opKey: 'http:ALL /api/projects/:pk/import',
      sourceFile: 'projects/urls.py',
      line: urls.split('\n').findIndex(l => l.includes("path('projects/")) + 1,
      mountChain: [],
      guardChain: [],
      paramSlots: [],
    } as unknown as Parameters<typeof expandPolyglotRecord>[0]
    const createLine =
      views.split('\n').indexOf('    def create(self, request, *args, **kwargs):') + 1
    const postLine = views.split('\n').indexOf('    def post(self, *args, **kwargs):') + 1
    const both = expandPolyglotRecord(rec, new Map(Object.entries(files(vulnUploader))))
    assert.deepEqual(
      both.map(x => [x.method, x.handler?.line]),
      [['POST', createLine]],
    )
    const wrapperOnly = views.replace(/\n {4}def create[\s\S]*$/, '\n')
    const alone = expandPolyglotRecord(
      rec,
      new Map(Object.entries({ ...files(vulnUploader), 'projects/api.py': wrapperOnly })),
    )
    assert.deepEqual(
      alone.map(x => [x.method, x.handler?.line]),
      [['POST', postLine]],
    )
  })

  it('stays silent on the allowlist / private-address clean twin (0 FP)', () => {
    const r = compile(files(cleanUploader))
    assert.deepEqual(ssrf(r), [])
    assert.ok(r.entrypoints >= 1)
  })
})
