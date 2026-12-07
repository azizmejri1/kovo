import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  collectDataAccessObligations,
  type RepoSourceFile,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import { collectPhpFieldAuthorityFacts } from '../src/server/discovery/audit/orm-adapters/php-laravel-eloquent.ts'
import {
  collectGoFieldAuthorityFacts,
  collectJavaFieldAuthorityFacts,
  collectRubyFieldAuthorityFacts,
} from '../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import {
  collectDjangoFieldAuthorityFacts,
  pythonDjangoSqlaAdapter,
} from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { collectTsFieldAuthorityFacts } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import {
  extractRestrictedFieldPremises,
  type StaticRestrictedFieldPremise,
} from '../src/server/discovery/audit/restricted-field-premises.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'

const budgets = resolveDataAccessObligationScanBudgets({})
const COLLECTORS = [
  collectTsFieldAuthorityFacts,
  collectDjangoFieldAuthorityFacts,
  collectRubyFieldAuthorityFacts,
  collectGoFieldAuthorityFacts,
  collectJavaFieldAuthorityFacts,
  collectPhpFieldAuthorityFacts,
]
const file = (rel: string, text: string): RepoSourceFile => ({
  rel,
  ext: rel.slice(rel.lastIndexOf('.')),
  text,
})
type Spec = { rel: string; ext: string; text: string }

function premisesOf(
  files: RepoSourceFile[],
  specFiles: Spec[] = [],
): readonly StaticRestrictedFieldPremise[] {
  const index = { files, truncated: false, bytesRead: 0 }
  const report = collectDataAccessObligations('/nonexistent', {
    adapters: [pythonDjangoSqlaAdapter],
    index,
    budgets,
  })
  return extractRestrictedFieldPremises({
    repoRoot: '/nonexistent',
    files,
    obligations: report.obligations,
    collectors: COLLECTORS,
    budgets,
    specFiles,
  }).premises
}
const fields = (ps: readonly StaticRestrictedFieldPremise[]): string[] =>
  ps.map(p => p.fieldPath.join('.')).sort()

const OPENAPI_READ_ONLY = `openapi: 3.0.0
servers:
  - url: /api
paths:
  /pages/{id}:
    patch:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/PagePatch'
      responses:
        '200':
          description: ok
components:
  schemas:
    PageBase:
      type: object
      properties:
        createdBy:
          type: string
          readOnly: true
    PagePatch:
      allOf:
        - $ref: '#/components/schemas/PageBase'
        - type: object
          properties:
            title:
              type: string
`

const closedSpec = (closed: boolean): string =>
  JSON.stringify({
    openapi: '3.0.0',
    paths: {
      '/items/{id}': {
        put: {
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  additionalProperties: !closed,
                  properties: { name: { type: 'string' } },
                },
              },
            },
          },
          responses: {
            '200': {
              content: { 'application/json': { schema: { $ref: '#/components/schemas/Item' } } },
            },
          },
        },
      },
    },
    components: {
      schemas: {
        Item: {
          type: 'object',
          properties: { name: { type: 'string' }, plan: { type: 'string' } },
        },
      },
    },
  })

const DJANGO_MODELS = (marker: string): string => `from django.db import models

class Task(models.Model):
    title = models.CharField(max_length=200)
    total_count = models.IntegerField(default=0${marker})
`
const DJANGO_SERIALIZER = `from rest_framework import serializers

class TaskSerializer(serializers.ModelSerializer):
    class Meta:
        model = Task
        fields = "__all__"
`

describe('restricted-field premises: OpenAPI', () => {
  it('admits readOnly request properties through $ref + allOf, bound to the operation', () => {
    const ps = premisesOf([], [{ rel: 'openapi.yaml', ext: '.yaml', text: OPENAPI_READ_ONLY }])
    assert.equal(ps.length, 1)
    const p = ps[0]!
    assert.equal(p.kind, 'schema_read_only')
    assert.ok(p.kind === 'schema_read_only' && p.declaration === 'read_only')
    assert.deepEqual(p.fieldPath, ['createdBy'])
    assert.deepEqual(p.target, { method: 'PATCH', pathTemplate: '/api/pages/{id}' })
    assert.equal(p.hostVerified, true)
  })

  it('admits response-only properties of a CLOSED request schema; an open schema yields nothing', () => {
    const closed = premisesOf([], [{ rel: 'openapi.json', ext: '.json', text: closedSpec(true) }])
    assert.deepEqual(fields(closed), ['plan'])
    assert.ok(
      closed[0]!.kind === 'schema_read_only' && closed[0]!.declaration === 'closed_input_omission',
    )
    assert.deepEqual(closed[0]!.target, { method: 'PUT', pathTemplate: '/items/{id}' })
    assert.equal(
      premisesOf([], [{ rel: 'openapi.json', ext: '.json', text: closedSpec(false) }]).length,
      0,
    )
  })

  it('malformed JSON specs yield nothing and never throw', () => {
    assert.equal(
      premisesOf([], [{ rel: 'openapi.json', ext: '.json', text: '{"openapi": ' }]).length,
      0,
    )
  })
})

describe('restricted-field premises: white-box ORM field authority', () => {
  it('joins a declarative non-editable marker with an unfiltered __all__ bind on the same model', () => {
    const ps = premisesOf([
      file('app/models.py', DJANGO_MODELS(', editable=False')),
      file('app/serializers.py', DJANGO_SERIALIZER),
    ])
    assert.deepEqual(fields(ps), ['total_count'])
    const p = ps[0]!
    assert.ok(p.kind === 'whitebox_server_managed' && p.marker === 'declarative_non_editable')
    assert.equal(p.model, 'Task')
    assert.equal(p.hostVerified, true)
    assert.equal(p.bindSite.file, 'app/serializers.py')
  })

  it('a bare __all__ bind with no marker yields nothing', () => {
    assert.equal(
      premisesOf([
        file('app/models.py', DJANGO_MODELS('')),
        file('app/serializers.py', DJANGO_SERIALIZER),
      ]).length,
      0,
    )
  })

  it('a marker with no unfiltered bind on that model yields nothing', () => {
    assert.equal(premisesOf([file('app/models.py', DJANGO_MODELS(', editable=False'))]).length, 0)
  })

  it('derived recompute stays unattested until the sanctioned-write-absence conjunct is discharged', () => {
    const views =
      'def refresh(pk):\n    Task.objects.filter(pk=pk).update(total_count=Count("annotations"))\n'
    const ps = premisesOf([
      file('app/models.py', DJANGO_MODELS('')),
      file('app/serializers.py', DJANGO_SERIALIZER),
      file('app/views.py', views),
    ])
    assert.deepEqual(fields(ps), ['total_count'])
    const p = ps[0]!
    assert.ok(p.kind === 'whitebox_server_managed' && p.marker === 'derived_recompute')
    assert.equal(p.hostVerified, false)
    assert.deepEqual(p.pendingConjuncts, ['sanctioned_write_absence'])
  })

  it('declared allowlist / denylist exclusions are role-dependent declared restrictions', () => {
    const serializer = `class TaskSerializer(serializers.ModelSerializer):
    class Meta:
        model = Task
        fields = ["title"]
`
    const drf = premisesOf([
      file('app/models.py', DJANGO_MODELS('')),
      file('app/serializers.py', serializer),
    ])
    assert.deepEqual(fields(drf), ['total_count'])
    assert.equal(drf[0]!.kind, 'whitebox_declared_restriction')
    const php = `<?php
class Account extends Model {
    protected $guarded = ['plan', 'is_admin'];
}
`
    const laravel = premisesOf([file('app/Models/Account.php', php)])
    assert.deepEqual(fields(laravel), ['is_admin', 'plan'])
    assert.ok(
      laravel.every(
        p => p.kind === 'whitebox_declared_restriction' && p.restriction === '$guarded',
      ),
    )
  })

  it('a CMS-like editable Page model with an unfiltered bind yields nothing', () => {
    const models = `class Page(models.Model):
    title = models.CharField(max_length=200)
    hidden = models.BooleanField(default=False)
    syntax = models.CharField(max_length=40, default="markdown")
    content = models.TextField(blank=True)
`
    const serializer = `class PageSerializer(serializers.ModelSerializer):
    class Meta:
        model = Page
        fields = '__all__'
`
    assert.equal(
      premisesOf([file('cms/models.py', models), file('cms/serializers.py', serializer)]).length,
      0,
    )
  })

  it('polyglot collectors read framework grammar only', () => {
    const prisma =
      'model Doc {\n  id Int @id @default(autoincrement())\n  title String\n  updatedAt DateTime @updatedAt\n}\n'
    const typeorm = `@Entity()
export class Doc {
  @Column({ update: false }) ownerRef!: string
  @Column() title!: string
  @UpdateDateColumn() touchedAt!: Date
}
`
    const ts = collectTsFieldAuthorityFacts([
      file('prisma/schema.prisma', prisma),
      file('src/doc.entity.ts', typeorm),
    ])
    assert.deepEqual(ts.map(f => f.field).sort(), ['id', 'ownerRef', 'touchedAt', 'updatedAt'])
    const goSrc =
      'type Doc struct {\n  Title string `json:"title"`\n  Slug string `gorm:"<-:create"`\n  Views int `gorm:"->"`\n}\n'
    assert.deepEqual(
      collectGoFieldAuthorityFacts([file('doc.go', goSrc)])
        .map(f => f.field)
        .sort(),
      ['Slug', 'Views'],
    )
    const java =
      '@Entity\npublic class Doc {\n  @Column(name = "ref", updatable = false)\n  private String ref;\n  private String title;\n}\n'
    assert.deepEqual(
      collectJavaFieldAuthorityFacts([file('Doc.java', java)]).map(f => f.field),
      ['ref'],
    )
    const schema = 'create_table "docs" do |t|\n    t.string "title"\n    t.string "state"\n  end\n'
    const ctrl =
      'class DocsController\n  def doc_params\n    params.require(:doc).permit(:title)\n  end\nend\nclass Doc < ApplicationRecord\n  attr_readonly :slug\nend\n'
    const rb = collectRubyFieldAuthorityFacts([
      file('db/schema.rb', schema),
      file('app/controllers/docs.rb', ctrl),
    ])
    assert.deepEqual(rb.map(f => `${f.field}:${f.marker}`).sort(), [
      'slug:declarative_non_editable',
      'state:declared_allowlist_exclusion',
    ])
  })
})
