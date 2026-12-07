/**
 * Socket.IO event handlers in the unified route + guard IR: connection callbacks, namespaces + namespace / socket
 * middleware, helper delegation across files (CJS + ESM), and a 0-FP negative for plain EventEmitter / client code.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord, RouteIRResult } from '../src/server/discovery/route-ir/index.ts'

const run = (files: Record<string, string>): RouteIRResult =>
  extractRouteGuardIR({ files: new Map(Object.entries(files)) })
const sio = (res: RouteIRResult): RouteGuardIRRecord[] =>
  res.records.filter(r => r.protocol === 'socketio')
const find = (res: RouteIRResult, ns: string, event: string): RouteGuardIRRecord => {
  const opKey = `socketio:EVENT /socket.io/#ns:${ns}#event:${event}`
  const hit = res.records.find(r => r.opKey === opKey)
  assert.ok(
    hit,
    `missing ${opKey}; have: ${sio(res)
      .map(r => r.opKey)
      .join(', ')}`,
  )
  return hit
}

describe('Socket.IO route IR', () => {
  test('direct connection callback (CommonJS) emits events and skips lifecycle built-ins', () => {
    const res = run({
      'server.js': `
        const http = require('http')
        const server = http.createServer()
        const io = require('socket.io')(server)
        io.on('connection', (socket) => {
          socket.on('permission', (data, ack) => { ack(data.noteId, data.level) })
          socket.on('disconnect', () => {})
          socket.on('error', () => {})
        })`,
    })
    const rec = find(res, '/', 'permission')
    assert.equal(rec.framework, 'socketio')
    assert.equal(rec.method, 'EVENT')
    assert.equal(rec.sourceFile, 'server.js')
    assert.equal(rec.line, 6)
    assert.equal(rec.provenance, 'proven')
    assert.deepEqual(
      rec.paramSlots.map(s => `${s.location}:${s.name}`),
      ['body:level', 'body:noteId'],
    )
    assert.equal(sio(res).length, 1, 'lifecycle events are never operations')
  })

  test('TypeScript Server class with io.use + socket.use + inline early-exit guard', () => {
    const res = run({
      'src/realtime.ts': `
        import { Server, type Socket } from 'socket.io'
        import { verifySession } from './auth'
        export const io = new Server(3000)
        io.use(verifySession)
        io.on('connection', (socket: Socket) => {
          socket.use(([event], next) => next())
          socket.on('rename', async ({ id, title }: { id: string; title: string }) => {
            if (!socket.data.user) return
            await save(id, title)
          })
        })`,
      'src/auth.ts': `export function verifySession(socket: unknown, next: () => void) { next() }`,
    })
    const rec = find(res, '/', 'rename')
    assert.deepEqual(rec.guardChain, ['verifySession', 'inline@L7', 'if:!socket.data.user'])
    assert.equal(rec.guardOrigins?.length, 3)
    assert.equal(rec.guardOrigins?.[0]?.line, 5)
    assert.equal(rec.guardOrigins?.[1]?.inlinePassthrough, true)
    assert.equal(rec.guardOrigins?.[2]?.line, 9)
    assert.deepEqual(
      rec.paramSlots.map(s => s.name),
      ['id', 'title'],
    )
  })

  test('namespaces: io.of(ns).use guards apply only to that namespace', () => {
    const res = run({
      'index.mjs': `
        import { Server } from 'socket.io'
        import { requireAdmin } from './guards.mjs'
        const io = new Server()
        const admin = io.of('/admin')
        io.of('/admin').use(requireAdmin)
        admin.on('connection', s => { s.on('ban', (userId) => {}) })
        io.on('connection', s => { s.on('chat', msg => {}) })
        io.of('/' + 'x').on('connection', s => { s.on('dyn', () => {}) })`,
      'guards.mjs': `export const requireAdmin = (socket, next) => { if (!socket.data.admin) return next(new Error('no')); next() }`,
    })
    const ban = find(res, '/admin', 'ban')
    assert.deepEqual(ban.guardChain, ['requireAdmin'])
    assert.equal(ban.guardOrigins?.[0]?.file, 'index.mjs')
    assert.deepEqual(find(res, '/', 'chat').guardChain, [])
    assert.equal(find(res, '*', 'dyn').provenance, 'inferred')
  })

  test('helper delegation across files (CommonJS exports object + ESM named import)', () => {
    const res = run({
      'app.js': `
        const realtime = require('./lib/realtime')
        const io = require('socket.io')(require('http').createServer())
        io.sockets.on('connection', realtime.connection)`,
      'lib/realtime.js': `
        const { registerNoteHandlers } = require('./note-handlers')
        function connection (socket) {
          registerNoteHandlers(socket)
          socket.on('operation', onOperation)
        }
        function onOperation (op) { return op.revision }
        const realtime = { io: null, connection }
        module.exports = realtime`,
      'lib/note-handlers.js': `
        exports.registerNoteHandlers = function (sock) {
          sock.on('change_permission', (payload) => { if (!payload.owner) { return } })
        }`,
      'ts/setup.ts': `
        import { Server } from 'socket.io'
        import { wire } from './wire'
        const io = new Server()
        io.on('connection', socket => wire(socket))`,
      'ts/wire.ts': `
        import type { Socket } from 'socket.io'
        export function wire(client: Socket) { client.on('change', () => {}) }`,
    })
    const op = find(res, '/', 'operation')
    assert.equal(op.sourceFile, 'lib/realtime.js')
    assert.deepEqual(op.handler, { file: 'lib/realtime.js', line: 7 })
    assert.deepEqual(
      op.paramSlots.map(s => s.name),
      ['revision'],
    )
    const perm = find(res, '/', 'change_permission')
    assert.equal(perm.sourceFile, 'lib/note-handlers.js')
    assert.deepEqual(perm.guardChain, ['if:!payload.owner'])
    assert.equal(find(res, '/', 'change').sourceFile, 'ts/wire.ts')
    assert.equal(sio(res).length, 3)
  })

  test('long fluent chains resolve in linear time (no exponential role recursion)', () => {
    const links = Array.from({ length: 60 }, (_, i) => `.m${i}()`).join('')
    const started = performance.now()
    const res = run({
      'server.ts': `
        import { Server } from 'socket.io'
        import { builder } from './builder'
        const io = new Server()
        const built = builder${links}
        io.on('connection', socket => { socket.on('save', (doc) => built${links}) })`,
      'builder.ts': `export const builder = { m0: () => builder }`,
    })
    const elapsed = performance.now() - started
    assert.equal(find(res, '/', 'save').sourceFile, 'server.ts')
    assert.ok(elapsed < 200, `60-link fluent chain took ${elapsed.toFixed(1)}ms`)
  })

  test('0 FP guard attribution: middleware never crosses servers or dynamic namespaces', () => {
    const res = run({
      'admin-ws.ts': `
        import { Server } from 'socket.io'
        import { requireAdmin } from './auth'
        const io = new Server(4001)
        io.use(requireAdmin)
        io.on('connection', socket => { socket.on('banUser', (id) => {}) })`,
      'public-ws.ts': `
        import { Server } from 'socket.io'
        const io = new Server(4002)
        io.on('connection', socket => { socket.on('deleteRoom', (room) => {}) })`,
      'dyn-ws.ts': `
        import { Server } from 'socket.io'
        import { auth } from './auth'
        export function mount(nsA: string, nsB: string) {
          const io = new Server(4003)
          const guarded = io.of(nsA)
          guarded.use(auth)
          guarded.on('connection', socket => { socket.on('guardedOp', () => {}) })
          io.of(nsA).use(auth)
          io.of(nsB).on('connection', socket => { socket.on('openOp', () => {}) })
        }`,
      'auth.ts': `
        export function requireAdmin(socket: unknown, next: () => void) { next() }
        export function auth(socket: unknown, next: () => void) { next() }`,
    })
    assert.deepEqual(find(res, '/', 'banUser').guardChain, ['requireAdmin'])
    assert.deepEqual(find(res, '/', 'deleteRoom').guardChain, [])
    assert.deepEqual(find(res, '*', 'guardedOp').guardChain, ['auth'])
    assert.deepEqual(find(res, '*', 'openOp').guardChain, [])
  })

  test('0 FP: EventEmitter / socket.io-client listeners never become Socket.IO routes', () => {
    const emitterOnly = run({
      'stream.js': `
        const { EventEmitter } = require('events')
        const emitter = new EventEmitter()
        emitter.on('connection', socket => { socket.on('data', () => {}) })
        emitter.on('data', () => {})`,
    })
    assert.equal(sio(emitterOnly).length, 0)
    const mixed = run({
      'server.js': `const io = require('socket.io')(3000); io.on('connection', s => s.on('ping', () => {}))`,
      'public/client.js': `
        import { io } from 'socket.io-client'
        const socket = io()
        socket.on('connect', () => {})
        socket.on('refresh', () => {})`,
      'lib/net.js': `
        const net = require('net')
        net.createServer().on('connection', sock => { sock.on('data', () => {}) })`,
    })
    assert.deepEqual(
      sio(mixed).map(r => r.opKey),
      ['socketio:EVENT /socket.io/#ns:/#event:ping'],
    )
  })
})
