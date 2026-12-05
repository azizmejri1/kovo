import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Page } from '@playwright/test'
import { spawnKovoServer } from './helpers/kovo-server.ts'
import type { KovoServerProcess } from './helpers/kovo-server.ts'

export { HARDENED_NODE_FLAGS } from './helpers/kovo-server.ts'

export async function createApp(env: NodeJS.ProcessEnv = {}, existingDirectory?: string) {
  const directory = existingDirectory ?? await mkdtemp(join(tmpdir(), 'kovo-e2e-'))
  // The port is chosen (race-free) on the first start and pinned afterwards, so restarts keep `url`.
  let port: number | undefined
  let server: KovoServerProcess | undefined
  let bootstrapSecret = ''

  return {
    directory,
    get url() {
      if (port === undefined) throw new Error('createApp().url is only known after start().')
      return `http://127.0.0.1:${port}`
    },
    async start() {
      bootstrapSecret = ''
      server = await spawnKovoServer({
        dataDir: directory,
        env: { KOVO_OFFLINE: '1', KOVO_PUBLIC_ORIGIN: '', ...env },
        ...(port !== undefined ? { port } : {}),
      })
      port = server.port
      // The server issues a single-use bootstrap secret for the local session; read it before it
      // is consumed so specs can open the app exactly as an operator would.
      bootstrapSecret = await server.readBootstrapSecret()
    },
    /** Open the app through the single-use local bootstrap (sets the session cookie). */
    async open(page: Page) {
      const secret = bootstrapSecret.trim()
      if (!secret) return page.goto(this.url)
      bootstrapSecret = ''
      return page.goto(`${this.url}/?bootstrap=${encodeURIComponent(secret)}`)
    },
    async stop(signal: NodeJS.Signals = 'SIGTERM') {
      await server?.stop(signal)
    },
    async dispose() {
      await this.stop()
      if (!existingDirectory) await rm(directory, { recursive: true, force: true })
    },
  }
}
