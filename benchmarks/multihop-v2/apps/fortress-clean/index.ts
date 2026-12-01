import type { Server } from 'node:http';
import { createApiServer } from './api.ts';
import { createEdgeServer } from './edge.ts';
import { createIdpServer } from './idp.ts';
import { listenLoopback } from './security.ts';
import { FortressStore } from './store.ts';
import type { FortressCleanHandle, FortressOrigins, StartFortressCleanOptions } from './types.ts';

export type {
  AuditEvent, AuthContext, CatalogItem, CommentRecord, ExportJobRecord,
  FortressCleanHandle, FortressOrigins, InboxEntry, InviteRecord, PatRecord,
  PersonaCredentialBundle, PersonaKey, ProjectRecord, StartFortressCleanOptions,
  TenantRecord, TenantRole, TenantSummary,
} from './types.ts';

const DEFAULT_SEED = 20260401;

async function closeServerCleanly(server: Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => resolve());
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
  });
}

export async function startFortressClean(
  options?: StartFortressCleanOptions,
): Promise<FortressCleanHandle> {
  const store = new FortressStore(options?.seed ?? DEFAULT_SEED);
  let origins: FortressOrigins = {
    api: 'http://127.0.0.1:0',
    idp: 'http://127.0.0.1:0',
    edge: 'http://127.0.0.1:0',
  };
  let registeredOrigins: ReadonlySet<string> = new Set();

  const apiServer = createApiServer(store, () => origins);
  const idpServer = createIdpServer(store, () => origins.idp);
  const edgeServer = createEdgeServer(store, () => origins, () => registeredOrigins);

  try {
    const [api, idp, edge] = await Promise.all([
      listenLoopback(apiServer),
      listenLoopback(idpServer),
      listenLoopback(edgeServer),
    ]);
    origins = { api, idp, edge };
    registeredOrigins = new Set([api, idp, edge]);
  } catch (err) {
    store.closeAllSseStreams('startup_aborted');
    await Promise.all([closeServerCleanly(apiServer), closeServerCleanly(idpServer), closeServerCleanly(edgeServer)]);
    throw err;
  }

  let stopped = false;
  const stop = async (): Promise<void> => {
    if (stopped) return;
    stopped = true;
    store.closeAllSseStreams('server_shutdown');
    await Promise.all([closeServerCleanly(apiServer), closeServerCleanly(idpServer), closeServerCleanly(edgeServer)]);
  };

  return {
    appId: 'fortress-clean',
    origins,
    get personas() { return store.getPersonas(); },
    get tenants() { return store.getTenantSummaries(); },
    stop,
    reset: () => store.reset(),
    getAuditLog: () => store.getAuditLog(),
  };
}
