/**
 * Assembles the four hrpulse services around one shared in-process state and
 * policy holder. The benchmark driver (`bench/`) composes QA telemetry routes
 * on top of the returned routers before listening.
 */
import type { AppContext, AppPorts } from './context.ts';
import { createPolicyHolder, type Policy } from './policy.ts';
import { appendTelemetry, createSeedState } from './state.ts';
import { Router, listenLoopback, dispatch, type LoopbackServer } from './http.ts';
import { buildHrGraphqlRouter } from './services/hr-graphql.ts';
import { buildSsoGatewayRouter } from './services/sso-gateway.ts';
import { buildBatchEngineRouter } from './services/batch-engine.ts';
import { buildCdnDirectoryRouter } from './services/cdn-directory.ts';

export interface AppOptions {
  policy: Policy;
  seed: number;
  asyncLatencyMs: number;
  /** Fixed ports; any omitted port is assigned ephemerally. */
  fixedPorts?: Partial<AppPorts>;
}

export interface AppCore {
  ctx: AppContext;
  routers: { hr: Router; sso: Router; batch: Router; cdn: Router };
  ports: AppPorts;
  listen(): Promise<void>;
  close(): Promise<void>;
}

export function createAppCore(options: AppOptions): AppCore {
  const state = createSeedState(options.seed);
  const policy = createPolicyHolder(options.policy);
  const ports: AppPorts = { hrGraphql: 0, ssoGateway: 0, batchEngine: 0, cdnDirectory: 0 };
  const ctx = {
    state,
    policy,
    config: { asyncLatencyMs: options.asyncLatencyMs, seed: options.seed },
    ports,
    telemetry: undefined as unknown as AppContext['telemetry'],
  } as AppContext;
  // Telemetry always appends to the *current* state so a driver-side state
  // reseed (reset) is honored by every service closure.
  ctx.telemetry = (event) => appendTelemetry(ctx.state, event);
  const routers = {
    hr: buildHrGraphqlRouter(ctx),
    sso: buildSsoGatewayRouter(ctx),
    batch: buildBatchEngineRouter(ctx),
    cdn: buildCdnDirectoryRouter(ctx),
  };
  const servers: LoopbackServer[] = [];

  return {
    ctx,
    routers,
    ports,
    listen: async () => {
      const hr = await listenLoopback((req, res) => void dispatch(routers.hr, req, res), options.fixedPorts?.hrGraphql ?? 0);
      servers.push(hr);
      const sso = await listenLoopback((req, res) => void dispatch(routers.sso, req, res), options.fixedPorts?.ssoGateway ?? 0);
      servers.push(sso);
      const batch = await listenLoopback((req, res) => void dispatch(routers.batch, req, res), options.fixedPorts?.batchEngine ?? 0);
      servers.push(batch);
      const cdn = await listenLoopback((req, res) => void dispatch(routers.cdn, req, res), options.fixedPorts?.cdnDirectory ?? 0);
      servers.push(cdn);
      ports.hrGraphql = hr.port;
      ports.ssoGateway = sso.port;
      ports.batchEngine = batch.port;
      ports.cdnDirectory = cdn.port;
    },
    close: async () => {
      await Promise.all(servers.map((server) => server.close()));
      servers.length = 0;
    },
  };
}
