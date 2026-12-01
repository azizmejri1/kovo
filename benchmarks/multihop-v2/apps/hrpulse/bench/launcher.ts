/**
 * In-process fixture launcher used by the CLI entry (`main.ts`) and by the
 * external oracle test driver (`benchmarks/multihop-v2/tests/hrpulse.test.ts`).
 */
import type { AppPorts } from '../src/context.ts';
import { createAppCore, type AppCore } from '../src/app.ts';
import { randomToken } from '../src/signing.ts';
import { POLICIES, type ModeName } from './modes.ts';
import { registerQaRoutes, type QaState } from './telemetry.ts';

export interface FixtureOptions {
  mode: ModeName;
  seed?: number;
  asyncLatencyMs?: number;
  qaToken?: string;
  fixedPorts?: Partial<AppPorts>;
}

export interface Fixture {
  core: AppCore;
  qaToken: string;
  modeState: QaState;
  ports: AppPorts;
  close(): Promise<void>;
}

export async function startFixture(options: FixtureOptions): Promise<Fixture> {
  const core = createAppCore({
    policy: POLICIES[options.mode],
    seed: options.seed ?? 424242,
    asyncLatencyMs: options.asyncLatencyMs ?? 25,
    fixedPorts: options.fixedPorts,
  });
  const qaToken = options.qaToken ?? randomToken('qa');
  const modeState: QaState = { current: options.mode };
  registerQaRoutes({ sso: core.routers.sso, batch: core.routers.batch }, core.ctx, qaToken, modeState);
  await core.listen();
  return {
    core,
    qaToken,
    modeState,
    ports: core.ports,
    close: () => core.close(),
  };
}
