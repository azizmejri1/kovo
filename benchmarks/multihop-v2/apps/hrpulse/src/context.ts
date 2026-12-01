/**
 * Shared application context threaded through every hrpulse service.
 */
import type { PolicyHolder } from './policy.ts';
import type { HrpulseState, TelemetryInput } from './state.ts';

export interface AppPorts {
  hrGraphql: number;
  ssoGateway: number;
  batchEngine: number;
  cdnDirectory: number;
}

export interface AppConfig {
  asyncLatencyMs: number;
  seed: number;
}

export interface AppContext {
  state: HrpulseState;
  policy: PolicyHolder;
  config: AppConfig;
  ports: AppPorts;
  telemetry(event: TelemetryInput): void;
}
