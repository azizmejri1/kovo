/**
 * CLI boot contract: environment in, four loopback services up, one ready
 * line on stdout. Misconfiguration fails fast with exit code 2.
 *
 *   HRPULSE_MODE           vulnerable | hardened | hp-d1..hp-d4   (default vulnerable)
 *   HRPULSE_SEED            deterministic seed                      (default 424242)
 *   HRPULSE_ASYNC_LATENCY_MS  async report completion latency       (default 25, min 5)
 *   HRPULSE_PORT_*          fixed ports for the four services       (default ephemeral)
 *   HRPULSE_QA_TOKEN        explicit QA driver token                (default random)
 *   HRPULSE_PORTS_FILE      path to write the boot description JSON
 */
import { writeFileSync, renameSync } from 'node:fs';
import { startFixture } from './launcher.ts';
import { MODE_NAMES, isModeName, type ModeName } from './modes.ts';

export interface BootDescription {
  mode: ModeName;
  seed: number;
  asyncLatencyMs: number;
  ports: { hrGraphql: number; ssoGateway: number; batchEngine: number; cdnDirectory: number };
  qaToken: string;
  pid: number;
}

function failFast(message: string): never {
  process.stderr.write(`hrpulse: ${message}\n`);
  process.exitCode = 2;
  throw new Error(message);
}

function parseIntEnv(env: NodeJS.ProcessEnv, key: string, fallback: number, min: number, max: number): number {
  const raw = env[key];
  if (raw === undefined || raw.trim().length === 0) return fallback;
  const value = Number.parseInt(raw, 10);
  if (!Number.isFinite(value) || value < min || value > max) {
    failFast(`invalid ${key}='${raw}' (expected an integer in [${min}, ${max}])`);
  }
  return value;
}

export async function bootFromEnv(env: NodeJS.ProcessEnv, argv: string[]): Promise<BootDescription> {
  const rawModeEnv = env['HRPULSE_MODE'];
  const rawMode = (rawModeEnv === undefined || rawModeEnv.trim().length === 0 ? 'vulnerable' : rawModeEnv).trim();
  if (!isModeName(rawMode)) {
    failFast(`invalid HRPULSE_MODE='${rawMode}' (expected one of: ${MODE_NAMES.join(' | ')})`);
  }
  const mode = rawMode as ModeName;
  const seed = parseIntEnv(env, 'HRPULSE_SEED', 424242, 0, 0x7fffffff);
  const asyncLatencyMs = parseIntEnv(env, 'HRPULSE_ASYNC_LATENCY_MS', 25, 5, 60_000);
  const ports = {
    hrGraphql: parseIntEnv(env, 'HRPULSE_PORT_HRGRAPHQL', 0, 0, 65_535),
    ssoGateway: parseIntEnv(env, 'HRPULSE_PORT_SSO', 0, 0, 65_535),
    batchEngine: parseIntEnv(env, 'HRPULSE_PORT_BATCH', 0, 0, 65_535),
    cdnDirectory: parseIntEnv(env, 'HRPULSE_PORT_CDN', 0, 0, 65_535),
  };

  let portsFile: string | undefined = env['HRPULSE_PORTS_FILE'];
  const flagIndex = argv.indexOf('--ports-file');
  if (flagIndex !== -1 && argv[flagIndex + 1] !== undefined) {
    portsFile = argv[flagIndex + 1];
  }

  const fixture = await startFixture({
    mode,
    seed,
    asyncLatencyMs,
    qaToken: env['HRPULSE_QA_TOKEN'],
    fixedPorts: ports,
  });

  const description: BootDescription = {
    mode,
    seed,
    asyncLatencyMs,
    ports: fixture.ports,
    qaToken: fixture.qaToken,
    pid: process.pid,
  };

  if (portsFile !== undefined && portsFile.length > 0) {
    const tmp = `${portsFile}.tmp.${process.pid}`;
    writeFileSync(tmp, `${JSON.stringify(description, null, 2)}\n`);
    renameSync(tmp, portsFile);
  }
  process.stdout.write(`HRPULSE_READY ${JSON.stringify(description)}\n`);

  const shutdown = (signal: string) => {
    void fixture
      .close()
      .catch(() => undefined)
      .then(() => {
        process.stdout.write(`HRPULSE_STOPPED ${signal}\n`);
        process.exit(0);
      });
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
  return description;
}
