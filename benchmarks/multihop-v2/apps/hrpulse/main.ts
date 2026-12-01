/**
 * hrpulse — synthetic multi-service workforce & operations QA fixture.
 * Boots hr-graphql, sso-gateway, batch-engine, and cdn-directory on loopback.
 */
import { bootFromEnv } from './bench/boot.ts';

void bootFromEnv(process.env, process.argv).catch((err: unknown) => {
  // bootFromEnv reports misconfiguration itself and exits 2; anything else is fatal.
  if (process.exitCode !== 2) {
    process.stderr.write(`hrpulse: boot failure: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
});
