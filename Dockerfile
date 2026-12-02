# syntax=docker/dockerfile:1

FROM docker:27-cli AS docker-cli

FROM node:24-bookworm-slim AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

FROM node:24-bookworm-slim AS prod-deps

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

FROM node:24-bookworm-slim AS runtime

ARG KOVO_WORKER_IMAGE=ghcr.io/kovo-sh/kovo-worker:latest

LABEL org.opencontainers.image.source="https://github.com/kovo-sh/kovo" \
      org.opencontainers.image.title="kovo" \
      org.opencontainers.image.description="Kovo defensive web-application security verification platform"

ENV NODE_ENV=production \
    PORT=8000 \
    KOVO_LISTEN_HOST=0.0.0.0 \
    KOVO_DATA_DIR=/data \
    KOVO_APP_ROOT=/app \
    KOVO_WORKER_IMAGE=${KOVO_WORKER_IMAGE} \
    KOVO_REQUIRE_HARDENED_NODE=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    HOME=/home/kovo

WORKDIR /app

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=prod-deps /app/package.json /app/package-lock.json ./
COPY --from=prod-deps /app/node_modules ./node_modules

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates git \
  && ./node_modules/.bin/playwright-core install --only-shell --with-deps chromium \
  && rm -rf /var/lib/apt/lists/* \
  && docker --version

COPY --from=builder /app/build ./build
COPY --from=builder /app/public ./public
COPY --from=builder /app/scripts ./scripts
COPY --from=builder /app/src ./src
COPY --from=builder /app/drizzle ./drizzle
COPY --from=builder /app/worker/kovo_verify ./worker/kovo_verify
COPY --from=builder /app/worker/analyzers.ts ./worker/analyzers.ts
# Runtime assets resolved via src/server/runtime/app-paths.ts (KOVO_APP_ROOT): the PTC client SDK
# mounted into workers plus the worker wire-contract modules it and kovo_verify reference.
COPY --from=builder /app/worker/ptc_client.ts ./worker/ptc_client.ts
COPY --from=builder /app/worker/rpc-contract.ts ./worker/rpc-contract.ts
COPY --from=builder /app/worker/protocol.ts ./worker/protocol.ts
COPY --from=builder /app/LICENSE ./LICENSE

RUN groupadd --gid 10001 kovo \
  && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/kovo --shell /bin/sh kovo \
  && mkdir -p /data /scratch /home/kovo \
  && chown -R 10001:10001 /data /scratch /home/kovo \
  && chmod 0700 /data /scratch \
  && chmod -R a+rX /app /opt/ms-playwright

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 8000) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

# Use --disable-proto=delete (not =throw): playwright-core's colors helper assigns `builder.__proto__ = proto`
# in formatCallLog (playwright-core/lib/utilsBundle.js:591), which crashes with ERR_PROTO_ACCESS under =throw.
CMD ["node", "--disable-proto=delete", "--enable-experimental-regexp-engine-on-excessive-backtracks", "--regexp-backtracks-before-fallback=10000", "scripts/serve.ts"]
