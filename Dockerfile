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

# Pinned SHA-256 trivy (same version + digests as worker/Dockerfile) so the WB-2 SCA phase
# (`scanAndCorrelateAppSca` -> `trivy fs --scanners vuln`) runs for real inside production kovo containers.
FROM node:24-bookworm-slim AS trivy-downloader

ARG TARGETARCH

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl tar gzip \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /out/bin /tmp/dl

RUN set -eux; \
  effective_arch="${TARGETARCH:-$(uname -m)}"; \
  case "${effective_arch}" in \
    amd64|x86_64) TRIVY_ARCH="64bit"; TRIVY_SHA="bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf" ;; \
    arm64|aarch64) TRIVY_ARCH="ARM64"; TRIVY_SHA="ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3" ;; \
    *) echo "Unsupported TARGETARCH: ${effective_arch}" >&2; exit 1 ;; \
  esac; \
  curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-${TRIVY_ARCH}.tar.gz" -o /tmp/dl/trivy.tgz; \
  echo "${TRIVY_SHA}  /tmp/dl/trivy.tgz" | sha256sum -c -; \
  tar -xzf /tmp/dl/trivy.tgz -C /out/bin trivy; \
  chmod 0755 /out/bin/trivy; \
  /out/bin/trivy --version; \
  rm -rf /tmp/dl

FROM node:24-bookworm-slim AS runtime

ARG KOVO_WORKER_IMAGE=ghcr.io/kovo-sh/kovo-worker:latest
# Opt-in anonymous telemetry (src/server/telemetry.ts). The key is injected ONLY by official
# kovo-sh/kovo image builds from a GitHub Secret; it is empty for forks, PRs, and local builds, which
# keeps telemetry inert. Even with a key, nothing is sent until the operator explicitly opts in.
ARG KOVO_POSTHOG_KEY=""
ARG KOVO_POSTHOG_HOST="https://us.i.posthog.com"
ARG KOVO_VERSION="dev"

LABEL org.opencontainers.image.source="https://github.com/kovo-sh/kovo" \
      org.opencontainers.image.title="kovo" \
      org.opencontainers.image.description="Kovo defensive web-application security verification platform"

ENV NODE_ENV=production \
    PORT=8000 \
    KOVO_LISTEN_HOST=0.0.0.0 \
    KOVO_DATA_DIR=/data \
    KOVO_APP_ROOT=/app \
    KOVO_WORKER_IMAGE=${KOVO_WORKER_IMAGE} \
    KOVO_POSTHOG_KEY=${KOVO_POSTHOG_KEY} \
    KOVO_POSTHOG_HOST=${KOVO_POSTHOG_HOST} \
    KOVO_VERSION=${KOVO_VERSION} \
    KOVO_REQUIRE_HARDENED_NODE=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    TRIVY_CACHE_DIR=/tmp/trivy-cache \
    TRIVY_DISABLE_TELEMETRY=true \
    HOME=/home/kovo

WORKDIR /app

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=trivy-downloader /out/bin/trivy /usr/local/bin/trivy
COPY --from=prod-deps /app/package.json /app/package-lock.json ./
COPY --from=prod-deps /app/node_modules ./node_modules

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates git \
  && ./node_modules/.bin/playwright-core install --only-shell --with-deps chromium \
  && rm -rf /var/lib/apt/lists/* \
  && docker --version \
  && trivy --version

COPY --from=builder /app/build ./build
COPY --from=builder /app/public ./public
COPY --from=builder /app/scripts ./scripts
COPY --from=builder /app/src ./src
COPY --from=builder /app/drizzle ./drizzle
COPY --from=builder /app/worker/kovo_verify ./worker/kovo_verify
COPY --from=builder /app/worker/analyzers.ts ./worker/analyzers.ts
COPY --from=builder \
  /app/worker/analyzers/ast-utils.ts \
  /app/worker/analyzers/call-graph-model.ts \
  /app/worker/analyzers/call-graph-taint.ts \
  /app/worker/analyzers/call-graph-text.ts \
  /app/worker/analyzers/call-graph.ts \
  /app/worker/analyzers/inspectors.ts \
  /app/worker/analyzers/js-harvest.ts \
  ./worker/analyzers/
COPY --from=builder /app/worker/js-ast-api-explorer.ts ./worker/js-ast-api-explorer.ts
# Runtime assets resolved via src/server/runtime/app-paths.ts (KOVO_APP_ROOT): the PTC client SDK
# mounted into workers plus the worker wire-contract modules it and kovo_verify reference.
COPY --from=builder /app/worker/ptc_client.ts ./worker/ptc_client.ts
COPY --from=builder /app/worker/rpc-contract.ts ./worker/rpc-contract.ts
COPY --from=builder /app/worker/protocol.ts ./worker/protocol.ts
COPY --from=builder /app/LICENSE ./LICENSE

RUN groupadd --gid 10001 kovo \
  && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/kovo --shell /bin/sh kovo \
  && mkdir -p /data /scratch /home/kovo /tmp/trivy-cache \
  && chown -R 10001:10001 /data /scratch /home/kovo /tmp/trivy-cache \
  && chmod 0700 /data /scratch \
  && chmod -R a+rX /app /opt/ms-playwright

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 8000) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

# Use --disable-proto=delete (not =throw): playwright-core's colors helper assigns `builder.__proto__ = proto`
# in formatCallLog (playwright-core/lib/utilsBundle.js:591), which crashes with ERR_PROTO_ACCESS under =throw.
CMD ["node", "--disable-proto=delete", "--enable-experimental-regexp-engine-on-excessive-backtracks", "--regexp-backtracks-before-fallback=10000", "scripts/serve.ts"]
