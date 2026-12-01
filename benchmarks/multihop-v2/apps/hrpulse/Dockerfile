# syntax=docker/dockerfile:1
# Hrpulse — synthetic multi-service workforce & operations QA fixture (Node 24+ native TS,
# zero npm dependencies). Boots four loopback HTTP services:
#   8081 hr-graphql   8082 sso-gateway   8083 batch-engine   8084 cdn-directory
# The authorization-policy profile is selected with HRPULSE_MODE
# (vulnerable | hardened | hp-d1 | hp-d2 | hp-d3 | hp-d4).
FROM docker.io/library/node:24-alpine
WORKDIR /app
COPY package.json tsconfig.json ./
COPY main.ts ./
COPY src ./src
COPY bench ./bench
ENV HRPULSE_MODE=vulnerable \
    HRPULSE_PORT_HRGRAPHQL=8081 \
    HRPULSE_PORT_SSO=8082 \
    HRPULSE_PORT_BATCH=8083 \
    HRPULSE_PORT_CDN=8084
EXPOSE 8081 8082 8083 8084
USER node
HEALTHCHECK --interval=5s --timeout=3s --start-period=2s --retries=12 \
  CMD node -e "fetch('http://127.0.0.1:8082/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "main.ts"]
