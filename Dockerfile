FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS node-base

FROM node-base AS dependencies
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

FROM node-base AS runtime
# Require the patched BusyBox packages (CVE-2026-124747) on both architectures.
RUN apk add --no-cache 'busybox>=1.38.0-r12' 'busybox-binsh>=1.38.0-r12' 'ssl_client>=1.38.0-r12'
# Build-time package managers are not needed by the running gateway.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && apk add --no-cache openssh-client && addgroup -S -g 10001 gateway && adduser -S -D -u 10001 -G gateway gateway
WORKDIR /app
ARG BUILD_REVISION=""
LABEL org.opencontainers.image.revision=$BUILD_REVISION
ENV SSH_GATEWAY_BUILD_REVISION=$BUILD_REVISION
COPY package.json package-lock.json ./
COPY --from=dependencies /app/node_modules ./node_modules
COPY LICENSE THIRD_PARTY_NOTICES.md COMMAND_APPROVAL.md server.js ui.html app.html login.html favicon.svg ./
COPY src/ ./src/
COPY public/ ./public/
COPY bin/ssh-gateway.js bin/reset-admin.js bin/audit-retention.js ./bin/
RUN chmod 0755 /app/bin/ssh-gateway.js \
 && ln -s /app/bin/ssh-gateway.js /usr/local/bin/ssh-gateway \
 && mkdir /data && chown gateway:gateway /data
USER gateway
ENV DATA_DIR=/data BIND=0.0.0.0 PORT=3000 MCP_BIND=0.0.0.0 MCP_PORT=3001 REQUIRE_ADMIN_MFA=true
EXPOSE 3000 3001
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD node -e 'Promise.all([process.env.PORT||3000,process.env.MCP_PORT||3001].map(p=>fetch("http://127.0.0.1:"+p+"/healthz").then(r=>{if(!r.ok)throw Error("unhealthy");}))).catch(()=>process.exit(1))'
CMD ["node","server.js"]
