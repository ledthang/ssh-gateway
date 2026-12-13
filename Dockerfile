FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498
RUN apk add --no-cache openssh-client && addgroup -S -g 10001 gateway && adduser -S -D -u 10001 -G gateway gateway
WORKDIR /app
ARG BUILD_REVISION=""
ENV SSH_GATEWAY_BUILD_REVISION=$BUILD_REVISION
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY LICENSE THIRD_PARTY_NOTICES.md COMMAND_APPROVAL.md server.js ui.html app.html login.html favicon.svg ./
COPY src/ ./src/
COPY public/ ./public/
COPY bin/reset-admin.js bin/audit-retention.js ./bin/
RUN mkdir /data && chown gateway:gateway /data
USER gateway
ENV DATA_DIR=/data BIND=0.0.0.0 PORT=3000 MCP_BIND=0.0.0.0 MCP_PORT=3001 REQUIRE_ADMIN_MFA=true
EXPOSE 3000 3001
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD node -e 'Promise.all([process.env.PORT||3000,process.env.MCP_PORT||3001].map(p=>fetch("http://127.0.0.1:"+p+"/healthz").then(r=>{if(!r.ok)throw Error("unhealthy");}))).catch(()=>process.exit(1))'
CMD ["node","server.js"]
